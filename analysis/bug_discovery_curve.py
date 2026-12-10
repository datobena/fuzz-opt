#!/usr/bin/env python3
"""Per-trial, per-BUG first-discovery times — the input to a discovery curve.

dedup_crashes.py collapses artifacts into distinct bugs but reports only totals
(`trials`, `first_seen_s`) per bug. A discovery curve needs the earliest time
EACH TRIAL reached EACH bug, so this replays every artifact, takes the crash
report's LOCATION (lib/crash_location), and keeps the earliest timestamp per
(trial, bug).

Identity is the top in-project frame (``func@file``; a UBSan finding without
a stack: its ``file:line``), fold_* helpers skipped. The sanitizer label is
not part of it: a fold that moves a buffer to the stack or into a pool turns
one bug's heap-buffer-overflow into use-after-poison, stack-buffer-overflow or
unknown-crash. The raw artifact count is worse still: yara-arvo-3848 yields two
distinct defects, and AFL re-saves the same one after every hot-swap resume, so
counting artifacts measures restarts rather than bugs.

Each arm replays on its own binary, so one bug can print different top frames
in the two arms (a fold_* helper that replaced the crash function, a changed
inlining decision). A location found in one arm that lib/crash_location
.same_location matches to one already named (baseline first) takes that name,
so the arms' keys are comparable.

Writes <exp>/bug_discovery.json:
    {"<variant>": {"<bug location>": {"trial_00": first_seen_s, ...}, ...}, ...}
and <exp>/bug_discovery_labels.json, the labels seen per bug (reporting):
    {"<variant>": {"<bug location>": {"<label>": artifacts, ...}, ...}, ...}
"""
import argparse
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path


# The pipeline modules (config, phase*, lib/, sandbox/) live at the repo root,
# one level up; Python only puts THIS script's directory on sys.path.
import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import config
from lib import afl_triage
from lib.afl import collect_crashes
from lib.crash_classify import replay_sanitizer_env
from lib.crash_location import MATCH, SHIFT_UNVERIFIED, crash_location, match_location
from lib.live_binary import source_line_map
from lib.provenance import experiment_image


def _located(blob):
    """(location, label, CrashLocation) of a replay: location is the top
    in-project frame (``func@file``, or a UBSan finding's ``file:line``; ``?``
    if none is symbolized), label the sanitizer kind for the record. None for
    no crash and for ABRT: FuzzBench's UBSAN_OPTIONS (handle_abort=2) turns
    every assert() into an ASan ABRT report, and asserts are not counted as
    bugs here (as before)."""
    loc = crash_location(blob or "")
    if loc is None or loc.kind == "ABRT":
        return None
    if not loc.frames:
        return UNLOCATED, loc.kind, loc
    return loc.signature(1), loc.kind, loc


# A crash whose report has no symbolized in-project frame: counted per trial
# on its own, never as a bug (it would lump unrelated crashes into one "?").
UNLOCATED = "<unlocated>"


def canonical_names(reps: dict, lines: dict | None = None,
                    unverified: list | None = None) -> dict:
    """{variant: {location: name}} from {variant: {location: CrashLocation}}.

    Within one arm (one binary) the keys are exact and stay distinct. A key
    of another arm that is not a baseline key takes the name of the baseline
    location match_location (depth 1) MATCHes -- one bug printed differently
    because a fold_* helper or an inlining decision differs -- else its own.
    ``lines``: {variant: that arm's binary's LineMap} for the fold shift; a
    match only through an unverifiable shift keeps its own name and is
    appended to ``unverified`` as (variant, location, baseline location)."""
    lines = lines or {}
    base = reps.get("baseline", {})
    out = {"baseline": {k: k for k in base}} if base else {}
    for variant in sorted(v for v in reps if v != "baseline"):
        for ident in sorted(reps[variant]):
            loc, hit = reps[variant][ident], ident
            if ident not in base:
                for n in sorted(base):
                    m = match_location(loc, base[n], 1, a_lines=lines.get(variant),
                                       b_lines=lines.get("baseline"))
                    if m == MATCH:
                        hit = n
                        break
                    if m == SHIFT_UNVERIFIED and unverified is not None:
                        unverified.append((variant, ident, n))
            out.setdefault(variant, {})[ident] = hit
    return out


def _identity(blob):
    """The bug identity of a replay: its location (see _located), or None."""
    hit = _located(blob)
    return hit[0] if hit else None


def replay_one(ctx, path):
    """Replay and return (location, label, CrashLocation), None for no crash."""
    import subprocess
    import shutil
    import tempfile
    with tempfile.TemporaryDirectory(prefix="disc-") as td:
        staged = Path(td) / "testcase"
        shutil.copyfile(path, staged)
        env = replay_sanitizer_env("detect_leaks=0")
        cmd = [
            "docker", "run", "--rm", "--privileged",
            # FuzzBench UBSAN_OPTIONS + symbolize=1 (crash_classify.replay_sanitizer_env)
            "-e", "UBSAN_OPTIONS=" + env["UBSAN_OPTIONS"],
            "-v", f"{Path(ctx.out_dir).absolute()}:/out:ro",
            "-v", f"{staged}:/testcase:ro",
            "--entrypoint", "/bin/bash", ctx.image, "-lc",
            f"export ASAN_OPTIONS={env['ASAN_OPTIONS']}; /out/{ctx.fuzz_target} /testcase",
        ]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True,
                               errors="replace", timeout=ctx.timeout)
        except subprocess.TimeoutExpired:
            return None
    return _located((r.stdout or "") + (r.stderr or ""))


def trial_bugs(args_tuple):
    variant, tname, tdir, ctx = args_tuple
    crashes = os.path.join(tdir, "afl_out", "default", "crashes")
    if not os.path.isdir(crashes):
        return variant, tname, {}, {}, {}
    index = {}
    base = Path(crashes)
    for d in [base] + sorted(p for p in base.parent.glob(base.name + ".*") if p.is_dir()):
        if d.is_dir():
            for f in d.iterdir():
                if f.is_file():
                    index.setdefault(f.name, f)
    found, labels, reps, unlocated = {}, {}, {}, 0
    for e in collect_crashes(crashes):
        p = index.get(e["artifact"])
        if not p:
            continue
        hit = replay_one(ctx, p)
        if not hit:
            continue
        ident, label, loc = hit
        if ident == UNLOCATED:
            unlocated += 1
            continue
        labels.setdefault(ident, {}).setdefault(label, 0)
        labels[ident][label] += 1
        reps.setdefault(ident, loc)
        ts = float(e["timestamp_s"])
        if ident not in found or ts < found[ident]:
            found[ident] = ts
    if unlocated:
        print(f"  {variant}/{tname}: {unlocated} crash(es) with no symbolized "
              "in-project frame, not counted", flush=True)
    return variant, tname, found, labels, reps


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--experiment", required=True)
    ap.add_argument("--project", required=True)
    ap.add_argument("--jobs", type=int, default=8)
    args = ap.parse_args()

    entry = {e["project"]: e for e in json.load(open(config.MANIFEST_PATH))}[args.project]
    key = f"{args.project}-{entry['cve']}"
    root = os.path.join(config.RESULTS_DIR, args.experiment, key)

    tasks = []
    for variant in ("baseline", "optimized"):
        vdir = os.path.join(root, variant)
        if not os.path.isdir(vdir):
            continue
        # Replay on each arm's OWN binary: the question is what that arm's
        # fuzzer actually hit, not how its inputs behave elsewhere.
        # The image the experiment ran with (recorded in its provenance), else
        # prework_image_for(entry), else the legacy bench-aflpp tag.
        image = experiment_image(root, entry) or f"bench-aflpp/{key}"
        ctx = afl_triage._Ctx(image, os.path.join(vdir, "bin"),
                              entry["fuzz_target"], "", 120)
        for t in sorted(d for d in os.listdir(vdir) if d.startswith("trial_")):
            tasks.append((variant, t, os.path.join(vdir, t), ctx))

    results, reps = [], {}
    with ThreadPoolExecutor(max_workers=args.jobs) as ex:
        futs = [ex.submit(trial_bugs, t) for t in tasks]
        for f in as_completed(futs):
            variant, tname, found, seen, locs = f.result()
            results.append((variant, tname, found, seen))
            for ident, loc in locs.items():
                reps.setdefault(variant, {}).setdefault(ident, loc)
            print(f"  {variant}/{tname}: {len(found)} distinct bug(s)", flush=True)
    unverified = []
    names = canonical_names(reps, {v: source_line_map(os.path.join(root, v, "bin"),
                                                      entry["fuzz_target"]) for v in reps},
                            unverified)
    if unverified:
        print(f"  {len(unverified)} location(s) match a baseline bug only through a fold "
              "shift with no source diff to check it; kept apart:", flush=True)
        for v, ident, n in unverified:
            print(f"    {v} {ident}  ~ baseline {n}", flush=True)
    out, labels = {}, {}
    for variant, tname, found, seen in results:
        for ident, ts in found.items():
            d = out.setdefault(variant, {}).setdefault(names[variant][ident], {})
            d[tname] = min(ts, d.get(tname, ts))
        for ident, counts in seen.items():
            agg = labels.setdefault(variant, {}).setdefault(names[variant][ident], {})
            for lab, n in counts.items():
                agg[lab] = agg.get(lab, 0) + n

    path = os.path.join(config.RESULTS_DIR, args.experiment, "bug_discovery.json")
    with open(path, "w") as f:
        json.dump(out, f, indent=2)
    lpath = os.path.join(config.RESULTS_DIR, args.experiment, "bug_discovery_labels.json")
    with open(lpath, "w") as f:
        json.dump(labels, f, indent=2)
    print(f"\nwrote {path}, {lpath}")
    for variant, bugs in out.items():
        for ident, trials in sorted(bugs.items()):
            labs = ", ".join(sorted(labels.get(variant, {}).get(ident, {})))
            print(f"  {variant:10s} {ident:48s} {len(trials)}/9 trials  [{labs}]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
