#!/usr/bin/env python3
"""Trust-check a phase-3 experiment's bug-find counts.

Two tiers, both via the canonical classifier in lib/crash_classify:

  (default) CHEAP — classify each trial from crash_times metadata: a find is a
    real sanitizer `crash-*` before the run cutoff, excluding slow-units,
    timeouts, OOMs, and the empty-input boundary artifact. Fast, no docker.

  --reproduce  GOLD — additionally replay each candidate crash artifact on the
    TARGET BINARY and confirm it actually crashes under the sanitizer, and
    whether it crashes at the PoC's location (poc/repro.log, else
    poc/baseline_replay.log; lib/crash_location). Labels are reported, never
    matched. This rejects
    fold-induced false-positive crashes and non-reproducible/flaky crashes
    (e.g. libavc's multithreaded decoder). Requires docker + built binaries +
    the crash artifacts present locally under
    results/<exp>/<key>/<variant>/trial_NN/crashes/.

Usage:
  python3 verify_crashes.py --experiment aggr-8h
  python3 verify_crashes.py --experiment aggr-8h --reproduce
"""
import argparse
import collections
import json
import os
import re
from pathlib import Path
import glob

# The pipeline modules (config, phase*, lib/, sandbox/) live at the repo root,
# one level up; Python only puts THIS script's directory on sys.path.
import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))


import config
from lib.provenance import experiment_image
import phase3_k8s as p3
from lib import crash_classify as cc
from lib.crash_location import MATCH, SHIFT_UNVERIFIED, match_location
from lib.live_binary import source_line_map


def _poc_reference(exp_dir: str, key: str) -> str:
    """The target bug's reference report: ARVO's repro.log, else the PoC's
    stored baseline replay (analysis/retriage_experiment.py writes it); ""."""
    for name in ("repro.log", "baseline_replay.log"):
        p = os.path.join(exp_dir, key, "poc", name)
        if os.path.isfile(p):
            return open(p, errors="replace").read()
    return ""


def _manifest(exp):
    path = f"manifest_{exp}.json"
    if not os.path.exists(path):
        path = config.MANIFEST_PATH
    return json.load(open(path))


def _trial_records(exp):
    """Yield (project, variant, trial_name, crash_times, cutoff, trial_dir)."""
    tr_path = os.path.join(config.RESULTS_DIR, exp, "trial_results.json")
    results = json.load(open(tr_path)) if os.path.exists(tr_path) else []
    exp_dir = os.path.join(config.RESULTS_DIR, exp)
    for r in results:
        name = r.get("trial", "")
        parts = name.split("-")
        if len(parts) < 3:
            continue
        project, variant = parts[0], parts[1]
        cutoff = r.get("max_total_time") or config.TRIAL_DURATION_SECS
        yield project, variant, name, r.get("crash_times") or [], cutoff, exp_dir


def _locate_artifact(trial_dir: str, name: str) -> str | None:
    """Absolute path of one crash artifact under either crash layout."""
    p = os.path.join(trial_dir, "crashes", name)
    if os.path.isfile(p):
        return p
    base = os.path.join(trial_dir, "afl_out", "default")
    for d in sorted(glob.glob(os.path.join(base, "crashes*"))):
        p = os.path.join(d, name)
        if os.path.isfile(p):
            return p
    return None


def _target_image(project: str, cve_dir: str | None = None) -> str:
    """The image the experiment ran with (provenance), else the prework image,
    else the legacy tag, falling back to the base runner."""
    try:
        entry = next(e for e in json.loads(Path(config.MANIFEST_PATH).read_text())
                     if e["project"] == project)
    except Exception:  # noqa: BLE001 - a verification tool must not die on lookup
        entry = None
    try:
        return experiment_image(cve_dir, entry) or cc.RUNNER_IMAGE
    except Exception:  # noqa: BLE001
        return cc.RUNNER_IMAGE


def _find_trial_dir(exp_dir, project, variant, trial_name):
    """Locate the on-disk trial dir (…/<key>/<variant>/trial_NN) for artifacts."""
    for key in os.listdir(exp_dir):
        if not key.startswith(project + "-"):
            continue
        vdir = os.path.join(exp_dir, key, variant)
        if not os.path.isdir(vdir):
            continue
        # trial_name ends in trial_NN or a k8s pod suffix; match the index
        idx = trial_name.rsplit("trial", 1)[-1].lstrip("_-")
        for d in os.listdir(vdir):
            if d.startswith("trial_") and d.split("_")[-1] == idx.split("-")[0]:
                return os.path.join(vdir, d), key
    return None, None


def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--experiment", required=True)
    ap.add_argument("--reproduce", action="store_true",
                    help="replay each candidate crash on the target binary (gold standard)")
    ap.add_argument("--timeout", type=int, default=120)
    a = ap.parse_args()

    manifest = _manifest(a.experiment)
    ftgt = {e["project"]: e.get("fuzz_target", "") for e in manifest}

    cheap = collections.defaultdict(lambda: {"found": 0, "total": 0, "ttbs": []})
    gold = collections.defaultdict(lambda: {"matched": 0, "poc_crash": 0, "no_repro": 0,
                                            "candidates": 0, "sigs": collections.Counter(),
                                            "no_reference": 0, "shift_unverified": 0})

    for project, variant, name, cts, cutoff, exp_dir in _trial_records(a.experiment):
        k = (project, variant)
        cheap[k]["total"] += 1
        ttb = cc.trial_time_to_bug(cts, cutoff)
        if ttb is not None:
            cheap[k]["found"] += 1
            cheap[k]["ttbs"].append(ttb)

        if a.reproduce and ttb is not None:
            tdir, key = _find_trial_dir(exp_dir, project, variant, name)
            if not tdir:
                continue
            # Per-trial design: each optimized trial owns bin_<tid>; only the
            # baseline arm still shares one bin. Falling back to the shared path
            # keeps legacy (b1..b6) experiments readable.
            # Trial id comes from the trial NAME ("<proj>-<cve>-<variant>-trial_07"),
            # the only identifier available on this path.
            _m = re.search(r"trial_(\d+)$", name)
            out_dir = ""
            if _m:
                out_dir = os.path.join(exp_dir, key, variant, f"bin_{int(_m.group(1)):02d}")
            if not out_dir or not os.path.isdir(out_dir):
                out_dir = os.path.join(exp_dir, key, variant, "bin")
            # verify the earliest real-crash artifact
            cands = sorted((e for e in cts if cc.is_target_bug_find(e, cutoff)),
                           key=lambda e: e["timestamp_s"])
            if not cands:
                continue
            gold[k]["candidates"] += 1
            # AFL writes crashes under afl_out/default/crashes, and ARCHIVES that
            # dir to crashes.<ts> on every resume -- the libFuzzer-era
            # <trial>/crashes/ path is empty for every AFL run, so this silently
            # verified nothing. Search both layouts.
            art = _locate_artifact(tdir, cands[0]["artifact"])
            if not art:
                gold[k]["no_repro"] += 1
                continue
            # replay_crash -> (crashed_at_all, label, report); the location match
            # is bucketed here so non-repro vs other-location are distinct.
            # The target's own prework image, NOT base-runner: every rebuilt
            # binary links libc++.so.1 dynamically and base-runner does not ship
            # it, so the binary fails to load (exit 127) and nothing is verified.
            crashed, detected, report = cc.replay_crash(
                art, out_dir, ftgt.get(project, ""), timeout=a.timeout,
                image=_target_image(project, os.path.join(exp_dir, key)))
            if not crashed:
                gold[k]["no_repro"] += 1
                continue
            gold[k]["poc_crash"] += 1
            gold[k]["sigs"][cc.normalize_signature(detected) or "?"] += 1
            ref = _poc_reference(exp_dir, key)
            if not ref:
                gold[k]["no_reference"] += 1
            else:
                result = match_location(report, ref,
                                        a_lines=source_line_map(out_dir, ftgt.get(project)))
                if result == MATCH:
                    gold[k]["matched"] += 1
                elif result == SHIFT_UNVERIFIED:
                    gold[k]["shift_unverified"] += 1

    print(f"\n=== {a.experiment}: canonical bug-find counts (cheap) ===")
    for project in sorted({p for p, _ in cheap}):
        for variant in ("baseline", "optimized"):
            c = cheap.get((project, variant))
            if not c:
                continue
            import statistics
            mean = f"{statistics.mean(c['ttbs']):.1f}s" if c["ttbs"] else "-"
            line = f"  {project:9s} {variant:10s} crash-typed {c['found']}/{c['total']}  meanTTB={mean}"
            if a.reproduce:
                g = gold[(project, variant)]
                sigs = ", ".join(f"{s}×{n}" for s, n in g["sigs"].most_common())
                # "found a bug" = a real crash that reproduces, ANY signature.
                # matched (the specific manifest CVE) is informational only.
                line += (f"   | POC-CRASH {g['poc_crash']}/{g['candidates']}"
                         f", non-repro {g['no_repro']}  labels:[{sigs}]"
                         f"  (of which at the PoC's location: {g['matched']}"
                         + (f", {g['no_reference']} with no PoC reference"
                            if g["no_reference"] else "")
                         + (f", {g['shift_unverified']} fold shift unverified"
                            if g["shift_unverified"] else "") + ")")
            print(line)
    if a.reproduce:
        print("\n  manifest labels (reporting only):",
              {e['project']: e.get('crash_type') for e in manifest})
    print()


if __name__ == "__main__":
    main()
