#!/usr/bin/env python3
"""Check the six FuzzBench bug benchmarks' PoCs (data/fuzzbench_pocs/) against a build.

Each PoC runs one-shot (`/out/<target> <file>`), so LeakSanitizer gets its exit-time
scan -- the only way the mbedtls leak shows. It reproduces when the build crashes
at the same LOCATION as the PoC's stored reference report (lib/crash_location:
top in-project frames; fold_* helpers and inlining tolerated). The sanitizer label
is printed, never compared: an optimizer fold that moves a heap buffer into
inline stack storage or a pool turns libxml2's heap-use-after-free into
use-after-poison without removing the bug. Every negative control must show no
sanitizer report, or the run is not trusted.

The references are the PoCs replayed on a BASELINE build, stored under
data/fuzzbench_pocs/<benchmark>/reference/ by --record-references, which first
checks that the replay shows the bug manifest.json documents (every string listed
for the PoC must appear).

  python3 tools/check_fuzzbench_pocs.py --record-references \\
      --experiment results/online-24h-r2-mbedtls
  python3 tools/check_fuzzbench_pocs.py --benchmark mbedtls_fuzz_dtlsclient_7c6b0e \\
      --bin-dir results/<exp>/<target>/baseline/bin
  python3 tools/check_fuzzbench_pocs.py --experiment results/online-24h-r2-mbedtls

--experiment checks baseline/bin and every optimized/bin_* (and, with --rounds, every
optimized/online/trials/*/iter_*/bin) of that campaign. Exit status 1 if a PoC does
not reproduce on a baseline or a negative control reports anything.

--per-trial checks each optimized trial's DEPLOYED binaries newest first (iter_00 and
every kept round), stopping at the first one where every PoC reproduces; the round
just above it is the one that stopped the bug from reproducing.
"""
from __future__ import annotations

import argparse
import datetime
import json
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from lib.crash_location import (KEY_DEPTH, MATCH, NO_MATCH, SHIFT_UNVERIFIED,  # noqa: E402
                                CrashLocation, assert_location, crash_location,
                                crash_locations, match_location)
from lib.live_binary import source_line_map  # noqa: E402

POCS = REPO / "data" / "fuzzbench_pocs"
MANIFEST = POCS / "manifest.json"
REFERENCE_DIR = "reference"

# alloc_dealloc_mismatch=0: an old dynamic-libc++ build otherwise aborts on every
# caught C++ exception before reaching the bug (bloaty). detect_leaks=1: mbedtls.
# fast_unwind_on_malloc=0: an allocation error's (mruby's allocation-size-too-big)
# and a leak's stack is a MALLOC stack, which the fast unwinder cuts short on the
# parity builds (mruby: realloc <- mrb_default_allocf, then nothing), so the
# location -- and the documented mpz_div_2exp frame -- never showed. One-shot
# runs only, so the slow unwind costs little.
ASAN = ("detect_leaks=1:symbolize=1:abort_on_error=0:alloc_dealloc_mismatch=0:"
        "fast_unwind_on_malloc=0")
UBSAN = "print_stacktrace=1:symbolize=1"
MARKERS = ("ERROR: AddressSanitizer", "ERROR: LeakSanitizer", "runtime error:",
           "Assertion", "SUMMARY: ")


def run_one(image: str, bin_dir: Path, bench_dir: Path, target: str, name: str,
            cpus: str) -> str:
    cmd = ["docker", "run", "--rm", "--memory", "8g", "--cpuset-cpus", cpus,
           "-v", f"{bin_dir.absolute()}:/out:ro", "-v", f"{bench_dir}:/pocs:ro",
           "-e", f"ASAN_OPTIONS={ASAN}", "-e", f"UBSAN_OPTIONS={UBSAN}",
           "--entrypoint", "/bin/sh", image,
           "-c", f"timeout 60 /out/{target} /pocs/{name} 2>&1"]
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=180)
    return r.stdout + r.stderr


def image_for(bench: str, bin_dir: Path, target: str, cpus: str, override: str | None) -> str:
    """fb-aflpp/<bench> for parity builds; old dynamic-libc++ builds only load in
    bench-fb/<bench>."""
    if override:
        return override
    for image in (f"fb-aflpp/{bench}", f"bench-fb/{bench}"):
        r = subprocess.run(
            ["docker", "run", "--rm", "--cpuset-cpus", cpus, "-v",
             f"{bin_dir.absolute()}:/out:ro", "--entrypoint", "/bin/sh", image, "-c",
             f"ldd /out/{target} | grep -q 'not found' && exit 1 || exit 0"],
            capture_output=True)
        if r.returncode == 0:
            return image
    return f"fb-aflpp/{bench}"


def located(out: str) -> CrashLocation | None:
    """Where a one-shot run crashed: its sanitizer report's location, else the
    site of a failed assert (php GH-9136 aborts without a sanitizer report)."""
    loc = crash_location(out)
    if loc is not None and loc.frames:
        return loc
    return assert_location(out) or loc


def all_located(out: str) -> list[CrashLocation]:
    """Every location a one-shot run shows: each leak's stack for a
    LeakSanitizer report (the documented leak need not be listed first),
    else ``[located(out)]``."""
    locs = [loc for loc in crash_locations(out) if loc.frames]
    if locs and locs[0].kind == "memory-leak":
        return locs
    loc = located(out)
    return [loc] if loc is not None else []


def reproduces(out: str, reference: str, line_map=None) -> str:
    """MATCH when the run crashes where the reference did (any leak of either,
    for LSan); SHIFT_UNVERIFIED when only a fold shift whose call site cannot
    be placed in the pristine sources would make it so; else NO_MATCH.
    ``line_map``: the checked build's lines -> pristine lines."""
    results = {match_location(a, b, KEY_DEPTH, a_lines=line_map)
               for a in all_located(out) for b in all_located(reference)}
    for r in (MATCH, SHIFT_UNVERIFIED):
        if r in results:
            return r
    return NO_MATCH


def stored_references(bench: str) -> dict[str, str]:
    """{poc name: its reference report} recorded for a benchmark (may be empty)."""
    d = POCS / bench / REFERENCE_DIR
    spec = json.loads(MANIFEST.read_text()).get(bench, {})
    return {name: (d / f"{name}.log").read_text(errors="replace")
            for name in spec.get("pocs", {}) if (d / f"{name}.log").is_file()}


def record_references(bench: str, bin_dir: Path, cpus: str, image: str | None) -> bool:
    """Replay every PoC on a baseline build and store the output as its reference.

    A PoC's reference is stored only when the replay shows the documented bug
    (every manifest string present) and has a crash location. Returns False if
    any PoC failed that check (nothing is written for it).
    """
    spec = json.loads(MANIFEST.read_text())[bench]
    target = spec["fuzz_target"]
    img = image_for(bench, bin_dir, target, cpus, image)
    out_dir = POCS / bench / REFERENCE_DIR
    prov_path = out_dir / "provenance.json"
    prov = json.loads(prov_path.read_text()) if prov_path.is_file() else {}
    ok = True
    for name, expect in spec["pocs"].items():
        out = run_one(img, bin_dir, POCS / bench, target, name, cpus)
        loc = located(out)
        missing = [e for e in expect if e not in out]
        if missing or loc is None or not loc.frames:
            print(f"  {name}: NOT recorded (missing {missing}, location "
                  f"{loc.signature() if loc else None})")
            ok = False
            continue
        out_dir.mkdir(exist_ok=True)
        (out_dir / f"{name}.log").write_text(out)
        prov[name] = {"bin_dir": str(bin_dir.resolve()), "image": img,
                      "recorded": datetime.datetime.now().isoformat(timespec="seconds"),
                      "label": loc.kind, "location": loc.signature(KEY_DEPTH)}
        print(f"  {name}: recorded {loc.kind} at {loc.signature(KEY_DEPTH)}")
    if prov:
        prov_path.write_text(json.dumps(prov, indent=2) + "\n")
    return ok


def check(bench: str, bin_dir: Path, cpus: str, image: str | None) -> dict:
    spec = json.loads(MANIFEST.read_text())[bench]
    target = spec["fuzz_target"]
    bench_dir = POCS / bench
    refs = stored_references(bench)
    missing = sorted(set(spec["pocs"]) - set(refs))
    if missing:
        raise SystemExit(f"{bench}: no stored reference for {missing}; run "
                         "--record-references on a baseline build first")
    img = image_for(bench, bin_dir, target, cpus, image)
    # The build's own sources vs pristine (an optimizer round's cumulative
    # diff), so a fold helper that replaced the crashing function can be
    # placed at the pristine call site; unknown -> shift_unverified, not "lost".
    lines = source_line_map(bin_dir, target)
    res = {"bin_dir": str(bin_dir), "image": img, "pocs": {}, "labels": {},
           "shift_unverified": [], "negatives": {}}
    for name in spec["pocs"]:
        out = run_one(img, bin_dir, bench_dir, target, name, cpus)
        loc = located(out)
        result = reproduces(out, refs[name], lines)
        res["pocs"][name] = result == MATCH
        if result == SHIFT_UNVERIFIED:
            res["shift_unverified"].append(name)
        res["labels"][name] = loc.kind if loc else None    # reporting only
    for name in spec["negatives"]:
        out = run_one(img, bin_dir, bench_dir, target, name, cpus)
        res["negatives"][name] = not any(m in out for m in MARKERS)
    return res


def poc_summary(r: dict) -> str:
    """"name=yes[label] ..." for printing; the label is for the record."""
    labels, unv = r.get("labels", {}), set(r.get("shift_unverified", []))
    return " ".join(f"{k}={'yes' if v else 'SHIFT-UNVERIFIED' if k in unv else 'NO'}"
                    f"[{labels.get(k) or 'no crash'}]" for k, v in r["pocs"].items())


def bench_of(experiment: Path) -> tuple[str, Path]:
    """(benchmark dir, target dir) for a campaign dir, via the binary it contains."""
    manifest = json.loads(MANIFEST.read_text())
    for target_dir in sorted(p for p in experiment.iterdir() if p.is_dir()):
        bins = target_dir / "baseline" / "bin"
        for bench, spec in manifest.items():
            if bench.startswith("_"):
                continue
            if (bins / spec["fuzz_target"]).is_file() and \
                    bench.split("_")[0] in target_dir.name:
                return bench, target_dir
    raise SystemExit(f"no known FuzzBench bug benchmark under {experiment}")


def deployed_bins(trial_dir: Path, target: str) -> list[Path]:
    """iter_00 plus every kept round's bin, oldest first. A rejected round's bin dir
    holds the previous best, and an unfinished round has no outcome; neither ran."""
    out = []
    for it in sorted(trial_dir.glob("iter_*")):
        if not (it / "bin" / target).is_file():
            continue
        prov = it / "round_provenance.json"
        outcome = json.loads(prov.read_text()).get("outcome") if prov.is_file() else None
        if it.name == "iter_00" or outcome == "kept":
            out.append(it / "bin")
    return out


def per_trial(bench: str, tdir: Path, cpus: str, image: str | None) -> bool:
    target = json.loads(MANIFEST.read_text())[bench]["fuzz_target"]
    bad = False
    for trial in sorted((tdir / "optimized" / "online" / "trials").glob("trial_*")):
        bins = deployed_bins(trial, target)
        newer = None
        for b in reversed(bins):
            r = check(bench, b, cpus, image)
            pocs = poc_summary(r)
            negs = all(r["negatives"].values())
            print(f"  {trial.name} {b.parent.name}: {pocs}  "
                  f"negatives={'clean' if negs else 'REPORTED'}")
            bad |= not negs
            if all(r["pocs"].values()):
                if newer is not None:
                    print(f"  {trial.name}: stops reproducing at {newer.parent.name}")
                break
            newer = b
        else:
            print(f"  {trial.name}: does not reproduce on any deployed binary")
            bad = True
    return bad


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--benchmark", help="e.g. mbedtls_fuzz_dtlsclient_7c6b0e")
    ap.add_argument("--bin-dir", type=Path, help="a /out dir holding the fuzz target")
    ap.add_argument("--experiment", type=Path, help="results/<exp> campaign dir")
    ap.add_argument("--rounds", action="store_true",
                    help="with --experiment, also every per-round optimized binary")
    ap.add_argument("--per-trial", action="store_true",
                    help="with --experiment, newest deployed binary per trial, walking "
                         "back only where a PoC does not reproduce")
    ap.add_argument("--record-references", action="store_true",
                    help="replay each PoC on the baseline build (--experiment's "
                         "baseline/bin, or --bin-dir) and store its output as the "
                         "PoC's reference location")
    ap.add_argument("--cpus", default="32-39")
    ap.add_argument("--image", help="override the docker image")
    a = ap.parse_args()

    if a.record_references:
        if a.experiment:
            bench, tdir = bench_of(a.experiment)
            bin_dir = tdir / "baseline" / "bin"
        elif a.benchmark and a.bin_dir:
            bench, bin_dir = a.benchmark, a.bin_dir
        else:
            ap.error("--record-references needs --experiment, or --benchmark with --bin-dir")
        print(f"{bench} references from {bin_dir}")
        return 0 if record_references(bench, bin_dir, a.cpus, a.image) else 1
    if a.experiment and a.per_trial:
        bench, tdir = bench_of(a.experiment)
        print(f"{bench}")
        return 1 if per_trial(bench, tdir, a.cpus, a.image) else 0
    if a.experiment:
        bench, tdir = bench_of(a.experiment)
        dirs = [tdir / "baseline" / "bin"] + sorted((tdir / "optimized").glob("bin_*"))
        if a.rounds:
            dirs += sorted(tdir.glob("optimized/online/trials/*/iter_*/bin"))
    elif a.benchmark and a.bin_dir:
        bench, dirs = a.benchmark, [a.bin_dir]
    else:
        ap.error("give --experiment, or --benchmark with --bin-dir")

    target = json.loads(MANIFEST.read_text())[bench]["fuzz_target"]
    bad = False
    print(f"{bench}")
    for d in dirs:
        if not (d / target).is_file():
            continue
        r = check(bench, d, a.cpus, a.image)
        pocs = poc_summary(r)
        negs = all(r["negatives"].values())
        print(f"  {d}: {pocs}  negatives={'clean' if negs else 'REPORTED'}  [{r['image']}]")
        is_baseline = d.parent.name == "baseline" or a.bin_dir is not None
        if not negs or (is_baseline and not all(r["pocs"].values())):
            bad = True
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
