#!/usr/bin/env python3
"""Preflight one target for the ONLINE pipeline, using the real setup path.

Answers "will this project work when I run the experiment?" by executing the same
functions run_online() executes before it starts any trial, in the same order, and
reporting where it breaks:

  1. prework image present, and not recorded as failing the prework
     double-rebuild check (prework/rebuild_check.py; run_online refuses it)
  2. extract  -- baseline bin + editable source + PoC out of the ARVO image
                 (upstream with --baseline-from: copied from an already-built
                 harness of the same project and sanitizer)
  3. poc      -- the PoC reproduces on the HISTORICAL binary
  4. source   -- the extracted tree holds real project source, not just engine dirs
  5. seeds    -- a non-empty seed corpus (AFL aborts at startup on an empty -i)
  6. aflbuild -- the unmodified source rebuilds under the pinned AFL++ toolchain,
                 AND the PoC still reproduces afterwards (that is the binary the
                 campaign actually measures, not the historical one)
  7. profile  -- run_online's setup profile check: the baseline profiles on the
                 seeds and its hotspot table builds (phase3_online._preflight_profile)
  8. smoke    -- afl-fuzz actually runs: exec rate, corpus growth, crash volume

Stage 8 is not redundant with 6. A target can build and reproduce its PoC and still
be unusable: c-blosc2 was observed producing 756 crashes in 10 minutes, which floods
the crash dir, and (with a userspace core_pattern) once left 36 apport processes
holding ~8000% CPU against 39 afl-fuzz processes at 188%.

Writes preflight_<project>.json (preflight_<project>_<local_id>.json when the entry
has a local_id) next to the experiment dir. Exit 0 iff every stage
passed.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path


# The pipeline modules (config, phase*, lib/, sandbox/) live at the repo root,
# one level up; Python only puts THIS script's directory on sys.path.
import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))


import config
import phase2_setup
import phase3_online
from lib import afl_launch, docker_util, target_kind, tracked_git
from prework import rebuild_check
from prework.prework_build import prework_image_for


def _entry(project: str, local_id: int | None = None) -> dict:
    """The manifest entry for ``project`` (and ``local_id`` when given: an
    upstream project has one entry per harness, all with the same project)."""
    for e in json.loads(Path(config.MANIFEST_PATH).read_text()):
        if e["project"] != project:
            continue
        if local_id is not None and str(e.get("local_id")) != str(int(local_id)):
            continue
        return e
    raise SystemExit(f"no manifest entry for {project}"
                     + (f" with local_id {local_id}" if local_id is not None else ""))


def _count(p: Path) -> int:
    return sum(1 for _ in p.iterdir()) if p.is_dir() else 0


def _name_id(entry: dict):
    """The local_id that tells entries apart in file/container names: upstream
    only (ARVO/FuzzBench carry a local_id too, but keep their historical names)."""
    return entry.get("local_id") if entry.get("kind") == "upstream" else None


def result_path(exp_dir: str, project: str, local_id) -> Path:
    """Where the verdict JSON goes: one file per manifest entry, so the several
    harnesses of an upstream project (same project, distinct local_id) never clash."""
    suffix = f"_{local_id}" if local_id is not None else ""
    return Path(exp_dir).parent / f"preflight_{project}{suffix}.json"


def container_name(entry: dict, epoch: int) -> str:
    """Smoke container name; carries the local_id so same-second starts of two
    entries of one project cannot collide."""
    lid = _name_id(entry)
    return f"preflight_{entry['project']}{'_' + str(lid) if lid is not None else ''}_{epoch}"


def smoke(entry, exp_dir, fuzz_target, cpu, secs) -> dict:
    """Run afl-fuzz briefly on the built baseline and report what it did."""
    bin_dir = Path(exp_dir) / "baseline" / "bin"
    seeds = Path(exp_dir) / "seed_corpus" / "merged"
    out = Path(exp_dir) / "preflight_afl_out"
    if out.exists():
        shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True, exist_ok=True)
    name = container_name(entry, int(time.time()))
    # Mirror phase3_runner.start_trial's invocation: --user so the output tree is
    # owned by the host user (without it afl_out is root-owned and unreadable),
    # HOME=/tmp because a pinned uid has no passwd entry, /out read-only. The
    # afl-fuzz argv/env/cwd come from the same builder the trials use
    # (lib/afl_launch), so a FuzzBench smoke runs FuzzBench's launch.
    try:
        launch = afl_launch.build_afl_launch(
            entry=entry, host_bin_dir=str(bin_dir), fuzz_target=fuzz_target,
            input_dir="/corpus", output_dir="/afl_out", duration=secs,
            seed=None, autoresume=True, arvo_order=afl_launch.ARVO_ORDER_PREFLIGHT)
    except ValueError as e:
        return {"ok": False, "execs_done": 0, "run_time_s": 0, "execs_per_sec": 0.0,
                "corpus": 0, "crashes": 0, "crashes_per_min": 0.0,
                "stderr_tail": f"launch: {e}"}
    cmd = ["docker", "run", "--rm", "--name", name, "--privileged",
           "--cpuset-cpus", str(cpu), "--ulimit", "core=0",
           "--user", f"{os.getuid()}:{os.getgid()}",
           "-v", f"{bin_dir}:/out:ro", "-v", f"{seeds}:/corpus", "-v", f"{out}:/afl_out",
           "-e", "HOME=/tmp",
           *launch.docker_env_args(),
           *launch.docker_workdir_args(),
           prework_image_for(entry),
           *launch.argv]
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=secs + 300)
    d = out / "default"
    stats = {}
    f = d / "fuzzer_stats"
    if f.exists():
        for line in f.read_text().splitlines():
            if ":" in line:
                k, _, v = line.partition(":")
                stats[k.strip()] = v.strip()
    crashes = _count(d / "crashes")
    queue = _count(d / "queue")
    execs = int(stats.get("execs_done", 0) or 0)
    rt = max(int(stats.get("run_time", 0) or 0), 1)
    return {"ok": execs > 0, "execs_done": execs, "run_time_s": rt,
            "execs_per_sec": round(execs / rt, 1), "corpus": queue,
            "crashes": max(crashes - 1, 0),  # README.txt
            "crashes_per_min": round(max(crashes - 1, 0) / (rt / 60.0), 1),
            "stderr_tail": (r.stderr or "")[-400:] if execs == 0 else ""}


def reuse_baseline(src_exp: str, exp_dir: str) -> None:
    """Copy another entry's built baseline into ``exp_dir``: baseline/bin and
    optimized/online/source_tree, as real copies (the tree carries vcs/ and is
    edited later; a hardlink would edit the source too). Reads ``src_exp`` only."""
    if Path(src_exp).resolve() == Path(exp_dir).resolve():
        raise ValueError(f"--baseline-from is this entry's own experiment dir: {src_exp}")
    for rel in (("baseline", "bin"), ("optimized", "online", "source_tree")):
        src, dst = Path(src_exp).joinpath(*rel), Path(exp_dir).joinpath(*rel)
        if dst.exists() or dst.is_symlink():
            shutil.rmtree(dst)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(src, dst, symlinks=True)


def preflight(project: str, cpu: int, smoke_secs: int, keep: bool,
              build_cpus: str | None = None, local_id: int | None = None,
              baseline_from: str | None = None) -> dict:
    entry = _entry(project, local_id)
    fuzz_target = entry["fuzz_target"]
    exp_id = f"preflight-{project}"
    exp_dir = phase2_setup.get_experiment_dir(exp_id, entry)
    os.makedirs(exp_dir, exist_ok=True)
    online_dir = os.path.join(exp_dir, "optimized", "online")
    os.makedirs(online_dir, exist_ok=True)
    src_root = os.path.join(online_dir, "source_tree")
    bin_dir = os.path.join(exp_dir, "baseline", "bin")
    poc_dir = os.path.join(exp_dir, "poc")
    kind = target_kind.kind_of(entry)
    # The JSON keeps its preflight_<project>.json name; these fields tell apart
    # the entries (harnesses) of one upstream project.
    res = {"project": project, "cve": entry["cve"], "fuzz_target": fuzz_target,
           "local_id": entry.get("local_id"), "kind": kind,
           "sanitizer": target_kind.sanitizer_of(entry),
           "experiment_dir": exp_dir, "stages": {}}

    def stage(name, ok, **kw):
        res["stages"][name] = {"ok": bool(ok), **kw}
        print(f"  [{'PASS' if ok else 'FAIL'}] {name}"
              + (f"  {kw}" if kw else ""), flush=True)
        return ok

    t0 = time.time()
    try:
        img = prework_image_for(entry)
        have = subprocess.run(["docker", "image", "inspect", img],
                              capture_output=True).returncode == 0
        if not stage("image", have, image=img):
            return res
        # run_online's own refusal (prework/rebuild_check.py): a recorded failure
        # of the double-rebuild check fails here; no record is a passing note.
        rb_ok, rb_msg = rebuild_check.campaign_gate(entry)
        if not stage("rebuild_check", rb_ok, **({"note": rb_msg} if rb_msg else {})):
            return res

        t = time.time()
        if baseline_from:
            # Every harness of one (project, sanitizer) builds the same baseline
            # (the whole project's build.sh): copy the group builder's instead of
            # compiling it again. Nothing below writes into baseline_from.
            if not target_kind.is_upstream(entry):
                raise ValueError(f"--baseline-from is for upstream entries only "
                                 f"({kind})")
            crashed, poc_path = False, None
            try:
                reuse_baseline(baseline_from, exp_dir)
            except (OSError, shutil.Error, ValueError) as e:
                stage("extract", False, secs=round(time.time() - t),
                      reused_from=baseline_from,
                      reason=f"baseline copy failed: {type(e).__name__}: {e}"[:2000])
                return res
            have_bin = (Path(bin_dir) / fuzz_target).is_file()
            source_root = src_root if have_bin else None
            if not stage("extract", have_bin, secs=round(time.time() - t),
                         reused_from=baseline_from,
                         **({} if have_bin else
                            {"reason": f"reused baseline lacks {fuzz_target}"})):
                return res
        else:
            crashed, poc_path, issue, source_root = phase3_online._extract_online_target(
                entry, src_root, bin_dir, poc_dir, fuzz_target, project, cpu=cpu,
                setup_cpus=build_cpus or cpu)
            if not stage("extract", bool(source_root), secs=round(time.time() - t),
                         **({} if source_root else
                            {"reason": "extract failed or baseline build failed; "
                                       "see log"})):
                return res
        if not target_kind.has_poc(entry):
            # FuzzBench benchmarks and upstream targets ship no PoC: the fuzzer
            # has to find the bug. run_online skips its PoC gate for them too.
            stage("poc", True, skipped=f"{kind}: no PoC")
        else:
            stage("poc", bool(crashed), reproduces_on_historical=bool(crashed))

        sub = Path(source_root)
        stage("source", phase3_online._src_subtree_has_files(sub), root=str(sub))

        n = phase3_online._stage_online_seed_corpus(exp_dir, bin_dir, fuzz_target,
                                                     entry=entry)
        # A 1-byte fallback seed is legitimate (see _stage_online_seed_corpus:
        # only wolfssl/selinux ship a corpus zip). What is fatal is an EMPTY
        # directory -- AFL aborts at startup on an empty -i. So check the dir,
        # not the bundled count.
        merged = Path(exp_dir) / "seed_corpus" / "merged"
        staged = _count(merged)
        stage("seeds", staged > 0, bundled=n, staged_files=staged,
              fallback_only=(n == 0 and staged > 0))

        project_src_dir = str(phase2_setup._find_project_source(Path(source_root), project))
        stage("projectsrc", bool(project_src_dir), path=project_src_dir)

        # run_online strips the shipped repos BEFORE building (phase3_online 1a).
        # Skipping it made libredwg's build die on "detected dubious ownership in
        # repository", which is an artifact of preflighting, not a project defect.
        tracked_git.strip_vcs_metadata(source_root)
        stage("stripvcs", True)

        t = time.time()
        if not target_kind.has_poc(entry):
            # Like run_online: the extract stage already built the AFL++ baseline.
            built = (Path(bin_dir) / fuzz_target).is_file()
            how = f"reused from {baseline_from}" if baseline_from else "built at extract"
            if not stage("aflbuild", built, skipped=f"{kind}: {how}"):
                return res
        else:
            built = phase3_online._build_afl_baseline(
                entry=entry, project_src_dir=project_src_dir, baseline_bin_dir=bin_dir,
                fuzz_target=fuzz_target, poc_path=poc_path, profile_cpu=cpu,
                setup_cpus=build_cpus or cpu)
            if not stage("aflbuild", built, secs=round(time.time() - t)):
                return res

        # run_online's setup profile check, the same function: a target that
        # passes here must not then be refused by run_online.
        t = time.time()
        p_ok, p_why = phase3_online._preflight_profile(
            entry=entry, baseline_bin_dir=bin_dir, experiment_dir=exp_dir,
            project_src_dir=project_src_dir, fuzz_target=fuzz_target,
            online_dir=online_dir, profile_cpu=cpu)
        if not stage("profile", p_ok, reason=p_why, secs=round(time.time() - t)):
            return res

        s = smoke(entry, exp_dir, fuzz_target, cpu, smoke_secs)
        stage("smoke", s.pop("ok"), **s)
    except Exception as e:  # noqa: BLE001 - a preflight reports failures, never raises
        stage("exception", False, error=f"{type(e).__name__}: {e}")
    finally:
        res["total_secs"] = round(time.time() - t0)
        res["ok"] = all(v["ok"] for v in res["stages"].values())
        out = result_path(exp_dir, project, _name_id(entry))
        out.write_text(json.dumps(res, indent=2))
        print(f"  -> {out}  ({'READY' if res['ok'] else 'NOT READY'})", flush=True)
        if not keep:
            shutil.rmtree(Path(exp_dir) / "preflight_afl_out", ignore_errors=True)
    return res


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--project", required=True)
    ap.add_argument("--local-id", type=int, default=None,
                    help="manifest local_id: picks one harness of a project with "
                         "several entries (upstream); matched together with --project")
    ap.add_argument("--cpu", type=int, default=3,
                    help="core for the PoC check and the smoke (and builds without --build-cpus)")
    # Same default as run_online_pertrial.sh's SETUP_BUILD_CPUS: like campaign setup,
    # preflight builds run before any trial, so they may use every physical core.
    ap.add_argument("--build-cpus", default="2-39",
                    help="cpuset for the setup builds ('' = --cpu only)")
    ap.add_argument("--smoke-secs", type=int, default=120)
    ap.add_argument("--keep", action="store_true", help="keep the smoke afl_out")
    ap.add_argument("--baseline-from", default=None, metavar="EXP_DIR",
                    help="upstream only: instead of extract + baseline build, copy "
                         "EXP_DIR/baseline/bin and EXP_DIR/optimized/online/source_tree "
                         "(another harness of the same project and sanitizer, already "
                         "built); EXP_DIR is only read")
    a = ap.parse_args()
    lid = f" local_id {a.local_id}" if a.local_id is not None else ""
    print(f"=== preflight {a.project}{lid} (cpu {a.cpu}, builds on "
          f"{a.build_cpus or a.cpu}, smoke {a.smoke_secs}s) ===", flush=True)
    return 0 if preflight(a.project, a.cpu, a.smoke_secs, a.keep,
                          build_cpus=a.build_cpus or None,
                          local_id=a.local_id,
                          baseline_from=a.baseline_from)["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
