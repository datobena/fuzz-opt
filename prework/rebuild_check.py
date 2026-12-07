"""Double-rebuild check: does a target's build survive a second build of the SAME
tree, done the way a campaign's optimized arm does it?

FuzzBench and ARVO build each tree once, in a fresh container. The optimized arm
rebuilds one tree many times (the baseline build, then every host rebuild and
every agent build through the broker), so a build script that cannot run twice
looks fine in prework and then fails every optimized rebuild of a 24 h campaign.
radare2 ARVO 10222 did exactly that: its build.sh ends with

    for seed in $(ls corpora); do zip -j corpora/$seed.zip corpora/$seed/*; ...

and on the second build `ls corpora` also lists the .zip the first build wrote,
so zip prints "Nothing to do!" and exits 12 -- on every rebuild, edits or not.

What the optimized arm does, per kind, and whether the check applies:

  ARVO (bench-aflpp/...) -- checked.
    The extracted tree's project dir is bind-mounted READ-WRITE over
    $SRC/<project> and OSS-Fuzz `compile` runs the image's build.sh in it
    (prework_build.arvo_compile_args). The baseline build
    (phase3_online._build_afl_baseline) and every host rebuild
    (prework_build.rebuild_with_prework_image) first run
    phase2_setup._clean_build_artifacts, which removes objects, libraries and
    CMake caches only; anything else a build writes into the tree survives.
    Each trial's tree is a copy of the tree AFTER the baseline build (cleaned);
    a round's host rebuild runs in that tree and is rolled back to it afterwards
    (phase2_setup.optimize_and_build: guard.restore), and each agent build
    (sandbox/broker.py) compiles a fresh copy of it into the session's /out, one
    dir reused by every build of the round (`compile` never empties /out). So
    every optimized build starts from "tree after build 1, cleaned" and, for the
    agent's builds, a non-empty /out.
  upstream (bench-upstream/...) -- checked, for /out only.
    The tree is mounted read-only and copied into the container
    (prework_build.upstream_compile_args), so a build never writes the host
    tree. But upstream's `compile` does not empty /out either, and the broker
    reuses one /out per session, so the agent's second build of a round runs
    into the first one's output (`mkdir $OUT/seeds` without -p fails there).
  FuzzBench (fb-aflpp/...) -- NOT APPLICABLE.
    fb_build.sh copies the read-only tree in AND empties /out first, so a second
    build is the first one again; nothing a previous build left can reach it.

So the check is two calls of the campaign's own rebuild helper,
rebuild_with_prework_image, on one tree: build 1 is the baseline build, build 2
the optimized rebuild, into the SAME /out (minus /out/<fuzz_target>, so a stale
binary cannot pass). Build 2 must exit 0 and produce /out/<fuzz_target>.

  * Build 2 runs uncached: optimized rebuilds of a ccache-verified target use a
    cache, but a cold-cache build that fails only turns ccache off for the
    campaign (phase3_online._prepare_*_ccache_template), so it is not the
    failure this check exists to block.
  * Cores: optimized rebuilds run on ONE core (the optimizer's profile core), the
    check on a multi-core set. A build 2 that fails multi-core is retried once
    on one core, from the same state ("tree after build 1, cleaned", /out after
    build 1), and only a failure there too is a verdict: a parallel-make race
    (woff2's dictionary.o) must not read as a non-repeatable build. Build 1
    likewise gets the single-core retry campaign setup builds get
    (phase3_online._setup_build).

Statuses: PASS; the two blocking failures NOT_REPEATABLE (build 2 failed) and
MISSING_BINARY (build 2 exited 0 without the binary); the inconclusive
FIRST_BUILD_FAILED (build 1 failed, so nothing was learned about repeating it)
and CHECK_ERROR (timeout, probable OOM at the memory cap, an exception); and
NOT_APPLICABLE (FuzzBench). Records are kept per image AND fuzz target (an
upstream image builds several harnesses) in RESULTS_FILE, where
phase3_online.run_online and run_online_pertrial.sh refuse a blocking target
(campaign_gate) and bootstrap_server --check shows it. A blocking record keeps
blocking after the image is rebuilt or transferred (new image ID, same build.sh)
until a conclusive re-check replaces it; an inconclusive re-check never replaces
a conclusive record.

CLI (one target; builds twice unless run from run_prework, which reuses its own
build as build 1). Exit 0 pass / not applicable, 3 blocking, 2 inconclusive or a
usage error, 4 refused because a campaign is running, 5 results file unreadable
(nothing written; see gate_main for the gate's codes):
    python3 -m prework.rebuild_check --target prework/targets/radare2-arvo-10222
    python3 -m prework.rebuild_check --manifest data/manifests/X.json --cve <cve>
    python3 -m prework.rebuild_check gate --project P [--local-id N]   # exit 6 = refused
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as _dt
import fcntl
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from lib import target_kind  # noqa: E402

logger = logging.getLogger(__name__)

PREWORK_DIR = Path(__file__).resolve().parent
# {"<image>::<fuzz_target>": record}, written by prework runs and the CLI.
# Whether the file is committed alongside the ccache verified lists is a
# decision for the repo owner; nothing here assumes either way.
RESULTS_FILE = PREWORK_DIR / "rebuild_check_results.json"
RESULTS_ENV = "PREWORK_REBUILD_CHECK_RESULTS"
# run_online / the launcher start a target with a blocking record only with this.
OVERRIDE_ENV = "ALLOW_UNREPEATABLE_REBUILD"
# Docker label on every build container the check starts: run_online_pertrial.sh
# (through `gate`) refuses to launch a campaign while one is running.
CONTAINER_LABEL = "bench.rebuild-check"
# Exit codes of `gate` (run_online_pertrial.sh relays them).
GATE_REFUSED, GATE_CHECK_RUNNING, GATE_RESULTS_UNREADABLE, GATE_MANIFEST_UNREADABLE = 6, 7, 8, 9

PASS = "pass"
NOT_REPEATABLE = "rebuild-not-repeatable"
MISSING_BINARY = "rebuild-missing-binary"
FIRST_BUILD_FAILED = "first-build-failed"
CHECK_ERROR = "check-error"
NOT_APPLICABLE = "not-applicable"
BLOCKING = frozenset({NOT_REPEATABLE, MISSING_BINARY})
CONCLUSIVE = BLOCKING | {PASS}
INCONCLUSIVE = frozenset({FIRST_BUILD_FAILED, CHECK_ERROR})
# Lookup states besides a record's own status.
UNCHECKED = "unchecked"
STALE = "stale"

DEFAULT_TIMEOUT_SECS = 5400          # prework_build.BUILD_TIMEOUT_SECS
# The cpuset prework builds use (fuzzbench_image.DEFAULT_CPUSET): the campaign
# layout (run_online_pertrial.sh) keeps everything on 0-39. Its HT siblings are
# still shared, which is why a run refuses to start next to a live campaign.
DEFAULT_CPUS = "40-79"
# The cores a campaign occupies (run_online_pertrial.sh: everything on 0-39).
# While one runs, these and their hyperthread siblings are off limits.
CAMPAIGN_CORES = "0-39"
# A hard cap, not a sizing: the largest build seen so far peaked at 4 GiB. A
# build killed at the cap is CHECK_ERROR (inconclusive), never a verdict.
DEFAULT_MEMORY = "32g"
LOG_TAIL_LINES = 40
ERROR_LINES = 12
# OOM evidence only counts near the failure: the last lines of the log (or the
# decisive line). A "Killed" somewhere in a long log is not why the build died.
OOM_TAIL_LINES = 30
MAX_INCONCLUSIVE_KEPT = 5
# Written into a --work dir by check_entry: only subdirs of a dir carrying it
# are ever deleted, so a mistyped --work cannot cost anyone their files.
SCRATCH_MARKER = ".rebuild_check_scratch"
SCRATCH_SUBDIRS = ("source_tree", "out", "snapshot")

# Lines worth quoting from a failed build log (the tail alone can miss them:
# the log is stdout then stderr, so a tool's error message often sits mid-log).
_ERROR_RE = re.compile(
    r"error|Error|ERROR|No such file|cannot |Cannot |File exists|Nothing to do|"
    r"not found|fatal|Fatal|FAILED|failed|Killed|denied")
# -Werror / -Wno-error=... in an echoed command line are flags, not errors.
_WFLAG_RE = re.compile(r"-W[\w=-]*error[\w=-]*")
_SNIPPET_RE = re.compile(r"^\d+\s*\||^\|")
# Errors a build hits because a previous build already ran in the tree.
_STATE_RE = re.compile(r"Nothing to do|File exists|already exists|Directory not empty")
_HARD_RE = re.compile(r"\berror\b|\bError \d+|fatal", re.IGNORECASE)
# A process killed at the container's memory cap.
_OOM_RE = re.compile(r"\bKilled\b|signal 9|out of memory|Cannot allocate memory")
# Docker/host trouble, not the build: a full disk, the daemon, a missing image,
# a container that never started. Inconclusive wherever it happens -- but only
# as an error LINE near the failure (_infra_failure): target sources contain
# these words too (libxml2 xmlIO.c `errno == ENOSPC`, radare2 sftypes.h's
# "No space left on device"), and a compiler warning quotes them in a snippet.
_INFRA_RE = re.compile(
    r"No space left on device|Cannot connect to the Docker daemon|"
    r"Error response from daemon|^docker: |OCI runtime|failed to create shim|"
    r"Unable to find image|No such image|pull access denied|manifest unknown")
INFRA_TAIL_LINES = 30
# `docker run` itself failed (125), or could not invoke (126) / find (127) the
# container's command. 126/127 are also what a build script's own failed
# command exits with, so those count only when the build visibly never ran
# (no `bash -x` trace line in the log) or docker said so.
_DOCKER_START_RC = 125
_DOCKER_EXEC_RCS = (126, 127)
_TRACE_RE = re.compile(r"^\++ ", re.MULTILINE)
# rebuild_with_prework_image reports the container's exit status only in its log
# line "... rebuild failed for <p> (exit N)"; captured to name it in the record.
_EXIT_RE = re.compile(r"rebuild failed for .* \(exit (-?\d+)\)")


class ScratchRefused(RuntimeError):
    """A --work dir holds paths check_entry did not create; nothing was touched."""


class ResultsUnreadable(RuntimeError):
    """The results file exists but cannot be read or parsed. Never treated as
    empty: the gate fails closed and record_result refuses to overwrite it."""


def applies(entry: dict) -> bool:
    """FuzzBench: a rebuild is the first build again (see the module doc)."""
    return target_kind.kind_of(entry) in (target_kind.ARVO, target_kind.UPSTREAM)


# ------------------------------------------------------------------ results file

def results_path(path: str | os.PathLike | None = None) -> Path:
    if path:
        return Path(path)
    env = os.environ.get(RESULTS_ENV, "").strip()
    return Path(env) if env else RESULTS_FILE


def record_key(image: str, fuzz_target: str | None) -> str:
    return f"{image}::{fuzz_target}"


def load_results(path: str | os.PathLike | None = None) -> dict:
    """{key: record}; {} only when the file does not exist. A file that exists
    but cannot be read, is not JSON, or is not a JSON object raises
    ResultsUnreadable -- treating it as empty would let one bad write erase
    every recorded failure, and the next record_result overwrite it."""
    p = results_path(path)
    try:
        text = p.read_text()
    except FileNotFoundError:
        return {}
    except OSError as e:
        raise ResultsUnreadable(f"cannot read {p}: {e}") from e
    try:
        data = json.loads(text)
    except ValueError as e:
        raise ResultsUnreadable(f"{p} is not valid JSON: {e}") from e
    if not isinstance(data, dict):
        raise ResultsUnreadable(f"{p} holds a JSON {type(data).__name__}, not an object")
    return data


def _keep_backup(p: Path) -> Path:
    """Copy an unreadable results file aside (never over an earlier copy)."""
    bak = p.with_name(p.name + ".bak")
    if bak.exists():
        bak = p.with_name(f"{p.name}.bak.{time.strftime('%Y%m%d-%H%M%S')}")
    shutil.copy2(p, bak)
    return bak


def record_result(rec: dict, path: str | os.PathLike | None = None) -> bool:
    """Store ``rec`` under its image + fuzz target. Locked and atomic: several
    prework runs may finish at once.

    An inconclusive result never replaces a conclusive one (pass or blocking)
    for the same image + target: that record is kept and the attempt is logged
    and listed in its ``inconclusive_attempts``. Returns whether ``rec`` itself
    was stored.

    An existing file that cannot be read (ResultsUnreadable) is left untouched:
    a copy goes to <file>.bak (or .bak.<time>) and ResultsUnreadable is raised.
    """
    p = results_path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    # The lock lives in the temp dir, not beside the results file.
    key_hash = hashlib.sha1(str(p.resolve()).encode()).hexdigest()[:12]
    lock = Path(tempfile.gettempdir()) / f"rebuild_check_results-{key_hash}.lock"
    key = record_key(rec["image"], rec.get("fuzz_target"))
    with open(lock, "w") as lf:
        fcntl.flock(lf, fcntl.LOCK_EX)
        try:
            data = load_results(p)
        except ResultsUnreadable as e:
            try:
                bak = _keep_backup(p)
                note = f"; a copy is in {bak}"
            except OSError as be:
                note = f"; no backup could be made ({be})"
            raise ResultsUnreadable(f"{e} -- refusing to overwrite it{note}") from e
        # One record per image + target, whatever key an older version used.
        same = [k for k, r in data.items() if isinstance(r, dict)
                and r.get("image") == rec["image"]
                and r.get("fuzz_target") == rec.get("fuzz_target")]
        prev = data.get(key) or (data[same[-1]] if same else None)
        for k in same:
            data.pop(k, None)
        stored = True
        if (rec.get("status") in INCONCLUSIVE and prev
                and prev.get("status") in CONCLUSIVE):
            attempts = list(prev.get("inconclusive_attempts") or [])
            attempts.append({k: rec.get(k) for k in
                             ("checked_at", "status", "reason", "image_id")})
            prev["inconclusive_attempts"] = attempts[-MAX_INCONCLUSIVE_KEPT:]
            data[key] = prev
            stored = False
            logger.warning("rebuild check %s: inconclusive (%s: %s); keeping the "
                           "earlier conclusive record (%s, %s)", key, rec.get("status"),
                           rec.get("reason"), prev.get("status"), prev.get("checked_at"))
        else:
            data[key] = rec
        tmp = p.with_name(f".{p.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
        os.replace(tmp, p)
    return stored


def image_id(image: str) -> str | None:
    r = subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", image],
                       capture_output=True, text=True)
    return (r.stdout.strip() or None) if r.returncode == 0 else None


def lookup(image: str, fuzz_target: str | None, *, path=None,
           image_id_fn=None) -> tuple[str, dict | None, bool | None]:
    """(state, record, same_image) for one image + fuzz target.

    UNCHECKED with no record. A BLOCKING record stays blocking whatever the
    image ID now is: a rebuild or a transfer gives the image a new ID, not a new
    build.sh. Any other record on a different (or absent) image reads STALE.
    ``same_image`` says whether the record was made on the current image."""
    recs = [r for r in load_results(path).values() if isinstance(r, dict)
            and r.get("image") == image and r.get("fuzz_target") == fuzz_target]
    if not recs:
        return UNCHECKED, None, None
    rec = recs[-1]
    current = (image_id_fn or image_id)(image)
    same = bool(current) and current == rec.get("image_id")
    status = str(rec.get("status"))
    if status in BLOCKING:
        return status, rec, same
    return (status if same else STALE), rec, same


_STATE_RANK = {NOT_REPEATABLE: 0, MISSING_BINARY: 0, CHECK_ERROR: 1,
               FIRST_BUILD_FAILED: 1, STALE: 2, PASS: 3}


def image_state(image: str, *, path=None,
                image_id_fn=None) -> tuple[str, dict | None, bool | None]:
    """The worst lookup() over every fuzz target recorded for ``image`` (an
    upstream image builds several harnesses), for per-image reports."""
    targets = sorted({str(r.get("fuzz_target")) for r in load_results(path).values()
                      if isinstance(r, dict) and r.get("image") == image})
    if not targets:
        return UNCHECKED, None, None
    current = (image_id_fn or image_id)(image)
    states = [lookup(image, t, path=path, image_id_fn=lambda _i: current)
              for t in targets]
    return min(states, key=lambda s: _STATE_RANK.get(s[0], 1))


def results_unreadable_message(e: Exception) -> str:
    return (f"the prework double-rebuild results cannot be read ({e}); refusing "
            "rather than guessing what they said. Restore the file from its .bak, "
            "fix the JSON, or move it aside to start over (every target then reads "
            "unchecked).")


def check_command_hint(entry: dict | None) -> str:
    cve = (entry or {}).get("cve")
    return ("python3 -m prework.rebuild_check --manifest <manifest> --cve "
            f"{cve}" if cve else "python3 -m prework.rebuild_check --help")


def campaign_gate(entry: dict, *, path=None, image_id_fn=None) -> tuple[bool, str]:
    """(launch?, message) for run_online and the launcher. A blocking record
    refuses the launch -- on the current image or an earlier build of it --
    unless OVERRIDE_ENV=1; no record, a stale pass or an inconclusive record
    only warns; a kind the check does not apply to (FuzzBench) is fine. An
    unreadable results file fails CLOSED (refused, not overridable: nobody
    knows what it said). Never raises."""
    if not applies(entry):
        return True, ""
    try:
        from prework.prework_build import prework_image_for
        image = prework_image_for(entry)
        state, rec, same = lookup(image, entry.get("fuzz_target"), path=path,
                                  image_id_fn=image_id_fn)
    except ResultsUnreadable as e:
        return False, results_unreadable_message(e)
    except Exception as e:  # noqa: BLE001 -- a gate must not crash the launcher
        return True, f"double-rebuild check not consulted ({type(e).__name__}: {e})"
    if state == PASS:
        return True, ""
    if state in BLOCKING:
        where = "" if same else (" on an earlier build of this image (a rebuild or "
                                 "transfer changes the image ID, not build.sh)")
        msg = (f"{image} ({entry.get('fuzz_target')}) failed the prework double-rebuild "
               f"check{where}: {state} -- {rec.get('reason', '')} (checked "
               f"{rec.get('checked_at', '?')}). Every optimized rebuild of this "
               "campaign would fail the same way.")
        if os.environ.get(OVERRIDE_ENV, "").strip() == "1":
            return True, msg + f" {OVERRIDE_ENV}=1: launching anyway."
        return False, msg + (f" Fix the target's build and re-run "
                             f"`{check_command_hint(entry)}`, or set "
                             f"{OVERRIDE_ENV}=1 to launch anyway.")
    note = {UNCHECKED: "has not been run for this image",
            STALE: "passed on a different build of this image"}.get(
        state, f"was inconclusive ({state}: {(rec or {}).get('reason', '')})")
    return True, (f"{image}: the prework double-rebuild check {note}; run "
                  f"`{check_command_hint(entry)}` before relying on optimized "
                  "rebuilds")


# ------------------------------------------------------------ cores and cleanup

ORCHESTRATOR = "campaign orchestrator"


def _python_program(argv: list[str]) -> tuple[str, str | None, list[str]]:
    """What a python command line runs: ("script", path, args), ("module",
    name, args), ("command", None, args) for -c, or ("", None, []) for none.
    Interpreter flags may be grouped (-uBm); -W/-X take a value, attached or
    next."""
    i = 1
    while i < len(argv):
        a = argv[i]
        if a.startswith("-") and not a.startswith("--") and len(a) > 1 and a[1:].isalpha():
            if a.endswith("m"):
                return ("module", argv[i + 1], argv[i + 2:]) if i + 1 < len(argv) \
                    else ("", None, [])
            if a.endswith("c"):
                return "command", None, argv[i + 1:]
            i += 2 if a[-1] in "WX" else 1
            continue
        if a == "--check-hash-based-pycs":
            i += 2
            continue
        if a.startswith("-") and a != "-":
            i += 1
            continue
        return "script", a, argv[i + 1:]
    return "", None, []


def _campaign_processes(proc_root: str = "/proc") -> list[tuple[int, str]]:
    """(pid, what) of every process that means a campaign may be running:
    "afl-fuzz" (containers included), or ORCHESTRATOR for a python process that
    actually RUNS the orchestrator -- run_benchmark.py (the script, or
    `-m run_benchmark`) with --online (or ONLINE_ENABLED=1 in its environment),
    the script phase3_online.py, or `-m phase3_online` -- which covers a
    campaign still in its setup phase.
    Anything that merely names those files (pytest on test_phase3_online.py,
    `python -m py_compile phase3_online.py`, an editor) is not one."""
    out = []
    for d in Path(proc_root).iterdir():
        if not d.name.isdigit():
            continue
        try:
            if (d / "comm").read_text().strip() == "afl-fuzz":
                out.append((int(d.name), "afl-fuzz"))
                continue
            argv = (d / "cmdline").read_bytes().split(b"\0")
            argv = [a.decode(errors="replace") for a in argv if a]
            if not argv or not Path(argv[0]).name.startswith("python"):
                continue
            kind, prog, args = _python_program(argv)
            name = Path(prog).name if kind == "script" and prog else None
            if name == "run_benchmark.py" or (kind == "module" and prog == "run_benchmark"):
                online = "--online" in args
                if not online:
                    try:
                        online = b"ONLINE_ENABLED=1" in (d / "environ").read_bytes().split(b"\0")
                    except OSError:
                        pass
                if online:
                    out.append((int(d.name), ORCHESTRATOR))
            elif name == "phase3_online.py" or (kind == "module" and prog == "phase3_online"):
                out.append((int(d.name), ORCHESTRATOR))
        except (OSError, ValueError):
            continue
    return out


def campaign_conflict(cpus, *, procs=None, siblings=None,
                      campaign_cores: str = CAMPAIGN_CORES) -> str | None:
    """Why the check must not run on ``cpus`` now, or None. While a campaign
    runs (any _campaign_processes), every core it occupies (CAMPAIGN_CORES) and
    each one's hyperthread sibling is off limits: a build there takes execution
    units from the trials the arms are compared on. On this host that is every
    core, so during a campaign the check runs only with --force. ``cpus`` None
    (unpinned) always overlaps."""
    from lib.core_lock import parse_cpuset, thread_siblings
    procs = procs if procs is not None else _campaign_processes()
    if not procs:
        return None
    sib = siblings if siblings is not None else thread_siblings()
    half = (os.cpu_count() or 0) // 2
    busy: set[int] = set()
    for c in parse_cpuset(campaign_cores):
        # The topology when readable; else this host's layout (sibling = c + half).
        busy |= set(sib.get(c) or ({c, c + half} if half else {c}))
    chosen = set(parse_cpuset(cpus))
    if chosen and not chosen & busy:
        return None
    afl = [p for p, w in procs if w == "afl-fuzz"]
    orch = [p for p, w in procs if w != "afl-fuzz"]
    parts = []
    if afl:
        parts.append(f"{len(afl)} afl-fuzz process(es) running (pids {afl[:5]})")
    if orch:
        parts.append(f"a campaign running ({ORCHESTRATOR}, pids {orch[:5]})")
    return (f"{' and '.join(parts)}: cores {campaign_cores} and their hyperthread "
            f"siblings are off limits meanwhile, and cpus "
            f"{cpus if cpus else '(unpinned)'} overlap them")


def running_check_containers() -> list[str]:
    """Names of running containers this check started (CONTAINER_LABEL). Empty
    when docker cannot be asked (the launcher fails on docker itself then)."""
    try:
        r = subprocess.run(["docker", "ps", "--filter", f"label={CONTAINER_LABEL}",
                            "--format", "{{.Names}}"], capture_output=True, text=True,
                           timeout=60)
    except (OSError, subprocess.SubprocessError):
        return []
    return [n for n in (r.stdout or "").split() if n] if r.returncode == 0 else []


def single_core(cpus) -> str:
    """The one core a retry runs on: the first of ``cpus`` (or of this
    process's own affinity when unpinned) -- optimized rebuilds run on one."""
    from lib.core_lock import parse_cpuset
    cores = parse_cpuset(cpus) or sorted(os.sched_getaffinity(0))
    return str(cores[0])


def remove_tree(path: str | Path, image: str | None = None) -> None:
    """Remove a scratch tree without ever raising. A container that timed out
    (its docker client killed, the container left running -- a known, unfixed
    leak site) can leave root-owned files: those are handed back with the
    repo's own chown (prework_build.restore_ownership, through ``image``) and
    removed; whatever still resists is renamed aside, so the next run starts
    from a clean path instead of failing on PermissionError."""
    path = Path(path)
    if not (path.exists() or path.is_symlink()):
        return
    try:
        if path.is_dir() and not path.is_symlink():
            shutil.rmtree(path)
        else:
            path.unlink()
        return
    except OSError as e:
        first_error = e
    if image:
        try:
            from prework.prework_build import restore_ownership
            restore_ownership(image, [str(path)])
            shutil.rmtree(path)
            return
        except Exception:  # noqa: BLE001 -- fall through to the rename
            pass
    aside = path.with_name(f"{path.name}.stale-{os.getpid()}-{time.time_ns()}")
    try:
        path.rename(aside)
        logger.error("could not remove %s (%s); moved it aside to %s -- remove it "
                     "by hand", path, first_error, aside)
    except OSError as e:
        logger.error("could not remove or move aside %s: %s", path, e)


def _copy_dir(src: Path, dst: Path, image: str | None) -> None:
    remove_tree(dst, image)
    shutil.copytree(src, dst, symlinks=True)


# ------------------------------------------------------------------- one build

@dataclass
class BuildResult:
    ok: bool
    log: str
    secs: float
    binary: bool
    exit_code: int | None = None
    cpus: str | None = None

    def summary(self, n: int, source: str, attempt: int = 1) -> dict:
        return {"n": n, "attempt": attempt, "ok": self.ok, "exit": self.exit_code,
                "binary": self.binary, "secs": round(self.secs, 1), "cpus": self.cpus,
                "source": source}


class _ExitCapture(logging.Handler):
    def __init__(self):
        super().__init__(logging.ERROR)
        self.code: int | None = None

    def emit(self, record):
        m = _EXIT_RE.search(record.getMessage())
        if m:
            self.code = int(m.group(1))


@contextlib.contextmanager
def _capture_exit_code():
    handler = _ExitCapture()
    log = logging.getLogger("prework.prework_build")
    log.addHandler(handler)
    try:
        yield handler
    finally:
        log.removeHandler(handler)


def run_build(entry: dict, project_src_dir: str, out_dir: str, *,
              cpus: str | int | None = None, memory: str | None = None,
              timeout: int = DEFAULT_TIMEOUT_SECS,
              cpu_accounting: bool = False) -> BuildResult:
    """One campaign rebuild of ``project_src_dir`` (rebuild_with_prework_image,
    the helper every host rebuild uses; never cached, see the module doc) and
    whether it left /out/<fuzz_target>."""
    from prework.prework_build import rebuild_with_prework_image
    t0 = time.time()
    with _capture_exit_code() as cap:
        built = rebuild_with_prework_image(
            entry=entry, source_dir=str(project_src_dir), out_dir=str(out_dir),
            cpu=cpus, capture_log=True, timeout=timeout,
            cpu_accounting=cpu_accounting, memory=memory,
            labels={CONTAINER_LABEL: _image_or_none(entry) or "1"})
    ok, log = built if isinstance(built, tuple) else (bool(built), "")
    binary = (Path(out_dir) / entry["fuzz_target"]).is_file()
    return BuildResult(ok=bool(ok), log=log or "", secs=time.time() - t0,
                       binary=binary, exit_code=0 if ok else cap.code,
                       cpus=None if cpus is None else str(cpus))


def error_lines(log: str, limit: int = ERROR_LINES) -> list[str]:
    """The last ``limit`` lines of ``log`` that look like errors, minus shell
    trace lines (``+ cmd``), compiler source snippets (``133 | code``), plain
    warnings and lines whose only "error" is a -Werror style flag."""
    hits = []
    for ln in (log or "").splitlines():
        s = ln.strip()
        if not s or s.startswith("+ ") or not _ERROR_RE.search(_WFLAG_RE.sub("", s)):
            continue
        if _SNIPPET_RE.match(s) or ("warning:" in s and "error:" not in s):
            continue
        hits.append(s[:400])
    return hits[-limit:]


def decisive_line(log: str) -> str:
    """The one line most likely to say why a build failed. The log is stdout
    THEN stderr, so the last error line is not the latest in time: prefer a
    tree-state error (what a second build trips on), then a hard error."""
    lines = error_lines(log, limit=10 ** 6)
    for pattern in (_STATE_RE, _HARD_RE):
        hit = [ln for ln in lines if pattern.search(ln)]
        if hit:
            return hit[-1]
    return lines[-1] if lines else ""


def log_tail(log: str, lines: int = LOG_TAIL_LINES) -> str:
    return "\n".join(ln[:400] for ln in (log or "").splitlines()[-lines:])


def _oom_like(b: BuildResult) -> bool:
    """Killed at the memory cap: exit 137, or OOM evidence at the failure point
    (the log's last lines or its decisive line) -- not anywhere in the log."""
    if b.exit_code == 137:
        return True
    tail = "\n".join((b.log or "").splitlines()[-OOM_TAIL_LINES:])
    return bool(_OOM_RE.search(tail) or _OOM_RE.search(decisive_line(b.log)))


def _timed_out(b: BuildResult) -> bool:
    return (b.log or "").startswith("build timed out")


def is_multi_core(cpus) -> bool:
    from lib.core_lock import parse_cpuset
    return parse_cpuset(cpus) != [int(single_core(cpus))]


def build_with_retry(build, cpus) -> list[BuildResult]:
    """``build(cpus)``, and when it fails on a multi-core set, once more on that
    set's first core: phase3_online._setup_build's rule for campaign setup
    builds. A timeout is not retried (one core is slower); an OOM at the memory
    cap is (one compiler at a time needs far less memory than -jN). Returns
    every attempt, the deciding one last. Neither is a docker/host failure
    (_infra_failure): one core would not help."""
    attempts = [build(cpus)]
    last = attempts[-1]
    if (not last.ok and not _timed_out(last) and not _infra_failure(last)
            and is_multi_core(cpus)):
        attempts.append(build(single_core(cpus)))
    return attempts


def first_build(entry: dict, project_src_dir: str, out_dir: str, *,
                cpus: str | int | None = None, memory: str | None = None,
                timeout: int = DEFAULT_TIMEOUT_SECS) -> list[BuildResult]:
    """Build 1 the campaign's way -- a setup build, cpu accounting on (which
    changes no output), with its one-core retry. run_prework's step 3 and
    check_tree's own build 1 both come through here."""
    return build_with_retry(
        lambda c: run_build(entry, project_src_dir, out_dir, cpus=c, memory=memory,
                            timeout=timeout, cpu_accounting=True), cpus)


def _infra_failure(b: BuildResult) -> str | None:
    """Why a failed build says nothing about the build (docker or the host
    failed), or None. See _INFRA_RE / _DOCKER_*."""
    if b.ok:
        return None
    # The last lines only (docker's own errors and a build's dying words are
    # at the end: the log is stdout then stderr), never a compiler source
    # snippet (`357 | else if (errno == ENOSPC)`) or a shell trace line.
    for ln in reversed((b.log or "").splitlines()[-INFRA_TAIL_LINES:]):
        line = ln.strip()
        if not line or _SNIPPET_RE.match(line) or line.startswith("+ "):
            continue
        m = _INFRA_RE.search(line)
        if m:
            return f"docker/host error: {line[:200]}"
    if b.exit_code == _DOCKER_START_RC:
        return "docker run itself failed (exit 125)"
    if b.exit_code in _DOCKER_EXEC_RCS and not _TRACE_RE.search(b.log or ""):
        return f"the container's command could not run (exit {b.exit_code})"
    return None


def _failure_reason(n: int, b: BuildResult) -> tuple[str, str]:
    """(status, reason) for a failed build n (1 or 2). Timeouts, docker/host
    failures and OOM kills are CHECK_ERROR (inconclusive); only a build that
    ran and failed is a verdict."""
    if b.log.startswith("build timed out"):
        return CHECK_ERROR, f"build {n} {b.log.strip()}"
    infra = _infra_failure(b)
    if infra:
        return CHECK_ERROR, f"build {n} did not run properly ({infra}) -- inconclusive"
    if _oom_like(b):
        return CHECK_ERROR, (f"build {n} was killed (exit {b.exit_code}; probable OOM "
                             "at the memory cap) -- inconclusive, retry with more memory")
    last = decisive_line(b.log)
    code = f"exit {b.exit_code}" if b.exit_code is not None else "non-zero exit"
    if n == 1:
        return FIRST_BUILD_FAILED, f"build 1 (the baseline build) failed ({code}): {last}"
    return NOT_REPEATABLE, f"build 2 of the same tree failed ({code}): {last}"


def _second_verdict(b: BuildResult, fuzz_target: str) -> tuple[str, str]:
    if not b.ok:
        return _failure_reason(2, b)
    if not b.binary:
        return MISSING_BINARY, (f"build 2 of the same tree exited 0 but produced no "
                                f"/out/{fuzz_target}")
    return PASS, "both builds succeeded and produced the fuzz target"


# ------------------------------------------------------------------- the check

def check_tree(entry: dict, project_src_dir: str, out_dir: str, *,
               cpus: str | int | None = None, memory: str | None = None,
               timeout: int = DEFAULT_TIMEOUT_SECS,
               first: BuildResult | list[BuildResult] | None = None,
               first_source: str = "check", scratch_dir: str | os.PathLike | None = None,
               build_fn=None) -> dict:
    """Build ``project_src_dir`` twice the campaign's way; return the record.

    ``first``: build 1 already done on this tree into ``out_dir`` the same way
    (run_prework's step 3: first_build's attempts, the deciding one last),
    reused so the check adds one build (two when build 2 needs its single-core
    retry).
    ``scratch_dir``: where the "after build 1" snapshot for that retry goes
    (removed afterwards); default: a temp dir beside ``out_dir``.
    ``build_fn(out_dir, *, cpus, accounting) -> BuildResult`` replaces run_build,
    for tests; ``accounting`` is the setup build's cpu_accounting (build 1 only;
    it adds a CPU read after the build and changes no output).
    """
    from prework.prework_build import prework_image_for
    if build_fn is None:
        def build_fn(out, *, cpus, accounting):
            return run_build(entry, project_src_dir, out, cpus=cpus, memory=memory,
                             timeout=timeout, cpu_accounting=accounting)
    kind = target_kind.kind_of(entry)
    rec: dict = {"kind": kind, "project": entry.get("project"),
                 "cve": entry.get("cve"), "fuzz_target": entry.get("fuzz_target"),
                 "cpus": None if cpus is None else str(cpus), "memory": memory,
                 "checked_at": _dt.datetime.now().isoformat(timespec="seconds"),
                 "builds": []}
    if not applies(entry):
        rec["status"] = NOT_APPLICABLE
        rec["reason"] = ("FuzzBench rebuilds copy a read-only tree into an emptied "
                         "/out: a second build is the first one again")
        return rec
    try:
        image = prework_image_for(entry)
    except Exception:  # noqa: BLE001 -- only used to chown leftovers back
        image = None
    one = single_core(cpus)
    can_retry = is_multi_core(cpus)
    target = entry["fuzz_target"]
    snap = None
    try:
        if first is None:
            attempts = build_with_retry(
                lambda c: build_fn(str(out_dir), cpus=c, accounting=True), cpus)
            sources = ("check", "check-single-core-retry")
        else:
            attempts = list(first) if isinstance(first, (list, tuple)) else [first]
            sources = (first_source, f"{first_source}-single-core-retry")
        for i, b in enumerate(attempts):
            rec["builds"].append(b.summary(1, sources[min(i, 1)], i + 1))
        first = attempts[-1]
        if not first.ok:
            rec["status"], rec["reason"] = _failure_reason(1, first)
            rec.update(error_lines=error_lines(first.log), log_tail=log_tail(first.log))
            return rec
        if not first.binary:
            rec["status"] = FIRST_BUILD_FAILED
            rec["reason"] = f"build 1 exited 0 but left no /out/{target}"
            rec["log_tail"] = log_tail(first.log)
            return rec
        # Same /out, as the broker reuses its session /out; only the fuzz target
        # binary goes, so build 2 has to produce its own.
        binary = Path(out_dir) / target
        if binary.is_file() or binary.is_symlink():
            binary.unlink()
        if kind == target_kind.ARVO:
            # What _build_afl_baseline does after build 1 (the state every
            # trial's tree is copied from); build 2's helper cleans again.
            import phase2_setup
            phase2_setup._clean_build_artifacts(project_src_dir)
        if can_retry:
            # "Tree after build 1, cleaned" and /out after build 1, for a
            # single-core retry to start from. Upstream builds never write the
            # tree (read-only copy-in), so only /out is kept for them.
            snap = Path(scratch_dir) if scratch_dir else Path(tempfile.mkdtemp(
                prefix=".rebuild-check-snap-", dir=str(Path(out_dir).parent)))
            snap.mkdir(parents=True, exist_ok=True)
            _copy_dir(Path(out_dir), snap / "out", image)
            if kind == target_kind.ARVO:
                _copy_dir(Path(project_src_dir), snap / "tree", image)
        second = build_fn(str(out_dir), cpus=cpus, accounting=False)
        rec["builds"].append(second.summary(2, "check"))
        status, reason = _second_verdict(second, target)
        # Retried on one core, as optimized rebuilds run: a blocking failure (a
        # parallel-make race must not read as a verdict) and an OOM at the cap
        # (one compiler at a time needs far less memory). Not a timeout, not a
        # docker/host failure.
        if (can_retry and status != PASS and not _timed_out(second)
                and not _infra_failure(second)):
            rec["multi_core_attempt"] = {"cpus": rec["cpus"], "status": status,
                                         "reason": reason,
                                         "error_lines": error_lines(second.log)}
            _copy_dir(snap / "out", Path(out_dir), image)
            if kind == target_kind.ARVO:
                _copy_dir(snap / "tree", Path(project_src_dir), image)
            retry = build_fn(str(out_dir), cpus=one, accounting=False)
            rec["builds"].append(retry.summary(2, "check-single-core-retry", 2))
            retry_status, retry_reason = _second_verdict(retry, target)
            if retry_status == PASS:
                why = ("probably needs more memory at -jN than the cap"
                       if status == CHECK_ERROR else
                       "likely a parallel-make race, not a non-repeatable build")
                status, second = PASS, retry
                reason = (f"build 2 failed on cpus {cpus} ({reason}) but passed on one "
                          f"core ({one}), as optimized rebuilds run: {why}")
            elif retry_status in BLOCKING:
                status, second = retry_status, retry
                reason = f"{retry_reason} (multi-core on {cpus} and single-core on {one})"
            elif status in BLOCKING:
                # An inconclusive retry (timeout, OOM, ...) proves nothing: the
                # multi-core verdict stands; the retry is kept as an attempt.
                rec["inconclusive_retry"] = {"cpus": one, "status": retry_status,
                                             "reason": retry_reason}
                reason = (f"{reason} (multi-core on {cpus}; the single-core retry on "
                          f"{one} was inconclusive: {retry_reason})")
            else:
                status, second = retry_status, retry
                reason = f"{retry_reason} (single-core retry after: {reason})"
        rec["status"], rec["reason"] = status, reason
        if status != PASS:
            rec.update(error_lines=error_lines(second.log), log_tail=log_tail(second.log))
        return rec
    except Exception as e:  # noqa: BLE001 -- an infrastructure fault is not a verdict
        rec["status"] = CHECK_ERROR
        rec["reason"] = f"{type(e).__name__}: {e}"
        return rec
    finally:
        if snap is not None:
            remove_tree(snap, image)


# ---------------------------------------------------------------- the tree

def _strip_vcs(root: Path, entry: dict) -> None:
    """Exactly what run_online/_extract_online_target strip before the baseline."""
    from lib import tracked_git
    if target_kind.is_upstream(entry):
        tracked_git.strip_vcs_metadata(root / "src", preserve_dir=root / "vcs")
    else:
        tracked_git.strip_vcs_metadata(root)


def _image_or_none(entry: dict) -> str | None:
    try:
        from prework.prework_build import prework_image_for
        return prework_image_for(entry)
    except Exception:  # noqa: BLE001
        return None


def copy_tree(source_src: str | Path, root: str | Path, entry: dict) -> str:
    """A scratch copy of an already extracted ``.../src`` at ``root``/src, VCS
    stripped as the campaign strips it. Returns the project dir to build.
    ``root`` is named source_tree by the callers: prework_build.vcs_dir_for
    finds an upstream tree's preserved .git through that name."""
    import phase2_setup
    root = Path(root)
    remove_tree(root, _image_or_none(entry))
    root.mkdir(parents=True)
    shutil.copytree(source_src, root / "src", symlinks=True)
    _strip_vcs(root, entry)
    return str(phase2_setup._find_project_source(root, entry["project"]))


def extract_tree(entry: dict, root: str | Path) -> str:
    """Extract the tree the campaign would extract for ``entry`` into
    ``root``/src (ARVO: /src of the ARVO image, as extract_n132_image copies it;
    upstream: /src of the prework image, as _extract_online_target does), strip
    it the same way, and return the project dir."""
    import phase2_setup
    from prework.prework_build import prework_image_for
    root = Path(root)
    remove_tree(root, _image_or_none(entry))
    root.mkdir(parents=True)
    if target_kind.kind_of(entry) == target_kind.ARVO:
        from prework.extract import copy_src_from_image
        source_image = entry.get("image") or f"gcr.io/oss-fuzz/{entry['local_id']}"
        (root / "src").mkdir()
        tag = re.sub(r"[^a-zA-Z0-9_]", "_", f"rebuild_check_{source_image}_{os.getpid()}")
        copy_src_from_image(source_image, root / "src", tag=tag)
    elif not phase2_setup.extract_source_from_image(prework_image_for(entry), str(root)):
        raise RuntimeError(f"could not extract /src from {prework_image_for(entry)}")
    _strip_vcs(root, entry)
    return str(phase2_setup._find_project_source(root, entry["project"]))


def finish(rec: dict, entry: dict, *, record: bool = True, path=None,
           image_id_fn=None) -> dict:
    """Stamp ``rec`` with its image and image ID and store it (record_result;
    ``rec["recorded"]`` says whether it was kept). An unreadable results file
    is not overwritten: ``rec["record_error"]`` says so."""
    from prework.prework_build import prework_image_for
    rec["image"] = prework_image_for(entry)
    rec["image_id"] = (image_id_fn or image_id)(rec["image"])
    if record and rec.get("status") != NOT_APPLICABLE:
        try:
            rec["recorded"] = record_result(rec, path)
        except ResultsUnreadable as e:
            rec["recorded"] = False
            rec["record_error"] = str(e)
            logger.error("rebuild check %s (%s): %s -- NOT recorded: %s", rec["image"],
                         rec.get("fuzz_target"), rec["status"], e)
            return rec
        logger.info("rebuild check %s (%s): %s (%s in %s)", rec["image"],
                    rec.get("fuzz_target"), rec["status"],
                    "recorded" if rec["recorded"] else
                    "NOT recorded: an earlier conclusive record is kept",
                    results_path(path))
    else:
        rec["recorded"] = False
    return rec


def _claim_scratch(work: Path, made_work: bool) -> None:
    """Mark ``work`` as rebuild_check scratch, or refuse it: an existing
    SCRATCH_SUBDIRS entry in a dir without the marker is someone else's."""
    marker = work / SCRATCH_MARKER
    if not made_work and not marker.is_file():
        taken = [n for n in SCRATCH_SUBDIRS if (work / n).exists() or (work / n).is_symlink()]
        if taken:
            raise ScratchRefused(
                f"--work {work} already holds {taken} that rebuild_check did not create "
                f"(no {SCRATCH_MARKER}); refusing to delete them -- pick an empty or "
                "new dir")
    work.mkdir(parents=True, exist_ok=True)
    marker.write_text("scratch of prework/rebuild_check.py; its "
                      f"{', '.join(SCRATCH_SUBDIRS)} may be deleted\n")


def check_entry(entry: dict, *, work: str | os.PathLike | None = None,
                cpus: str | int | None = DEFAULT_CPUS,
                memory: str | None = DEFAULT_MEMORY,
                timeout: int = DEFAULT_TIMEOUT_SECS, keep: bool = False,
                record: bool = True) -> dict:
    """The standalone check: extract the tree the campaign would, build it
    twice (check_tree), record the result, drop the scratch tree.

    ``work``: only SCRATCH_SUBDIRS under it are created and deleted, and only
    when it is new, empty of them, or marked by an earlier run (ScratchRefused
    otherwise); the dir itself is deleted only when it was a temp dir made here.
    """
    if not applies(entry):
        rec = check_tree(entry, "", "", cpus=cpus)
        return finish(rec, entry, record=False)
    made_work = work is None
    work = Path(work) if work else Path(tempfile.mkdtemp(prefix="rebuild-check-"))
    _claim_scratch(work, made_work)
    image = _image_or_none(entry)
    root, out, snap = (work / n for n in SCRATCH_SUBDIRS)
    t0 = time.time()
    try:
        remove_tree(out, image)
        out.mkdir(parents=True)
        project_src = extract_tree(entry, root)
        rec = check_tree(entry, project_src, str(out), cpus=cpus, memory=memory,
                         timeout=timeout, scratch_dir=snap)
    except Exception as e:  # noqa: BLE001 -- report an extraction failure as such
        rec = {"kind": target_kind.kind_of(entry), "project": entry.get("project"),
               "cve": entry.get("cve"), "fuzz_target": entry.get("fuzz_target"),
               "status": CHECK_ERROR, "reason": f"{type(e).__name__}: {e}",
               "checked_at": _dt.datetime.now().isoformat(timespec="seconds"),
               "builds": []}
    finally:
        if not keep:
            for d in (root, out, snap):
                remove_tree(d, image)
            if made_work:
                remove_tree(work, image)
            else:
                (work / SCRATCH_MARKER).unlink(missing_ok=True)
    rec["check_secs"] = round(time.time() - t0, 1)
    return finish(rec, entry, record=record)


# ------------------------------------------------------------------------- CLI

def entry_from_target(target_dir: str | Path) -> dict:
    """The manifest-shaped ARVO entry for prework/targets/<name>."""
    meta = json.loads((Path(target_dir) / "meta.json").read_text())
    return {"project": meta["project"], "cve": f"arvo-{meta['arvo_id']}",
            "local_id": meta["arvo_id"], "image": meta["arvo_image"],
            "fuzz_target": meta["fuzz_target"]}


def _manifest_entries(paths) -> list[dict]:
    out = []
    for m in paths:
        m = Path(m)
        if m.is_file():
            out += json.loads(m.read_text())
    return out


def _entry_from_manifests(paths, *, cve=None, local_id=None) -> dict:
    for e in _manifest_entries(paths):
        if cve is not None and e.get("cve") != cve:
            continue
        if local_id is not None and str(e.get("local_id")) != str(local_id):
            continue
        return e
    raise LookupError(f"no manifest entry for cve={cve} local_id={local_id} "
                      f"in {[str(p) for p in paths]}")


def _none_if_empty(v):
    return None if v is None or str(v).strip().lower() in ("", "none") else v


def gate_main(argv: list[str]) -> int:
    """`gate --project P [--local-id N]`: campaign_gate for every manifest entry
    run_benchmark.py would select, for launchers, so a refusal shows in the
    foreground. Messages on stderr. Exit codes:
      0  launch (warnings, if any, printed)
      6  GATE_REFUSED: a blocking record for one of the entries
      7  GATE_CHECK_RUNNING: a rebuild-check build container is running (its
         builds would share cores with the campaign's trials)
      8  GATE_RESULTS_UNREADABLE: the results file cannot be read (fail closed)
      9  GATE_MANIFEST_UNREADABLE: the manifest cannot be read
    """
    ap = argparse.ArgumentParser(prog="python3 -m prework.rebuild_check gate")
    ap.add_argument("--project", required=True)
    ap.add_argument("--local-id", default=None)
    ap.add_argument("--manifest", action="append")
    a = ap.parse_args(argv)
    running = running_check_containers()
    if running:
        print(f"REFUSED: {len(running)} prework rebuild-check build container(s) are "
              f"running ({', '.join(running[:5])}; docker label {CONTAINER_LABEL}); "
              "their builds would share cores with the trials. Wait for them.",
              file=sys.stderr)
        return GATE_CHECK_RUNNING
    paths = a.manifest or None
    try:
        if paths is None:
            import config
            paths = [config.MANIFEST_PATH]
        entries = []
        for m in paths:
            got = json.loads(Path(m).read_text())
            if not isinstance(got, list) or not all(isinstance(e, dict) for e in got):
                raise ValueError(f"{m} is not a JSON list of entries")
            entries += got
    except Exception as e:  # noqa: BLE001 -- any unreadable manifest, reported as such
        print(f"ERROR: cannot read the manifest {paths or '(config.MANIFEST_PATH)'}: "
              f"{type(e).__name__}: {e}", file=sys.stderr)
        return GATE_MANIFEST_UNREADABLE
    entries = [e for e in entries if e.get("project") == a.project
               and (a.local_id is None or str(e.get("local_id")) == str(a.local_id))]
    if not entries:
        print(f"warning: no manifest entry for project {a.project!r}"
              + (f" local_id {a.local_id}" if a.local_id else "")
              + "; the rebuild check was not consulted", file=sys.stderr)
        return 0
    if any(applies(e) for e in entries):
        try:
            load_results()
        except ResultsUnreadable as e:
            print(f"REFUSED: {results_unreadable_message(e)}", file=sys.stderr)
            return GATE_RESULTS_UNREADABLE
    refused = False
    for e in entries:
        ok, msg = campaign_gate(e)
        if not ok:
            refused = True
            print(f"REFUSED: {msg}", file=sys.stderr)
        elif msg:
            print(f"warning: {msg}", file=sys.stderr)
    return GATE_REFUSED if refused else 0


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)
    if argv[:1] == ["gate"]:
        return gate_main(argv[1:])
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--target", help="ARVO prework/targets/<name> dir")
    g.add_argument("--cve", help="manifest entry cve (with --manifest)")
    g.add_argument("--local-id", help="manifest entry local_id (with --manifest)")
    ap.add_argument("--manifest", action="append",
                    help="manifest file(s) to search (default: config.MANIFEST_PATH)")
    ap.add_argument("--cpus", default=DEFAULT_CPUS,
                    help=f"cpuset for the builds (default {DEFAULT_CPUS}; '' = unpinned)")
    ap.add_argument("--memory", default=DEFAULT_MEMORY,
                    help=f"container memory cap (default {DEFAULT_MEMORY}; 'none' = no cap)")
    ap.add_argument("--force", action="store_true",
                    help="run even though a campaign shares the chosen cores")
    ap.add_argument("--timeout", type=int, default=DEFAULT_TIMEOUT_SECS)
    ap.add_argument("--work", default=None,
                    help="scratch dir (default: a temp dir); must be new, empty or "
                         "an earlier rebuild_check scratch dir")
    ap.add_argument("--keep", action="store_true", help="keep the scratch tree")
    ap.add_argument("--no-record", action="store_true",
                    help=f"print only; do not write {RESULTS_FILE.name}")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    cpus, memory = _none_if_empty(a.cpus), _none_if_empty(a.memory)

    try:
        if a.target:
            entry = entry_from_target(a.target)
        else:
            if a.manifest:
                paths = a.manifest
            else:
                import config
                paths = [config.MANIFEST_PATH]
            entry = _entry_from_manifests(paths, cve=a.cve, local_id=a.local_id)
    except (LookupError, OSError, ValueError, KeyError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not applies(entry):
        print(json.dumps({"cve": entry.get("cve"), "status": NOT_APPLICABLE,
                          "kind": target_kind.kind_of(entry)}))
        return 0
    if not a.no_record:
        try:
            load_results()            # before the builds, not after them
        except ResultsUnreadable as e:
            print(f"REFUSED: {results_unreadable_message(e)}", file=sys.stderr)
            return 5
    conflict = campaign_conflict(cpus)
    if conflict and not a.force:
        print(f"REFUSED: {conflict}. Wait for the campaign, pick other --cpus, or "
              "pass --force.", file=sys.stderr)
        return 4
    if conflict:
        logger.warning("RUNNING ANYWAY (--force): %s", conflict)
    try:
        rec = check_entry(entry, work=a.work, cpus=cpus, memory=memory,
                          timeout=a.timeout, keep=a.keep, record=not a.no_record)
    except ScratchRefused as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    print(json.dumps(rec, indent=2))
    if rec.get("record_error"):
        print(f"ERROR: result not recorded: {rec['record_error']}", file=sys.stderr)
        return 5
    if rec["status"] in BLOCKING:
        return 3
    return 0 if rec["status"] in (PASS, NOT_APPLICABLE) else 2


if __name__ == "__main__":
    raise SystemExit(main())
