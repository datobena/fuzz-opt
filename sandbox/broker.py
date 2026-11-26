"""Host-side broker: the ONLY channel from the sandboxed optimizer to docker.

The agent container has no docker socket and no host filesystem. When it needs a
build, a smoke run, or a replay timing, it writes one JSON object to a unix
socket and gets one JSON object back. The broker performs the docker work against
the pinned prework image and returns the result.

Two invariants make this a boundary rather than a suggestion:

  1. The request surface is a CLOSED ENUM. There is no field anywhere that
     reaches a shell, a path, or an image name. The agent chooses WHICH of four
     operations runs, never HOW it runs -- everything else comes from
     BrokerContext, which the orchestrator sets.

  2. Build and smoke logs reach the agent as they are, sanitizer reports
     included, cut only to their tail (LOG_TAIL_CHARS) so a multi-megabyte
     compile log cannot flood its context. Showing the agent a bug is fine: a
     smoke crash comes from inputs that did NOT crash the round-start binary
     (the orchestrator removes those first), so it is the agent's own edit. The
     full output is kept host-side in an audit log.
"""
from __future__ import annotations

import json
import logging
import os
import re
import shlex
import shutil
import socket
import statistics
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config
from lib import cpu_ledger
from lib.core_lock import core_lock
from prework.fuzzbench_image import fuzzbench_build_command, is_fuzzbench_image
from lib.target_kind import is_upstream_image
from prework.prework_build import (arvo_compile_args, ownership_command,
                                   upstream_compile_args, vcs_dir_for)
from sandbox import launch
from sandbox.launch import LABEL_ROLE, label_args, launcher_labels

logger = logging.getLogger(__name__)

# An agent asking for a huge repeat count must not be able to wedge the host.
MAX_REPLAY_REPEATS = 5
DEFAULT_REPLAY_REPEATS = 3
BUILD_TIMEOUT_SECS = 5400
REPLAY_TIMEOUT_SECS = 3600
# Tail of a build/smoke log returned to the agent. Errors sit at the end of a
# build log; the head is configure noise.
LOG_TAIL_CHARS = 40000
# Crashing inputs re-run for a full sanitizer report, per smoke or gate check.
MAX_CRASH_REPORTS = 3
# How often serve() looks up from accept() to see whether its session ended.
ACCEPT_POLL_SECS = 0.5
# Returned by _run for a container the session's end refused or killed. Any
# non-zero code fails the op; a distinct one keeps it from reading as a
# timeout (124) or as the target's own exit status.
SESSION_ENDED_RC = 143
SESSION_ENDED_MSG = "[broker stopped: the optimizer session ended; container not run or killed]"
LAUNCHER_STOPPING_MSG = "[broker refused: the launcher is shutting down]"
# The chown that hands a build's root-owned output back (prework ownership_command).
CHOWN_TIMEOUT_SECS = 900


@dataclass
class BrokerContext:
    """Everything the agent is NOT allowed to choose."""
    image: str
    source_dir: str
    out_dir: str
    corpus_dir: str
    fuzz_target: str
    project: str
    cpu: int
    audit_log: str = ""
    # Host-owned policy, never selected by a broker request. Every build uses
    # an independently validated private snapshot, not the live writable mount.
    source_guard: object | None = field(default=None, repr=False)
    build_source_dir: str = field(default="", repr=False)
    # Kept-best replay timing. ``best_dir`` holds the current "beat-this" binary;
    # the replay gate times the candidate /out and this binary SIDE BY SIDE every
    # round, so machine drift (turbo / memory-bandwidth / thermal from neighbour
    # cores) hits both equally within a pair and cancels in the ratio -- no stale
    # once-per-round anchor, and no scaling against a lucky stored number. Seeded at
    # session start from ``best_seed_dir`` (online: the round's previous best, so
    # the agent never has to build the untouched tree first); with no seed the
    # first successful build becomes best. Empty best_dir -> the session keeps no
    # best (the harness-side measure_binary/find_crashers callers, which never mark).
    best_dir: str = ""
    best_seed_dir: str = ""
    # FuzzBench targets on the ccache verified list: THIS trial's own ccache (main +
    # cmplog builds) (prework/fb_ccache.py). Empty -> uncached, the command is unchanged.
    ccache_dir: str = ""
    # Online rounds: the sample of the round's crash-filtered mutations that
    # `smoke` runs the candidate on. Empty -> the legacy empty-input smoke.
    smoke_corpus_dir: str = ""
    # CPU-ledger identity of the optimizer this session serves: the round's
    # trial_id and iter, snapshotted by the session from the round's thread
    # (cpu_ledger.current_tags). serve() runs on a thread of its own, which never
    # sees the round thread's tags, so without these every broker row -- most of
    # a campaign's CPU -- was written with no trial_id and whatever iter the
    # last optimizer to start a round had left in the process environment.
    # None -> fall back to this thread's/the environment's tags (legacy).
    ledger_trial_id: int | None = None
    ledger_iter: int | None = None
    # Runtime state (not agent-chosen); one BrokerContext per session, so these
    # persist across requests. ``best_ready`` once best_dir holds a binary (seeded
    # or captured from the first build). The three sequence flags gate ``mark_best``:
    # it keeps the current /out only after a successful build, then a clean smoke,
    # then a replay_time -- in that order, with no build since (a build replaces
    # /out, so it resets the other two).
    best_ready: bool = field(default=False, repr=False)
    built_ok: bool = field(default=False, repr=False)
    smoked_ok: bool = field(default=False, repr=False)
    replayed_ok: bool = field(default=False, repr=False)
    # Labels (sandbox.launch.LABEL_*) for every container started for this
    # session -- session, trial, round -- on top of the launcher's own. Set by
    # the orchestrator; nothing the agent sends reaches them.
    labels: dict = field(default_factory=dict)
    # Set when the session ends: serve() returns, _run starts nothing more, and
    # stop_session() removes what is still running. A session that ended used
    # to leave its broker serving the agent it had timed out -- an orphan that
    # went on building and replaying for hours.
    stop: threading.Event = field(default_factory=threading.Event, repr=False)
    inflight: set = field(default_factory=set, repr=False)
    inflight_lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    # A build has left root-owned output that is not handed back yet. Set when a
    # build starts, cleared by a chown that succeeded; finish_ownership() runs
    # the chown at session end for a build the stop cut short.
    ownership_pending: bool = field(default=False, repr=False)
    # Upstream targets (bench-upstream/...): the build's SANITIZER and
    # FUZZING_LANGUAGE, and the run-time ASAN/UBSAN/MSAN_OPTIONS the trials
    # run under (afl_launch.upstream_sanitizer_env), so the gate, smoke and
    # crash scan execute what the fuzzer executes. Empty sanitizer_env -> the
    # FuzzBench set (config.REPLAY_*), every command byte-identical to before.
    sanitizer: str = "address"
    language: str = "c++"
    sanitizer_env: dict = field(default_factory=dict)


def _audit(ctx: BrokerContext, op: str, blob: str) -> None:
    """Record the full output host-side; the agent gets only its tail."""
    if not ctx.audit_log:
        return
    try:
        with open(ctx.audit_log, "a") as f:
            f.write(f"\n===== {op} @ {time.time():.0f} =====\n{blob}\n")
    except OSError as e:
        logger.warning("audit log write failed: %s", e)


def _run(cmd: list[str], timeout: int, ctx: BrokerContext | None = None, *,
         after_stop: bool = False, labels: dict | None = None) -> tuple[int, str]:
    # A timeout kills only the `docker run` CLIENT; the container keeps running.
    # On php a timed-out build went on compiling for hours on the optimizer's core,
    # after core_lock was released, so later replays were timed on a busy core and
    # the next build ran slower and timed out too. Name the container so a timeout
    # can kill it.
    #
    # Labelled with the launcher (and, given ``ctx``, its session) so the
    # session's end, the launcher's exit and the next launcher's start-up sweep
    # can find it too. The harness's own crash checks (lib/afl_replay) come
    # through here without a session; they carry the launcher's labels only.
    #
    # ``after_stop``: the session's own teardown (finish_ownership) runs a
    # container after the stop. It is not tracked as in flight, and the stop
    # does not fail it. ``labels``: more labels, for a caller with no session.
    name = None
    if cmd[:2] == ["docker", "run"]:
        if launch.SHUTTING_DOWN.is_set():
            # The launcher has swept, or is sweeping, its containers: one
            # started now would outlive it.
            return SESSION_ENDED_RC, LAUNCHER_STOPPING_MSG
        name = f"broker-{os.getpid()}-{time.time_ns()}"
        all_labels = {**launcher_labels(), LABEL_ROLE: "broker",
                      **(ctx.labels if ctx is not None else {}), **(labels or {})}
        cmd = cmd[:2] + ["--name", name, *label_args(all_labels)] + cmd[2:]
    track = ctx is not None and bool(name) and not after_stop
    if track:
        # Checked and registered under one lock, so stop_session() either sees
        # this container or this call sees the stop -- never neither.
        with ctx.inflight_lock:
            if ctx.stop.is_set():
                return SESSION_ENDED_RC, SESSION_ENDED_MSG
            ctx.inflight.add(name)
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        if name:
            try:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True,
                               timeout=120)
            except (OSError, subprocess.SubprocessError) as e:
                logger.warning("could not kill timed-out container %s: %s", name, e)
        return 124, "timeout"
    finally:
        if track:
            with ctx.inflight_lock:
                ctx.inflight.discard(name)
    blob = (r.stdout or "") + (r.stderr or "")
    if track and ctx.stop.is_set():
        # Killed by stop_session(), or finished just as the session ended: either
        # way nobody is left to use the result, and a half-run build or replay
        # must not pass for a real failure, a reference binary or a timing.
        return SESSION_ENDED_RC, f"{blob}\n{SESSION_ENDED_MSG}"
    return r.returncode, blob


def stop_session(ctx: BrokerContext, *, wait_s: float = 120.0) -> list[str]:
    """End the broker side of a session: start no more containers, and
    force-remove the ones still running until every _run has returned.

    Re-issued until the in-flight set drains, because a name can be registered
    a moment before its container exists -- one `docker rm -f` would miss it.
    Returns the names still in flight after ``wait_s`` (logged as an error).
    """
    ctx.stop.set()
    deadline = time.monotonic() + wait_s
    while True:
        with ctx.inflight_lock:
            names = sorted(ctx.inflight)
        if not names:
            return []
        if time.monotonic() >= deadline:
            logger.error("broker containers still running %.0fs after their session "
                         "ended: %s", wait_s, ", ".join(names))
            return names
        for n in names:
            try:
                subprocess.run(["docker", "rm", "-f", n], capture_output=True,
                               timeout=120)
            except (OSError, subprocess.SubprocessError) as e:
                logger.warning("could not remove broker container %s: %s", n, e)
        time.sleep(1.0)


_SANITIZER_ENV_ORDER = ("ASAN_OPTIONS", "UBSAN_OPTIONS", "MSAN_OPTIONS")


def _sanitizer_env_items(env: dict) -> list[tuple[str, str]]:
    """``env`` in the order today's exports name them (ASAN, UBSAN, MSAN), any
    other name after, sorted."""
    known = [(k, env[k]) for k in _SANITIZER_ENV_ORDER if k in env]
    return known + sorted((k, v) for k, v in env.items() if k not in _SANITIZER_ENV_ORDER)


def _sanitizer_assignments(ctx: BrokerContext, *, msan: bool = True) -> str:
    """``NAME=value ...; `` -- the tail of an ``export`` statement.

    ``ctx.sanitizer_env`` (an upstream target's run-time options) when set,
    every name it holds; otherwise EXACTLY the text the commands carried
    before: FuzzBench's set, with ``MSAN_OPTIONS=symbolize=0`` unless
    ``msan`` is False (the legacy smoke never exported it)."""
    if ctx.sanitizer_env:
        return " ".join(f"{k}={shlex.quote(v)}"
                        for k, v in _sanitizer_env_items(ctx.sanitizer_env)) + "; "
    if not msan:
        return (f"ASAN_OPTIONS={config.REPLAY_ASAN_OPTIONS} "
                f"UBSAN_OPTIONS={config.REPLAY_UBSAN_OPTIONS}; ")
    return (f"ASAN_OPTIONS={config.REPLAY_ASAN_OPTIONS} "
            f"UBSAN_OPTIONS={config.REPLAY_UBSAN_OPTIONS} MSAN_OPTIONS=symbolize=0; ")


def _sanitizer_exports(ctx: BrokerContext, *, msan: bool = True) -> str:
    """``export ASAN_OPTIONS=... UBSAN_OPTIONS=... MSAN_OPTIONS=...; ``."""
    return "export " + _sanitizer_assignments(ctx, msan=msan)


def _build_command(ctx: BrokerContext) -> list[str]:
    """OSS-Fuzz `compile` of the agent's current source (its private snapshot).

    ARVO: the snapshot is bind-mounted over $SRC/<project>. Upstream: it is
    mounted read-only and copied over $SRC/<project> inside the container
    (prework_build.upstream_compile_args), so the build never writes it.

    A FuzzBench-parity image (fb-aflpp/..., the only thing the broker knows about
    the target) instead gets FuzzBench's own aflplusplus build with the tree copied
    in from a read-only mount (prework/fuzzbench_image.fuzzbench_build_command).
    """
    if is_fuzzbench_image(ctx.image):
        return fuzzbench_build_command(
            image=ctx.image, source_dir=(ctx.build_source_dir or ctx.source_dir), out_dir=ctx.out_dir,
            cpu=ctx.cpu,
            # No core dumps, same reason as below.
            extra_docker_args=["--ulimit", "core=0"],
            ccache_dir=ctx.ccache_dir or None,
        )
    if is_upstream_image(ctx.image):
        # Same docker flags as the ARVO branch below; only the compile args
        # differ (OSS-Fuzz's own afl compile env, --network none, the kind's
        # SANITIZER / FUZZING_LANGUAGE).
        return [
            "docker", "run", "--rm", "--privileged",
            "--cpuset-cpus", str(ctx.cpu),
            "--ulimit", "core=0",
            *upstream_compile_args(image=ctx.image,
                                   source_dir=(ctx.build_source_dir or ctx.source_dir),
                                   out_dir=ctx.out_dir, project=ctx.project,
                                   sanitizer=ctx.sanitizer, language=ctx.language,
                                   # From the LIVE tree: the snapshot is a bare
                                   # copy of the project dir, without vcs/ beside it.
                                   vcs_dir=vcs_dir_for(ctx.source_dir),
                                   # Verified upstream trial: its own cache; empty ->
                                   # None -> CCACHE_DISABLE=1 (uncached, as before).
                                   ccache_dir=ctx.ccache_dir or None),
        ]
    return [
        "docker", "run", "--rm", "--privileged",
        "--cpuset-cpus", str(ctx.cpu),
        # No core dumps: these containers run the target too, and a
        # smoke/replay that crashes would otherwise dump its image
        # synchronously. See phase3_runner for the full reasoning.
        "--ulimit", "core=0",
        # The -O override, compile env, fold denylist and mounts: the SAME list
        # the harness rebuilds (baseline, noise floor, round rebuild) use, so the
        # build the agent times is compiled exactly like the one the gate
        # measures and the trials run. Hand-copied here before, it silently
        # dropped BUILD_OPT_LEVEL: the agent optimised -O1 builds while -O3 builds
        # were gated and deployed.
        *arvo_compile_args(image=ctx.image, source_dir=(ctx.build_source_dir or ctx.source_dir),
                           out_dir=ctx.out_dir, project=ctx.project),
    ]


def _replay_command(ctx: BrokerContext, out_dir: str | None = None) -> list[str]:
    """Deterministic corpus replay via afl-showmap.

    afl-showmap -i replays every file in a directory exactly once through the
    forkserver -- the AFL analogue of libFuzzer's -runs=0, and the measurement
    the replay-speedup gate is built on. Pinned to one CPU so timings are stable.
    ``out_dir`` selects which built /out to replay (default: the candidate); the
    kept-best path passes best_dir here too.

    afl-showmap itself is timed INSIDE the container (the ``__REPLAY_NS__``
    marker), so container start-up never enters the number -- see _parse_replay_ns.
    """
    out_dir = out_dir or ctx.out_dir
    return [
        "docker", "run", "--rm", "--privileged",
        "--cpuset-cpus", str(ctx.cpu),
        # No core dumps: these containers run the target too, and a
        # smoke/replay that crashes would otherwise dump its image
        # synchronously. See phase3_runner for the full reasoning.
        "--ulimit", "core=0",
        "-v", f"{Path(out_dir).absolute()}:/out:ro",
        "-v", f"{Path(ctx.corpus_dir).absolute()}:/corpus:ro",
        "--entrypoint", "/bin/bash", ctx.image, "-lc",
        "export AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 "
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 "
        # symbolize=0: a sanitizer finding otherwise spawns llvm-symbolizer to
        # turn addresses into file:line by parsing the binary's DWARF. Measured
        # at 42-52% of a replay pass on assimp and PcapPlusPlus -- work no source
        # fold can reduce, which dilutes every speedup ratio and adds variance
        # (its cost scales with how many reports fire). Execution is unchanged:
        # same code runs, same bugs detected, reports just carry raw addresses.
        # The rest is the fuzzer's own sanitizer set, leak checking included
        # (config.REPLAY_ASAN_OPTIONS), so the gate executes what the fuzzer
        # executes. Must stay identical to the profiler's env
        # (replay_fuzzer_profile.py) or the hotspot ranking and this gate
        # describe different workloads. An upstream target exports its own
        # kind's options instead (ctx.sanitizer_env), the trials' set.
        f"{_sanitizer_assignments(ctx)}"
        # -C (collect-coverage) is REQUIRED with -i <dir>. Without it afl-showmap
        # treats -o as a DIRECTORY to write one bitmap per input into, so
        # `-o /dev/null` aborts instantly with
        #   SYSTEM ERROR : cannot create output directory /dev/null (File exists)
        # and the call still returns a plausible-looking wall-clock. Every fold
        # was then accepted or rejected on ~0.5s of start-up failure rather than
        # on execution time. With -C the whole corpus is replayed and -o is a
        # single file, so /dev/null is valid and no per-input I/O pollutes the
        # timing.
        f"{_map_size_prefix(ctx)}"
        # Time afl-showmap INSIDE the container. The outer `docker run` wall clock
        # carries container start-up (~0.37s of a 0.6s zlib pass, more under load),
        # which compresses every speedup toward 1.0 and adds noise (zlib: 1.04x at
        # 2.0% outer vs 1.11x at 0.4% inner). The marker goes to stderr so it never
        # disturbs afl-showmap's own stdout; _parse_replay_ns reads it, and a
        # missing marker fails the measurement loudly. The exit code stays
        # afl-showmap's (rc), so a target timeout still reads as one.
        "s=$(date +%s%N); "
        f"/out/afl-showmap -C -i /corpus -o /dev/null -t 5000+ -m none -- "
        f"/out/{ctx.fuzz_target}; rc=$?; e=$(date +%s%N); "
        'echo "__REPLAY_NS__ $((e-s))" >&2; exit $rc',
    ]


def _map_size_prefix(ctx: BrokerContext) -> str:
    """Export the target's own map size before afl-showmap, FuzzBench and
    upstream images only.

    AFL++ 4.21a's afl-showmap aborts with "AFL_MAP_SIZE is not set and fuzzing
    target reports that the required size is very large" when the target's map
    exceeds the default (bloaty, curl, systemd, proj4, php: 70k-161k edges), so
    every gate replay on those targets failed. afl-fuzz sizes the map itself.
    ARVO images (AFL++ v5.02c) keep their command unchanged. Upstream images
    run base-runner's current AFL++, whose afl-showmap aborts the same way.
    """
    if not (is_fuzzbench_image(ctx.image) or is_upstream_image(ctx.image)):
        return ""
    return (f"m=$(AFL_DUMP_MAP_SIZE=1 /out/{ctx.fuzz_target} 2>/dev/null); "
            f'case "$m" in ""|*[!0-9]*) ;; *) export AFL_MAP_SIZE=$m;; esac; ')


_REPLAY_NS_RE = re.compile(r"__REPLAY_NS__\s+(\d+)")


def _parse_replay_ns(blob: str) -> float | None:
    """Seconds measured INSIDE the replay container, from the ``__REPLAY_NS__``
    marker _replay_command wraps afl-showmap to print on stderr.

    None when the marker is absent -- a run that never reached the timed command,
    e.g. afl-showmap aborting before the forkserver. The caller then fails the
    measurement rather than trust the outer `docker run` wall clock, which is
    mostly container start-up and would read as a very fast binary.
    """
    m = _REPLAY_NS_RE.search(blob or "")
    if not m:
        return None
    try:
        return int(m.group(1)) / 1e9
    except (ValueError, OverflowError):
        return None


def _run_build(ctx: BrokerContext) -> tuple[bool, str]:
    from lib.source_scope import SourceScopeViolation
    if ctx.source_guard is None:
        return False, "Source edit scope rejected: missing host-owned policy"
    try:
        with ctx.source_guard.snapshot() as candidate:
            ctx.build_source_dir = str(candidate)
            return _run_build_snapshot(ctx)
    except SourceScopeViolation as exc:
        _audit(ctx, "source_scope", str(exc))
        return False, str(exc)


def _run_build_snapshot(ctx: BrokerContext) -> tuple[bool, str]:
    # Serialize against any replay/smoke on this optimizer's core (incl. the
    # harness-side rebuild in another process): never measure a core mid-build.
    if ctx.ccache_dir and (is_fuzzbench_image(ctx.image) or is_upstream_image(ctx.image)):
        # Created here, not by docker (which would create it root-owned).
        os.makedirs(ctx.ccache_dir, exist_ok=True)
    # Root-owned output appears the moment `compile` starts.
    ctx.ownership_pending = True
    with core_lock(ctx.cpu):
        rc, blob = _run(_build_command(ctx), BUILD_TIMEOUT_SECS, ctx)
    _audit(ctx, "build", blob)
    # `compile` runs as root through its writable mounts. An ARVO build writes
    # the bind-mounted tree, leaving root-owned objects the AGENT (uid 1000) is
    # editing and the orchestrator later has to `git clean` when a round is
    # rejected. An upstream or FuzzBench build copies its read-only source in, so
    # only /out (and the ccache dir) is written as root. Restored on failure too:
    # a build that died halfway leaves exactly the artifacts that have to be
    # cleanable.
    #
    # Not once the session has stopped: an untracked chown would then outlive
    # the session it belongs to. The session's teardown runs it instead, after
    # the stop (finish_ownership), so the tree is still handed back.
    if not ctx.stop.is_set():
        _restore_ownership(ctx)
    if rc == 0:
        _capture_best(ctx)
    return rc == 0, blob


def _restore_ownership(ctx: BrokerContext, *, after_stop: bool = False) -> bool:
    """Hand the session's build output back to the benchmark user: the same
    chown as prework's restore_ownership, run through _run so it is named,
    labelled and timed. True when nothing is left root-owned."""
    cmd = ownership_command(ctx.image, [ctx.build_source_dir or ctx.source_dir, ctx.out_dir]
                            + ([ctx.ccache_dir] if ctx.ccache_dir else []))
    if cmd is None:                          # running as root: nothing to hand back
        ctx.ownership_pending = False
        return True
    rc, blob = _run(cmd, CHOWN_TIMEOUT_SECS, ctx, after_stop=after_stop)
    if rc != 0:
        logger.warning("could not restore ownership of the session's build output "
                       "(rc=%s): %s", rc, blob[-200:])
        return False
    ctx.ownership_pending = False
    return True


def chown_back(image: str, paths: list[str], *, labels: dict | None = None) -> bool:
    """The same chown for a caller outside any session -- the online loop,
    before it resets a tree a leftover container may have built in: named,
    labelled, bounded by CHOWN_TIMEOUT_SECS. True when nothing is left
    root-owned (or the benchmark runs as root)."""
    cmd = ownership_command(image, list(paths))
    if cmd is None:
        return True
    rc, blob = _run(cmd, CHOWN_TIMEOUT_SECS, labels=labels)
    if rc != 0:
        logger.warning("could not restore ownership of %s (rc=%s): %s",
                       list(paths), rc, blob[-200:])
    return rc == 0


def finish_ownership(ctx: BrokerContext) -> bool:
    """At session end, after stop_session(): run the chown a build the stop cut
    short skipped, so the harness can still `git clean` the tree. True when
    nothing is left root-owned."""
    if not ctx.ownership_pending:
        return True
    return _restore_ownership(ctx, after_stop=True)


def _copy_tree(src: str, dst: str) -> None:
    """Replace ``dst`` with a copy of ``src``, symlinks preserved (a built /out
    carries them)."""
    if os.path.exists(dst):
        shutil.rmtree(dst, ignore_errors=True)
    shutil.copytree(src, dst, symlinks=True)


def seed_best_dir(ctx: BrokerContext) -> None:
    """Seed the kept-best binary at session start from ``best_seed_dir`` (online:
    the round's previous best).

    With no seed the first successful build becomes best instead (_capture_best).
    Best-effort: a failed seed just leaves best unset, and the first build takes
    over -- the agent still gets a beat-this binary, only a round-start one.
    """
    if not ctx.best_dir or ctx.best_ready or not ctx.best_seed_dir:
        return
    try:
        _copy_tree(ctx.best_seed_dir, ctx.best_dir)
        ctx.best_ready = True
        logger.info("seeded kept-best binary from %s", ctx.best_seed_dir)
    except OSError as e:
        logger.warning("could not seed kept-best binary (%s); the first build "
                       "will become best instead", e)


def _capture_best(ctx: BrokerContext) -> None:
    """The first successful build becomes the kept-best when none was seeded.

    Online rounds seed best from the previous best (seed_best_dir), so the agent
    is told not to build the untouched tree first; this covers only the non-online
    path, where the first build IS the beat-this binary. Copied aside once because
    the next build overwrites /out with a candidate. Best-effort: on failure the
    session keeps no best and replay_time fails until a successful build captures
    one.
    """
    if not ctx.best_dir or ctx.best_ready:
        return
    try:
        _copy_tree(ctx.out_dir, ctx.best_dir)
        ctx.best_ready = True
        logger.info("captured the first build as the kept-best binary into %s",
                    ctx.best_dir)
    except OSError as e:
        logger.warning("could not capture the first build as kept-best (%s)", e)


def _crash_scan_command(ctx: BrokerContext, out_dir: str, corpus_dir: str) -> list[str]:
    """Run every input in ``corpus_dir`` once through the forkserver and name the
    ones that crash.

    afl-showmap's cmin mode (-Z) writes one map file per input; with
    AFL_CMIN_CRASHES_ONLY=1 the file is EMPTY unless that input crashed, so the
    non-empty files name the crashers (same behaviour in AFL++ 4.03a and 5.02c).
    Timeouts also get an empty file, so a hang is not reported as a crash. The
    file count proves the scan really ran over the whole set -- the old
    libFuzzer-style crash filter exited 0 without executing anything and nobody
    could tell. Same per-input timeout and sanitizer env as the replay gate.
    """
    return [
        "docker", "run", "--rm", "--privileged",
        "--cpuset-cpus", str(ctx.cpu),
        "--memory", str(config.MEMORY_LIMIT), "--memory-swap", str(config.MEMORY_LIMIT),
        "--ulimit", "core=0",
        "--tmpfs", "/maps",
        "-v", f"{Path(out_dir).absolute()}:/out:ro",
        "-v", f"{Path(corpus_dir).absolute()}:/corpus:ro",
        "--entrypoint", "/bin/bash", ctx.image, "-lc",
        "export AFL_NO_AFFINITY=1 AFL_SKIP_CPUFREQ=1 "
        "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 AFL_CMIN_CRASHES_ONLY=1 "
        f"{_sanitizer_assignments(ctx)}"
        f"{_map_size_prefix(ctx)}"
        f"/out/afl-showmap -q -Z -i /corpus -o /maps -t 5000+ -m none -- "
        f"/out/{ctx.fuzz_target} >/dev/null 2>/tmp/showmap.err; rc=$?; "
        "tail -c 2000 /tmp/showmap.err; "
        "find /maps -type f -size +0c -printf 'CRASHER %f\\n'; "
        "echo \"SCANNED $(find /maps -type f | wc -l)\"; echo \"SCAN_RC=$rc\"",
    ]


def _crash_report_command(ctx: BrokerContext, out_dir: str, corpus_dir: str,
                          names: list[str]) -> list[str]:
    """Re-run each crashing input directly for a SYMBOLIZED sanitizer report,
    plus a hexdump of its first 256 bytes, so the agent can see what broke."""
    if ctx.sanitizer_env:
        # The kind's own options, each symbolized the same way.
        sym = {k: v.replace("symbolize=0", "symbolize=1")
               for k, v in ctx.sanitizer_env.items()}
        if "UBSAN_OPTIONS" in sym:
            sym["UBSAN_OPTIONS"] = sym["UBSAN_OPTIONS"].replace(
                "print_stacktrace=0", "print_stacktrace=1")
        exports = "export " + " ".join(
            f"{k}={shlex.quote(v)}" for k, v in _sanitizer_env_items(sym)) + "; "
    else:
        asan = config.REPLAY_ASAN_OPTIONS.replace("symbolize=0", "symbolize=1")
        ubsan = (config.REPLAY_UBSAN_OPTIONS.replace("symbolize=0", "symbolize=1")
                 .replace("print_stacktrace=0", "print_stacktrace=1"))
        exports = f"export ASAN_OPTIONS={asan} UBSAN_OPTIONS={ubsan}; "
    steps = []
    for n in names:
        q = shlex.quote(f"/corpus/{n}")
        steps.append(
            f"echo '===== crashing input {n}' \"($(stat -c %s {q}) bytes)\"; "
            f"od -A x -t x1z -v -N 256 {q}; "
            f"timeout 60 /out/{ctx.fuzz_target} {q} 2>&1 | tail -n 120; "
            "echo \"exit=${PIPESTATUS[0]}\"")
    return [
        "docker", "run", "--rm", "--privileged",
        "--cpuset-cpus", str(ctx.cpu),
        "--memory", str(config.MEMORY_LIMIT), "--memory-swap", str(config.MEMORY_LIMIT),
        "--ulimit", "core=0",
        "-v", f"{Path(out_dir).absolute()}:/out:ro",
        "-v", f"{Path(corpus_dir).absolute()}:/corpus:ro",
        "--entrypoint", "/bin/bash", ctx.image, "-lc",
        exports +
        "[ -x /out/llvm-symbolizer ] && export ASAN_SYMBOLIZER_PATH=/out/llvm-symbolizer; "
        + "; ".join(steps),
    ]


def scan_for_crashers(ctx: BrokerContext, out_dir: str, corpus_dir: str) -> dict:
    """Run ``corpus_dir`` through the binary in ``out_dir``; name what crashes.

    Returns ``ok`` (the scan provably covered every input), ``crashers`` (sorted
    input names), ``scanned``, ``expected``, ``seconds`` and the raw ``log``.
    afl-showmap skips zero-byte files, so they are not expected.
    """
    expected = sum(1 for p in Path(corpus_dir).iterdir()
                   if p.is_file() and p.stat().st_size > 0)
    t0 = time.monotonic()
    rc, blob = _run(_crash_scan_command(ctx, out_dir, corpus_dir),
                     REPLAY_TIMEOUT_SECS, ctx)
    seconds = time.monotonic() - t0
    crashers, scanned = [], -1
    for line in blob.splitlines():
        if line.startswith("CRASHER "):
            crashers.append(line[len("CRASHER "):].strip())
        elif line.startswith("SCANNED "):
            try:
                scanned = int(line.split()[1])
            except (IndexError, ValueError):
                pass
    return {"ok": rc == 0 and scanned == expected, "crashers": sorted(crashers),
            "scanned": scanned, "expected": expected, "seconds": seconds,
            "log": blob}


def crash_report(ctx: BrokerContext, out_dir: str, corpus_dir: str,
                 names: list[str]) -> str:
    """Symbolized sanitizer reports for up to MAX_CRASH_REPORTS ``names``."""
    names = [n for n in names if _SAFE_NAME_RE.match(n)][:MAX_CRASH_REPORTS]
    if not names:
        return ""
    _, blob = _run(_crash_report_command(ctx, out_dir, corpus_dir, names),
                   60 * len(names) + 120, ctx)
    return blob


_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9_.,:+=-]+$")


def _smoke_on_sample(ctx: BrokerContext) -> tuple[bool, str]:
    """Run the candidate on the round's smoke sample; fail with the sanitizer
    report of the first crashers. The sample was filtered against the
    round-start binary, so any crash here comes from this round's edits."""
    with core_lock(ctx.cpu):
        scan = scan_for_crashers(ctx, ctx.out_dir, ctx.smoke_corpus_dir)
        report = (crash_report(ctx, ctx.out_dir, ctx.smoke_corpus_dir, scan["crashers"])
                  if scan["crashers"] else "")
    _audit(ctx, "smoke", scan["log"] + ("\n" + report if report else ""))
    if scan["crashers"]:
        n = len(scan["crashers"])
        head = (f"SMOKE FAILED: {n} of {scan['expected']} fuzzer inputs crash this "
                f"build. None of them crash the round-start binary, so this round's "
                f"edits caused it. Crashing inputs: {', '.join(scan['crashers'][:20])}"
                f"{' ...' if n > 20 else ''}\n"
                f"Sanitizer reports for the first {min(n, MAX_CRASH_REPORTS)}:\n")
        return False, head + report
    if not scan["ok"]:
        return False, (f"SMOKE FAILED: the target did not run the whole sample "
                       f"({scan['scanned']} of {scan['expected']} inputs; exit "
                       f"status in the log below).\n" + scan["log"])
    return True, (f"smoke ok: {scan['expected']} fuzzer inputs ran on this build, "
                  f"none crashed ({scan['seconds']:.1f}s)")


def _run_smoke(ctx: BrokerContext) -> tuple[bool, str]:
    """Run the built target briefly to confirm it is not dead on arrival.

    Online rounds run it on a sample of real fuzzer inputs (_smoke_on_sample).
    Without one, this legacy smoke runs a single EMPTY input -- which the AFL
    driver skips before calling LLVMFuzzerTestOneInput, so it only proves the
    binary loads.
    """
    if ctx.smoke_corpus_dir and any(
            p.is_file() for p in Path(ctx.smoke_corpus_dir).iterdir()):
        return _smoke_on_sample(ctx)
    cmd = [
        "docker", "run", "--rm", "--privileged",
        "--cpuset-cpus", str(ctx.cpu),
        # No core dumps: these containers run the target too, and a
        # smoke/replay that crashes would otherwise dump its image
        # synchronously. See phase3_runner for the full reasoning.
        "--ulimit", "core=0",
        "-v", f"{Path(ctx.out_dir).absolute()}:/out:ro",
        "--entrypoint", "/bin/bash", ctx.image, "-lc",
        f"{_sanitizer_exports(ctx, msan=False)}printf '' > /tmp/e; "
        f"timeout 120 /out/{ctx.fuzz_target} /tmp/e",
    ]
    with core_lock(ctx.cpu):
        rc, blob = _run(cmd, 300, ctx)
    _audit(ctx, "smoke", blob)
    return rc == 0, blob


def _timed_replay(ctx: BrokerContext, out_dir: str) -> float | None:
    """One replay pass over the fixed corpus; IN-CONTAINER seconds, or None if it
    did not actually execute the corpus.

    The time comes from the ``__REPLAY_NS__`` marker afl-showmap is wrapped to
    print (_parse_replay_ns), NOT from the outer ``docker run`` wall clock, so
    container start-up never sits in the number. None when afl-showmap printed no
    coverage line (it failed before the forkserver, and the elapsed time is pure
    start-up cost, indistinguishable from a very fast binary), when the timing
    marker is missing, or on a timeout / the session's end. The outer wall time is
    kept in the audit log only -- never used as a fallback timing.
    """
    t0 = time.monotonic()
    rc, blob = _run(_replay_command(ctx, out_dir), REPLAY_TIMEOUT_SECS, ctx)
    outer_s = time.monotonic() - t0
    inner_s = _parse_replay_ns(blob)
    _audit(ctx, "replay",
           f"dir={out_dir} rc={rc} inner_s={inner_s} outer_s={outer_s:.3f}\n"
           f"{blob[-2000:]}")
    if rc in (124, SESSION_ENDED_RC):
        return None
    if "coverage of" not in blob and "Captured" not in blob:
        logger.error("replay produced no coverage report; refusing to time it: %s",
                     blob[-300:])
        return None
    if inner_s is None:
        logger.error("replay produced no in-container timing marker; refusing to "
                     "time it: %s", blob[-300:])
        return None
    return inner_s


def _run_replay(ctx: BrokerContext, repeats: int) -> dict | None:
    """Time the candidate /out and the kept-best binary SIDE BY SIDE, and report
    the candidate's speedup against the best (or None on failure).

    Each of ``repeats`` pairs times the kept best and the candidate back to back,
    alternating which goes first (best,candidate then candidate,best, ...), so
    machine drift (turbo / memory-bandwidth / thermal from neighbour cores) hits
    both equally within a pair. ``speedup_vs_best`` is the median over pairs of
    best_i / candidate_i; ``seconds`` and ``best_seconds`` are the medians of the
    candidate's and the best's own passes. This fixes three faults of the old
    reference/anchor math at once: two timings per comparison instead of four, no
    assumption that drift scales both binaries equally, and no selection-biased
    "lucky best" stored number.

    The whole measurement holds the core lock so no build (this process or the
    harness rebuild) can slip between passes and skew it.
    """
    if not ctx.best_ready or not ctx.best_dir:
        # Nothing to beat yet. In the non-online path the first successful build
        # establishes best, so a replay_time before any build cannot be timed.
        logger.error("replay_time requested before a kept-best binary exists")
        return None
    best_times: list[float] = []
    cand_times: list[float] = []
    with core_lock(ctx.cpu):
        for i in range(repeats):
            if i % 2 == 0:
                e_best = _timed_replay(ctx, ctx.best_dir)
                if e_best is None:
                    return None
                e_cand = _timed_replay(ctx, ctx.out_dir)
                if e_cand is None:
                    return None
            else:
                e_cand = _timed_replay(ctx, ctx.out_dir)
                if e_cand is None:
                    return None
                e_best = _timed_replay(ctx, ctx.best_dir)
                if e_best is None:
                    return None
            best_times.append(e_best)
            cand_times.append(e_cand)
    if not cand_times or not best_times:
        return None
    ratios = [b / c for b, c in zip(best_times, cand_times) if c > 0]
    out = {
        "speedup_vs_best": statistics.median(ratios) if ratios else None,
        "seconds": statistics.median(cand_times),
        "best_seconds": statistics.median(best_times),
    }
    _audit(ctx, "replay",
           "best-vs-candidate pairs (best_s, cand_s): "
           + ", ".join(f"({b:.4f},{c:.4f})"
                       for b, c in zip(best_times, cand_times))
           + f" -> speedup_vs_best={out['speedup_vs_best']}")
    return out


def _run_mark_best(ctx: BrokerContext) -> tuple[bool, str]:
    """Keep the current /out as the new best to beat.

    Refused unless the current build has, in order and with no build since, passed
    build, then smoke, then replay_time -- so a dead-on-arrival or never-measured
    binary can never become the bar every later fold is judged against. The agent
    still sends no paths; the op set stays a closed enum.
    """
    if not (ctx.built_ok and ctx.smoked_ok and ctx.replayed_ok):
        return False, (
            "mark_best refused: keep only a build that passed build, then smoke, "
            "then replay_time, in that order and with no build since "
            f"(built={ctx.built_ok}, smoked={ctx.smoked_ok}, "
            f"replayed={ctx.replayed_ok}).")
    try:
        _copy_tree(ctx.out_dir, ctx.best_dir)
    except OSError as e:
        return False, f"mark_best could not copy the current build: {e}"
    ctx.best_ready = True
    _audit(ctx, "mark_best", f"kept {ctx.out_dir} as the new best ({ctx.best_dir})")
    return True, "kept the current build as the new best to beat"


def _tail(blob: str) -> str:
    """The last LOG_TAIL_CHARS of a log, marked when anything was cut."""
    if len(blob) <= LOG_TAIL_CHARS:
        return blob
    return (f"[... {len(blob) - LOG_TAIL_CHARS} earlier characters omitted ...]\n"
            + blob[-LOG_TAIL_CHARS:])


def _ledger_tags(ctx: BrokerContext) -> dict:
    """Ledger tags for one broker row: the served optimizer's trial and round,
    plus the core the op ran on (every op is pinned to ctx.cpu)."""
    return {"trial_id": ctx.ledger_trial_id, "iter_n": ctx.ledger_iter,
            "cpus": str(ctx.cpu)}


def _note_session_end(ctx: BrokerContext, info: dict) -> None:
    """Tag a ledger row whose op the session's end cut short. Its wall time is
    CPU really spent, so the row stays and stays charged; the tag says the op's
    outcome is not one (_run already failed it)."""
    if ctx.stop.is_set():
        info["session_ended"] = True


def handle_request(req, ctx: BrokerContext) -> dict:
    """Dispatch one request. Never raises -- a broker crash would kill the round.

    Every op here is real CPU work the optimizer causes, so each is timed into
    the CPU ledger. This is the ONLY place agent-requested compute can happen --
    the request surface is a closed enum -- which is what makes "everything
    except the model wait" measurable at a single point. The three docker ops
    (build, smoke, replay_time) are pinned to ctx.cpu, so their core-seconds equal
    their wall-seconds; mark_best is a local copy of the just-measured build, timed
    the same way for completeness.
    """
    if not isinstance(req, dict):
        return {"ok": False, "error": "malformed request"}
    op = req.get("op")
    if not isinstance(op, str) or not op:
        return {"ok": False, "error": "missing or malformed op"}

    if op == "build":
        with cpu_ledger.timed("broker_build", cores=1, **_ledger_tags(ctx)) as info:
            ok, blob = _run_build(ctx)
            info["ok"] = ok
            _note_session_end(ctx, info)
        # A build replaces /out, so the kept-best sequence restarts here.
        ctx.built_ok = ok
        ctx.smoked_ok = False
        ctx.replayed_ok = False
        return {"ok": ok, "log": _tail(blob)}

    if op == "smoke":
        with cpu_ledger.timed("broker_smoke", cores=1, **_ledger_tags(ctx)) as info:
            ok, blob = _run_smoke(ctx)
            info["ok"] = ok
            _note_session_end(ctx, info)
        # Counts toward mark_best only as a clean smoke of a good current build.
        ctx.smoked_ok = bool(ok and ctx.built_ok)
        return {"ok": ok, "log": _tail(blob)}

    if op == "replay_time":
        raw = req.get("repeats", DEFAULT_REPLAY_REPEATS)
        if isinstance(raw, bool) or not isinstance(raw, int):
            return {"ok": False, "error": "repeats must be an integer"}
        repeats = max(1, min(raw, MAX_REPLAY_REPEATS))
        with cpu_ledger.timed("broker_replay", cores=1, **_ledger_tags(ctx)) as info:
            result = _run_replay(ctx, repeats)
            info["repeats"] = repeats
            _note_session_end(ctx, info)
        if result is None:
            return {"ok": False, "error": "replay did not complete"}
        # A measured candidate, after a good build and smoke, may be marked best.
        ctx.replayed_ok = bool(ctx.built_ok and ctx.smoked_ok)
        return {"ok": True, "speedup_vs_best": result["speedup_vs_best"],
                "seconds": result["seconds"], "best_seconds": result["best_seconds"],
                "repeats": repeats}

    if op == "mark_best":
        with cpu_ledger.timed("broker_mark_best", cores=1, **_ledger_tags(ctx)) as info:
            ok, blob = _run_mark_best(ctx)
            info["ok"] = ok
            _note_session_end(ctx, info)
        return {"ok": True, "log": blob} if ok else {"ok": False, "error": blob}

    return {"ok": False, "error": f"unknown op: {op}"}


def serve(socket_path: str, ctx: BrokerContext) -> None:
    """Serve requests until ``ctx.stop`` is set. One JSON object per connection.

    accept() wakes every ACCEPT_POLL_SECS to look at the flag. It used to block
    forever on a daemon thread, so a session that ended -- a timed-out agent
    included -- left its broker serving whoever still held the socket (the
    bind-mounted inode stays reachable after the unlink) until the launcher
    exited.
    """
    if os.path.exists(socket_path):
        os.unlink(socket_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(socket_path)
    os.chmod(socket_path, 0o666)
    srv.listen(4)
    srv.settimeout(ACCEPT_POLL_SECS)
    logger.info("broker listening on %s", socket_path)
    try:
        while not ctx.stop.is_set():
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            # The poll timeout is the listener's only; a request is read and
            # answered blocking, as before.
            conn.settimeout(None)
            with conn:
                try:
                    chunks = []
                    while True:
                        b = conn.recv(65536)
                        if not b:
                            break
                        chunks.append(b)
                        if b.endswith(b"\n"):
                            break
                    req = json.loads(b"".join(chunks).decode("utf-8", "replace") or "{}")
                except (ValueError, OSError) as e:
                    conn.sendall(json.dumps(
                        {"ok": False, "error": f"bad request: {e}"}).encode() + b"\n")
                    continue
                try:
                    try:
                        reply = handle_request(req, ctx)
                    except Exception as e:  # noqa: BLE001 -- keep the service up
                        # handle_request is meant never to raise; when it does
                        # (a helper bug, a ledger write failing), the agent still
                        # gets a JSON error. Letting it escape sent the client an
                        # empty reply and closed and unlinked the listener, so the
                        # rest of the session lost its only build/replay channel.
                        # The reply names the exception TYPE only: host-side
                        # messages carry absolute host paths
                        # (results/<exp>/<project>-arvo-<id>/...), which name the
                        # bug. The detail stays in the orchestrator log.
                        logger.exception("broker op %r failed", req.get("op")
                                         if isinstance(req, dict) else None)
                        reply = {"ok": False,
                                 "error": f"broker error: {type(e).__name__}; "
                                          "see the host log"}
                    if ctx.stop.is_set():
                        # The session ended mid-op: its agent is gone, and what
                        # the op returned describes a killed container.
                        break
                    conn.sendall(json.dumps(reply).encode() + b"\n")
                except OSError as e:
                    # The CLIENT went away (BrokenPipeError/ECONNRESET) -- the
                    # agent abandoned a slow build or replay. Without this the
                    # exception escapes the accept loop, `finally` closes the
                    # listener and UNLINKS the socket, and the broker is gone for
                    # the rest of the agent session: every later build/smoke/
                    # replay fails with ENOENT and the round produces nothing.
                    # One disconnected client must not end the service.
                    logger.warning("client disconnected mid-reply: %s", e)
                    continue
    finally:
        srv.close()
        if os.path.exists(socket_path):
            os.unlink(socket_path)
