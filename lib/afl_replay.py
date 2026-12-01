"""Deterministic corpus replay timing for AFL++ builds.

The replay-speedup gate is what decides whether an optimization round is kept, so
it has to be able to run the binary it is judging. The optimizer skill ships a
replay_timing.py written for the libFuzzer era:

    RUNNER_IMAGE = "gcr.io/oss-fuzz-base/base-runner"
    exec /out/<target> /corpus -runs=0 -seed=N -print_final_stats=1

Neither half survives the AFL++ migration. base-runner does not carry the pinned
LLVM's libc++, so a target built with -stdlib=libc++ dies at exit 127 before main
("error while loading shared libraries: libc++.so.1"); and aflpp_driver
implements none of those libFuzzer flags, so even in a working image it would
never print the stat:: line the skill parses. run_replay_speedup catches the
failure and returns None, the gate reads that as "no measured speedup", and every
round of a 24h campaign is rejected -- a misconfiguration that looks exactly like
an optimizer that never found anything.

afl-showmap -i replays every file in a directory exactly once through the
forkserver: the AFL analogue of -runs=0. sandbox/broker.py already uses it for the
timings the AGENT sees, so this module reuses that command builder rather than
defining a second notion of "deterministic replay" -- the gate and the agent must
be measuring the same thing or the agent optimizes for one metric and is scored on
another.
"""
from __future__ import annotations

import logging
import statistics
import subprocess
import time
from pathlib import Path

logger = logging.getLogger(__name__)


def measure_binary(
    *, out_dir: str | Path, corpus_dir: str | Path, fuzz_target: str, cpu: int,
    repeats: int, memory: str, shm_size: str, run_timeout: int, image: str,
    sanitizer_env: dict | None = None, **_ignored,
) -> dict:
    """Median wall-clock of ``repeats`` deterministic replays, in seconds.

    Shaped like the skill's measure_binary so run_replay_speedup can consume
    either: returns ``median_time_s``, ``executed_units``, ``partial``.

    ``partial`` is always False. The skill needed it because a crashing input
    aborts a libFuzzer replay, truncating one binary's run and making the two
    incomparable; afl-showmap forks per input and keeps going, so both binaries
    always execute the whole frozen snapshot. ``executed_units`` is therefore the
    file count -- reported so the caller's rate-normalisation still reduces to
    baseline_time / optimized_time.

    ``sanitizer_env`` (an upstream target's run-time ASAN/UBSAN/MSAN_OPTIONS,
    the trials' set) is what the replay exports; None -> the broker default, the
    command unchanged. Same for find_crashers and crash_report.

    ``**_ignored`` absorbs the libFuzzer-only knobs the caller still passes
    (seed, min_partial_units): replay order here is the directory walk and there
    is no prefix to salvage.

    Each pass is timed INSIDE the container (the ``__REPLAY_NS__`` marker), the
    same way the agent's broker times folds, so the gate and the agent measure the
    same thing; the outer `docker run` wall time is kept in ``outer_times_s`` for
    reference only. ``timer: "in-container"`` lets an analysis tell these runs
    from older whole-run timings.
    """
    from sandbox.broker import BrokerContext, _replay_command, _parse_replay_ns

    ctx = BrokerContext(
        image=image, source_dir="", out_dir=str(out_dir),
        corpus_dir=str(corpus_dir), fuzz_target=fuzz_target, project="",
        cpu=int(cpu), sanitizer_env=dict(sanitizer_env or {}),
    )
    cmd = _replay_command(ctx)
    units = sum(1 for p in Path(corpus_dir).rglob("*") if p.is_file())

    times: list[float] = []
    outer_times: list[float] = []
    for i in range(max(int(repeats), 1)):
        t0 = time.monotonic()
        r = subprocess.run(cmd, capture_output=True, text=True,
                           errors="replace", timeout=run_timeout + 60)
        outer = time.monotonic() - t0
        # afl-showmap exits non-zero for ordinary conditions (2 = a target
        # timeout on some input). Only a run that produced no timing at all is
        # fatal; raising here is what makes a broken gate loud instead of a
        # silent None that reads as "no speedup".
        blob = (r.stdout or "") + (r.stderr or "")
        # Judge by what afl-showmap REPORTS, not by exit code: it exits 0 even
        # when it aborted before the forkserver (e.g. a bad -o), and the elapsed
        # time then measures start-up rather than execution -- a broken gate that
        # returns a confident number.
        if "coverage of" not in blob and "Captured" not in blob:
            raise RuntimeError(
                f"afl-showmap replay {i} produced no coverage report "
                f"(exit {r.returncode}): {blob[-300:]}"
            )
        inner = _parse_replay_ns(blob)
        if inner is None:
            # The marker is emitted unconditionally around afl-showmap; its
            # absence means the command never reached it. Never fall back to the
            # outer wall time, which is mostly container start-up.
            raise RuntimeError(
                f"afl-showmap replay {i} produced no in-container timing marker "
                f"(exit {r.returncode}): {blob[-300:]}"
            )
        times.append(inner)
        outer_times.append(outer)

    return {
        "median_time_s": statistics.median(times),
        # Keep the raw repeats, not just the median. The spread across repeats is
        # the target's own measurement noise, and a fold accepted at 1.03x when
        # the noise floor is wider than that is not a measured improvement --
        # PcapPlusPlus's optimizer discovered a 6.6% build-to-build spread by
        # hand, which retroactively explained two campaigns of null results.
        # A few floats per round; nothing else can reconstruct this later.
        "time_spread_pct": (round(100.0 * (max(times) - min(times))
                                  / statistics.median(times), 3)
                            if times and statistics.median(times) else None),
        "executed_units": units,
        "partial": False,
        "times_s": times,
        "outer_times_s": outer_times,
        "runner": "afl-showmap",
        "timer": "in-container",
    }


def measure_pair_interleaved(
    *, baseline_out_dir: str | Path, optimized_out_dir: str | Path,
    corpus_dir: str | Path, fuzz_target: str, cpu: int, repeats: int,
    run_timeout: int, image: str, sanitizer_env: dict | None = None, **_ignored,
) -> dict:
    """Time the baseline and optimized builds SIDE BY SIDE over the same frozen
    snapshot, alternating order per pair, and report per-pair ratios.

    The replay-speedup gate used to time the baseline (all repeats) and THEN the
    optimized (all repeats): machine drift between the two runs biased the ratio,
    and it never cancelled. Timing them as interleaved pairs (baseline,optimized
    then optimized,baseline, ...) cancels within-pair drift, so the median of the
    per-pair baseline_i / optimized_i is a clean speedup for the same number of
    passes. Both builds replay the identical snapshot each pair, so the ratio stays
    valid even on a capped snapshot. Each pass is timed in-container, like
    measure_binary.

    Returns ``baseline`` and ``optimized`` (each shaped like measure_binary's
    result) and ``pair_ratios`` (baseline_i / optimized_i per pair).

    ``**_ignored`` absorbs the shared replay kwargs this helper does not need
    (seed, memory, shm_size, min_partial_units).
    """
    from sandbox.broker import BrokerContext, _replay_command, _parse_replay_ns

    def _ctx(out_dir):
        return BrokerContext(
            image=image, source_dir="", out_dir=str(out_dir),
            corpus_dir=str(corpus_dir), fuzz_target=fuzz_target, project="",
            cpu=int(cpu), sanitizer_env=dict(sanitizer_env or {}),
        )

    cmd_base = _replay_command(_ctx(baseline_out_dir))
    cmd_opt = _replay_command(_ctx(optimized_out_dir))
    units = sum(1 for p in Path(corpus_dir).rglob("*") if p.is_file())

    def _one(cmd, i):
        r = subprocess.run(cmd, capture_output=True, text=True,
                           errors="replace", timeout=run_timeout + 60)
        blob = (r.stdout or "") + (r.stderr or "")
        if "coverage of" not in blob and "Captured" not in blob:
            raise RuntimeError(
                f"afl-showmap replay {i} produced no coverage report "
                f"(exit {r.returncode}): {blob[-300:]}"
            )
        inner = _parse_replay_ns(blob)
        if inner is None:
            raise RuntimeError(
                f"afl-showmap replay {i} produced no in-container timing marker "
                f"(exit {r.returncode}): {blob[-300:]}"
            )
        return inner

    base_times: list[float] = []
    opt_times: list[float] = []
    pair_ratios: list[float] = []
    for i in range(max(int(repeats), 1)):
        # Alternate which build goes first so order bias cancels across pairs.
        if i % 2 == 0:
            b = _one(cmd_base, i)
            o = _one(cmd_opt, i)
        else:
            o = _one(cmd_opt, i)
            b = _one(cmd_base, i)
        base_times.append(b)
        opt_times.append(o)
        if o > 0:
            pair_ratios.append(b / o)

    def _result(ts: list[float]) -> dict:
        med = statistics.median(ts)
        return {
            "median_time_s": med,
            "time_spread_pct": (round(100.0 * (max(ts) - min(ts)) / med, 3)
                                if ts and med else None),
            "executed_units": units,
            "partial": False,
            "times_s": ts,
            "runner": "afl-showmap",
            "timer": "in-container",
        }

    return {"baseline": _result(base_times), "optimized": _result(opt_times),
            "pair_ratios": pair_ratios}


def find_crashers(*, out_dir: str | Path, corpus_dir: str | Path, fuzz_target: str,
                  cpu: int, image: str, sanitizer_env: dict | None = None) -> dict:
    """Run every input in ``corpus_dir`` once on ``out_dir``; name the crashers.

    Same forkserver, timeout and sanitizer env as measure_binary, so "crashes
    here" means "crashes under the replay gate". See broker.scan_for_crashers
    for the result shape; ``ok`` is False unless every input was run.
    """
    from sandbox.broker import BrokerContext, scan_for_crashers

    ctx = BrokerContext(
        image=image, source_dir="", out_dir=str(out_dir),
        corpus_dir=str(corpus_dir), fuzz_target=fuzz_target, project="",
        cpu=int(cpu), sanitizer_env=dict(sanitizer_env or {}),
    )
    return scan_for_crashers(ctx, str(out_dir), str(corpus_dir))


def find_new_crashers(*, out_dir: str | Path, old_out_dir: str | Path | None,
                      corpus_dir: str | Path, fuzz_target: str, cpu: int, image: str,
                      sanitizer_env: dict | None = None,
                      saved_old: list | None = None,
                      saved_timeouts: list | None = None) -> dict:
    """Compare the crashers of ``out_dir`` and ``old_out_dir``, both run over
    the same ``corpus_dir`` in the same order (broker.differential_crash_scan,
    which has the why and the result shape). Without ``saved_old``: one-way,
    the new binary's crashers the old one does not share, the old binary
    scanned only when the new one crashed. With ``saved_old`` (the old binary's
    saved crash list over this dir): two-way, new AND removed crashers, the old
    binary rescanned only when the new one's list differs from it;
    ``saved_timeouts`` is the old binary's saved timeout list there."""
    from sandbox.broker import differential_crash_scan

    san = {"sanitizer_env": sanitizer_env} if sanitizer_env else {}

    def scan(o, c):
        return find_crashers(out_dir=o, corpus_dir=c, fuzz_target=fuzz_target,
                             cpu=cpu, image=image, **san)
    return differential_crash_scan(str(out_dir), str(old_out_dir or ""),
                                   str(corpus_dir), scan_fn=scan,
                                   two_way=saved_old is not None, saved_old=saved_old,
                                   saved_timeouts=saved_timeouts)


def crash_report(*, out_dir: str | Path, corpus_dir: str | Path, fuzz_target: str,
                 cpu: int, image: str, names: list[str],
                 sanitizer_env: dict | None = None) -> str:
    """Symbolized sanitizer reports for the first few crashing ``names``."""
    from sandbox.broker import BrokerContext, crash_report as _report

    ctx = BrokerContext(
        image=image, source_dir="", out_dir=str(out_dir),
        corpus_dir=str(corpus_dir), fuzz_target=fuzz_target, project="",
        cpu=int(cpu), sanitizer_env=dict(sanitizer_env or {}),
    )
    return _report(ctx, str(out_dir), str(corpus_dir), names)
