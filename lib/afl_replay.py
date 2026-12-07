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

Timing here is afl-timer (tools/afl_timer), run in the target's own image: every
input once per pass through the fork server, each timed inside the run call, so
the number is the target's own work from the fork-server snapshot, as in live
fuzzing. Each pass runs on a fresh fork server (a fresh ASLR layout draw), the
builds' order alternates per pass, each pass runs the inputs in its own
shuffled order (the same for both builds; the base seed is a hash of the
input set, ``order_seed`` in the results), an input's time is its mean over
the passes, and a timed-out run counts the exec timeout (analyze_timer_run). It replaced `afl-showmap -C`, whose per-input coverage-map processing
dominated large-map targets (openssl 91.7 us per input under afl-showmap
against 37 us live) and roughly halved every measured fold gain.
sandbox/broker.py builds the container command (_timer_command) and uses this
module for the timings the AGENT sees, so the gate and the agent measure the
same thing -- or the agent optimizes for one metric and is scored on another.
The crash checks (find_crashers and below) stay on afl-showmap.
"""
from __future__ import annotations

import logging
import statistics
import time
from pathlib import Path

logger = logging.getLogger(__name__)


def parse_timer_output(blob: str) -> dict:
    """afl-timer's output (tools/afl_timer/afl-timer.c has the format) ->
    ``{"meta", "builds", "inputs", "records", "passes", "servers",
    "absorbs", "orders"}``. ``passes`` (P lines) and ``servers`` (S lines, one
    per fork-server start: ``pass`` -1 is a build's set-up start) keep the run
    order. ``orders`` (O lines, gate mode): pass -> the input IDs in the order
    that pass ran them, both builds alike.

    Only lines in the timer's own format are read; AFL++'s messages share the
    stream. Raises RuntimeError unless the end line is there and the record
    count matches it: a timer that died part way through has no end line, and
    a part-run must never be read as a fast one.
    """
    meta: dict = {}
    builds: dict = {}
    inputs: dict = {}
    records: list = []
    passes: list = []
    servers: list = []
    absorbs: dict = {}
    orders: dict = {}
    end = None
    for line in (blob or "").splitlines():
        if len(line) < 3 or line[1] != "\t":
            continue
        f = line.split("\t")
        tag = f[0]
        try:
            if tag == "R" and len(f) == 6 and f[4] in ("O", "C", "T"):
                records.append((int(f[1]), int(f[2]), int(f[3]), f[4], int(f[5])))
            elif tag == "I" and len(f) >= 4:
                inputs[int(f[1])] = line.split("\t", 3)[3]
            elif tag == "M" and len(f) >= 3:
                if f[1] == "build" and len(f) >= 4:
                    builds[int(f[2])] = {"path": f[3], **dict(
                        kv.split("=", 1) for kv in f[4:] if "=" in kv)}
                else:
                    meta[f[1]] = f[2]
            elif tag == "P" and len(f) == 11:
                passes.append({
                    "pass": int(f[1]), "build": int(f[2]), "ok": int(f[3]),
                    "crash": int(f[4]), "timeout": int(f[5]), "skipped": int(f[6]),
                    "ok_ns": int(f[7]), "wall_ns": int(f[8]),
                    "profiled": f[9] == "1", "n_passes": int(f[10])})
            elif tag == "S" and len(f) == 6:
                servers.append({"pass": int(f[1]), "build": int(f[2]),
                                "fsrv_pid": int(f[3]), "start_ns": int(f[4]),
                                "kill_ns": int(f[5])})
            elif tag == "A" and len(f) == 4:
                absorbs[int(f[1])] = (int(f[2]), int(f[3]))
            elif tag == "O" and len(f) == 3:
                orders[int(f[1])] = [int(x) for x in f[2].split(",")]
            elif tag == "E" and len(f) == 2:
                end = int(f[1])
        except ValueError:
            continue
    tail = (blob or "")[-400:]
    if end is None:
        raise RuntimeError(f"afl-timer output is incomplete (no end line): {tail}")
    if end != len(records):
        raise RuntimeError(f"afl-timer output is truncated ({len(records)} of {end} "
                           f"run records): {tail}")
    return {"meta": meta, "builds": builds, "inputs": inputs, "records": records,
            "passes": passes, "servers": servers, "absorbs": absorbs,
            "orders": orders}


def analyze_timer_run(run: dict) -> dict:
    """Per-build cost and the speedup of a parsed gate-mode afl-timer run.

    * A run that timed out counts exactly the exec timeout (-t, the timer's
      ``exec_timeout_ms``: lib/afl_timer's, the trials' 1000 ms), whatever
      the timer measured for it. A timeout is work the fuzzer pays for too: a
      fold that makes held-out inputs hang must lose time for them, not have
      them dropped from both totals.
    * Each input's time in a build is its MEAN over ALL passes, timeouts
      counted as above. Not the median: a target whose work depends on its
      own unseeded rand() (libredwg's harness picks an output format with it,
      one ~50x dearer than another) draws a different cost for an input in
      different passes (each pass runs a new shuffled order), and the rare
      expensive draws are part of what the fuzzer pays; a median drops them.
      So a build's cost is also the mean of its per-pass sums over the clean
      set.
    * An input that crashed in ANY pass of EITHER build (or whose record is
      missing) is left out of BOTH builds' totals (the common clean set), so
      the builds are compared over identical work. An order-dependent crash
      that hits one pass only drops that input too. A crash only the
      candidate has is the separate crash check's to refuse.
    * A build's cost is the sum of its per-input times over the clean set;
      ``speedup`` = build 0's cost / build 1's (baseline / candidate).
    * ``pass_ratios``: build 0's pass-i sum / build 1's, over the clean set.

    Returns ``speedup`` and ``pass_ratios`` (None / [] for one build), counts
    ``inputs``, ``clean``, ``dropped``, ``exec_timeout_ms``, and per build
    (``builds``) ``cost_s``, ``pass_s`` (per-pass sums over the clean set),
    ``per_input_s`` (input name -> its time, over the clean set),
    ``crashed_inputs`` and ``timeout_inputs`` (inputs that crashed / timed
    out in at least one of that build's passes), ``timeout_runs`` (its
    timed-out runs, all charged at -t when the input is in the clean set:
    ``charged_timeout_runs``), ``absorbs``, ``absorb_failures`` and its
    fork-server facts; ``fsrv_starts`` / ``fsrv_overhead_s`` (the timer's
    fork-server starts and their untimed start+absorb+kill time),
    ``pass_order`` (the build order of each pass, from the P lines), and the
    timer's input-order facts: ``order`` ("shuffled" in gate mode),
    ``order_seed`` (the base seed of the per-pass orders, "0x" + 16 hex
    digits; pass p's seed is it + p), ``order_seed_from`` ("inputs": the
    input set's hash, or "-s": given) and ``input_hash`` (None each when the
    output has no such line).
    Raises RuntimeError when no input ran clean everywhere.
    """
    n_inputs = int(run["meta"].get("inputs", 0))
    n_builds = int(run["meta"].get("builds", 0))
    n_passes = int(run["meta"].get("passes", 0))
    if not (n_inputs and n_builds and n_passes):
        raise RuntimeError(f"afl-timer output has no inputs, builds or passes: "
                           f"{run['meta']}")
    tmout = run["meta"].get("exec_timeout_ms", "")
    charge_ns = int(tmout) * 1_000_000 if str(tmout).isdigit() else None
    ns = [[[None] * n_inputs for _ in range(n_passes)] for _ in range(n_builds)]
    crashed = [set() for _ in range(n_builds)]
    timed_out = [set() for _ in range(n_builds)]
    timeout_runs = [[] for _ in range(n_builds)]
    for p, b, i, st, t in run["records"]:
        if st == "O":
            ns[b][p][i] = t
        elif st == "C":
            crashed[b].add(i)
        else:
            if charge_ns is None:
                raise RuntimeError("afl-timer output has a timeout but no "
                                   f"exec_timeout_ms: {run['meta']}")
            ns[b][p][i] = charge_ns
            timed_out[b].add(i)
            timeout_runs[b].append(i)
    # A (build, pass, input) with no time (a crash, or a record that is
    # missing outright) disqualifies the input everywhere.
    clean = [i for i in range(n_inputs)
             if all(ns[b][p][i] is not None
                    for b in range(n_builds) for p in range(n_passes))]
    if not clean:
        raise RuntimeError(f"no input ran clean in every pass of every build "
                           f"({n_inputs} inputs, {n_builds} builds, {n_passes} passes)")
    clean_set = set(clean)
    names = run.get("inputs") or {}
    builds = []
    for b in range(n_builds):
        mean = {i: sum(ns[b][p][i] for p in range(n_passes)) / n_passes for i in clean}
        cost_ns = sum(mean.values())
        info = run["builds"].get(b, {})
        absorbs, absorb_failures = run["absorbs"].get(b, (0, 0))
        builds.append({
            "cost_s": cost_ns / 1e9,
            "pass_s": [sum(ns[b][p][i] for i in clean) / 1e9 for p in range(n_passes)],
            "per_input_s": {names.get(i, str(i)): v / 1e9 for i, v in mean.items()},
            "crashed_inputs": len(crashed[b]),
            "timeout_inputs": len(timed_out[b]),
            "timeout_runs": len(timeout_runs[b]),
            "charged_timeout_runs": sum(1 for i in timeout_runs[b] if i in clean_set),
            "absorbs": absorbs,
            "absorb_failures": absorb_failures,
            "persistent": info.get("persistent") == "1",
            "futex": info.get("futex") == "1",
            "shmem_fuzz": info.get("shmem_fuzz") == "1",
            "map_size": int(info["map_size"]) if info.get("map_size", "").isdigit() else None,
        })
    speedup = pass_ratios = None
    if n_builds == 2:
        speedup = builds[0]["cost_s"] / builds[1]["cost_s"] if builds[1]["cost_s"] else None
        pass_ratios = [a / c for a, c in zip(builds[0]["pass_s"], builds[1]["pass_s"]) if c]
    servers = run.get("servers") or []
    order: dict = {}
    for row in run.get("passes") or []:
        order.setdefault(row["pass"], []).append(row["build"])
    return {"speedup": speedup, "pass_ratios": pass_ratios or [],
            "inputs": n_inputs, "clean": len(clean), "dropped": n_inputs - len(clean),
            "passes": n_passes, "builds": builds,
            "exec_timeout_ms": int(tmout) if str(tmout).isdigit() else None,
            "fsrv_starts": len(servers),
            "fsrv_overhead_s": sum(r["start_ns"] + r["kill_ns"] for r in servers) / 1e9,
            "pass_order": [order[p] for p in sorted(order)],
            "order": run["meta"].get("order"),
            "order_seed": run["meta"].get("order_seed"),
            "order_seed_from": run["meta"].get("order_seed_from"),
            "input_hash": run["meta"].get("input_hash"),
            "aflpp_version": run["meta"].get("version", "").lstrip("+")}


def time_builds(ctx, out_dirs: list, passes: int, *, timeout: int) -> dict:
    """One afl-timer run of ``out_dirs`` (one or two builds) over
    ``ctx.corpus_dir`` in ``ctx.image`` on ``ctx.cpu``; analyze_timer_run's
    result plus ``outer_s`` (the container's whole wall time, for reference).

    ``ctx`` is a sandbox.broker.BrokerContext: the broker passes its session's,
    the harness callers below a bare one. The container goes through the
    broker's _run (named, labelled, removed on timeout or session end). Raises
    on any failure -- a timer that did not run must never read as a fast one.
    """
    from lib import afl_timer
    from sandbox.broker import _run, _timer_command

    timer = afl_timer.ensure_timer(ctx.image, cpu=ctx.cpu)
    afl_timer.check_timer_matches(timer, out_dirs)
    cmd = _timer_command(ctx, [str(d) for d in out_dirs], passes, timer.path)
    t0 = time.monotonic()
    rc, blob = _run(cmd, timeout, ctx)
    outer_s = time.monotonic() - t0
    if rc != 0:
        raise RuntimeError(f"afl-timer exited {rc}: {blob[-600:]}")
    result = analyze_timer_run(parse_timer_output(blob))
    result["outer_s"] = outer_s
    return result


def _bare_ctx(*, image, out_dir, corpus_dir, fuzz_target, cpu, sanitizer_env):
    from sandbox.broker import BrokerContext

    return BrokerContext(
        image=image, source_dir="", out_dir=str(out_dir),
        corpus_dir=str(corpus_dir), fuzz_target=fuzz_target, project="",
        cpu=int(cpu), sanitizer_env=dict(sanitizer_env or {}),
    )


def _build_result(m: dict, b: int) -> dict:
    """One build of time_builds' result, in measure_binary's shape (without
    the per-input times: measure_binary adds them for the noise floor)."""
    build = m["builds"][b]
    ts = build["pass_s"]
    med = statistics.median(ts)
    return {
        # The build's cost: the sum over the common clean set of each input's
        # mean over the passes (analyze_timer_run) -- what the gate compares.
        # The key keeps its old name for its readers (the gate, the replay
        # rate, the noise floor); it was never a median of passes.
        "median_time_s": build["cost_s"],
        # The raw per-pass sums, kept for their spread: the target's own
        # measurement noise. A fold accepted at 1.03x when the noise floor is
        # wider than that is not a measured improvement -- PcapPlusPlus's
        # optimizer discovered a 6.6% build-to-build spread by hand, which
        # retroactively explained two campaigns of null results.
        "times_s": ts,
        "time_spread_pct": (round(100.0 * (max(ts) - min(ts)) / med, 3)
                            if ts and med else None),
        # The inputs both totals cover (timed-out ones included, at -t), so
        # units / median_time_s is a real rate of the timer's own work.
        "executed_units": m["clean"],
        # Never partial: the builds are compared over the identical clean set,
        # so a dropped crasher shrinks the sample without biasing the ratio, and
        # the gate keeps its usual margin (PHASE2_MIN_REPLAY_SPEEDUP).
        "partial": False,
        "inputs": m["inputs"],
        "dropped_inputs": m["dropped"],
        "crashed_inputs": build["crashed_inputs"],
        "timeout_inputs": build["timeout_inputs"],
        # Timed-out runs, and those charged at -t (the rest belong to inputs
        # dropped for a crash).
        "timeout_runs": build["timeout_runs"],
        "charged_timeout_runs": build["charged_timeout_runs"],
        "exec_timeout_ms": m["exec_timeout_ms"],
        "absorbs": build["absorbs"],
        "absorb_failures": build["absorb_failures"],
        "aflpp_version": m["aflpp_version"],
        "outer_s": m["outer_s"],
        # The whole run's fork-server starts (one per build per pass, plus a
        # set-up start per build) and their untimed cost.
        "fsrv_starts": m["fsrv_starts"],
        "fsrv_overhead_s": m["fsrv_overhead_s"],
        # The base seed of the run's per-pass input orders (rerun with
        # afl-timer -s <it> to replay the same orders).
        "order_seed": m["order_seed"],
        "runner": "afl-timer",
        "timer": "per-input",
    }


def measure_binary(
    *, out_dir: str | Path, corpus_dir: str | Path, fuzz_target: str, cpu: int,
    repeats: int, memory: str, shm_size: str, run_timeout: int, image: str,
    sanitizer_env: dict | None = None, **_ignored,
) -> dict:
    """Time one build over ``corpus_dir``: one afl-timer run, ``repeats``
    passes. The noise floor's measurement (phase3_online._measure_noise_floor).

    Shaped like the skill's measure_binary so run_replay_speedup can consume
    either: ``median_time_s`` (the build's cost, see _build_result),
    ``times_s``, ``time_spread_pct``, ``executed_units``, ``partial``, plus
    ``runner: "afl-timer"``, ``order_seed`` and the crash / timeout / dropped
    counts. The order seed is the input set's hash, so every rebuild timed
    over the same corpus runs the same per-pass orders.

    ``per_input_s`` (input name -> its mean time over the passes, every input
    this build did not crash on, timeouts at -t) lets the noise floor compare
    rebuilds over the inputs clean in all of them (lib/provenance.noise_floor).

    ``sanitizer_env`` (an upstream target's run-time ASAN/UBSAN/MSAN_OPTIONS,
    the trials' set) is what the run exports; None -> the broker default, the
    command unchanged. Same for find_crashers and crash_report.

    ``**_ignored`` absorbs the knobs the caller still passes for the
    libFuzzer-era helper (seed, min_partial_units) and the container limits
    (memory, shm_size) the replay never set. ``run_timeout`` bounds the whole
    run (the timer does every pass in one container). Raises on failure.
    """
    ctx = _bare_ctx(image=image, out_dir=out_dir, corpus_dir=corpus_dir,
                    fuzz_target=fuzz_target, cpu=cpu, sanitizer_env=sanitizer_env)
    m = time_builds(ctx, [out_dir], max(int(repeats), 1), timeout=int(run_timeout) + 60)
    return {**_build_result(m, 0), "per_input_s": m["builds"][0]["per_input_s"]}


def measure_pair_interleaved(
    *, baseline_out_dir: str | Path, optimized_out_dir: str | Path,
    corpus_dir: str | Path, fuzz_target: str, cpu: int, repeats: int,
    run_timeout: int, image: str, sanitizer_env: dict | None = None, **_ignored,
) -> dict:
    """Time the baseline and optimized builds SIDE BY SIDE over the same frozen
    snapshot, in ONE afl-timer run: whole passes alternate, ``repeats`` each,
    baseline first in even passes and optimized first in odd ones, each pass
    on a fresh fork server and in its own shuffled input order (the same for
    both builds), so machine drift hits both alike.

    Returns ``baseline`` and ``optimized`` (each shaped like measure_binary's
    result, without ``per_input_s``), ``speedup`` (baseline cost / optimized
    cost over the inputs neither build crashed on, each input's mean over the
    passes, timeouts charged at -t, analyze_timer_run), ``pair_ratios`` (the
    per-pass ratios, baseline pass i / optimized pass i over that set) and
    ``order_seed`` (the base seed of the per-pass orders: the input set's
    hash, so rerunning the same gate replays the same orders).

    ``**_ignored`` absorbs the shared replay kwargs this helper does not need
    (seed, memory, shm_size, min_partial_units). Raises on failure.
    """
    ctx = _bare_ctx(image=image, out_dir=optimized_out_dir, corpus_dir=corpus_dir,
                    fuzz_target=fuzz_target, cpu=cpu, sanitizer_env=sanitizer_env)
    m = time_builds(ctx, [baseline_out_dir, optimized_out_dir], max(int(repeats), 1),
                    timeout=int(run_timeout) + 60)
    return {"baseline": _build_result(m, 0), "optimized": _build_result(m, 1),
            "speedup": m["speedup"], "pair_ratios": m["pass_ratios"],
            "pass_order": m["pass_order"], "order_seed": m["order_seed"],
            "inputs": m["inputs"], "dropped_inputs": m["dropped"]}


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
