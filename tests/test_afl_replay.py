"""Tests for AFL-native replay timing (the replay-speedup gate's measurement):
afl-timer's output, its analysis, and the measure_* wrappers around one run."""
from __future__ import annotations

import pytest

from afl_timer_fakes import ORDER_SEED, timer_output
from lib import afl_replay, afl_timer


def _analyze(times, statuses=None):
    return afl_replay.analyze_timer_run(
        afl_replay.parse_timer_output(timer_output(times, statuses)))


# --- analysis on synthetic runs ----------------------------------------------

def test_all_clean_run_speedup_is_the_ratio_of_summed_per_input_means():
    # 2 builds x 3 passes x 3 inputs. Per-input means: base 10, 20, 30;
    # candidate 5, 10, 15 -> costs 60 and 30 ns -> speedup 2.0.
    base = [[10, 20, 30], [11, 19, 31], [9, 21, 29]]
    cand = [[5, 10, 15], [6, 9, 16], [4, 11, 14]]
    a = _analyze([base, cand])
    assert a["clean"] == 3 and a["dropped"] == 0 and a["inputs"] == 3
    assert a["builds"][0]["cost_s"] == pytest.approx(60e-9)
    assert a["builds"][1]["cost_s"] == pytest.approx(30e-9)
    assert a["speedup"] == pytest.approx(2.0)
    # Per-pass ratios: pass sums 60/30, 61/31, 59/29.
    assert a["pass_ratios"] == pytest.approx([60 / 30, 61 / 31, 59 / 29])
    assert a["builds"][0]["pass_s"] == pytest.approx([60e-9, 61e-9, 59e-9])
    assert a["builds"][0]["crashed_inputs"] == 0
    assert a["builds"][1]["timeout_inputs"] == 0


def test_an_input_time_is_its_mean_over_passes_not_its_median():
    """libredwg's harness picks an output format with its own unseeded rand(),
    one format ~50x dearer: with a new shuffled order per pass, an input draws
    the dear format in some passes only. That draw is work the fuzzer pays
    for; the median used to drop it, the mean keeps it."""
    base = [[10, 10], [10, 10], [10, 1000]]
    cand = [[10, 10], [10, 10], [10, 10]]
    a = _analyze([base, cand])
    assert a["builds"][0]["per_input_s"]["id_000001"] == pytest.approx(340e-9)
    assert a["builds"][0]["cost_s"] == pytest.approx(350e-9)       # 10 + 1020/3
    assert a["speedup"] == pytest.approx(350 / 20)


def test_a_builds_cost_is_the_mean_of_its_pass_sums():
    base = [[10, 30, 7], [14, 20, 9], [12, 25, 1000]]
    cand = [[5, 15, 3], [6, 12, 4], [7, 11, 5]]
    a = _analyze([base, cand])
    for b in (0, 1):
        ps = a["builds"][b]["pass_s"]
        assert a["builds"][b]["cost_s"] == pytest.approx(sum(ps) / len(ps))
    assert a["speedup"] == pytest.approx(sum(map(sum, base)) / sum(map(sum, cand)))


def test_a_crash_in_one_build_only_drops_that_input_from_both_totals():
    """Input 1 crashes the candidate (every pass); it must not count for the
    baseline either, or the builds are compared over different work."""
    base = [[10, 500, 30]] * 3
    cand = [[5, 1, 15]] * 3
    st_base = [["O", "O", "O"]] * 3
    st_cand = [["O", "C", "O"]] * 3
    a = _analyze([base, cand], [st_base, st_cand])
    assert a["clean"] == 2 and a["dropped"] == 1
    assert a["builds"][0]["cost_s"] == pytest.approx(40e-9)       # 10 + 30
    assert a["builds"][1]["cost_s"] == pytest.approx(20e-9)       # 5 + 15
    assert a["speedup"] == pytest.approx(2.0)
    assert a["builds"][0]["crashed_inputs"] == 0
    assert a["builds"][1]["crashed_inputs"] == 1


def test_a_timeout_counts_exactly_the_exec_timeout_and_stays_in_the_set():
    """A timed-out run is charged at -t (exec_timeout_ms, 1000 ms), whatever
    the timer measured for it (its kill overhead on top), and the input stays
    in both totals."""
    base = [[10, 1_000_300_000, 30]] * 3
    cand = [[10, 1_000_900_000, 30]] * 3
    st = [["O", "T", "O"]] * 3
    a = _analyze([base, cand], [st, st])
    assert a["dropped"] == 0 and a["clean"] == 3 and a["exec_timeout_ms"] == 1000
    for b in (0, 1):
        assert a["builds"][b]["timeout_inputs"] == 1
        assert a["builds"][b]["timeout_runs"] == 3
        assert a["builds"][b]["charged_timeout_runs"] == 3
        assert a["builds"][b]["cost_s"] == pytest.approx(1.0 + 40e-9)
        assert a["builds"][b]["per_input_s"]["id_000001"] == 1.0
    assert a["speedup"] == pytest.approx(1.0)


def test_a_candidate_only_hang_costs_the_candidate_not_both():
    """The auditor's case: a fold makes held-out inputs loop forever. Dropping
    them from both totals let a 1.05x gain on the rest pass the gate; charged
    at -t they sink the candidate."""
    base = [[100_000, 100_000, 100_000, 100_000]] * 3
    cand = [[95_000, 95_000, 95_000, 1_000_500_000]] * 3
    st_base = [["O"] * 4] * 3
    st_cand = [["O", "O", "O", "T"]] * 3
    a = _analyze([base, cand], [st_base, st_cand])
    assert a["clean"] == 4 and a["dropped"] == 0
    assert a["builds"][0]["timeout_inputs"] == 0
    assert a["builds"][1]["timeout_inputs"] == 1
    assert a["builds"][1]["cost_s"] == pytest.approx(3 * 95e-6 + 1.0)
    assert a["speedup"] < 0.01


def test_a_timeout_in_one_pass_only_is_one_charged_value_in_the_mean():
    base = [[10], [10], [10]]
    cand = [[10], [2_000_000_000], [10]]
    st_cand = [["O"], ["T"], ["O"]]
    a = _analyze([base, cand], [[["O"]] * 3, st_cand])
    assert a["clean"] == 1 and a["builds"][1]["timeout_runs"] == 1
    # mean of 10 ns, 1 s (the charge, not the 2 s measured), 10 ns
    assert a["builds"][1]["cost_s"] == pytest.approx((1e9 + 20) / 3 * 1e-9)
    assert a["builds"][1]["pass_s"] == pytest.approx([10e-9, 1.0, 10e-9])


def test_the_charge_is_the_timers_own_exec_timeout():
    blob = timer_output([[[10, 5_000_000_000]] * 3], [[["O", "T"]] * 3],
                        exec_timeout_ms=250)
    a = afl_replay.analyze_timer_run(afl_replay.parse_timer_output(blob))
    assert a["exec_timeout_ms"] == 250
    assert a["builds"][0]["cost_s"] == pytest.approx(0.25 + 10e-9)


def test_a_timeout_on_an_input_that_also_crashed_is_dropped_with_it():
    base = [[10, 20], [10, 20], [10, 20]]
    cand = [[5, 1_000_000_000], [5, 1], [5, 1]]
    st_cand = [["O", "T"], ["O", "C"], ["O", "C"]]
    a = _analyze([base, cand], [[["O", "O"]] * 3, st_cand])
    assert a["clean"] == 1 and a["dropped"] == 1
    assert a["builds"][1]["timeout_runs"] == 1
    assert a["builds"][1]["charged_timeout_runs"] == 0
    assert a["speedup"] == pytest.approx(2.0)


def test_an_order_dependent_crash_in_some_passes_drops_the_input():
    """libredwg-style: input 2 crashes the baseline in pass 1 only (leftover
    bytes from the input before it). Its two good passes are not enough: any
    bad pass of either build drops it from both."""
    base = [[10, 20, 30], [10, 20, 30], [10, 20, 30]]
    cand = [[5, 10, 15], [5, 10, 15], [5, 10, 15]]
    st_base = [["O", "O", "O"], ["O", "O", "C"], ["O", "O", "O"]]
    st_cand = [["O"] * 3] * 3
    a = _analyze([base, cand], [st_base, st_cand])
    assert a["clean"] == 2 and a["dropped"] == 1
    assert a["builds"][0]["cost_s"] == pytest.approx(30e-9)
    assert a["builds"][0]["crashed_inputs"] == 1
    assert a["pass_ratios"] == pytest.approx([2.0, 2.0, 2.0])


def test_a_missing_record_disqualifies_the_input_like_a_crash():
    """The parser checks the record count, but the analysis must not assume
    every (build, pass, input) is present either."""
    blob = timer_output([[[10, 20]] * 2, [[5, 10]] * 2])
    lines = [ln for ln in blob.splitlines() if ln != "R\t1\t1\t0\tO\t5"]
    lines = [("E\t7" if ln.startswith("E\t") else ln) for ln in lines]
    a = afl_replay.analyze_timer_run(afl_replay.parse_timer_output("\n".join(lines)))
    assert a["clean"] == 1 and a["speedup"] == pytest.approx(2.0)


def test_no_clean_input_raises():
    st = [[["C"]] * 2, [["O"]] * 2]
    with pytest.raises(RuntimeError, match="no input ran clean"):
        _analyze([[[10]] * 2, [[10]] * 2], st)


def test_one_build_has_a_cost_and_no_speedup():
    a = _analyze([[[10, 20], [12, 22], [11, 21]]])
    assert a["speedup"] is None and a["pass_ratios"] == []
    assert a["builds"][0]["cost_s"] == pytest.approx(32e-9)


# --- parser ------------------------------------------------------------------

def test_parser_skips_afl_messages_and_keeps_input_names():
    run = afl_replay.parse_timer_output(
        timer_output([[[1, 2]]], names=["a b", "c"]))
    assert run["inputs"] == {0: "a b", 1: "c"}
    assert run["meta"]["version"] == "++4.21a"
    assert run["builds"][0]["persistent"] == "1"
    assert len(run["records"]) == 2


def test_parser_reads_the_fork_server_starts_and_the_pass_order():
    run = afl_replay.parse_timer_output(timer_output([[[1, 2]] * 3, [[1, 2]] * 3]))
    starts = [(r["pass"], r["build"]) for r in run["servers"]]
    assert starts == [(-1, 0), (-1, 1), (0, 0), (0, 1), (1, 1), (1, 0), (2, 0), (2, 1)]
    assert len({r["fsrv_pid"] for r in run["servers"]}) == 8
    a = afl_replay.analyze_timer_run(run)
    assert a["pass_order"] == [[0, 1], [1, 0], [0, 1]]
    assert a["fsrv_starts"] == 8
    assert a["fsrv_overhead_s"] == pytest.approx(8 * 2.5e-3)


def test_parser_reads_the_per_pass_orders_and_the_order_seed():
    orders = [[2, 0, 1], [1, 2, 0], [0, 1, 2]]
    run = afl_replay.parse_timer_output(
        timer_output([[[1, 2, 3]] * 3, [[1, 2, 3]] * 3], orders=orders,
                     order_seed="0x00000000000004d2"))
    assert run["orders"] == {0: [2, 0, 1], 1: [1, 2, 0], 2: [0, 1, 2]}
    a = afl_replay.analyze_timer_run(run)
    assert a["order"] == "shuffled"
    assert a["order_seed"] == "0x00000000000004d2"
    assert a["order_seed_from"] == "inputs"
    assert a["input_hash"] == "0x00000000000004d2"


def test_output_without_order_lines_reads_as_no_seed():
    blob = "\n".join(ln for ln in timer_output([[[1, 2]]]).splitlines()
                     if not ln.startswith(("O\t", "M\torder", "M\tinput_hash")))
    run = afl_replay.parse_timer_output(blob)
    a = afl_replay.analyze_timer_run(run)
    assert run["orders"] == {}
    assert a["order_seed"] is None and a["order"] is None


def test_parser_refuses_output_without_its_end_line():
    """A timer that died part way prints no end line; its partial records must
    never read as a (fast) measurement."""
    with pytest.raises(RuntimeError, match="incomplete"):
        afl_replay.parse_timer_output(timer_output([[[1, 2]]], end=False))


def test_parser_refuses_a_truncated_record_stream():
    with pytest.raises(RuntimeError, match="truncated"):
        afl_replay.parse_timer_output(timer_output([[[1, 2]]], end_count=5))


# --- measure_binary / measure_pair_interleaved around one timer run ----------

@pytest.fixture
def fake_timer(monkeypatch, tmp_path):
    """No docker: a fixed timer binary and a _run that returns ``blob``."""
    seen = {"cmds": []}
    monkeypatch.setattr(afl_timer, "ensure_timer", lambda image, cpu=None: afl_timer.TimerBinary(
        path=str(tmp_path / "afl-timer"), version="", image_id="sha256:x"))
    import sandbox.broker as b

    def fake_run(cmd, timeout, ctx=None):
        seen["cmds"].append(cmd)
        seen["timeout"] = timeout
        return seen.get("rc", 0), seen["blob"]

    monkeypatch.setattr(b, "_run", fake_run)
    return seen


def test_measure_pair_runs_both_builds_in_one_container(fake_timer, tmp_path):
    fake_timer["blob"] = timer_output([[[20, 40]] * 3, [[10, 20]] * 3])
    base, opt = tmp_path / "base", tmp_path / "opt"
    pair = afl_replay.measure_pair_interleaved(
        baseline_out_dir=base, optimized_out_dir=opt, corpus_dir=tmp_path,
        fuzz_target="t", cpu=7, repeats=3, memory="4g", shm_size="2g",
        run_timeout=60, image="bench-aflpp/x", seed=1337, min_partial_units=500)
    assert len(fake_timer["cmds"]) == 1
    joined = " ".join(fake_timer["cmds"][0])
    assert f"{base}:/b/0:ro" in joined and f"{opt}:/b/1:ro" in joined
    assert "-k 3" in joined and "--cpuset-cpus 7" in joined
    assert pair["speedup"] == pytest.approx(2.0)
    assert pair["pair_ratios"] == pytest.approx([2.0, 2.0, 2.0])
    for key, want in (("baseline", 60e-9), ("optimized", 30e-9)):
        r = pair[key]
        assert r["median_time_s"] == pytest.approx(want)
        assert r["runner"] == "afl-timer" and r["partial"] is False
        assert r["executed_units"] == 2 and r["times_s"] == pytest.approx([want] * 3)
        assert {"crashed_inputs", "timeout_inputs", "dropped_inputs", "timeout_runs",
                "charged_timeout_runs", "fsrv_starts"} <= set(r)
        # The gate's result carries no per-input table (it is saved per round).
        assert "per_input_s" not in r
    assert pair["pass_order"] == [[0, 1], [1, 0], [0, 1]]
    # The order seed reaches the gate's result and both builds' records.
    assert pair["order_seed"] == ORDER_SEED
    assert pair["baseline"]["order_seed"] == pair["optimized"]["order_seed"] == ORDER_SEED


def test_measure_binary_times_one_build(fake_timer, tmp_path):
    fake_timer["blob"] = timer_output([[[10, 20], [12, 18], [11, 30]]])
    r = afl_replay.measure_binary(
        out_dir=tmp_path / "o", corpus_dir=tmp_path, fuzz_target="t", cpu=1,
        repeats=3, memory="4g", shm_size="2g", run_timeout=60, image="img")
    assert "/b/1" not in " ".join(fake_timer["cmds"][0])
    assert r["median_time_s"] == pytest.approx(11e-9 + 68e-9 / 3)   # means 11, 68/3
    assert r["times_s"] == pytest.approx([30e-9, 30e-9, 41e-9])
    assert r["time_spread_pct"] == pytest.approx(100 * 11 / 30, abs=1e-3)
    assert fake_timer["timeout"] == 120                      # run_timeout + 60
    # Per input (its mean over the passes), for the noise floor's common clean set.
    assert r["per_input_s"] == pytest.approx({"id_000000": 11e-9, "id_000001": 68e-9 / 3})
    assert r["order_seed"] == ORDER_SEED


def test_measure_binary_per_input_times_leave_out_crashers_only(fake_timer, tmp_path):
    fake_timer["blob"] = timer_output(
        [[[10, 20, 1_000_000_000]] * 3], [[["O", "C", "T"]] * 3])
    r = afl_replay.measure_binary(
        out_dir=tmp_path / "o", corpus_dir=tmp_path, fuzz_target="t", cpu=1,
        repeats=3, memory="4g", shm_size="2g", run_timeout=60, image="img")
    assert set(r["per_input_s"]) == {"id_000000", "id_000002"}
    assert r["per_input_s"]["id_000002"] == 1.0
    assert r["crashed_inputs"] == 1 and r["timeout_inputs"] == 1


def test_a_timer_that_exits_nonzero_raises_instead_of_returning_a_time(fake_timer, tmp_path):
    """127 is the loader failure; a FATAL inside the timer is 1. Returning a
    number would feed the gate a fabricated speedup; the caller turns the
    raise into an explicit None."""
    fake_timer["rc"], fake_timer["blob"] = 1, "[-] PROGRAM ABORT : Fork server is misbehaving"
    with pytest.raises(RuntimeError, match="afl-timer exited 1"):
        afl_replay.measure_binary(
            out_dir=tmp_path, corpus_dir=tmp_path, fuzz_target="t", cpu=1,
            repeats=1, memory="4g", shm_size="2g", run_timeout=60, image="img")


def test_a_build_of_another_aflpp_release_is_refused(monkeypatch, tmp_path):
    (tmp_path / "afl-fuzz").write_bytes(b"\0afl-fuzz++5.02c based on afl\0")
    monkeypatch.setattr(afl_timer, "ensure_timer", lambda image, cpu=None: afl_timer.TimerBinary(
        path="/x", version="4.21a", image_id="sha256:x"))
    with pytest.raises(afl_timer.TimerBuildError, match="5.02c"):
        afl_replay.measure_binary(
            out_dir=tmp_path, corpus_dir=tmp_path, fuzz_target="t", cpu=1,
            repeats=1, memory="4g", shm_size="2g", run_timeout=60, image="img")


# --- noise floor over the inputs clean in every rebuild ----------------------

def test_noise_floor_compares_rebuilds_over_their_common_clean_inputs():
    """One flaky crash drops an input from one rebuild only; summed over each
    rebuild's own clean set, that input's time alone would read as a 50%
    spread. Over the inputs clean in all rebuilds the spread is real noise."""
    from lib import provenance
    per = [{"a": 1.0, "b": 1.0, "slow": 2.0},
           {"a": 1.01, "b": 0.99},                       # "slow" crashed here
           {"a": 1.0, "b": 1.02, "slow": 2.0}]
    ms = iter([{"median_time_s": sum(p.values()), "per_input_s": p} for p in per])
    nf = provenance.noise_floor(lambda: "/out", lambda d: next(ms), rounds=3)
    assert nf["measured"] and nf["common_inputs"] == 2
    assert nf["order_seeds"] == [None, None, None]
    assert nf["inputs_per_rebuild"] == [3, 2, 3]
    assert nf["times_s"] == pytest.approx([2.0, 2.0, 2.02])
    assert nf["spread_pct"] == pytest.approx(1.0)


def test_noise_floor_without_per_input_times_keeps_each_rebuilds_total():
    from lib import provenance
    ms = iter([{"median_time_s": 2.0}, {"median_time_s": 2.2}])
    nf = provenance.noise_floor(lambda: "/out", lambda d: next(ms), rounds=2)
    assert nf["measured"] and nf["common_inputs"] is None
    assert nf["times_s"] == [2.0, 2.2]


def test_noise_floor_with_no_input_clean_everywhere_is_not_measured():
    from lib import provenance
    ms = iter([{"median_time_s": 1.0, "per_input_s": {"a": 1.0}},
               {"median_time_s": 1.0, "per_input_s": {"b": 1.0}}])
    nf = provenance.noise_floor(lambda: "/out", lambda d: next(ms), rounds=2)
    assert nf["measured"] is False and "no input ran clean" in nf["errors"][-1]


def test_noise_floor_keeps_each_rebuilds_order_seed():
    from lib import provenance
    ms = iter([{"median_time_s": 2.0, "order_seed": "0x01"},
               {"median_time_s": 2.2, "order_seed": "0x01"}])
    nf = provenance.noise_floor(lambda: "/out", lambda d: next(ms), rounds=2)
    assert nf["order_seeds"] == ["0x01", "0x01"]
