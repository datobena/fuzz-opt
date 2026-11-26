"""Tests for AFL-native replay timing (the replay-speedup gate's measurement)."""
from __future__ import annotations

import subprocess

import pytest

from lib import afl_replay


# What a REAL afl-showmap -C run prints. The fakes below must carry it: the
# measurer judges by this report, not by exit code, because afl-showmap exits 0
# even when it aborted before the forkserver. These tests originally used empty
# output and asserted on the exit code -- encoding the very assumption that let a
# broken gate look healthy.
_REPORT = ("[+] Captured 3064 tuples (map size 53291) in '/dev/null'.\n"
           "[+] A coverage of 3064 edges were achieved out of 53312 "
           "existing (5.75%) with 5904 input files.")


class _Result:
    def __init__(self, rc, out=_REPORT, ns=211844000):
        self.returncode, self.stdout = rc, out
        # The in-container timer marker lands on stderr, like the real afl-showmap
        # wrapper (_replay_command). ns=None omits it, to test the missing-marker
        # failure.
        self.stderr = f"__REPLAY_NS__ {ns}\n" if ns is not None else ""


@pytest.fixture
def corpus(tmp_path):
    d = tmp_path / "c"
    (d / "nested").mkdir(parents=True)          # afl-showmap -i walks the dir
    for i in range(3):
        (d / f"u{i}").write_bytes(b"x")
    (d / "nested" / "u3").write_bytes(b"y")
    return d


def test_replays_in_the_named_image_not_base_runner(corpus, tmp_path, monkeypatch):
    """base-runner lacks the pinned LLVM's libc++, so a -stdlib=libc++ target dies
    at exit 127 before main -- the failure that silently rejected every round."""
    seen = {}

    def fake_run(cmd, **kw):
        seen["cmd"] = cmd
        return _Result(0)

    monkeypatch.setattr(subprocess, "run", fake_run)
    afl_replay.measure_binary(
        out_dir=tmp_path, corpus_dir=corpus, fuzz_target="t", cpu=7, repeats=1,
        memory="4g", shm_size="2g", run_timeout=60, image="bench-aflpp/x")

    joined = " ".join(seen["cmd"])
    assert "bench-aflpp/x" in joined
    assert "base-runner" not in joined
    assert "afl-showmap -C -i" in joined   # -C, or -o /dev/null aborts instantly
    assert "-runs=0" not in joined         # not libFuzzer
    assert "--cpuset-cpus" in seen["cmd"]   # pinned, or the timing is noise


def test_reports_median_and_full_unit_count(corpus, tmp_path, monkeypatch):
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _Result(0))
    r = afl_replay.measure_binary(
        out_dir=tmp_path, corpus_dir=corpus, fuzz_target="t", cpu=1, repeats=3,
        memory="4g", shm_size="2g", run_timeout=60, image="img")

    assert len(r["times_s"]) == 3
    assert r["median_time_s"] == sorted(r["times_s"])[1]
    # Recursive: both binaries always replay the WHOLE frozen snapshot, which is
    # why partial is False -- afl-showmap forks per input instead of aborting.
    assert r["executed_units"] == 4
    assert r["partial"] is False


def test_a_nonzero_exit_with_a_real_report_is_still_timed(corpus, tmp_path, monkeypatch):
    """exit 2 means some input timed out, not that the measurement is invalid --
    the coverage report is what says the corpus actually ran."""
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _Result(2))
    r = afl_replay.measure_binary(
        out_dir=tmp_path, corpus_dir=corpus, fuzz_target="t", cpu=1, repeats=1,
        memory="4g", shm_size="2g", run_timeout=60, image="img")
    assert r["median_time_s"] > 0


def test_a_binary_that_cannot_run_raises_instead_of_returning_a_time(
    corpus, tmp_path, monkeypatch,
):
    """127 is the loader failure. Returning a number here would feed the gate a
    fabricated speedup; the caller turns the raise into an explicit None."""
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _Result(127, out=""))
    with pytest.raises(RuntimeError, match="no coverage report"):
        afl_replay.measure_binary(
            out_dir=tmp_path, corpus_dir=corpus, fuzz_target="t", cpu=1,
            repeats=1, memory="4g", shm_size="2g", run_timeout=60, image="img")


def test_libfuzzer_only_kwargs_are_accepted_and_ignored(corpus, tmp_path, monkeypatch):
    """run_replay_speedup still passes seed/min_partial_units to whichever measurer
    it picked; this one must not reject them."""
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _Result(0))
    r = afl_replay.measure_binary(
        out_dir=tmp_path, corpus_dir=corpus, fuzz_target="t", cpu=1, repeats=1,
        memory="4g", shm_size="2g", run_timeout=60, image="img",
        seed=1337, min_partial_units=500)
    assert r["runner"] == "afl-showmap"


def test_median_time_is_the_in_container_marker_not_the_wall_clock(
    corpus, tmp_path, monkeypatch,
):
    """The reported time is the ``__REPLAY_NS__`` marker measured inside the
    container, not the outer ``docker run`` wall clock (which the instant fake
    makes near-zero)."""
    monkeypatch.setattr(subprocess, "run",
                        lambda cmd, **kw: _Result(0, ns=250_000_000))   # 0.25s inside
    r = afl_replay.measure_binary(
        out_dir=tmp_path, corpus_dir=corpus, fuzz_target="t", cpu=1, repeats=2,
        memory="4g", shm_size="2g", run_timeout=60, image="img")
    assert r["median_time_s"] == 0.25
    assert r["timer"] == "in-container"
    assert r["times_s"] == [0.25, 0.25]
    assert r["outer_times_s"] and max(r["outer_times_s"]) < 0.25


def test_a_report_without_the_timing_marker_raises(corpus, tmp_path, monkeypatch):
    """afl-showmap reported coverage but the in-container timer never printed:
    fail loudly, never fall back to the outer wall clock."""
    monkeypatch.setattr(subprocess, "run", lambda cmd, **kw: _Result(0, ns=None))
    with pytest.raises(RuntimeError, match="in-container timing marker"):
        afl_replay.measure_binary(
            out_dir=tmp_path, corpus_dir=corpus, fuzz_target="t", cpu=1,
            repeats=1, memory="4g", shm_size="2g", run_timeout=60, image="img")


def test_measure_pair_interleaved_alternates_order_and_reports_ratios(
    corpus, tmp_path, monkeypatch,
):
    """The gate times baseline and optimized SIDE BY SIDE, alternating order per
    pair, and reports per-pair baseline/optimized ratios from the inner timer."""
    base_dir = tmp_path / "base"
    opt_dir = tmp_path / "opt"
    base_dir.mkdir()
    opt_dir.mkdir()
    order = []

    def fake_run(cmd, **kw):
        is_opt = str(opt_dir) in " ".join(cmd)
        order.append("opt" if is_opt else "base")
        # baseline 2.0s, optimized 1.0s -> per-pair ratio 2.0.
        return _Result(0, ns=1_000_000_000 if is_opt else 2_000_000_000)

    monkeypatch.setattr(subprocess, "run", fake_run)
    pair = afl_replay.measure_pair_interleaved(
        baseline_out_dir=base_dir, optimized_out_dir=opt_dir, corpus_dir=corpus,
        fuzz_target="t", cpu=1, repeats=2, memory="4g", shm_size="2g",
        run_timeout=60, image="img")
    assert pair["pair_ratios"] == [2.0, 2.0]
    assert pair["baseline"]["median_time_s"] == 2.0
    assert pair["optimized"]["median_time_s"] == 1.0
    assert pair["baseline"]["timer"] == "in-container"
    # Pair 0 runs baseline then optimized; pair 1 flips the order.
    assert order == ["base", "opt", "opt", "base"]
