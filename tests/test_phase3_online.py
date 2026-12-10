# test_phase3_online.py
import json
import os
import threading
import time
import types

import pytest

import config


# ---------------------------------------------------------------------------
# config knobs
# ---------------------------------------------------------------------------
def test_online_config_defaults():
    assert config.ONLINE_ENABLED is False
    assert config.ONLINE_SWAP_INTERVAL_SECS == 3600
    # 0 = never stop early. A run of rejects does not predict the next round:
    # the corpus the optimizer profiles keeps growing, so a foldable hotspot can
    # appear late. The old value of 3 ended lcms's optimization at round 4 of a
    # 24h campaign, leaving the online arm to finish as a second baseline.
    assert config.ONLINE_CONVERGENCE_K == 0
    assert config.ONLINE_TRIAL_CORES == "4-23"
    assert config.ONLINE_OPTIMIZER_CORES == "24-39"
    assert config.ONLINE_SNAPSHOT_TRIAL_SELECTOR == "largest"


import phase3_online


# ---------------------------------------------------------------------------
# parse_cpu_range
# ---------------------------------------------------------------------------
def test_parse_cpu_range_dash():
    assert phase3_online.parse_cpu_range("4-23") == list(range(4, 24))


def test_parse_cpu_range_list():
    assert phase3_online.parse_cpu_range("4,7,9") == [4, 7, 9]


def test_parse_cpu_range_mixed():
    assert phase3_online.parse_cpu_range("4-6,10") == [4, 5, 6, 10]


# ---------------------------------------------------------------------------
# classify_exit — the ambiguous-container-exit discriminator
# ---------------------------------------------------------------------------
def test_classify_exit_bug_is_not_terminal():
    """Finding the bug must NOT stop an online trial.

    AFL keeps fuzzing past a crash, and the baseline arm runs -V {duration} with
    no early exit -- so stopping the online arm at its first bug truncates the
    very measurement this benchmark exists to make, which is the libFuzzer
    behaviour the project migrated away from. A swap with time left still
    relaunches; finding the bug changes nothing.
    """
    assert phase3_online.classify_exit(
        swap_requested=True, found_bug=True, elapsed=10, duration=600
    ) == "swap"
    assert phase3_online.classify_exit(
        swap_requested=False, found_bug=True, elapsed=10, duration=600
    ) == "dead"
    assert phase3_online.classify_exit(
        swap_requested=False, found_bug=True, elapsed=600, duration=600
    ) == "budget_done"


def test_classify_exit_budget_when_time_up():
    assert phase3_online.classify_exit(
        swap_requested=False, found_bug=False, elapsed=600, duration=600
    ) == "budget_done"


def test_classify_exit_swap_requested_with_time_left():
    assert phase3_online.classify_exit(
        swap_requested=True, found_bug=False, elapsed=100, duration=600
    ) == "swap"


def test_classify_exit_swap_requested_but_no_time_left_is_budget():
    # A swap requested exactly as the budget runs out must NOT relaunch.
    assert phase3_online.classify_exit(
        swap_requested=True, found_bug=False, elapsed=600, duration=600
    ) == "budget_done"


def test_classify_exit_early_death_relaunches():
    assert phase3_online.classify_exit(
        swap_requested=False, found_bug=False, elapsed=42, duration=600
    ) == "dead"


# ---------------------------------------------------------------------------
# functions_from_diff — attempt-ledger population from a git diff
# ---------------------------------------------------------------------------
_DIFF = """diff --git a/secilc/cil.c b/secilc/cil.c
index abc1234..def5678 100644
--- a/secilc/cil.c
+++ b/secilc/cil.c
@@ -10,7 +10,9 @@ static int cil_resolve_ast(struct cil_db *db)
   int rc;
-  slow_path();
+  fast_path();
@@ -50,3 +52,5 @@ void cil_symtab_get_datum(struct cil_symtab *s)
   return s->datum;
@@ -1,3 +1,3 @@
   /* no enclosing function context here */
"""


def test_functions_from_diff_extracts_hunk_context_functions():
    fns = phase3_online.functions_from_diff(_DIFF)
    assert fns == ["cil_resolve_ast", "cil_symtab_get_datum"]


def test_functions_from_diff_empty():
    assert phase3_online.functions_from_diff("") == []


# ---------------------------------------------------------------------------
# (Removed) should_reopen / build_ledger_summary tests. The soft attempt ledger
# no longer exists: nothing skips or re-opens a function, and no attempt-history
# block is injected into the optimizer prompt. ledger.json is still written as a
# record by _record_ledger, which the round-outcome tests below still cover.
# ---------------------------------------------------------------------------
# snapshot_live_corpus — consistent copy of a corpus being written concurrently
# ---------------------------------------------------------------------------
def test_snapshot_live_corpus_skips_in_flight_files(tmp_path):
    src = tmp_path / "corpus"
    src.mkdir()
    now = 1_000_000.0
    # two settled units, one just-written (in-flight)
    for i, age in enumerate([100.0, 100.0, 0.5]):
        f = src / f"unit_{i}"
        f.write_bytes(b"x" * (i + 1))
        os.utime(f, (now - age, now - age))
    dest = tmp_path / "snap"

    meta = phase3_online.snapshot_live_corpus(src, dest, now=now, min_age_s=2.0)

    assert meta["file_count"] == 2
    assert meta["skipped_in_flight"] == 1
    assert meta["taken_at"] == now
    assert len(list(dest.iterdir())) == 2


# ---------------------------------------------------------------------------
# select_snapshot_trial — pick which live trial's corpus feeds the round
# ---------------------------------------------------------------------------
def _trial(tid, state):
    return types.SimpleNamespace(trial_id=tid, state=state, variant="online")


def test_select_snapshot_trial_picks_largest_running():
    trials = [_trial(0, "running"), _trial(1, "running"), _trial(2, "bug_found")]
    counts = {0: 5, 1: 9, 2: 20}
    chosen = phase3_online.select_snapshot_trial(trials, lambda t: counts[t.trial_id])
    assert chosen.trial_id == 1


def test_select_snapshot_trial_falls_back_when_none_running():
    trials = [_trial(0, "budget_done"), _trial(1, "bug_found")]
    counts = {0: 3, 1: 5}
    chosen = phase3_online.select_snapshot_trial(trials, lambda t: counts[t.trial_id])
    assert chosen.trial_id == 0  # lowest trial_id fallback


# ===========================================================================
# Wave 2 — docker / git / phase2-wiring seams
# ===========================================================================
import phase2_setup
import phase3_runner


# --- extra_prompt_directives threading through the phase-2 prompt builders ---
def test_extra_prompt_directives_appended_to_initial_prompt():
    p = phase2_setup._make_apply_fuzz_source_folds_prompt_with_mode(
        "harness.c", backend="claude",
        extra_prompt_directives="LEDGER-AVOID: cil_resolve_ast — lut")
    assert "LEDGER-AVOID: cil_resolve_ast" in p


def test_extra_prompt_directives_none_is_noop():
    p = phase2_setup._make_apply_fuzz_source_folds_prompt_with_mode(
        "harness.c", backend="claude")
    assert "LEDGER-AVOID" not in p


def test_retry_prompt_includes_directives():
    p = phase2_setup._make_retry_prompt(
        "tgt", "some build log", backend="claude",
        extra_prompt_directives="LEDGER-AVOID: bar")
    assert "LEDGER-AVOID: bar" in p


# --- the round notes file the prompt names reaches the next round of THIS trial ---
def test_round_notes_carry_to_next_round_of_same_trial_only(tmp_path):
    from pathlib import Path, PurePosixPath
    from sandbox import launch
    # Host side of the container path: <iter>/sandbox/transcripts is mounted at
    # TRANSCRIPTS_MOUNT (sandbox/session.py, launch.build_agent_docker_command).
    rel = PurePosixPath(launch.ROUND_NOTES_PATH).relative_to(launch.TRANSCRIPTS_MOUNT)

    def notes(trial_dir, iter_n):
        return Path(trial_dir) / f"iter_{iter_n:02d}" / "sandbox" / "transcripts" / rel

    trial_a, trial_b = tmp_path / "trial_01", tmp_path / "trial_02"
    # trial_b's notes are the most recent anywhere (its iter_02), and each of its
    # rounds has a second memory file: none of it may ever reach trial_a.
    for n, text in ((1, "B-ROUND-1\n"), (2, "B-ROUND-2\n")):
        notes(trial_b, n).parent.mkdir(parents=True)
        notes(trial_b, n).write_text(text)
        (notes(trial_b, n).parent / "other.md").write_text(f"B-OTHER-{n}\n")

    def everything_in(d):
        return "".join(f.read_text() for f in Path(d).rglob("*") if f.is_file())

    # trial_a has no notes of its own: it gets nothing, not trial_b's.
    assert phase3_online._carry_forward_agent_memory(str(trial_a), 3) is False
    assert not (trial_a / "iter_03").exists()

    notes(trial_a, 1).parent.mkdir(parents=True)
    notes(trial_a, 1).write_text("## Round 1\n- fold_x: kept, 1.04x\n")
    # iter_02 never ran an agent (no sandbox dir): iter_03 still gets round 1's notes.
    assert phase3_online._carry_forward_agent_memory(str(trial_a), 3) is True
    assert notes(trial_a, 3).read_text() == "## Round 1\n- fold_x: kept, 1.04x\n"
    assert "B-" not in everything_in(trial_a)
    # trial_b's own carry gets its own latest round, never trial_a's.
    assert phase3_online._carry_forward_agent_memory(str(trial_b), 3) is True
    assert notes(trial_b, 3).read_text() == "B-ROUND-2\n"
    assert "fold_x" not in everything_in(trial_b)


# --- relaunch_preserving_corpus must NOT wipe the accumulated corpus ---
def test_relaunch_preserving_corpus_keeps_corpus(monkeypatch, tmp_path):
    from pathlib import Path
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    trial = phase3_runner.Trial(project="p", cve="c", variant="optimized",
                                trial_id=0, seed=1, cpu=5)
    dirs = phase3_runner.get_trial_dirs("exp", trial)
    os.makedirs(dirs["corpus"], exist_ok=True)
    keep = Path(dirs["corpus"]) / "unit_keep"
    keep.write_bytes(b"accumulated")
    bin_dir = Path(str(tmp_path)) / "exp" / "p-c" / "optimized" / "bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "tgt").write_bytes(b"\x7fELFfake")
    monkeypatch.setattr(phase3_runner, "get_fuzzer_binary",
                        lambda e, t: str(bin_dir / "tgt"))
    trial._docker_image = "img"  # pre-set so no docker image resolution happens
    recorded = {}

    def fake_launch(t, e, d):
        recorded["duration"] = d
        t.container_id = "cid"
        t.status = "running"
        return True

    monkeypatch.setattr(phase3_runner, "_launch_container", fake_launch)

    ok = phase3_runner.relaunch_preserving_corpus(trial, "exp", 1234)

    assert ok is True
    assert recorded["duration"] == 1234
    assert keep.exists(), "relaunch must not wipe the accumulated corpus"
    assert keep.read_bytes() == b"accumulated"


# --- swap ordering: stop ALL online containers before overwriting the binary ---
def test_stop_all_before_overwrite(monkeypatch):
    calls = []
    trials = [types.SimpleNamespace(container_id=f"c{i}") for i in range(3)]
    monkeypatch.setattr(phase3_online.docker_util, "stop_container",
                        lambda cid, **k: calls.append(f"stop:{cid}"))
    monkeypatch.setattr(phase3_online.docker_util, "container_is_running",
                        lambda cid: False)
    monkeypatch.setattr(phase3_online, "_overwrite_binary",
                        lambda shared, new: calls.append("overwrite"))

    phase3_online._stop_all_and_overwrite(trials, "shared_bin", "new_bin",
                                          poll_sleep=0.0)

    assert calls == ["stop:c0", "stop:c1", "stop:c2", "overwrite"]


# --- build_round_env overrides the optimization corpus + replay baseline ---
def test_build_round_env_overrides_corpus_and_baseline(tmp_path):
    entry = {"project": "selinux", "cve": "arvo-1", "local_id": 1,
             "image": "n132/arvo:1-vul", "fuzz_target": "secilc-fuzzer"}
    snap = tmp_path / "snap"; snap.mkdir()
    prev = tmp_path / "prev_bin"; prev.mkdir()
    env = phase3_online.build_round_env(
        experiment_dir=tmp_path / "exp", diff_dir=tmp_path / "diff",
        opt_bin_dir=tmp_path / "optbin", corpus_dir=snap,
        entry=entry, previous_best_bin=prev)
    assert env["FUZZ_SOURCE_FOLDS_CORPUS_DIR"] == str(snap)
    assert env["FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR"] == str(prev)


def test_build_round_env_uses_pure_reservoir(tmp_path):
    # Online rounds sample the fuzzer's real mutation stream via reservoir only; the
    # uncapped guaranteed queue-pass pool (Theta(seeds)) must be OFF so the profiling
    # corpus stays bounded as the trial corpus grows over a long run.
    entry = {"project": "selinux", "cve": "arvo-1", "local_id": 1,
             "image": "n132/arvo:1-vul", "fuzz_target": "secilc-fuzzer"}
    snap = tmp_path / "snap"; snap.mkdir()
    env = phase3_online.build_round_env(
        experiment_dir=tmp_path / "exp", diff_dir=tmp_path / "diff",
        opt_bin_dir=tmp_path / "optbin", corpus_dir=snap,
        entry=entry, previous_best_bin=tmp_path / "prev")
    assert env["FUZZ_SOURCE_FOLDS_MUTATION_QUEUE_PASS"] == "0"
    # reservoir stays enabled (default) — do not disable it
    assert env.get("FUZZ_SOURCE_FOLDS_MUTATION_RESERVOIR", "1") != "0"


# --- backend strategy: n132 vs classic-ARVO (selinux) rebuild + validation wiring ---
def test_strategy_n132_wires_arvo_compile(monkeypatch):
    # Legacy backend. Under PHASE2_SANDBOX (the default) both strategies
    # route through the prework image instead -- see test_phase3_online_afl.
    monkeypatch.setattr(phase3_online.config, "PHASE2_SANDBOX", False)
    calls = {}
    def rec_rebuild(image, src, out, capture_log=False):
        calls["rebuild"] = (image, str(out)); return True
    def rec_wrap(**kw):
        calls["wrap"] = kw; return {"K": "V"}
    monkeypatch.setattr(phase2_setup, "rebuild_with_modified_source_n132", rec_rebuild)
    monkeypatch.setattr(phase2_setup, "_make_n132_wrapper_validation_env", rec_wrap)
    entry = {"project": "libxml2", "cve": "arvo-1972",
             "image": "n132/arvo:1972-vul", "local_id": 1972}
    rebuild_fn, wrap_fn = phase3_online._online_target_strategy(entry, "ft", issue=None)
    rebuild_fn("/root", "/out")
    env = wrap_fn("/root", "/state")
    assert calls["rebuild"] == ("n132/arvo:1972-vul", "/out")
    assert calls["wrap"]["image"] == "n132/arvo:1972-vul"
    assert env == {"K": "V"}


def test_strategy_classic_arvo_wires_gcr_rebuild(monkeypatch):
    # Legacy backend. Under PHASE2_SANDBOX (the default) both strategies
    # route through the prework image instead -- see test_phase3_online_afl.
    monkeypatch.setattr(phase3_online.config, "PHASE2_SANDBOX", False)
    calls = {}
    monkeypatch.setattr(phase2_setup, "rebuild_with_modified_source_arvo",
                        lambda lid, issue, src, out, capture_log=False: calls.setdefault("rebuild", (lid, str(out))) or True)
    monkeypatch.setattr(phase2_setup, "_make_arvo_wrapper_validation_env",
                        lambda **kw: calls.setdefault("wrap", kw) or {"K": "V"})
    entry = {"project": "selinux", "cve": "CVE-2021-36085",
             "image": None, "local_id": 42493454}
    issue = {"fuzz_target": "secilc-fuzzer"}
    rebuild_fn, wrap_fn = phase3_online._online_target_strategy(entry, "secilc-fuzzer", issue=issue)
    rebuild_fn("/root", "/out")
    wrap_fn("/root", "/state")
    assert calls["rebuild"] == (42493454, "/out")
    assert calls["wrap"]["local_id"] == 42493454
    assert calls["wrap"]["issue"] is issue


def test_is_n132_vs_classic_entry():
    assert phase3_online._is_n132_entry({"image": "n132/arvo:1972-vul"}) is True
    assert phase3_online._is_n132_entry({"image": None, "local_id": 42493454}) is False


# --- optimizer loop: converge after K consecutive rejected rounds ---
def test_optimizer_loop_stops_after_k_rejects():
    swaps = []
    n = phase3_online.run_optimizer_loop(
        run_round_fn=lambda i: (False, None),
        hot_swap_fn=lambda b: swaps.append(b),
        convergence_k=2, wait_fn=lambda: None, all_terminal_fn=lambda: False)
    assert n == 2
    assert swaps == []


def test_optimizer_loop_accept_resets_convergence():
    outcomes = iter([(True, "bin1"), (False, None), (False, None)])
    swaps = []
    n = phase3_online.run_optimizer_loop(
        run_round_fn=lambda i: next(outcomes),
        hot_swap_fn=lambda b: swaps.append(b),
        convergence_k=2, wait_fn=lambda: None, all_terminal_fn=lambda: False)
    assert n == 3
    assert swaps == ["bin1"]


def test_optimizer_loop_all_terminal_short_circuits():
    ran = []
    n = phase3_online.run_optimizer_loop(
        run_round_fn=lambda i: ran.append(i) or (False, None),
        hot_swap_fn=lambda b: None,
        convergence_k=2, wait_fn=lambda: None, all_terminal_fn=lambda: True)
    assert n == 0
    assert ran == []


# --- highest-severity risk: a rejected round must revert the cumulative tree ---
def test_apply_round_outcome_reject_reverts_source(monkeypatch):
    calls = []
    monkeypatch.setattr(phase3_online, "_revert_source_tree",
                        lambda tree, tag: calls.append(("revert", tree, tag)))
    monkeypatch.setattr(phase3_online, "_commit_and_tag",
                        lambda tree, tag: calls.append(("commit", tree, tag)))
    result = phase3_online.apply_round_outcome(
        False, source_tree="/tree", iter_n=3, opt_bin_dir="/iter3/bin",
        previous_best_bin="/iter2/bin", prev_tag="iter_02")
    assert ("revert", "/tree", "iter_02") in calls
    assert not any(c[0] == "commit" for c in calls)
    assert result == "/iter2/bin"  # previous best unchanged


def test_apply_round_outcome_accept_commits_and_advances(monkeypatch):
    calls = []
    monkeypatch.setattr(phase3_online, "_revert_source_tree",
                        lambda tree, tag: calls.append(("revert", tree, tag)))
    monkeypatch.setattr(phase3_online, "_commit_and_tag",
                        lambda tree, tag: calls.append(("commit", tree, tag)))
    result = phase3_online.apply_round_outcome(
        True, source_tree="/tree", iter_n=3, opt_bin_dir="/iter3/bin",
        previous_best_bin="/iter2/bin", prev_tag="iter_02")
    assert ("commit", "/tree", "iter_03") in calls
    assert not any(c[0] == "revert" for c in calls)
    assert result == "/iter3/bin"


# --- online trial construction: 10 baseline + 10 online, cores from the pool ---
def test_build_online_trials_two_arms_and_core_pinning(monkeypatch):
    monkeypatch.setattr(config, "NUM_TRIALS", 10)
    monkeypatch.setattr(config, "ONLINE_TRIAL_CORES", "4-23")
    monkeypatch.setattr(config, "ONLINE_PER_TRIAL_OPTIMIZER", False)
    entry = {"project": "selinux", "cve": "arvo-1", "fuzz_target": "secilc-fuzzer"}
    baseline, online = phase3_online._build_online_trials(entry)
    assert len(baseline) == 10 and len(online) == 10
    # legacy mode: every optimized trial shares the one optimized/bin
    assert all(t.bin_dir_override is None for t in online)
    assert all(t.variant == "baseline" for t in baseline)
    assert all(t.variant == "optimized" for t in online)
    pool = set(range(4, 24))
    assert all(t.cpu in pool for t in baseline + online)
    # seeds follow the phase3_runner formula (baseline vs optimized offset)
    assert baseline[0].seed == config.BASE_SEED + config.BASELINE_SEED_OFFSET
    assert online[0].seed == config.BASE_SEED + config.OPTIMIZED_SEED_OFFSET


# --- convergence must reflect the TARGET, not the infrastructure ------------
def test_infrastructure_failures_do_not_count_toward_convergence():
    """A revoked credential, a dead broker or an empty snapshot says nothing
    about whether the target still has headroom. Counting them ended
    optimization for a whole campaign after three transient outages, leaving the
    online arm as a second baseline for the remaining 20 hours."""
    rounds = []

    def run_round(i):
        rounds.append(i)
        if i <= 5:
            return (False, None, False)      # infra: not evidence
        return (False, None, True)           # measured: real reject

    n = phase3_online.run_optimizer_loop(
        run_round_fn=run_round, hot_swap_fn=lambda b: None, convergence_k=2,
        wait_fn=lambda: None,
        all_terminal_fn=lambda: len(rounds) >= 20)
    # 5 infra failures ignored, then 2 measured rejects stop it
    assert n == 7


def test_measured_rejects_still_converge():
    n = phase3_online.run_optimizer_loop(
        run_round_fn=lambda i: (False, None, True), hot_swap_fn=lambda b: None,
        convergence_k=3, wait_fn=lambda: None, all_terminal_fn=lambda: False)
    assert n == 3


def test_a_two_tuple_round_still_counts_as_measured():
    """Backward compatible: the older 2-tuple shape keeps its meaning."""
    n = phase3_online.run_optimizer_loop(
        run_round_fn=lambda i: (False, None), hot_swap_fn=lambda b: None,
        convergence_k=2, wait_fn=lambda: None, all_terminal_fn=lambda: False)
    assert n == 2


def test_an_accepted_round_resets_the_counter():
    seq = [(False, None, True), (True, "/bin", True), (False, None, True),
           (False, None, True)]
    n = phase3_online.run_optimizer_loop(
        run_round_fn=lambda i: seq[i - 1], hot_swap_fn=lambda b: None,
        convergence_k=2, wait_fn=lambda: None, all_terminal_fn=lambda: False)
    assert n == 4


# --- evidence vs infrastructure, drawn from the saved agent report ----------
def _report(tmp_path, body):
    (tmp_path / "agent_attempt_0.txt").write_text(body)
    return str(tmp_path)


def test_a_successful_build_is_always_evidence(tmp_path):
    assert phase3_online._round_produced_evidence(str(tmp_path), True) is True


def test_found_nothing_counts_as_evidence(tmp_path):
    d = _report(tmp_path, "[harness note] NO source changes\n[ok] True\ntried 3, reverted 3")
    assert phase3_online._round_produced_evidence(d, False) is True


def test_a_timeout_is_not_evidence(tmp_path):
    d = _report(tmp_path, "[ok] False  [timed_out] True\n")
    assert phase3_online._round_produced_evidence(d, False) is False


def test_an_auth_failure_is_not_evidence(tmp_path):
    d = _report(tmp_path, "[ok] False  [timed_out] False\n401 OAuth access token has expired")
    assert phase3_online._round_produced_evidence(d, False) is False


def test_a_missing_report_is_not_evidence(tmp_path):
    """No report means the session never got far enough to write one."""
    assert phase3_online._round_produced_evidence(str(tmp_path), False) is False


# ===========================================================================
# Per-trial optimizer design: 10 optimized trials = 10 INDEPENDENT optimizers.
# ===========================================================================
def test_per_trial_mode_gives_each_optimized_trial_its_own_binary(monkeypatch, tmp_path):
    """The shared-binary design made the optimized arm one sample dressed as ten:
    all 10 trials bind-mounted the same optimized/bin, so between-trial variance
    measured AFL's randomness alone. Each trial must own its binary directory."""
    monkeypatch.setattr(config, "NUM_TRIALS", 10)
    monkeypatch.setattr(config, "ONLINE_TRIAL_CORES", "4-23")
    monkeypatch.setattr(config, "ONLINE_PER_TRIAL_OPTIMIZER", True)
    entry = {"project": "libxml2", "cve": "arvo-1972", "fuzz_target": "x"}
    baseline, online = phase3_online._build_online_trials(entry, str(tmp_path))
    assert all(t.bin_dir_override is None for t in baseline), "baseline arm is shared"
    dirs = [t.bin_dir_override for t in online]
    assert len(set(dirs)) == 10, "every optimized trial needs a DISTINCT bin dir"
    for t in online:
        assert t.bin_dir_override.endswith(f"bin_{t.trial_id:02d}")


def test_per_trial_bin_dir_reaches_the_runner(monkeypatch, tmp_path):
    """The override is only useful if get_fuzzer_binary honours it -- that is the
    single place the container's /out mount is resolved from."""
    import phase3_runner
    manifest = tmp_path / "m.json"
    manifest.write_text(json.dumps(
        [{"project": "libxml2", "cve": "arvo-1972", "fuzz_target": "xml"}]))
    monkeypatch.setattr(config, "MANIFEST_PATH", str(manifest))
    t = phase3_runner.Trial(project="libxml2", cve="arvo-1972",
                            variant="optimized", trial_id=7, seed=1)
    shared = phase3_runner.get_fuzzer_binary("exp", t)
    t.bin_dir_override = str(tmp_path / "bin_07")
    own = phase3_runner.get_fuzzer_binary("exp", t)
    assert own != shared
    assert own == str(tmp_path / "bin_07" / "xml")


def test_fixed_mutation_corpus_is_pinned_and_reused(monkeypatch, tmp_path):
    """Optimizer i profiles trial i's mutations, harvested ONCE. Re-harvesting
    every round moved the workload underneath the optimizer, so a round-to-round
    speedup change confounded 'this edit was better' with 'the corpus grew'."""
    ctx = phase3_online.RoundContext(
        entry={}, experiment_id="e", experiment_dir=str(tmp_path),
        online_dir=str(tmp_path), source_tree="", source_root="",
        project="libxml2", image="", fuzz_target="xml", poc_path=None,
        previous_best_bin="", prev_tag="iter_00", optimized_bin_dir="",
        ledger_path="", swap_timeline_path="", profile_cpu=1)
    assert ctx.fixed_mutations is None
    ctx.fixed_mutations = str(tmp_path / "fixed_mutations")
    ctx.fixed_mutation_count = 20000
    # A second round must reuse the pinned corpus rather than re-harvesting.
    assert ctx.fixed_mutations.endswith("fixed_mutations")
    assert ctx.fixed_mutation_count == 20000


def test_per_trial_swap_events_are_isolated():
    """Trial 3 swapping must not make trial 7's monitor believe it is being
    swapped -- that is what the shared swap_barrier would do."""
    state = phase3_online.OnlineState()
    for tid in (3, 7):
        state.trials[tid] = {"state": "running",
                             "swap_barrier": threading.Event(),
                             "relaunch_ready": threading.Event(),
                             "relaunched": threading.Event()}
    state.trials[3]["swap_barrier"].set()
    assert state.trials[3]["swap_barrier"].is_set()
    assert not state.trials[7]["swap_barrier"].is_set()
    assert not state.swap_barrier.is_set(), "global barrier must stay untouched"


# ===========================================================================
# "build-failed" used to cover three unrelated outcomes, so a campaign's round
# table could not be read: the agent declined, the agent died, or the compiler
# rejected a real edit all produced the same label.
# ===========================================================================
def _agent_report(tmp_path, text):
    d = tmp_path / "source_diff"
    d.mkdir(parents=True, exist_ok=True)
    (d / "agent_attempt_0.txt").write_text(text)
    return str(d)


def test_declined_round_is_evidence_but_dead_session_is_not(tmp_path):
    """The split hinges on _round_produced_evidence. A session that ran and kept
    nothing says something about the TARGET (no headroom found); one that timed
    out or failed auth says something about the INFRASTRUCTURE only."""
    declined = _agent_report(tmp_path / "a", "[ok] True\nNO source changes were needed\n")
    assert phase3_online._round_produced_evidence(declined, False) is True

    timed_out = _agent_report(tmp_path / "b", "[ok] False  [timed_out] True\n")
    assert phase3_online._round_produced_evidence(timed_out, False) is False

    never_ran = str(tmp_path / "c")          # no agent report at all
    os.makedirs(never_ran, exist_ok=True)
    assert phase3_online._round_produced_evidence(never_ran, False) is False


def test_evidence_split_maps_to_distinct_labels(tmp_path):
    """Mirrors run_round's classification for the no-diff case, which is the one
    that used to collapse into build-failed."""
    def label(diff_dir):
        return ("no-fold" if phase3_online._round_produced_evidence(diff_dir, False)
                else "agent-failed")

    assert label(_agent_report(tmp_path / "x", "[ok] True\nNO source changes needed\n")) == "no-fold"
    assert label(_agent_report(tmp_path / "y", "[ok] False  [timed_out] True\n")) == "agent-failed"
    # A real diff that fails to compile keeps the original label, and is only
    # reachable when opt_applied is True -- i.e. never through this path.


def test_mutation_dump_timeout_is_configurable_not_hardcoded(monkeypatch, tmp_path):
    """60s was hard-coded and too tight: a dump writes 20k small files while other
    optimizers snapshot 6k-file corpora onto the same disk. trials 00 and 01 of
    online-24h-c1 lost round 1 to it, then delivered in 5s when asked again."""
    monkeypatch.setattr(config, "ONLINE_MUTATION_DUMP_TIMEOUT_SECS", 1)
    d = tmp_path / "mutations"
    d.mkdir()
    t0 = time.time()
    # No shim is listening, so this must time out using the CONFIGURED value.
    assert phase3_online.request_mutation_dump([str(d)]) == []
    assert time.time() - t0 < 30, "did not honour the configured timeout"
    # and the stale request is cleaned up so the next round starts fresh
    assert not (d / phase3_online.DUMP_REQUEST).exists()


def test_dump_request_is_cleared_before_waiting(tmp_path):
    """The marker waited on must be THIS round's, not a leftover from the last."""
    d = tmp_path / "mutations"
    d.mkdir()
    (d / phase3_online.BATCH_MARKER).write_text("")
    (d / "mut_old_00000001").write_text("stale")
    import config as _c
    old = getattr(_c, "ONLINE_MUTATION_DUMP_TIMEOUT_SECS", 300)
    _c.ONLINE_MUTATION_DUMP_TIMEOUT_SECS = 1
    try:
        phase3_online.request_mutation_dump([str(d)])
    finally:
        _c.ONLINE_MUTATION_DUMP_TIMEOUT_SECS = old
    assert not (d / phase3_online.BATCH_MARKER).exists()
    assert not (d / "mut_old_00000001").exists()


# --- prepare_round_corpus: crash filter + speed cap + smoke sample ---------
from pathlib import Path


def _mutations(tmp_path, n):
    d = tmp_path / "muts"
    d.mkdir()
    for i in range(n):
        (d / f"mut_{i:08d}").write_bytes(b"m%d" % i)
    return d


def _fake_find(crashers, rate, seen=None, dirs=None):
    """find_crashers stand-in: ``rate`` inputs/s; reports only crashers it ran.
    ``seen`` collects each scan's input names, ``dirs`` each scanned dir."""
    def find(*, out_dir, corpus_dir, fuzz_target, cpu, image):
        names = {p.name for p in Path(corpus_dir).iterdir()}
        if seen is not None:
            seen.append(names)
        if dirs is not None:
            dirs.append(Path(corpus_dir).name)
        return {"ok": True, "crashers": sorted(set(crashers) & names),
                "scanned": len(names), "expected": len(names),
                "seconds": len(names) / rate, "log": ""}
    return find


def _names(d):
    return {p.name for p in Path(d).iterdir()}


def _round(tmp_path, n, crashers=(), rate=10.0, seen=None, out="corpus", dirs=None,
           find=None, **kw):
    muts = tmp_path / "muts"
    if not muts.exists():
        muts = _mutations(tmp_path, n)
    return phase3_online.prepare_round_corpus(
        mutations_dir=muts, out_root=tmp_path / out, previous_best_bin="/b",
        fuzz_target="t", image="i", cpu=1, seed=7,
        find_crashers_fn=find or _fake_find(crashers, rate, seen, dirs), **kw)


def test_round_corpus_drops_inputs_that_crash_the_previous_best(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    r = _round(tmp_path, 100, {"mut_00000003", "mut_00000050"})
    kept = _names(r["tuning"]) | _names(r["gate"])
    assert len(kept) == 98 and "mut_00000003" not in kept
    assert r["crashers_removed"] == 2
    assert not _names(r["tuning"]) & _names(r["gate"])
    # The unfiltered sets keep their crashers; each saved list names its own.
    every = _names(r["tuning_all"]) | _names(r["gate_all"])
    assert len(every) == 100 and kept | {"mut_00000003", "mut_00000050"} == every
    assert set(r["tuning_all_crashers"]) | set(r["gate_all_crashers"]) == \
        {"mut_00000003", "mut_00000050"}
    assert set(r["tuning_all_crashers"]) <= _names(r["tuning_all"])
    assert set(r["gate_all_crashers"]) <= _names(r["gate_all"])
    lists = json.loads(Path(r["crash_lists"]).read_text())
    assert lists["binary"] == "/b"
    assert lists["tuning_all"] == {"dir": r["tuning_all"], "ok": True,
                                   "crashers": r["tuning_all_crashers"], "timeouts": [],
                                   "scanned": 75, "expected": 75}
    assert lists["gate_all"]["crashers"] == r["gate_all_crashers"]
    manifest = json.loads(Path(r["split_manifest"]).read_text())
    assert manifest["gate_all_crashers"] == r["gate_all_crashers"]


def test_round_corpus_caps_the_tuning_set_by_measured_speed(tmp_path, monkeypatch):
    # The rate probe measures 10 inputs/s; a 3s budget fits 30.
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 3)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    r = _round(tmp_path, 100)
    assert len(_names(r["tuning"])) == 30 and r["rate_source"] == "probe"


def test_round_corpus_filters_tuning_and_gate_each_whole_and_never_mixed(tmp_path, monkeypatch):
    """A crash can depend on its neighbours in a scan, so the previous best is
    scanned over tuning_all/ and gate_all/ themselves -- the dirs later checks
    scan -- and never over a batch mixing the two."""
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 3)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    seen, dirs = [], []
    r = _round(tmp_path, 100, seen=seen, dirs=dirs)
    manifest = json.loads(Path(r["split_manifest"]).read_text())
    tuning_part, gate_part = set(manifest["tuning_partition"]), set(manifest["gate_partition"])
    assert dirs == ["rate_probe", "tuning_all", "gate_all"]
    for names in seen:
        assert names <= tuning_part or names <= gate_part      # never mixed
    assert seen[1] == _names(r["tuning_all"]) and seen[2] == _names(r["gate_all"])
    # The probe is for the rate only: smoke-sized, then gone.
    assert len(seen[0]) == round(0.05 * 75) and not (tmp_path / "corpus/rate_probe").exists()
    # The unfiltered sets stay for later checks.
    assert Path(r["tuning_all"]).is_dir() and Path(r["gate_all"]).is_dir()


def test_round_corpus_with_a_known_scan_rate_runs_no_probe(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 4)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    dirs = []
    r = _round(tmp_path, 100, scan_rate=5.0, dirs=dirs)
    assert dirs == ["tuning_all", "gate_all"]
    assert r["probe_seconds"] == 0 and r["filter_units_per_s"] is None


def test_round_corpus_saves_timeouts_and_gives_the_agent_only_the_tuning_crashers(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    probe = _round(tmp_path, 40, out="probe")
    m = json.loads(Path(probe["split_manifest"]).read_text())
    t_crash, g_crash = m["tuning_inputs"][0], m["gate_inputs"][0]
    t_slow, g_slow = m["tuning_inputs"][1], m["gate_inputs"][1]

    def find(*, out_dir, corpus_dir, fuzz_target, cpu, image):
        names = {p.name for p in Path(corpus_dir).iterdir()}
        return {"ok": True, "scanned": len(names), "expected": len(names), "seconds": 1.0,
                "log": "", "crashers": sorted({t_crash, g_crash} & names),
                "timeouts": sorted({t_slow, g_slow} & names)}
    r = _round(tmp_path, 40, find=find)
    assert r["tuning_all_timeouts"] == [t_slow] and r["gate_all_timeouts"] == [g_slow]
    lists = json.loads(Path(r["crash_lists"]).read_text())
    assert lists["tuning_all"]["timeouts"] == [t_slow]
    assert lists["gate_all"]["timeouts"] == [g_slow]
    # Timeouts stay in the filtered sets (only crashers are dropped).
    assert t_slow in _names(r["tuning"]) and g_slow in _names(r["gate"])
    # The agent's file: the tuning crashers only, never gate data.
    text = Path(r["tuning_all_crashers_file"]).read_text()
    assert text == f"{t_crash}\n" and g_crash not in text


def test_round_corpus_drops_a_stale_crash_list_before_restaging(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    r = _round(tmp_path, 40, {"mut_00000003"})
    assert Path(r["crash_lists"]).exists()
    # The online dir is reused and this time the filter fails: the old list must
    # not survive next to the re-staged sets.
    def broken(**_):
        return {"ok": False, "crashers": [], "scanned": 0, "expected": 1,
                "seconds": 0.5, "log": ""}
    assert _round(tmp_path, 40, find=broken) is None
    assert not Path(r["crash_lists"]).exists()


def test_round_corpus_without_a_time_budget_runs_no_probe(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    dirs = []
    r = _round(tmp_path, 100, dirs=dirs)
    assert dirs == ["tuning_all", "gate_all"] and r["rate_source"] == "none"


def test_round_corpus_keeps_a_crash_a_mixed_batch_would_hide(tmp_path, monkeypatch):
    """libredwg: a tuning input sorted just before a gate input hid its crash in
    the old mixed batch. The gate set, scanned on its own, keeps it listed."""
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    probe = _round(tmp_path, 100, out="probe")
    m = json.loads(Path(probe["split_manifest"]).read_text())
    hider, victim = m["tuning_inputs"][0], m["gate_inputs"][0]

    def find(*, out_dir, corpus_dir, fuzz_target, cpu, image):
        names = {p.name for p in Path(corpus_dir).iterdir()}
        hidden = hider in names            # the hider in the same batch: no crash
        crashers = [victim] if victim in names and not hidden else []
        return {"ok": True, "crashers": crashers, "scanned": len(names),
                "expected": len(names), "seconds": 1.0, "log": ""}
    r = _round(tmp_path, 100, find=find)
    assert r["gate_all_crashers"] == [victim]
    assert victim in _names(r["gate_all"]) and victim not in _names(r["gate"])


def test_round_corpus_smoke_is_drawn_from_the_filtered_tuning_set_unscanned(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 3)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    bad = {f"mut_{i:08d}" for i in range(0, 100, 3)}
    dirs = []
    r = _round(tmp_path, 100, bad, dirs=dirs)
    assert "smoke" not in dirs
    assert _names(r["smoke"]) <= _names(r["tuning"]) and not _names(r["smoke"]) & bad


def test_round_corpus_never_uses_an_unfiltered_crasher(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 3)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    bad = {f"mut_{i:08d}" for i in range(0, 100, 3)}
    r = _round(tmp_path, 100, bad)
    for k in ("tuning", "gate", "smoke"):
        assert not _names(r[k]) & bad, k


def test_round_corpus_full_set_option_has_no_effect(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 3)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    monkeypatch.setattr(phase3_online.config, "ONLINE_GATE_FULL_SET", True)
    dirs = []
    r = _round(tmp_path, 100, {"mut_00000009"}, dirs=dirs)
    assert dirs == ["rate_probe", "tuning_all", "gate_all"]
    assert r["checked_count"] == len(_names(r["tuning_all"])) + len(_names(r["gate_all"]))


def test_round_corpus_smoke_is_five_percent_of_tuning_partition(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "ONLINE_SMOKE_FRACTION", 0.05)
    a = _round(tmp_path, 200, out="a")
    b = _round(tmp_path, 200, out="b")
    assert len(_names(a["smoke"])) == round(0.05 * 150)
    assert not _names(a["smoke"]) & _names(a["gate"])
    assert _names(a["smoke"]) == _names(b["smoke"])      # deterministic


def test_round_corpus_refuses_a_filter_that_did_not_run(tmp_path):
    muts = _mutations(tmp_path, 10)

    def broken(**_):
        return {"ok": False, "crashers": [], "scanned": 0, "expected": 10,
                "seconds": 0.5, "log": "SCANNED 0"}

    assert phase3_online.prepare_round_corpus(
        mutations_dir=muts, out_root=tmp_path / "corpus", previous_best_bin="/b",
        fuzz_target="t", image="i", cpu=1, seed=7, find_crashers_fn=broken) is None


def test_round_corpus_sizes_by_the_last_rounds_scan_rate_when_known(tmp_path, monkeypatch):
    # The last round's whole-set crash scans ran at 5 inputs/s: 5 x 4s budget
    # = 20, not the probe's 40 (no probe runs).
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 4)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    r = _round(tmp_path, 100, scan_rate=5.0)
    assert r["tuning_count"] == 20 and r["rate_source"] == "scan"
    # This round's own whole-set scans (tuning_all + gate_all at the fake's
    # 10 inputs/s), for the next round.
    assert r["scan_units"] == 20 + 7 and r["scan_units_per_s"] == pytest.approx(10.0)


def test_round_sets_are_sized_from_the_crash_scan_rate_not_the_gate_rate(tmp_path, monkeypatch):
    """The 180 s budget bounds the afl-showmap crash scans and smoke runs over
    the round's sets. The gate's afl-timer rate (replay_rate.json) is up to
    ~2.5x faster than those scans, so it must not size the sets: round 2 is
    sized from round 1's recorded scan rate."""
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 3)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    exp = tmp_path / "exp"
    exp.mkdir()
    # A fast gate rate on record: ignored.
    phase2_setup._record_replay_rate(exp, 1000, 1.0)
    assert phase3_online._crash_scan_rate(exp) is None
    r1 = _round(tmp_path, 100, rate=4.0, out="r1",
                scan_rate=phase3_online._crash_scan_rate(exp))
    assert r1["rate_source"] == "probe" and r1["tuning_count"] == 12   # 4/s x 3s
    phase3_online._record_crash_scan_rate(exp, r1)
    assert phase3_online._crash_scan_rate(exp) == pytest.approx(4.0)
    r2 = _round(tmp_path, 100, rate=4.0, out="r2",
                scan_rate=phase3_online._crash_scan_rate(exp))
    assert r2["rate_source"] == "scan" and r2["tuning_count"] == 12


def test_each_trial_reads_only_its_own_crash_scan_rate(tmp_path):
    """Trials scan at different speeds, so each optimizer remembers its own
    rate in its own online dir; one trial's record never changes another's."""
    t2, t3 = tmp_path / "trial_02", tmp_path / "trial_03"
    t2.mkdir()
    t3.mkdir()
    phase3_online._record_crash_scan_rate(t2, {"scan_units_per_s": 40.0})
    phase3_online._record_crash_scan_rate(t3, {"scan_units_per_s": 7.0})
    assert phase3_online._crash_scan_rate(t2) == pytest.approx(40.0)
    assert phase3_online._crash_scan_rate(t3) == pytest.approx(7.0)
    # trial_03's next round records a new rate: trial_02's is untouched.
    phase3_online._record_crash_scan_rate(t3, {"scan_units_per_s": 9.0})
    assert phase3_online._crash_scan_rate(t2) == pytest.approx(40.0)
    assert phase3_online._crash_scan_rate(t3) == pytest.approx(9.0)


def test_round_reads_and_records_the_scan_rate_in_its_own_trial_dir(monkeypatch, tmp_path):
    """run_round sizes from ctx.online_dir's rate, never the experiment dir's
    (shared by every per-trial optimizer) or another trial's. A trial with no
    rate of its own yet passes scan_rate=None, so prepare_round_corpus probes;
    either way the round's own scan rate is recorded in its own dir only."""
    real_read = phase3_online._crash_scan_rate
    ctx2 = _prebuild_failing_round(monkeypatch, tmp_path, "sanity")
    monkeypatch.setattr(phase3_online, "_crash_scan_rate", real_read)
    seen = []

    def prepare(**k):
        seen.append(k["scan_rate"])
        return {**{n: 1 for n in ("harvested", "checked_count", "crashers_removed",
                                  "tuning_count", "units_per_s", "budget_secs",
                                  "smoke_count")},
                "tuning": "t", "smoke": "s", "checked": "c", "gate": "g",
                "scan_units_per_s": 11.0}
    monkeypatch.setattr(phase3_online, "prepare_round_corpus", prepare)
    exp = Path(ctx2.experiment_dir)
    # A rate in the experiment dir (an older campaign's shared file) and
    # trial_03's own rate: trial_02 must read neither.
    phase3_online._record_crash_scan_rate(exp, {"scan_units_per_s": 500.0})
    t3 = tmp_path / "trial_03"
    t3.mkdir()
    phase3_online._record_crash_scan_rate(t3, {"scan_units_per_s": 3.0})

    phase3_online.run_round(ctx2, phase3_online.OnlineState(), 1)
    assert seen == [None]                     # fresh trial: the probe path
    assert phase3_online._crash_scan_rate(ctx2.online_dir) == pytest.approx(11.0)
    phase3_online.run_round(ctx2, phase3_online.OnlineState(), 2)
    assert seen == [None, pytest.approx(11.0)]    # its own last round's rate

    ctx3 = _prebuild_round_ctx(tmp_path)
    ctx3.online_dir, ctx3.ledger_path = str(t3), str(t3 / "ledger.json")
    ctx3.trial.trial_id = 3
    phase3_online.run_round(ctx3, phase3_online.OnlineState(), 1)
    assert seen[-1] == pytest.approx(3.0)
    # Nothing was written to, or read from, the shared experiment-dir file.
    assert phase3_online._crash_scan_rate(exp) == pytest.approx(500.0)


def test_round_corpus_probes_for_a_fresh_trial_with_no_rate_file(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 3)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    fresh = tmp_path / "trial_05"
    fresh.mkdir()
    dirs = []
    r = _round(tmp_path, 100, rate=4.0, dirs=dirs,
               scan_rate=phase3_online._crash_scan_rate(fresh))
    assert r["rate_source"] == "probe" and dirs[0] == "rate_probe"


def test_concurrent_crash_scan_rate_writes_always_leave_valid_json(tmp_path):
    """Per-trial optimizer threads share one pid, so a pid-named temp file let
    two writers interleave into one file. With a unique temp per write, every
    read sees one whole record and no temp file is left behind."""
    d = tmp_path / "trial_01"
    d.mkdir()
    phase3_online._record_crash_scan_rate(d, {"scan_units_per_s": 1.0})
    rates = {1.0} | {float(10 * w + i + 2) for w in range(8) for i in range(200)}
    stop = threading.Event()
    bad = []

    def write(w):
        for i in range(200):
            phase3_online._record_crash_scan_rate(
                d, {"scan_units_per_s": float(10 * w + i + 2),
                    "scan_units": "x" * (w * 500)})   # uneven sizes

    def read():
        while not stop.is_set():
            r = phase3_online._crash_scan_rate(d)
            if r not in rates:
                bad.append(r)

    readers = [threading.Thread(target=read) for _ in range(2)]
    writers = [threading.Thread(target=write, args=(w,)) for w in range(8)]
    for t in readers + writers:
        t.start()
    for t in writers:
        t.join()
    stop.set()
    for t in readers:
        t.join()
    assert bad == []
    final = json.loads((d / phase3_online.CRASH_SCAN_RATE_FILE).read_text())
    assert final["units_per_s"] in rates
    assert [p.name for p in d.iterdir()] == [phase3_online.CRASH_SCAN_RATE_FILE]


def test_gate_sample_uses_same_fraction_of_heldout_partition(tmp_path, monkeypatch):
    # 10 inputs/s x 3s = 30 of 100: room for two disjoint samples.
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 3)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    r = _round(tmp_path, 100)
    tuning, gate = _names(r["tuning"]), _names(r["gate"])
    assert len(tuning) == 30 and len(gate) == 10
    assert r["sample_fraction"] == 0.4
    assert not gate & tuning and r["gate_overlap_with_tuning"] == 0


def test_gate_sample_never_overlaps_even_when_most_inputs_are_used(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 7)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    r = _round(tmp_path, 100)
    tuning, gate = _names(r["tuning"]), _names(r["gate"])
    assert len(tuning) == 70 and len(gate) == 23
    assert not gate & tuning


def test_gate_is_heldout_quarter_when_nothing_needs_shrinking(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    r = _round(tmp_path, 100)
    tuning, gate = _names(r["tuning"]), _names(r["gate"])
    assert len(tuning) == 75 and len(gate) == 25
    assert not gate & tuning
    assert tuning == _names(r["tuning_all"]) and gate == _names(r["gate_all"])


@pytest.mark.parametrize("n", [2, 3, 4, 7, 101])
def test_round_split_manifest_matches_seeded_permutation_and_manual_scaling(tmp_path, monkeypatch, n):
    import random
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 2)
    r = _round(tmp_path, n)
    manifest = json.loads(Path(r["split_manifest"]).read_text())
    permutation = sorted(p.name for p in (tmp_path / "muts").iterdir())
    random.Random(7).shuffle(permutation)
    split = min(n - 1, max(1, 3 * n // 4))
    assert manifest["seed"] == 7
    assert manifest["tuning_partition"] == permutation[:split]
    assert manifest["gate_partition"] == permutation[split:]
    assert r["tuning_count"] == min(2, split)
    assert r["gate_count"] == max(1, round((n - split) * r["sample_fraction"]))
    assert _names(r["tuning"]) == set(manifest["tuning_inputs"])
    assert _names(r["gate"]) == set(manifest["gate_inputs"])
    assert not set(manifest["tuning_partition"]) & set(manifest["gate_partition"])


def test_round_split_refuses_single_input(tmp_path):
    assert _round(tmp_path, 1) is None


def test_crash_removal_never_moves_inputs_between_partitions(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    a = _round(tmp_path, 100, out="a")
    ma = json.loads(Path(a["split_manifest"]).read_text())
    b = _round(tmp_path, 100, {ma["tuning_inputs"][0], ma["gate_inputs"][0]}, out="b")
    mb = json.loads(Path(b["split_manifest"]).read_text())
    assert ma["tuning_partition"] == mb["tuning_partition"]
    assert ma["gate_partition"] == mb["gate_partition"]
    assert b["tuning_count"] == 74 and b["gate_count"] == 24


def test_round_refuses_empty_heldout_after_crash_filter(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    a = _round(tmp_path, 10, out="a")
    assert _round(tmp_path, 10, _names(a["gate"]), out="b") is None


# ===========================================================================
# Per-trial swap mirroring: optimizer k's hot swap signals ONLY baseline trial
# k. On the old single global generation every baseline restarted on every
# optimizer's swap, ~10x more than any one optimized trial.
# ===========================================================================
def test_hot_swap_one_signals_only_its_paired_baseline(monkeypatch, tmp_path):
    from lib import swap_signal
    sig = swap_signal.SwapSignal()
    monkeypatch.setattr(phase3_online.swap_signal, "SIGNAL", sig)
    monkeypatch.setattr(phase3_online, "_stop_one_and_overwrite", lambda *a, **k: None)
    monkeypatch.setattr(phase3_online, "_fuzzer_state", lambda e, t: {})
    monkeypatch.setattr(phase3_online, "_swap_extra_files", lambda e, f, n=None: ())
    trial = types.SimpleNamespace(trial_id=3, container_id="c",
                                  bin_dir_override=str(tmp_path / "bin_03"))
    ctx = types.SimpleNamespace(trial=trial, iter_n=2, fuzz_target="t", entry={},
                                experiment_id="e",
                                swap_timeline_path=str(tmp_path / "tl.json"))
    rel, ready = threading.Event(), threading.Event()
    threading.Thread(target=lambda: ready.wait(10) and rel.set(), daemon=True).start()
    state = types.SimpleNamespace(
        trials={3: {"state": "running", "relaunched": rel, "relaunch_ready": ready}},
        swap_timeline=[])
    phase3_online.hot_swap_one(ctx, state, str(tmp_path / "iter_02"))
    assert sig.generation_for(3) == 1
    assert all(sig.generation_for(t) == 0 for t in range(10) if t != 3)


# ===========================================================================
# The swap row reads both clocks, so the plots can convert run_time to
# wall-clock exactly: the stats write state_at_swap came from, the relaunch,
# and (in the background) when the relaunched AFL's run_time resumed.
# ===========================================================================
def _swap_ctx(monkeypatch, tmp_path):
    monkeypatch.setattr(phase3_online, "_stop_one_and_overwrite", lambda *a, **k: None)
    monkeypatch.setattr(phase3_online, "_fuzzer_state", lambda e, t: {"run_time": "980"})
    monkeypatch.setattr(phase3_online, "_swap_extra_files", lambda e, f, n=None: ())
    monkeypatch.setattr(phase3_online.swap_signal.SIGNAL, "record_swap", lambda *a: 1)
    trial = types.SimpleNamespace(trial_id=3, container_id="c",
                                  bin_dir_override=str(tmp_path / "bin_03"))
    ctx = types.SimpleNamespace(trial=trial, iter_n=2, fuzz_target="t", entry={},
                                experiment_id="e",
                                swap_timeline_path=str(tmp_path / "tl.json"))
    rel, ready = threading.Event(), threading.Event()
    threading.Thread(target=lambda: ready.wait(10) and rel.set(), daemon=True).start()
    other = {"iter": 1, "ts": 1.0, "trial_id": 7}
    state = types.SimpleNamespace(
        trials={3: {"state": "running", "relaunched": rel, "relaunch_ready": ready}},
        swap_timeline=[other])
    return ctx, state, other


def test_hot_swap_one_records_both_clocks(monkeypatch, tmp_path):
    ctx, state, other = _swap_ctx(monkeypatch, tmp_path)
    monkeypatch.setattr(phase3_online, "_stats_clock", lambda e, t: (500.0, 980.0))
    started = []
    monkeypatch.setattr(phase3_online, "_record_resume",
                        lambda *a, **k: started.append(a))
    phase3_online.hot_swap_one(ctx, state, str(tmp_path / "iter_02"))
    row = state.swap_timeline[1]
    assert row["stats_ts"] == 500.0 and row["state_at_swap"] == {"run_time": "980"}
    assert row["relaunch_ts"] >= row["ts"]
    assert state.swap_timeline[0] is other
    assert json.loads((tmp_path / "tl.json").read_text())[1]["relaunch_ts"] == row["relaunch_ts"]
    assert started and started[0][2] is row and started[0][3] == (500.0, 980.0)


def test_record_resume_waits_for_the_relaunched_afl(monkeypatch, tmp_path):
    ctx, state, _ = _swap_ctx(monkeypatch, tmp_path)
    row = {"iter": 2, "ts": 501.0, "trial_id": 3, "stats_ts": 500.0}
    state.swap_timeline.append(row)
    # The stopped trial's own file first, then a pre-load write of the new
    # process (run_time from 0), then the resumed one.
    reads = iter([(500.0, 980.0), (640.0, 3.0), (760.0, 980.0)])
    monkeypatch.setattr(phase3_online, "_stats_clock", lambda e, t: next(reads))
    phase3_online._record_resume(ctx, state, row, (500.0, 980.0), poll=0.0)
    new = state.swap_timeline[1]
    assert (new["resumed_ts"], new["resumed_run_time"]) == (760.0, 980.0)
    assert "resumed_ts" not in row          # replaced, never mutated in place
    assert json.loads((tmp_path / "tl.json").read_text())[1]["resumed_ts"] == 760.0


# ===========================================================================
# swap_timeline.json is provenance: a failed write must never kill the
# optimizer that just swapped, and the swap and the previous swap's background
# _record_resume must not interleave their writes of the one file.
# ===========================================================================
def test_hot_swap_one_survives_a_failed_timeline_write(monkeypatch, tmp_path, caplog):
    ctx, state, _ = _swap_ctx(monkeypatch, tmp_path)
    monkeypatch.setattr(phase3_online, "_stats_clock", lambda e, t: (500.0, 980.0))
    started = []
    monkeypatch.setattr(phase3_online, "_record_resume",
                        lambda *a, **k: started.append(a))

    def _full(src, dst):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(phase3_online.os, "replace", _full)
    phase3_online.hot_swap_one(ctx, state, str(tmp_path / "iter_02"))
    # The swap completed: row recorded in memory, resume watcher started.
    assert state.swap_timeline[1]["relaunch_ts"] >= state.swap_timeline[1]["ts"]
    assert started
    assert "No space left on device" in caplog.text
    assert os.listdir(tmp_path) == []        # no temp file left behind


def test_record_resume_survives_a_failed_timeline_write(monkeypatch, tmp_path):
    ctx, state, _ = _swap_ctx(monkeypatch, tmp_path)
    (tmp_path / "f").write_text("")
    ctx.swap_timeline_path = str(tmp_path / "f" / "tl.json")   # parent is a file
    row = {"iter": 2, "ts": 501.0, "trial_id": 3, "stats_ts": 500.0}
    state.swap_timeline.append(row)
    monkeypatch.setattr(phase3_online, "_stats_clock", lambda e, t: (760.0, 980.0))
    phase3_online._record_resume(ctx, state, row, (500.0, 980.0), poll=0.0)
    assert state.swap_timeline[1]["resumed_ts"] == 760.0


def test_concurrent_timeline_writes_stay_valid_json(monkeypatch, tmp_path):
    ctx, state, _ = _swap_ctx(monkeypatch, tmp_path)
    path = tmp_path / "tl.json"
    stop = threading.Event()
    bad = []

    def reader():
        while not stop.is_set():
            try:
                json.loads(path.read_text())
            except FileNotFoundError:
                pass
            except ValueError as e:
                bad.append(e)

    def writer(k):
        for i in range(40):
            state.swap_timeline.append({"iter": i, "ts": float(i), "trial_id": k,
                                        "pad": "x" * 500})
            phase3_online._write_swap_timeline(ctx, state)

    r = threading.Thread(target=reader)
    r.start()
    ws = [threading.Thread(target=writer, args=(k,)) for k in range(4)]
    for w in ws:
        w.start()
    for w in ws:
        w.join()
    stop.set()
    r.join()
    assert bad == []
    # Serialised: the last write carried the whole, newest list.
    assert json.loads(path.read_text()) == state.swap_timeline
    assert sorted(os.listdir(tmp_path)) == ["tl.json"]


# ===========================================================================
# A reused experiment id must be refused BEFORE setup: AFL_AUTORESUME would
# otherwise resume the previous campaign's queues in every "new" trial.
# ===========================================================================
def test_run_online_refuses_an_experiment_with_afl_state(monkeypatch, tmp_path, caplog):
    import phase3_runner
    from pathlib import Path
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "NUM_TRIALS", 2)
    monkeypatch.setattr(config, "ONLINE_PER_TRIAL_OPTIMIZER", True)
    entry = {"project": "libxml2", "cve": "arvo-1972", "fuzz_target": "xml"}
    stale = phase3_runner.Trial(project="libxml2", cve="arvo-1972",
                                variant="optimized", trial_id=1, seed=1)
    q = Path(phase3_runner.get_trial_dirs("exp", stale)["afl_out"]) / "default" / "queue"
    q.mkdir(parents=True)

    def setup_must_not_run(*a, **k):
        raise AssertionError("setup ran on a stale experiment")

    monkeypatch.setattr(phase3_online, "_extract_online_target", setup_must_not_run)
    monkeypatch.setattr(phase3_runner, "start_trial", setup_must_not_run)
    assert phase3_online.run_online(entry, "exp", duration=60) is False
    assert str(q) in caplog.text


# ===========================================================================
# The agent cpuset is resolved ONCE, before setup. Resolved per optimizer at its
# first round, a bad set raised inside _drive's catch-all and killed all ten
# optimizers while the trials fuzzed on: two baseline arms posing as a campaign.
# ===========================================================================
def _online_entry(monkeypatch, tmp_path):
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    monkeypatch.setattr(config, "NUM_TRIALS", 2)
    monkeypatch.setattr(config, "ONLINE_PER_TRIAL_OPTIMIZER", True)
    monkeypatch.setattr(config, "PHASE2_SANDBOX", True)
    monkeypatch.setattr(config, "ONLINE_TRIAL_CORES", "12-31")
    monkeypatch.setattr(config, "ONLINE_OPTIMIZER_CORES", "2-11")
    monkeypatch.setattr(config, "ONLINE_AGENT_CPUS", "")
    return {"project": "libxml2", "cve": "arvo-1972", "fuzz_target": "xml"}


def test_run_online_aborts_before_setup_on_a_bad_agent_cpuset(monkeypatch, tmp_path, caplog):
    import phase3_runner
    entry = _online_entry(monkeypatch, tmp_path)
    monkeypatch.setattr(config, "ONLINE_AGENT_CPUS", "12")        # a trial core

    def setup_must_not_run(*a, **k):
        raise AssertionError("setup ran with an unplaceable agent")

    monkeypatch.setattr(phase3_online, "_extract_online_target", setup_must_not_run)
    monkeypatch.setattr(phase3_runner, "start_trial", setup_must_not_run)
    assert phase3_online.run_online(entry, "exp", duration=60) is False
    assert "agent containers" in caplog.text and "trial" in caplog.text
    assert not (tmp_path / "exp").exists(), "nothing may be created before the abort"


def test_run_online_pins_the_resolved_agent_cpuset_before_setup(monkeypatch, tmp_path):
    import sandbox.session as s
    entry = _online_entry(monkeypatch, tmp_path)
    calls = []
    monkeypatch.setattr(s, "resolve_agent_cpus",
                        lambda *a, **k: calls.append(1) or "0-1,32-39")
    monkeypatch.setattr(phase3_online.cpu_ledger, "set_ledger_path", lambda p: None)
    monkeypatch.setattr(phase3_online.cpu_ledger, "set_round", lambda **k: None)

    class _Setup(Exception):
        pass

    def setup(*a, **k):
        # Pinned BEFORE setup: every later round's resolve_agent_cpus() takes
        # the explicit path and returns this same set.
        assert config.ONLINE_AGENT_CPUS == "0-1,32-39"
        raise _Setup

    monkeypatch.setattr(phase3_online, "_extract_online_target", setup)
    with pytest.raises(_Setup):
        phase3_online.run_online(entry, "exp", duration=60)
    assert calls == [1]


# ===========================================================================
# A finished online trial's container is the only other copy of its console
# log: removed only when that log was actually saved.
# ===========================================================================
def _finalize(monkeypatch, tmp_path, write_logs):
    import phase3_runner
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path))
    trial = phase3_runner.Trial(project="libxml2", cve="arvo-1972",
                                variant="optimized", trial_id=1, seed=1)
    trial.container_id = "cid"
    removed = []
    monkeypatch.setattr(phase3_online.docker_util, "write_container_logs", write_logs)
    monkeypatch.setattr(phase3_online.docker_util, "remove_container", removed.append)
    phase3_online._finalize_online_trial(trial, "exp", 60, time.time() - 60, [])
    meta = json.loads(open(phase3_runner.get_trial_dirs("exp", trial)["metadata"]).read())
    return removed, meta


def test_finalize_removes_the_container_once_its_log_is_saved(monkeypatch, tmp_path):
    removed, meta = _finalize(monkeypatch, tmp_path, lambda cid, path, check=False: 10)
    assert removed == ["cid"] and meta["console_log_saved"] is True


def test_finalize_keeps_the_container_when_its_log_write_fails(monkeypatch, tmp_path, caplog):
    def fail(cid, path, check=False):
        assert check, "a caller that removes the container must ask for check=True"
        raise RuntimeError("docker logs cid exited 1")

    removed, meta = _finalize(monkeypatch, tmp_path, fail)
    assert removed == [], "removing it would destroy the only copy of the log"
    assert meta["console_log_saved"] is False
    assert "keeping container cid" in caplog.text


# ===========================================================================
# run_online_pertrial.sh: an existing log is refused before the launcher
# touches any file (EXP_ID or not); the pid file is per experiment, not project.
# ===========================================================================
_LAUNCHER = Path(__file__).resolve().parent.parent / "run_online_pertrial.sh"


def _launch(tmp_path, exp_id):
    import shutil
    import subprocess
    script = tmp_path / "run_online_pertrial.sh"
    shutil.copy(_LAUNCHER, script)
    env = {k: v for k, v in os.environ.items() if k not in ("EXP_ID", "EXP_PREFIX")}
    env["EXP_ID"] = exp_id
    return subprocess.run(["bash", str(script), "libxml2"], env=env,
                          capture_output=True, text=True, timeout=60)


def test_launcher_refuses_an_existing_log_without_touching_it(tmp_path):
    log = tmp_path / ".myexp.log"
    log.write_text("the old campaign's only log\n")
    r = _launch(tmp_path, "myexp")
    assert r.returncode == 5, r.stderr
    assert "already exists" in r.stderr
    assert log.read_text() == "the old campaign's only log\n"
    assert not list(tmp_path.glob(".online_pertrial_*.pid"))


def test_launcher_passes_the_log_guard_when_no_log_exists(tmp_path):
    # No log: the guard lets it through to the next check (the preflight, which
    # fails here because the copy has no bootstrap_server.py beside it).
    r = _launch(tmp_path, "freshexp")
    assert r.returncode != 5, r.stderr
    assert not (tmp_path / ".freshexp.log").exists()


def test_launcher_pid_file_is_named_by_experiment_id():
    text = _LAUNCHER.read_text()
    assert '.online_pertrial_${exp}.pid"' in text
    assert "online_pertrial_${PROJ}.pid" not in text


# --- prebuild failure: the round ends without an agent -------------------------
def _prebuild_round_ctx(tmp_path):
    online = tmp_path / "trial_02"
    ctx = phase3_online.RoundContext(
        entry={"cve": "x", "project": "libxml2"}, experiment_id="e",
        experiment_dir=str(tmp_path), online_dir=str(online), source_tree="",
        source_root="", project="libxml2", image="", fuzz_target="xml",
        poc_path=None, previous_best_bin=str(tmp_path / "iter_00_bin"),
        prev_tag="iter_00", optimized_bin_dir="",
        ledger_path=str(online / "ledger.json"), swap_timeline_path="",
        profile_cpu=1, wrapper_env_fn=lambda root, state: {})
    ctx.trial = types.SimpleNamespace(trial_id=2, project="libxml2", cve="x",
                                      variant="optimized")
    ctx.fixed_mutations = str(tmp_path / "fixed_mutations")
    ctx.fixed_mutation_count = 10
    return ctx


@pytest.mark.parametrize("kind", ["arvo", "upstream"])
def test_prebuild_failure_ends_the_round_without_an_agent(monkeypatch, tmp_path, kind):
    """optimize_and_build raises PrebuildFailedError before any agent session;
    run_round must record outcome prebuild-failed in every place a measured
    round records its outcome, and report it as NOT evidence. The round's
    sanitizer record is in its provenance (upstream: the entry's sanitizer and
    the trials' options; ARVO: null)."""
    monkeypatch.setattr(phase3_online.config, "ONLINE_FIXED_MUTATION_CORPUS", True)
    rc = {k: 1 for k in ("harvested", "checked_count", "crashers_removed",
                         "tuning_count", "units_per_s", "budget_secs", "smoke_count")}
    rc.update(tuning=str(tmp_path / "tuning"), smoke=str(tmp_path / "smoke"),
              checked=str(tmp_path / "checked"), gate=str(tmp_path / "gate"))
    monkeypatch.setattr(phase3_online, "prepare_round_corpus", lambda **k: rc)
    monkeypatch.setattr(phase3_online, "prework_image_for", lambda e: "img")
    monkeypatch.setattr(phase3_online, "_crash_scan_rate", lambda d: None)
    monkeypatch.setattr(phase3_online, "build_round_env", lambda **k: {"K": "v"})
    monkeypatch.setattr(phase3_online, "_reassert_edit_mtimes", lambda t: None)
    monkeypatch.setattr(phase3_online, "_carry_forward_agent_memory", lambda d, n: False)
    monkeypatch.setattr(phase2_setup, "optimizer_provenance", lambda: {"model": "m"})
    reverted, summaries = [], []
    monkeypatch.setattr(phase3_online, "apply_round_outcome",
                        lambda accepted, **k: reverted.append(accepted)
                        or k["previous_best_bin"])
    monkeypatch.setattr(phase3_online, "_write_cpu_cost_summary",
                        lambda ctx: summaries.append(ctx.iter_n))

    def no_prebuild(*a, **k):
        raise phase2_setup.PrebuildFailedError(
            "sanity: only 3 samples attributed to xml's own source functions")
    monkeypatch.setattr(phase2_setup, "optimize_and_build", no_prebuild)

    ctx = _prebuild_round_ctx(tmp_path)
    if kind == "upstream":
        live = tmp_path / "live_bin"
        live.mkdir()
        (live / "xml.options").write_text("[asan]\nallocator_may_return_null=1\n")
        ctx.entry = {**ctx.entry, "kind": "upstream", "sanitizer": "undefined",
                     "language": "c"}
        ctx.optimized_bin_dir = str(live)
    result = phase3_online.run_round(ctx, phase3_online.OnlineState(), 4)

    prov = json.loads((tmp_path / "trial_02" / "iter_04" / "round_provenance.json")
                      .read_text())
    if kind == "upstream":
        from lib import afl_launch
        assert prov["sanitizer"] == "undefined" and prov["language"] == "c"
        assert prov["sanitizer_env"] == dict(
            afl_launch.upstream_sanitizer_env(str(live), "xml", "undefined"))
        assert prov["sanitizer_env"]["ASAN_OPTIONS"].endswith("detect_leaks=0")
        assert "allocator_may_return_null=1" in prov["sanitizer_env"]["ASAN_OPTIONS"]
    else:
        assert (prov["sanitizer"], prov["language"], prov["sanitizer_env"]) == \
            (None, None, None)
    assert result == (False, None, False, False)  # rejected, not evidence, keep going
    assert reverted == [False]
    assert summaries == [4]
    iter_dir = tmp_path / "trial_02" / "iter_04"
    prov = json.loads((iter_dir / "round_provenance.json").read_text())
    assert prov["outcome"] == phase3_online.PREBUILD_FAILED_OUTCOME == "prebuild-failed"
    assert prov["agent_started"] is False and prov["speedup"] is None
    assert "only 3 samples" in prov["prebuild_failure"]
    assert prov["corpus"] == rc
    ledger = json.loads((tmp_path / "trial_02" / "ledger.json").read_text())
    assert ledger[-1]["outcome"] == "prebuild-failed" and ledger[-1]["iter"] == 4
    meta = json.loads((iter_dir / "setup_metadata.json").read_text())
    assert meta["failure"]["stage"] == "profile_prebuild"
    assert ctx.previous_best_bin == str(tmp_path / "iter_00_bin")


def test_asan_refused_round_has_its_own_outcome_and_is_never_gated(monkeypatch, tmp_path):
    """The host refused the round's candidate because it turns AddressSanitizer
    off (phase2 wrote ASAN_REFUSAL_REPORT): never built, so nothing downstream
    runs, and the round says why -- not build-failed. A rule break, so not
    evidence about the target."""
    monkeypatch.setattr(phase3_online.config, "ONLINE_FIXED_MUTATION_CORPUS", True)
    rc = {k: 1 for k in ("harvested", "checked_count", "crashers_removed",
                         "tuning_count", "units_per_s", "budget_secs", "smoke_count")}
    rc.update(tuning=str(tmp_path / "tuning"), smoke=str(tmp_path / "smoke"),
              checked=str(tmp_path / "checked"), gate=str(tmp_path / "gate"))
    monkeypatch.setattr(phase3_online, "prepare_round_corpus", lambda **k: rc)
    monkeypatch.setattr(phase3_online, "prework_image_for", lambda e: "img")
    monkeypatch.setattr(phase3_online, "_crash_scan_rate", lambda d: None)
    monkeypatch.setattr(phase3_online, "build_round_env", lambda **k: {"K": "v"})
    monkeypatch.setattr(phase3_online, "_reassert_edit_mtimes", lambda t: None)
    # A spy, not a stub: the real carry runs, and the order of calls is kept.
    calls = []
    real_carry = phase3_online._carry_forward_agent_memory

    def carry_spy(online_dir, iter_n):
        calls.append(("carry", online_dir, iter_n))
        return real_carry(online_dir, iter_n)
    monkeypatch.setattr(phase3_online, "_carry_forward_agent_memory", carry_spy)
    monkeypatch.setattr(phase3_online, "_write_cpu_cost_summary", lambda ctx: None)
    monkeypatch.setattr(phase2_setup, "optimizer_provenance", lambda: {"model": "m"})
    for name in ("run_replay_speedup", "verify_poc_crash", "_reject_if_optimization_removed_bug"):
        monkeypatch.setattr(phase2_setup, name,
                            lambda *a, _n=name, **k: pytest.fail(f"{_n} must not run"))
    monkeypatch.setattr(phase3_online, "_gate_crash_check",
                        lambda *a, **k: pytest.fail("crash check must not run"))
    reverted = []
    monkeypatch.setattr(phase3_online, "apply_round_outcome",
                        lambda accepted, **k: reverted.append(accepted)
                        or k["previous_best_bin"])

    def refused(source_tree, target, diff_dir, **k):
        calls.append(("optimize_and_build",))
        os.makedirs(diff_dir, exist_ok=True)
        Path(diff_dir, "agent_attempt_0.txt").write_text("[ok] True\nfolded\n")
        Path(diff_dir, "optimization.diff").write_text("diff --git a/x.c b/x.c\n")
        Path(diff_dir, phase2_setup.ASAN_REFUSAL_REPORT).write_text(json.dumps(
            {"ok": False, "stage": "asan_disabled",
             "findings": ['x.c:3: no_sanitize("address") -- no_sanitize names "address"']}))
        return False
    monkeypatch.setattr(phase2_setup, "optimize_and_build", refused)

    ctx = _prebuild_round_ctx(tmp_path)
    ctx.poc_path = str(tmp_path / "poc")
    result = phase3_online.run_round(ctx, phase3_online.OnlineState(), 3)

    # The agent memory is carried in once, for this trial and round, before the
    # round's agent sessions (optimize_and_build) start.
    assert calls == [("carry", ctx.online_dir, 3), ("optimize_and_build",)]
    assert result == (False, None, False)         # rejected, not evidence
    assert reverted == [False]
    iter_dir = tmp_path / "trial_02" / "iter_03"
    prov = json.loads((iter_dir / "round_provenance.json").read_text())
    assert prov["outcome"] == phase3_online.ASAN_DISABLED_OUTCOME == "rejected-asan-disabled"
    assert prov["built"] is False and prov["speedup"] is None
    assert prov["poc_reproduces"] == "unchecked"
    ledger = json.loads((tmp_path / "trial_02" / "ledger.json").read_text())
    assert ledger[-1]["outcome"] == "rejected-asan-disabled"
    meta = json.loads((iter_dir / "setup_metadata.json").read_text())
    assert meta["failure"]["stage"] == "asan_disabled"


def _notes_round(monkeypatch, tmp_path, *, skill, per_trial=True, write=None,
                 kept=False):
    """run_round up to its provenance record, the agent replaced by ``write``
    (called with the round's notes file path; None = the agent leaves it alone).
    Iter 2's notes exist, so they are carried into iter 3. ``kept``: the build
    succeeds and every gate passes (else the diff does not compile). Returns
    (result, provenance, optimize_and_build kwargs)."""
    from pathlib import PurePosixPath
    from sandbox import launch
    monkeypatch.setattr(phase3_online.config, "ONLINE_FIXED_MUTATION_CORPUS", True)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", True)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_OPTIMIZER_SKILL", skill)
    rc = {k: 1 for k in ("harvested", "checked_count", "crashers_removed",
                         "tuning_count", "units_per_s", "budget_secs", "smoke_count")}
    rc.update(tuning=str(tmp_path / "tuning"), smoke=str(tmp_path / "smoke"),
              checked=str(tmp_path / "checked"), gate=str(tmp_path / "gate"))
    monkeypatch.setattr(phase3_online, "prepare_round_corpus", lambda **k: rc)
    monkeypatch.setattr(phase3_online, "prework_image_for", lambda e: "img")
    monkeypatch.setattr(phase3_online, "_crash_scan_rate", lambda d: None)
    monkeypatch.setattr(phase3_online, "build_round_env", lambda **k: {"K": "v"})
    monkeypatch.setattr(phase3_online, "_reassert_edit_mtimes", lambda t: None)
    monkeypatch.setattr(phase3_online, "_write_cpu_cost_summary", lambda ctx: None)
    monkeypatch.setattr(phase2_setup, "optimizer_provenance", lambda: {"model": "m"})
    if kept:
        monkeypatch.setattr(phase2_setup, "_reject_if_optimization_removed_bug",
                            lambda **k: (True, None))
        monkeypatch.setattr(phase3_online, "_gate_crash_check", lambda *a, **k: ({}, None))
        monkeypatch.setattr(phase2_setup, "run_replay_speedup",
                            lambda **k: {"replay_speedup": 1.2})
        monkeypatch.setattr(phase2_setup, "_reject_if_no_replay_speedup",
                            lambda **k: (True, None))
        monkeypatch.setattr(phase3_online, "_write_cumulative_diff", lambda ctx, d: None)
    else:
        for name in ("run_replay_speedup", "_reject_if_optimization_removed_bug"):
            monkeypatch.setattr(phase2_setup, name,
                                lambda *a, _n=name, **k: pytest.fail(f"{_n} must not run"))
        monkeypatch.setattr(phase3_online, "_gate_crash_check",
                            lambda *a, **k: pytest.fail("crash check must not run"))
    monkeypatch.setattr(phase2_setup, "verify_poc_crash",
                        lambda *a, **k: pytest.fail("verify_poc_crash must not run"))
    monkeypatch.setattr(phase3_online, "apply_round_outcome",
                        lambda accepted, **k: k["previous_best_bin"])
    ctx = _prebuild_round_ctx(tmp_path)
    if not per_trial:
        # Legacy shared-optimizer loop: no owned trial, a pooled harvest.
        ctx.trial, ctx.online_trials = None, []
        monkeypatch.setattr(phase3_online, "request_mutation_dump", lambda dirs: dirs)
        monkeypatch.setattr(phase3_online, "collect_round_mutations",
                            lambda ready, harvest_dir, **k: 5)
    rel = PurePosixPath(launch.ROUND_NOTES_PATH).relative_to(launch.TRANSCRIPTS_MOUNT)
    prev = Path(ctx.online_dir) / "iter_02" / "sandbox" / "transcripts" / rel
    prev.parent.mkdir(parents=True)
    prev.write_text("## Round 2\n- fold_x: kept, 1.04x\n")
    cur = Path(ctx.online_dir) / "iter_03" / "sandbox" / "transcripts" / rel
    seen = {}

    def agent_round(source_tree, target, diff_dir, **k):
        seen.update(k)
        seen["carried_in"] = cur.read_text() if cur.exists() else None
        os.makedirs(diff_dir, exist_ok=True)
        Path(diff_dir, "agent_attempt_0.txt").write_text("[ok] True\nfolded\n")
        Path(diff_dir, "optimization.diff").write_text("diff --git a/x.c b/x.c\n")
        if write:
            write(cur)
        return kept                                # False: did not compile
    monkeypatch.setattr(phase2_setup, "optimize_and_build", agent_round)
    result = phase3_online.run_round(ctx, phase3_online.OnlineState(), 3)
    prov = json.loads((Path(ctx.online_dir) / "iter_03" / "round_provenance.json")
                      .read_text())
    return result, prov, seen


def _append_round_3(path):
    path.write_text("## Round 3\n- fold_y: reverted\n" + path.read_text())


def test_per_trial_round_with_the_notes_skill_records_updated_notes(
        monkeypatch, tmp_path, caplog):
    import logging
    with caplog.at_level(logging.INFO, logger=phase3_online.logger.name):
        result, prov, seen = _notes_round(monkeypatch, tmp_path,
                                          skill="find-and-remove-docs",
                                          write=_append_round_3)
    assert seen["per_trial_online"] is True
    assert seen["round_n"] == 3              # names the notes section to head
    assert seen["carried_in"] == "## Round 2\n- fold_x: kept, 1.04x\n"
    size = len("## Round 3\n- fold_y: reverted\n## Round 2\n- fold_x: kept, 1.04x\n")
    assert prov["round_notes"] == {"present": True, "updated": True, "bytes": size}
    assert any(r.levelno == logging.INFO and "round notes updated" in r.getMessage()
               for r in caplog.records)
    assert prov["outcome"] == "build-failed" and result == (False, None, True)


@pytest.mark.parametrize("write", [None, "delete"])
@pytest.mark.parametrize("kept", [False, True])
def test_notes_not_updated_is_a_warning_and_never_changes_the_round(
        monkeypatch, tmp_path, caplog, write, kept):
    """Untouched since the carry (or gone): updated False and one WARNING; the
    round's outcome and return are exactly those of a round that updated them,
    whether the round is kept or its build failed."""
    import logging
    with caplog.at_level(logging.INFO, logger=phase3_online.logger.name):
        result, prov, _ = _notes_round(
            monkeypatch, tmp_path, skill="find-and-remove-docs", kept=kept,
            write=(lambda p: p.unlink()) if write else None)
    carried = len("## Round 2\n- fold_x: kept, 1.04x\n")
    assert prov["round_notes"] == ({"present": False, "updated": False, "bytes": 0}
                                   if write else
                                   {"present": True, "updated": False, "bytes": carried})
    warns = [r for r in caplog.records if "round notes NOT updated" in r.getMessage()]
    assert len(warns) == 1 and warns[0].levelno == logging.WARNING
    result_updated, prov_updated, _ = _notes_round(
        monkeypatch, tmp_path / "u", skill="find-and-remove-docs", kept=kept,
        write=_append_round_3)
    assert prov_updated["round_notes"]["updated"] is True
    assert prov["outcome"] == prov_updated["outcome"] == ("kept" if kept else "build-failed")
    assert prov["speedup"] == prov_updated["speedup"]
    assert result[0] == result_updated[0] == kept
    assert result[2:] == result_updated[2:] == (True,)


@pytest.mark.parametrize("skill,per_trial", [
    ("profile-once-fuzz-folds", True),     # old skill
    ("find-and-remove-docs", False),       # legacy shared-optimizer loop
])
def test_no_notes_check_without_the_notes_skill_in_the_per_trial_loop(
        monkeypatch, tmp_path, caplog, skill, per_trial):
    import logging
    with caplog.at_level(logging.INFO, logger=phase3_online.logger.name):
        _, prov, seen = _notes_round(monkeypatch, tmp_path, skill=skill,
                                     per_trial=per_trial)
    assert seen["per_trial_online"] is per_trial
    assert seen["round_n"] is None           # passed only with round notes on
    assert prov["round_notes"] is None
    assert not any("round notes" in r.getMessage() for r in caplog.records)


def test_round_notes_digest_never_follows_a_symlink_or_reads_a_fifo(tmp_path):
    target = tmp_path / "host_file"
    target.write_text("host secret")
    link = tmp_path / "round_notes.md"
    link.symlink_to(target)
    assert phase3_online._round_notes_digest(link) is None
    fifo = tmp_path / "fifo.md"
    os.mkfifo(fifo)
    assert phase3_online._round_notes_digest(fifo) is None
    assert phase3_online._round_notes_digest(tmp_path / "missing.md") is None
    target.write_bytes(b"abc")
    assert phase3_online._round_notes_digest(target)[0] == 3


def test_prebuild_failed_rounds_never_converge_the_loop():
    """Prebuild failures are infrastructure: a run of them must not end
    optimization (the loop keeps scheduling rounds until the trials end)."""
    rounds = []

    def run_round(i):
        rounds.append(i)
        return (False, None, False)              # what a prebuild-failed round returns

    n = phase3_online.run_optimizer_loop(
        run_round_fn=run_round, hot_swap_fn=lambda b: None, convergence_k=2,
        wait_fn=lambda: None, all_terminal_fn=lambda: len(rounds) >= 6)
    assert n == 6


def _prebuild_failing_round(monkeypatch, tmp_path, stage):
    """run_round wired so optimize_and_build raises PrebuildFailedError(stage)."""
    monkeypatch.setattr(phase3_online.config, "ONLINE_FIXED_MUTATION_CORPUS", True)
    rc = {k: 1 for k in ("harvested", "checked_count", "crashers_removed",
                         "tuning_count", "units_per_s", "budget_secs", "smoke_count")}
    rc.update(tuning="t", smoke="s", checked="c", gate="g")
    monkeypatch.setattr(phase3_online, "prepare_round_corpus", lambda **k: rc)
    monkeypatch.setattr(phase3_online, "prework_image_for", lambda e: "img")
    monkeypatch.setattr(phase3_online, "_crash_scan_rate", lambda d: None)
    monkeypatch.setattr(phase3_online, "build_round_env", lambda **k: {"K": "v"})
    monkeypatch.setattr(phase3_online, "_reassert_edit_mtimes", lambda t: None)
    monkeypatch.setattr(phase3_online, "_carry_forward_agent_memory", lambda d, n: False)
    monkeypatch.setattr(phase2_setup, "optimizer_provenance", lambda: {})
    monkeypatch.setattr(phase3_online, "apply_round_outcome",
                        lambda accepted, **k: k["previous_best_bin"])
    monkeypatch.setattr(phase3_online, "_write_cpu_cost_summary", lambda ctx: None)
    stages = iter(stage) if isinstance(stage, list) else None

    def no_prebuild(*a, **k):
        st = next(stages) if stages else stage
        raise phase2_setup.PrebuildFailedError(f"{st}: nope", stage=st)
    monkeypatch.setattr(phase2_setup, "optimize_and_build", no_prebuild)
    return _prebuild_round_ctx(tmp_path)


def test_a_deterministic_prebuild_failure_stops_the_optimizer_after_three(monkeypatch, tmp_path):
    monkeypatch.setattr(phase3_online.config, "ONLINE_PREBUILD_FAIL_STOP", 3)
    ctx = _prebuild_failing_round(monkeypatch, tmp_path, "sanity")
    got = [phase3_online.run_round(ctx, phase3_online.OnlineState(), i)[3]
           for i in (1, 2, 3)]
    assert got == [False, False, True]
    prov = json.loads((tmp_path / "trial_02" / "iter_03" / "round_provenance.json").read_text())
    assert prov["optimizer_stopped"] is True and prov["prebuild_fail_streak"] == 3


def test_transient_or_changing_prebuild_failures_never_stop_it(monkeypatch, tmp_path):
    monkeypatch.setattr(phase3_online.config, "ONLINE_PREBUILD_FAIL_STOP", 3)
    ctx = _prebuild_failing_round(monkeypatch, tmp_path, "timeout")
    assert not any(phase3_online.run_round(ctx, phase3_online.OnlineState(), i)[3]
                   for i in range(1, 6))
    ctx = _prebuild_failing_round(monkeypatch, tmp_path / "b",
                                  ["sanity", "sanity", "profile", "sanity", "sanity"])
    assert not any(phase3_online.run_round(ctx, phase3_online.OnlineState(), i)[3]
                   for i in range(1, 6))


def test_the_loop_ends_when_a_round_asks_to_stop():
    rounds = []

    def run_round(i):
        rounds.append(i)
        return (False, None, False, i == 3)

    n = phase3_online.run_optimizer_loop(
        run_round_fn=run_round, hot_swap_fn=lambda b: None, convergence_k=0,
        wait_fn=lambda: None, all_terminal_fn=lambda: len(rounds) >= 10)
    assert n == 3


# --- setup-time profile check ---------------------------------------------------
def _preflight_dirs(tmp_path):
    exp = tmp_path / "exp"
    (exp / "seed_corpus" / "merged").mkdir(parents=True)
    (exp / "seed_corpus" / "merged" / "s0").write_bytes(b"hi")
    src = tmp_path / "src" / "demo"
    (src / "fuzz").mkdir(parents=True)
    (src / "fuzz" / "demo_fuzzer.c").write_text("int LLVMFuzzerTestOneInput(void){return 0;}")
    scripts = tmp_path / "scripts"
    scripts.mkdir()
    (scripts / "replay_fuzzer_profile.py").write_text("# stub")
    return exp, src, scripts


def _fake_hotspots(prof_dir, target_n, build_n):
    p = Path(prof_dir)
    p.mkdir(parents=True, exist_ok=True)
    (p / "hotspots.json").write_text(json.dumps({
        "totals": {"samples": 1000, "build_dso_samples": build_n,
                   "target_attributed": {"samples": target_n}},
        "functions": [{"function": "f", "caused_pct": 1.0}] if target_n else []}))


def _preflight_kw(tmp_path, exp, src):
    return dict(entry={"cve": "x"}, baseline_bin_dir=str(tmp_path / "bin"),
                experiment_dir=str(exp), project_src_dir=str(src),
                fuzz_target="demo_fuzzer", online_dir=str(tmp_path / "online"),
                profile_cpu=4)


@pytest.fixture
def preflight_env(monkeypatch, tmp_path):
    exp, src, scripts = _preflight_dirs(tmp_path)
    monkeypatch.setattr(phase3_online.config, "PHASE2_SKILL_SCRIPTS_DIR", str(scripts))
    monkeypatch.setattr(phase3_online.config, "ONLINE_PREFLIGHT_PROFILE_SECS", 30)
    monkeypatch.setattr(phase3_online.config, "ONLINE_PREFLIGHT_WARN_TARGET_SAMPLES", 100)
    monkeypatch.setattr(phase3_online, "prework_image_for", lambda e: "img")
    return exp, src


def test_preflight_profile_profiles_like_a_round(monkeypatch, tmp_path, preflight_env):
    exp, src = preflight_env
    seen = {}

    def fake_profile(**kw):
        seen.update(kw)
        _fake_hotspots(kw["profile_dir"], 5000, 9000)
        return True, "profile", "5000 of 9000"
    monkeypatch.setattr(phase2_setup, "run_baseline_profile", fake_profile)
    ok, why = phase3_online._preflight_profile(**_preflight_kw(tmp_path, exp, src))
    assert ok is True
    assert seen["env"]["PHASE2_PROFILE_SOURCE_ROOT"] == "/src/demo"
    assert seen["env"]["PHASE2_PROFILE_SOURCE_TREE"] == str(src.resolve())
    assert seen["corpus_dir"].endswith("seed_corpus/merged")
    assert seen["min_target_samples"] == 0          # the floor never refuses here
    assert seen["proc_env"]["FUZZ_SOURCE_FOLDS_RUNNER_IMAGE"] == "img"


def test_preflight_profile_only_warns_on_a_lone_tiny_seed(monkeypatch, tmp_path,
                                                         preflight_env, caplog):
    """zlib/re2/jsoncpp/libpcap get only the "hi" seed: almost no project code
    runs on it. That must not refuse a healthy campaign."""
    exp, src = preflight_env

    def fake_profile(**kw):
        _fake_hotspots(kw["profile_dir"], 3, 1800)
        return True, "profile", "3 of 26000"
    monkeypatch.setattr(phase2_setup, "run_baseline_profile", fake_profile)
    with caplog.at_level("WARNING"):
        ok, _ = phase3_online._preflight_profile(**_preflight_kw(tmp_path, exp, src))
    assert ok is True
    assert any("only 3 samples" in r.getMessage() for r in caplog.records
               if r.levelname == "WARNING")
    rec = json.loads((tmp_path / "online" / "preflight_profile.json").read_text())
    assert rec["ok"] is True and rec["target_source_samples"] == 3


def test_preflight_profile_refuses_only_what_breaks_every_round(monkeypatch, tmp_path,
                                                                preflight_env):
    exp, src = preflight_env
    kw = _preflight_kw(tmp_path, exp, src)
    # perf saw nothing of the build at all
    monkeypatch.setattr(phase2_setup, "run_baseline_profile", lambda **k: (
        _fake_hotspots(k["profile_dir"], 0, 0), (True, "profile", "0 of 26000"))[1])
    ok, why = phase3_online._preflight_profile(**kw)
    assert ok is False and "no sample at all" in why
    # the hotspot table could not be built (mismatch, symbolizer, dsoff, dump)
    monkeypatch.setattr(phase2_setup, "run_baseline_profile",
                        lambda **k: (False, "hotspots", "source-root mismatch: ..."))
    ok, why = phase3_online._preflight_profile(**kw)
    assert ok is False and why.startswith("hotspots: source-root mismatch")


def test_preflight_profile_retries_a_transient_perf_failure_once(monkeypatch, tmp_path,
                                                                preflight_env):
    exp, src = preflight_env
    calls = []

    def flaky(**kw):
        calls.append(1)
        if len(calls) == 1:
            return False, "profile-run", "perf replay-profile failed after 2 attempts"
        _fake_hotspots(kw["profile_dir"], 900, 1000)
        return True, "profile", "ok"
    monkeypatch.setattr(phase2_setup, "run_baseline_profile", flaky)
    assert phase3_online._preflight_profile(**_preflight_kw(tmp_path, exp, src))[0] is True
    assert len(calls) == 2


def test_preflight_profile_disables_and_needs_seeds(monkeypatch, tmp_path, preflight_env):
    exp, src = preflight_env
    kw = _preflight_kw(tmp_path, exp, src)
    monkeypatch.setattr(phase3_online.config, "ONLINE_PREFLIGHT_PROFILE_SECS", 0)
    assert phase3_online._preflight_profile(**kw) == (True, "disabled")
    monkeypatch.setattr(phase3_online.config, "ONLINE_PREFLIGHT_PROFILE_SECS", 30)
    (exp / "seed_corpus" / "merged" / "s0").unlink()
    ok, why = phase3_online._preflight_profile(**kw)
    assert ok is False and "no seed corpus" in why


# --- hot swap deploys the build's own shared libraries ---------------------------
def _fb_build(root, lib_bytes):
    for rel in ("t", "cmplog/t", "afl++.dict", "src/shared/libproj-shared-1.so",
                "cmplog/src/shared/libproj-shared-1.so", "modules/opcache.so",
                "afl-llvm-pass.so", "SanitizerCoveragePCGUARD.so"):
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(lib_bytes if rel.endswith(".so") else b"bin-" + lib_bytes)


def test_runtime_libs_are_the_builds_own_shared_objects(tmp_path):
    from lib import afl_launch
    _fb_build(tmp_path, b"v1")
    assert afl_launch.fuzzbench_runtime_libs(str(tmp_path)) == [
        "cmplog/src/shared/libproj-shared-1.so", "modules/opcache.so",
        "src/shared/libproj-shared-1.so"]


def test_hot_swap_deploys_new_shared_libraries_and_drops_stale_ones(tmp_path):
    """A fold in /out/**/lib*.so is measured by the gate (the round's whole /out)
    and must reach the trial with the target: never a new binary on an old lib."""
    live, new = tmp_path / "live", tmp_path / "new"
    _fb_build(live, b"v1")
    (live / "src" / "shared" / "libgone.so").write_bytes(b"old")
    _fb_build(new, b"v2")
    entry = {"kind": "fuzzbench"}
    extra = (phase3_online._swap_extra_files(entry, "t")
             + phase3_online._swap_runtime_libs(entry, new, live))
    assert "src/shared/libgone.so" in extra and "afl-llvm-pass.so" not in extra
    phase3_online._overwrite_binary(str(live / "t"), str(new / "t"), extra_files=extra)
    assert (live / "t").read_bytes() == b"bin-v2"
    assert (live / "src/shared/libproj-shared-1.so").read_bytes() == b"v2"
    assert (live / "cmplog/src/shared/libproj-shared-1.so").read_bytes() == b"v2"
    assert (live / "modules/opcache.so").read_bytes() == b"v2"
    assert not (live / "src/shared/libgone.so").exists()
    assert (live / "afl-llvm-pass.so").read_bytes() == b"v1"   # tool plugin untouched
    assert phase3_online._swap_runtime_libs({"kind": "arvo"}, new, live) == ()


def test_run_online_checks_the_profile_before_any_trial_starts():
    import inspect
    src = inspect.getsource(phase3_online.run_online)
    assert src.index("_preflight_profile(") < src.index("_build_online_trials(entry, experiment_dir)\n    state")


def test_both_swap_paths_deploy_the_runtime_libraries():
    import inspect
    for fn in (phase3_online.hot_swap_one, phase3_online.hot_swap):
        assert "_swap_runtime_libs(" in inspect.getsource(fn), fn.__name__


# --- a session that could not remove its containers ---------------------------
#
# They may still be editing the tree: the round neither resets nor commits it,
# and the trial's next round waits until they are confirmed gone.

def _orphan_ctx(tmp_path):
    import types
    online = tmp_path / "trial_03"
    ctx = phase3_online.RoundContext(
        entry={"cve": "x"}, experiment_id="e", experiment_dir=str(tmp_path),
        online_dir=str(online), source_tree=str(tmp_path / "src"), source_root="",
        project="p", image="", fuzz_target="t", poc_path=None,
        previous_best_bin="/best", prev_tag="iter_02", optimized_bin_dir="",
        ledger_path=str(online / "ledger.json"), swap_timeline_path="",
        profile_cpu=1)
    ctx.trial = types.SimpleNamespace(trial_id=3)
    return ctx


def _no_tree_ops(monkeypatch):
    ops = []
    monkeypatch.setattr(phase3_online, "_revert_source_tree",
                        lambda tree, tag: ops.append(("revert", tag)))
    monkeypatch.setattr(phase3_online, "apply_round_outcome",
                        lambda *a, **k: ops.append(("outcome", a, k)))
    monkeypatch.setattr(phase3_online, "_write_cpu_cost_summary", lambda ctx: None)
    monkeypatch.setattr(phase3_online.phase2_setup, "optimizer_provenance", lambda: {})
    return ops


def test_a_round_whose_agent_was_not_removed_leaves_the_tree_alone(monkeypatch, tmp_path):
    ops = _no_tree_ops(monkeypatch)
    ctx = _orphan_ctx(tmp_path)
    diff_dir = tmp_path / "trial_03" / "iter_04" / "source_diff"
    diff_dir.mkdir(parents=True)
    r = phase3_online._end_agent_not_removed_round(
        ctx, 4, diff_dir=str(diff_dir), containers=["agent-1-x", "broker-1-2"])
    assert r == (False, None, False)              # not accepted, not evidence
    assert ops == [], "the tree was reset or committed under a live agent"
    assert ctx.orphan_containers == ["agent-1-x", "broker-1-2"]
    prov = json.loads((diff_dir.parent / "round_provenance.json").read_text())
    assert prov["outcome"] == phase3_online.AGENT_NOT_REMOVED_OUTCOME
    assert prov["agent_containers_still_present"] == ["agent-1-x", "broker-1-2"]
    assert ctx.previous_best_bin == "/best"


def test_the_next_round_waits_while_the_containers_are_still_there(monkeypatch, tmp_path):
    import sandbox.session as session
    ops = _no_tree_ops(monkeypatch)
    ctx = _orphan_ctx(tmp_path)
    ctx.orphan_containers = ["agent-1-x"]
    tried = []
    monkeypatch.setattr(session, "remove_container",
                        lambda name, attempts=10: tried.append(name) or False)
    from lib import cpu_ledger
    try:
        assert phase3_online.run_round(ctx, None, 5) == (False, None, False)
    finally:
        cpu_ledger.clear_thread_round()           # run_round tags this thread
    assert tried == ["agent-1-x"] and ops == []      # no chown either while live
    assert ctx.orphan_wait_rounds == 1
    prov = json.loads((tmp_path / "trial_03" / "iter_05" / "round_provenance.json")
                      .read_text())
    assert prov["outcome"] == phase3_online.AGENT_NOT_REMOVED_WAIT_OUTCOME
    assert not (tmp_path / "trial_03" / "iter_05" / "source_diff").exists()


def _chown(monkeypatch, ops, ok=True):
    import sandbox.broker as broker
    monkeypatch.setattr(phase3_online, "prework_image_for", lambda entry: "img")
    monkeypatch.setattr(broker, "chown_back", lambda image, paths, labels=None: (
        ops.append(("chown", image, paths, labels)) or ok))


def test_once_they_are_gone_the_tree_is_chowned_then_reset_before_the_round(monkeypatch, tmp_path):
    """A leftover ARVO build leaves root-owned objects `git clean` cannot
    remove: ownership comes back first, then the reset."""
    import sandbox.session as session
    from sandbox.launch import LABEL_ITER, LABEL_TRIAL
    ops = _no_tree_ops(monkeypatch)
    _chown(monkeypatch, ops)
    ctx = _orphan_ctx(tmp_path)
    ctx.orphan_containers = ["agent-1-x"]
    monkeypatch.setattr(session, "remove_container", lambda name, attempts=10: True)
    assert phase3_online._orphans_cleared(ctx, 6) is True
    assert ops == [("chown", "img", [ctx.source_tree], {LABEL_TRIAL: 3, LABEL_ITER: 6}),
                   ("revert", "iter_02")]
    assert ctx.orphan_containers == [] and ctx.orphans_cleared == ["agent-1-x"]
    assert ctx.orphan_wait_rounds == 0


def test_a_tree_that_cannot_be_chowned_is_not_reset_and_the_round_waits(monkeypatch, tmp_path):
    import sandbox.session as session
    ops = _no_tree_ops(monkeypatch)
    _chown(monkeypatch, ops, ok=False)
    ctx = _orphan_ctx(tmp_path)
    ctx.orphan_containers = ["agent-1-x"]
    monkeypatch.setattr(session, "remove_container", lambda name, attempts=10: True)
    assert phase3_online._orphans_cleared(ctx, 6) is False
    assert [o[0] for o in ops] == ["chown"], "reset without ownership restored"
    assert ctx.orphan_containers == ["agent-1-x"]     # checked again next round
    assert ctx.orphan_wait_rounds == 1
    prov = json.loads((tmp_path / "trial_03" / "iter_06" / "round_provenance.json")
                      .read_text())
    assert prov["outcome"] == phase3_online.AGENT_NOT_REMOVED_WAIT_OUTCOME
    assert prov["ownership_restored"] is False


def test_waiting_rounds_are_not_counted_as_attempts(tmp_path):
    a, b = _orphan_ctx(tmp_path), _orphan_ctx(tmp_path)
    b.trial = types.SimpleNamespace(trial_id=4)
    a.iter_n, b.iter_n, b.orphan_wait_rounds = 6, 9, 3
    assert phase3_online._rounds_record([a, b], per_trial=True) == {
        "rounds_attempted": {3: 6, 4: 6}, "rounds_waiting_for_orphans": {3: 0, 4: 3}}
    b.orphan_wait_rounds = 0
    assert phase3_online._rounds_record([a, b], per_trial=True) == {
        "rounds_attempted": {3: 6, 4: 9}}
    a.orphan_wait_rounds = 2
    assert phase3_online._rounds_record([a], per_trial=False) == {
        "rounds_attempted": 4, "rounds_waiting_for_orphans": 2}


# (saved list of the previous best over gate_all/, new build's crashers there,
#  previous best's rescan or None, new build scan ok, rescan ok)
_GATE_CASES = {
    'clean': ([], [], None, True, True),
    'shared': (['shared_crasher'], ['shared_crasher'], None, True, True),
    'crash': (['shared_crasher'], ['gate_crasher', 'shared_crasher'],
              ['shared_crasher'], True, True),
    'removed': (['shared_crasher'], [], ['shared_crasher'], True, True),
    'drift-ok': (['shared_crasher'], ['flaky', 'shared_crasher'],
                 ['flaky', 'shared_crasher'], True, True),
    'incomplete': ([], [], None, False, True),
    'prev-incomplete': ([], ['gate_crasher'], [], True, False),
    'prev-incomplete-shared': ([], ['shared_crasher'], ['shared_crasher'], True, False),
}


@pytest.mark.parametrize('repair', [False, True])
@pytest.mark.parametrize('full_set', [False, True])
@pytest.mark.parametrize('gate_result', list(_GATE_CASES))
def test_online_final_validation_uses_current_scope_and_gate_only(monkeypatch, tmp_path, repair, full_set, gate_result):
    """Corrected scope violations permit gate-only validation, even in full-set mode.

    The crash check is two-way over the UNFILTERED gate set against the crash
    list the filter saved for it: equal -> one scan, kept; otherwise the
    previous best is rescanned over the same dir and the decision rests on the
    rescan -- a new crash rejects (new_crashes), a removed one too
    (removed_crashes), the rescan's drift alone does not ('drift-ok'). A rescan
    that stopped early settles only what it showed ('prev-incomplete-shared'
    kept, 'prev-incomplete' failed)."""
    from lib.source_scope import SourceScopeGuard, SourceScopeViolation
    from sandbox import broker

    monkeypatch.setattr(phase3_online.config, 'ONLINE_GATE_FULL_SET', full_set)
    ctx = _prebuild_round_ctx(tmp_path)
    tree = tmp_path / 'source'; (tree / 'fuzz').mkdir(parents=True)
    harness = tree / 'fuzz/target.c'; harness.write_text('int LLVMFuzzerTestOneInput(void) { return 0; }')
    (tree / 'library.c').write_text('int original;')
    ctx.source_tree = str(tree)
    ctx.source_root = str(tree)
    monkeypatch.setattr(phase3_online.config, 'ONLINE_FIXED_MUTATION_CORPUS', True)
    rc = {key: 1 for key in ('harvested', 'checked_count', 'crashers_removed',
                            'tuning_count', 'units_per_s', 'budget_secs', 'smoke_count')}
    saved, new_crashers, rescan_list, cand_ok, prev_ok = _GATE_CASES[gate_result]
    rc.update(tuning='tuning', smoke='smoke', gate='gate', tuning_all='tuning_all',
              gate_all='gate_all', crash_lists='crash_lists.json',
              tuning_all_crashers_file='tuning_all_crashers.txt',
              tuning_all_crashers=[], gate_all_crashers=list(saved))
    monkeypatch.setattr(phase3_online, 'prepare_round_corpus', lambda **kw: rc)
    monkeypatch.setattr(phase3_online, 'prework_image_for', lambda entry: 'img')
    monkeypatch.setattr(phase3_online, '_crash_scan_rate', lambda directory: None)
    def profile_env(**kwargs):
        assert kwargs['corpus_dir'] == 'tuning'
        return {'PROFILE_CORPUS': kwargs['corpus_dir']}
    monkeypatch.setattr(phase3_online, 'build_round_env', profile_env)
    monkeypatch.setattr(phase3_online, '_reassert_edit_mtimes', lambda tree: None)
    monkeypatch.setattr(phase3_online, '_carry_forward_agent_memory', lambda *a: False)
    monkeypatch.setattr(phase3_online, '_write_cpu_cost_summary', lambda c: None)
    monkeypatch.setattr(phase3_online, '_write_cumulative_diff', lambda *a: None)
    monkeypatch.setattr(phase2_setup, 'optimizer_provenance', lambda: {})
    monkeypatch.setattr(broker, '_run_build_snapshot', lambda candidate: (True, 'built'))
    accepted = []
    monkeypatch.setattr(phase3_online, 'apply_round_outcome', lambda ready, **kw:
        accepted.append(ready) or (kw['opt_bin_dir'] if ready else kw['previous_best_bin']))

    def optimize(source, target, diff_dir, **kwargs):
        env = kwargs['codex_extra_env']
        assert env['PROFILE_CORPUS'] == 'tuning'
        assert env['FUZZ_SOURCE_FOLDS_PREBUILT_MUTATIONS'] == 'tuning'
        assert env['FUZZ_SOURCE_FOLDS_SMOKE_CORPUS_DIR'] == 'smoke'
        assert env['FUZZ_SOURCE_FOLDS_CRASH_CORPUS_DIR'] == 'tuning_all'
        assert env['FUZZ_SOURCE_FOLDS_CRASH_LIST'] == 'crash_lists.json'
        # Agent-facing: the same set and its crasher list (mounted read-only).
        assert env['FUZZ_SOURCE_FOLDS_TUNING_ALL_DIR'] == 'tuning_all'
        assert env['FUZZ_SOURCE_FOLDS_TUNING_ALL_CRASHERS'] == 'tuning_all_crashers.txt'
        assert 'gate_all' not in env.values()
        assert 'gate' not in env.values() and 'checked' not in env.values()
        report = Path(diff_dir) / 'source_scope_violation.json'
        g = SourceScopeGuard(tree, harness='fuzz/target.c', report_path=report)
        original = harness.read_bytes()
        try:
            (tree / 'library.c').write_text('int faster;')
            harness.write_text('bad harness')
            candidate = broker.BrokerContext(image='img', source_dir=str(tree), out_dir='/out',
                corpus_dir='/corpus', fuzz_target='target', project='libxml2', cpu=0, source_guard=g)
            assert not broker._run_build(candidate)[0]
            if not repair:
                with pytest.raises(SourceScopeViolation): g.validate()
                g.restore()
                return False
            harness.write_bytes(original)
            metadata = g.entries['fuzz/target.c']
            os.utime(harness, ns=(harness.stat().st_atime_ns, metadata['mtime_ns']))
            assert broker._run_build(candidate)[0]
            g.validate()
            (Path(diff_dir) / 'optimization.diff').write_text('diff --git a/library.c b/library.c\n')
            assert not report.exists()
            assert list(report.parent.glob('source_scope_violation.resolved-*.json'))
            return True
        finally:
            g.close()
    monkeypatch.setattr(phase2_setup, 'optimize_and_build', optimize)
    monkeypatch.setattr(phase2_setup, '_reject_if_optimization_removed_bug', lambda **kw:
        (kw['optimization_ready'], None))
    crash_checks, crash_reports, scanned_bins = [], [], []
    prev_best = ctx.previous_best_bin       # the round's starting binary
    def scan_gate(**kwargs):
        # Only the unfiltered gate set: never tuning, smoke or the filtered gate.
        assert kwargs['corpus_dir'] == 'gate_all'
        crash_checks.append(kwargs['corpus_dir'])
        scanned_bins.append(kwargs['out_dir'])
        if kwargs['out_dir'] == prev_best:
            assert rescan_list is not None, 'rescanned although nothing differed'
            return {'ok': prev_ok, 'scanned': 2 if prev_ok else 1, 'expected': 2,
                    'crashers': list(rescan_list)}
        return {'ok': cand_ok, 'scanned': 2 if cand_ok else 1,
                'expected': 2, 'crashers': list(new_crashers)}
    def report_gate(**kwargs):
        assert kwargs['corpus_dir'] == 'gate_all'
        crash_reports.append((kwargs['out_dir'], kwargs['names']))
        return 'gate crash diagnostic'
    monkeypatch.setattr(phase3_online.afl_replay, 'find_crashers', scan_gate)
    monkeypatch.setattr(phase3_online.afl_replay, 'crash_report', report_gate)
    gates = []
    def speed_gate(**kwargs):
        assert kwargs['corpus_dir'] == 'gate'
        assert kwargs['cap'] is False
        gates.append(True)
        return {'replay_speedup': 1.25, 'partial': False,
                'baseline': {'median_time_s': 10}, 'optimized': {'median_time_s': 8}}
    monkeypatch.setattr(phase2_setup, 'run_replay_speedup', speed_gate)
    monkeypatch.setattr(phase2_setup, '_reject_if_no_replay_speedup', lambda **kw:
        (kw['optimization_ready'], None))

    result = phase3_online.run_round(ctx, phase3_online.OnlineState(), 1)
    keep = repair and gate_result in ('clean', 'shared', 'drift-ok', 'prev-incomplete-shared')
    assert result[0] is keep and accepted == [keep]
    # The previous best is rescanned, over the same gate dir, only when the new
    # build's list differs from the saved one (and its own scan completed).
    rescan = repair and rescan_list is not None
    assert crash_checks == (['gate_all', 'gate_all'] if rescan else
                            ['gate_all'] if repair else [])
    if repair:
        assert scanned_bins[0] != prev_best
        assert scanned_bins[1:] == ([prev_best] if rescan else [])
    expected_reports = {'crash': [(phase3_online.os.path.join(ctx.online_dir, 'iter_01', 'bin'),
                                   ['gate_crasher'])],
                        'removed': [(prev_best, ['shared_crasher'])]}
    assert crash_reports == (expected_reports.get(gate_result, []) if repair else [])
    assert gates == ([True] if keep else [])
    prov = json.loads((Path(ctx.online_dir) / 'iter_01/round_provenance.json').read_text())
    outcome = ('rejected-source-scope' if not repair else
               {'clean': 'kept', 'crash': 'rejected-new-crashes', 'shared': 'kept',
                'removed': 'rejected-removed-crashes', 'drift-ok': 'kept',
                'incomplete': 'crash-check-failed',
                'prev-incomplete': 'crash-check-failed',
                'prev-incomplete-shared': 'kept'}[gate_result])
    assert prov['outcome'] == outcome
    if repair:
        cc = prov['crash_check']
        assert cc['expected'] == 2 and cc['crashers'] == new_crashers
        assert cc['saved_crash_count'] == len(saved)
        assert cc['new_crashers'] == {'crash': ['gate_crasher']}.get(gate_result, [])
        assert cc['removed_crashers'] == {'removed': ['shared_crasher']}.get(gate_result, [])
        assert (cc['previous_best'] is None) is (not rescan)
        assert 'carry_forward' not in cc
        check = json.loads((Path(ctx.online_dir) / 'iter_01/source_diff/crash_check.json')
                           .read_text())
        assert check['previous_best_bin'] == prev_best and check['gate_dir'] == 'gate_all'
        assert check['saved'] == sorted(saved) and check['new_build_crashers'] == new_crashers
        assert check['previous_best_rescan'] == (rescan_list if rescan else None)
        assert check['drift'] is (gate_result == 'drift-ok')
    if repair and gate_result == 'prev-incomplete':
        meta = json.loads((Path(ctx.online_dir) / 'iter_01/setup_metadata.json').read_text())
        assert meta['failure'] == {
            'stage': 'crash_check_failed',
            'reason': "1 differences from the previous best's crash list could not be "
                      "checked: its rescan ran 1 of 2 inputs"}
    if repair and gate_result == 'removed':
        meta = json.loads((Path(ctx.online_dir) / 'iter_01/setup_metadata.json').read_text())
        assert meta['failure'] == {
            'stage': 'removed_crashes',
            'reason': '1 inputs crash the previous best but not the new build'}
    report = Path(ctx.online_dir) / 'iter_01/source_diff/new_crashes.txt'
    assert report.exists() is (repair and gate_result == 'crash')
    if repair and gate_result == 'crash':
        text = report.read_text()
        assert text.startswith('1 of 2 inputs crash the new build and not the previous best')
        assert 'gate_crasher' in text and 'gate crash diagnostic' in text
        # Only the new-only crasher: not the one the previous best shares.
        assert 'shared_crasher' not in text
    gone = Path(ctx.online_dir) / 'iter_01/source_diff/removed_crashes.txt'
    assert gone.exists() is (repair and gate_result == 'removed')
    if repair and gate_result == 'removed':
        text = gone.read_text()
        assert text.startswith('1 of 2 inputs crash the previous best and not the new build')
        assert 'shared_crasher' in text and 'gate crash diagnostic' in text
    history = Path(ctx.online_dir) / 'iter_01/source_diff/source_scope_history.jsonl'
    assert history.exists()


def test_30k_snapshot_reserves_7500_inputs_for_final_gate(tmp_path, monkeypatch):
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_BUDGET_SECS", 0)
    monkeypatch.setattr(phase3_online.config, "PHASE2_REPLAY_MAX_UNITS", 0)
    r = _round(tmp_path, 30000)
    assert r["tuning_count"] == 22500
    assert r["gate_count"] == 7500
    assert not _names(r["tuning"]) & _names(r["gate"])
    assert not _names(r["smoke"]) & _names(r["gate"])


def test_fixed_snapshot_keeps_split_seed_across_rounds(monkeypatch, tmp_path):
    ctx = _prebuild_failing_round(monkeypatch, tmp_path, "profile")
    prepare = phase3_online.prepare_round_corpus
    seeds = []
    def remember(**kwargs):
        seeds.append(kwargs["seed"])
        return prepare(**kwargs)
    monkeypatch.setattr(phase3_online, "prepare_round_corpus", remember)
    phase3_online.run_round(ctx, phase3_online.OnlineState(), 1)
    phase3_online.run_round(ctx, phase3_online.OnlineState(), 2)
    assert seeds == [phase3_online.config.BASE_SEED] * 2


def test_online_round_without_snapshot_skips_before_agent(monkeypatch, tmp_path):
    ctx = _prebuild_round_ctx(tmp_path)
    ctx.fixed_mutations = None
    monkeypatch.setattr(phase3_online.config, "ONLINE_LIVE_MUTATION_CAPTURE", False)
    monkeypatch.setattr(phase2_setup, "optimize_and_build", lambda *a, **kw:
                        pytest.fail("agent cannot start without a held-out split"))
    assert phase3_online.run_round(ctx, phase3_online.OnlineState(), 1) == (False, None, False)
    assert ctx.ledger[-1]["outcome"] == "no-holdout-snapshot"


# --- host crash check: this round's unfiltered gate set, then the replay gate --
def _gate_ctx(tmp_path, monkeypatch):
    """This round's gate_all/ with saved list ["m3"]. Fill ``verdicts[(bin,
    gate_dir)]`` with crash lists; every scan and report must run inside the
    crash_check ledger row."""
    import contextlib
    g = tmp_path / "iter_06" / "corpus" / "gate_all"
    g.mkdir(parents=True)
    (g / "m3").write_bytes(b"c")
    ctx = types.SimpleNamespace(entry={}, previous_best_bin="/prev", fuzz_target="t",
                                profile_cpu=1, online_dir=str(tmp_path))
    monkeypatch.setattr(phase3_online, "prework_image_for", lambda e: "img")
    in_row, calls, rows, verdicts = [], [], [], {}

    @contextlib.contextmanager
    def timed(stage, **kw):
        in_row.append(stage)
        yield {}
        in_row.pop()
        rows.append(stage)
    monkeypatch.setattr(phase3_online.cpu_ledger, "timed", timed)

    def find(*, out_dir, corpus_dir, **kw):
        assert in_row == ["crash_check"], "scan outside the crash_check ledger row"
        calls.append(out_dir)
        v = verdicts.get((out_dir, corpus_dir), [])
        crashers, timeouts = (v if isinstance(v, tuple) else (v, []))
        return {"ok": True, "scanned": 1, "expected": 1,
                "crashers": list(crashers), "timeouts": list(timeouts)}

    def report(**kw):
        assert in_row == ["crash_check"], "report outside the crash_check ledger row"
        return f"report of {kw['out_dir']}"
    monkeypatch.setattr(phase3_online.afl_replay, "find_crashers", find)
    monkeypatch.setattr(phase3_online.afl_replay, "crash_report", report)
    diff_dir = tmp_path / "diff"
    diff_dir.mkdir()
    return types.SimpleNamespace(ctx=ctx, rc={"gate_all": str(g), "gate_all_crashers": ["m3"]},
                                 gate=str(g), calls=calls, rows=rows, verdicts=verdicts,
                                 diff_dir=str(diff_dir))


def test_gate_crash_check_failure_and_reports_are_charged_to_crash_check(tmp_path, monkeypatch):
    t = _gate_ctx(tmp_path, monkeypatch)
    t.verdicts.update({("/new", t.gate): ["m3", "n"], ("/prev", t.gate): ["m3"]})
    record, rej = phase3_online._gate_crash_check(t.ctx, 6, t.rc, "/new", t.diff_dir, None)
    assert rej == {"stage": "new_crashes",
                   "reason": "1 inputs crash the new build but not the previous best"}
    assert (Path(t.diff_dir) / "new_crashes.txt").read_text().endswith("report of /new")
    assert t.calls == ["/new", "/prev"] and t.rows == ["crash_check"]
    assert "carry_forward" not in record


def test_gate_crash_check_rejects_a_removed_crash_with_the_previous_bests_report(tmp_path, monkeypatch):
    t = _gate_ctx(tmp_path, monkeypatch)
    t.verdicts.update({("/prev", t.gate): ["m3"]})              # the new build: none
    record, rej = phase3_online._gate_crash_check(t.ctx, 6, t.rc, "/new", t.diff_dir, None)
    assert rej == {"stage": "removed_crashes",
                   "reason": "1 inputs crash the previous best but not the new build"}
    text = (Path(t.diff_dir) / "removed_crashes.txt").read_text()
    assert text.startswith("1 of 1 inputs crash the previous best and not the new build")
    assert text.endswith("report of /prev")
    assert record["removed_crashers"] == ["m3"] and record["removed_crash_count"] == 1
    check = json.loads((Path(t.diff_dir) / "crash_check.json").read_text())
    assert check["saved"] == ["m3"] and check["previous_best_rescan"] == ["m3"]
    assert check["new_build_crashers"] == [] and check["removed"] == ["m3"]


def _round_harness(monkeypatch, tmp_path, *, speed_ok, verdicts):
    """run_round 3 with a real gate_all/ (saved list empty); ``verdicts[role]``
    give the scans' crash lists (role: new / prev)."""
    ctx = _prebuild_round_ctx(tmp_path)
    cur = tmp_path / "cur_gate_all"
    cur.mkdir()
    (cur / "c1").write_bytes(b"c")
    rc = {k: 1 for k in ("harvested", "checked_count", "crashers_removed",
                         "tuning_count", "units_per_s", "budget_secs", "smoke_count")}
    rc.update(tuning="tuning", smoke="smoke", gate="gate", tuning_all="tuning_all",
              crash_lists="crash_lists.json", gate_all=str(cur), tuning_all_crashers=[],
              gate_all_crashers=[])
    monkeypatch.setattr(phase3_online.config, "ONLINE_FIXED_MUTATION_CORPUS", True)
    monkeypatch.setattr(phase3_online, "prepare_round_corpus", lambda **kw: rc)
    monkeypatch.setattr(phase3_online, "prework_image_for", lambda e: "img")
    monkeypatch.setattr(phase3_online, "_crash_scan_rate", lambda d: None)
    monkeypatch.setattr(phase3_online, "build_round_env", lambda **k: {})
    monkeypatch.setattr(phase3_online, "_reassert_edit_mtimes", lambda t: None)
    monkeypatch.setattr(phase3_online, "_carry_forward_agent_memory", lambda *a: False)
    monkeypatch.setattr(phase3_online, "_write_cpu_cost_summary", lambda c: None)
    monkeypatch.setattr(phase3_online, "_write_cumulative_diff", lambda *a: None)
    monkeypatch.setattr(phase2_setup, "optimizer_provenance", lambda: {})
    accepted = []
    monkeypatch.setattr(phase3_online, "apply_round_outcome", lambda ready, **kw:
                        accepted.append(ready) or kw["previous_best_bin"])

    def optimize(source, target, diff_dir, **kwargs):
        (Path(diff_dir) / "optimization.diff").write_text("diff --git a/x b/x\n")
        return True
    monkeypatch.setattr(phase2_setup, "optimize_and_build", optimize)
    monkeypatch.setattr(phase2_setup, "_reject_if_optimization_removed_bug",
                        lambda **kw: (kw["optimization_ready"], None))
    events, prev = [], ctx.previous_best_bin

    def find(*, out_dir, corpus_dir, **kw):
        role = "prev" if out_dir == prev else "new"
        assert corpus_dir == str(cur)
        events.append(("scan", role))
        return {"ok": True, "scanned": 1, "expected": 1,
                "crashers": list(verdicts.get(role, []))}
    monkeypatch.setattr(phase3_online.afl_replay, "find_crashers", find)
    monkeypatch.setattr(phase3_online.afl_replay, "crash_report", lambda **kw: "r")
    monkeypatch.setattr(phase2_setup, "run_replay_speedup", lambda **kw: events.append(
        ("speed",)) or {"replay_speedup": 1.3 if speed_ok else 1.0, "partial": False,
                        "baseline": {"median_time_s": 1}, "optimized": {"median_time_s": 1}})
    monkeypatch.setattr(phase2_setup, "_reject_if_no_replay_speedup", lambda **kw: (
        kw["optimization_ready"] and speed_ok,
        None if speed_ok else {"stage": "replay_speedup", "reason": "slow"}))
    phase3_online.run_round(ctx, phase3_online.OnlineState(), 3)
    prov = json.loads((Path(ctx.online_dir) / "iter_03/round_provenance.json").read_text())
    return events, accepted, prov


def test_the_gate_crash_check_runs_before_the_replay_gate(monkeypatch, tmp_path):
    events, accepted, prov = _round_harness(monkeypatch, tmp_path, speed_ok=True, verdicts={})
    assert events == [("scan", "new"), ("speed",)]
    assert accepted == [True] and prov["outcome"] == "kept"


def test_a_gate_crash_rejection_skips_the_replay_gate(monkeypatch, tmp_path):
    events, accepted, prov = _round_harness(monkeypatch, tmp_path, speed_ok=True,
                                            verdicts={"new": ["c1"], "prev": []})
    assert events == [("scan", "new"), ("scan", "prev")]
    assert accepted == [False] and prov["outcome"] == "rejected-new-crashes"


def test_no_carry_forward_scans_earlier_rounds_gate_sets(monkeypatch, tmp_path):
    # An earlier round's gate set on disk is never read: only this round's.
    old = Path(_prebuild_round_ctx(tmp_path).online_dir) / "iter_01" / "corpus" / "gate_all"
    old.mkdir(parents=True)
    (old / "m1").write_bytes(b"x")
    (old.parent / phase3_online.CRASH_LISTS_FILE).write_text(json.dumps(
        {"gate_all": {"ok": True, "crashers": ["m1"]}}))
    events, accepted, prov = _round_harness(monkeypatch, tmp_path, speed_ok=True, verdicts={})
    assert events == [("scan", "new"), ("speed",)] and accepted == [True]
    assert "carry_forward" not in prov["crash_check"]



def test_gate_check_counts_an_old_crash_the_new_build_times_out_on_as_removed(tmp_path, monkeypatch):
    t = _gate_ctx(tmp_path, monkeypatch)
    t.verdicts.update({("/new", t.gate): ([], ["m3"]), ("/prev", t.gate): (["m3"], [])})
    record, rej = phase3_online._gate_crash_check(t.ctx, 6, t.rc, "/new", t.diff_dir, None)
    assert rej["stage"] == "removed_crashes"
    check = json.loads((Path(t.diff_dir) / "crash_check.json").read_text())
    assert check["new_build_timeouts"] == ["m3"] and check["removed"] == ["m3"]
    assert check["timeouts"] == [{"input": "m3", "candidate": "timeout", "old": "crash"}]
    assert record["timeout_count"] == 1 and record["timeout_involved_count"] == 1


def test_gate_check_ignores_a_new_crash_where_the_previous_best_timed_out(tmp_path, monkeypatch):
    t = _gate_ctx(tmp_path, monkeypatch)
    t.rc["gate_all_timeouts"] = ["slow"]
    t.verdicts.update({("/new", t.gate): (["m3", "slow"], [])})
    record, rej = phase3_online._gate_crash_check(t.ctx, 6, t.rc, "/new", t.diff_dir, None)
    # Saved: m3 crashes, slow times out -> the saved-list shortcut accepts.
    assert rej is None and t.calls == ["/new"]
    check = json.loads((Path(t.diff_dir) / "crash_check.json").read_text())
    assert check["saved_timeouts"] == ["slow"]
    assert check["timeouts"] == [{"input": "slow", "candidate": "crash", "old": "timeout"}]


# ===========================================================================
# What is built is what is recorded: every build compiles the experiment's
# pristine tree plus the recorded cumulative diff, and a kept round's
# cumulative.diff is exactly that diff (a byte comparison, never `git diff`).
# ===========================================================================
@pytest.mark.parametrize("per_trial", [True, False])
def test_each_optimizer_gets_the_never_edited_tree_as_its_pristine(monkeypatch, tmp_path, per_trial):
    entry = _online_entry(monkeypatch, tmp_path)
    entry["kind"] = "fuzzbench"
    monkeypatch.setattr(config, "ONLINE_PER_TRIAL_OPTIMIZER", per_trial)
    import sandbox.session as s
    monkeypatch.setattr(s, "resolve_agent_cpus", lambda *a, **k: "0-1")
    monkeypatch.setattr(phase3_online.cpu_ledger, "set_ledger_path", lambda p: None)
    monkeypatch.setattr(phase3_online.cpu_ledger, "set_round", lambda **k: None)

    def extract(entry, source_tree_root, baseline_bin_dir, *a, **k):
        proj = Path(source_tree_root) / "src" / "libxml2"
        proj.mkdir(parents=True)
        (proj / "parser.c").write_text("int p;\n")
        Path(baseline_bin_dir).mkdir(parents=True, exist_ok=True)
        (Path(baseline_bin_dir) / "xml").write_text("bin")
        return False, None, None, source_tree_root
    monkeypatch.setattr(phase3_online, "_extract_online_target", extract)
    monkeypatch.setattr(phase3_online, "_stage_online_seed_corpus", lambda *a, **k: 1)
    monkeypatch.setattr(phase3_online, "_preflight_profile", lambda **k: (True, ""))
    monkeypatch.setattr(phase3_online, "_prepare_fb_ccache_template", lambda **k: {})
    made = []

    class _Stop(Exception):
        pass

    real = phase3_online.RoundContext

    def record(**kw):
        made.append(kw)
        if len(made) == (2 if per_trial else 1):
            raise _Stop
        return real(**kw)
    monkeypatch.setattr(phase3_online, "RoundContext", record)
    with pytest.raises(_Stop):
        phase3_online.run_online(entry, "exp", duration=60)
    online = Path(phase2_setup.get_experiment_dir("exp", entry)) / "optimized" / "online"
    for kw in made:
        pristine = Path(kw["pristine_tree"])
        assert pristine.name == Path(kw["source_tree"]).name == "libxml2"
        assert pristine != Path(kw["source_tree"])
        assert (pristine / "parser.c").read_text() == "int p;\n"
        if per_trial:
            assert pristine == online / "source_tree" / "src" / "libxml2"
        else:   # this mode edits the extracted tree itself, so it keeps a copy
            assert pristine == online / "pristine_source" / "libxml2"


def test_run_round_hands_the_pristine_tree_to_every_build(monkeypatch, tmp_path):
    ctx = _prebuild_round_ctx(tmp_path)
    ctx.pristine_tree = str(tmp_path / "pristine")
    rc = {k: 1 for k in ("harvested", "checked_count", "crashers_removed",
                         "tuning_count", "units_per_s", "budget_secs", "smoke_count")}
    rc.update(tuning="tuning", smoke="smoke", gate="gate")
    monkeypatch.setattr(phase3_online.config, "ONLINE_FIXED_MUTATION_CORPUS", True)
    monkeypatch.setattr(phase3_online, "prepare_round_corpus", lambda **kw: rc)
    monkeypatch.setattr(phase3_online, "prework_image_for", lambda e: "img")
    monkeypatch.setattr(phase3_online, "_crash_scan_rate", lambda d: None)
    monkeypatch.setattr(phase3_online, "build_round_env", lambda **k: {})
    monkeypatch.setattr(phase3_online, "_reassert_edit_mtimes", lambda t: None)
    monkeypatch.setattr(phase3_online, "_carry_forward_agent_memory", lambda *a: False)
    monkeypatch.setattr(phase3_online, "_write_cpu_cost_summary", lambda c: None)
    monkeypatch.setattr(phase2_setup, "optimizer_provenance", lambda: {})
    monkeypatch.setattr(phase3_online, "apply_round_outcome",
                        lambda ready, **kw: kw["previous_best_bin"])
    seen = {}
    monkeypatch.setattr(phase2_setup, "optimize_and_build",
                        lambda *a, **kw: seen.update(kw) or False)
    phase3_online.run_round(ctx, phase3_online.OnlineState(), 1)
    assert seen["pristine_dir"] == str(tmp_path / "pristine")


def _cumulative_ctx(tmp_path):
    pristine = tmp_path / "pristine" / "proj"
    tree = tmp_path / "trial" / "proj"
    for t in (pristine, tree):
        t.mkdir(parents=True)
        (t / ".gitignore").write_text("gen.c\n")
        (t / "gen.c").write_text("int g;\n")
        (t / "a.c").write_text("int a;\n")
    (tree / "a.c").write_text("int a2;\n")
    (tree / "gen.c").write_text("int g2;\n")        # gitignored: git diff never saw it
    ctx = types.SimpleNamespace(pristine_tree=str(pristine), source_tree=str(tree))
    diff_dir = tmp_path / "diff"
    diff_dir.mkdir()
    return ctx, diff_dir


def test_kept_rounds_cumulative_diff_is_the_diff_its_binary_was_built_from(tmp_path, caplog):
    from lib import recorded_tree
    ctx, diff_dir = _cumulative_ctx(tmp_path)
    built = recorded_tree.tree_diff(ctx.pristine_tree, ctx.source_tree)
    (diff_dir / phase2_setup.CANDIDATE_CUMULATIVE_DIFF).write_text(built)
    phase3_online._write_cumulative_diff(ctx, str(diff_dir))
    assert (diff_dir / "cumulative.diff").read_text() == built
    assert "a/gen.c b/gen.c" in built and "a/a.c b/a.c" in built
    assert "no longer matches" not in caplog.text
    # The tree moved after the build: the record of the BUILD wins, loudly.
    Path(ctx.source_tree, "a.c").write_text("int a3;\n")
    phase3_online._write_cumulative_diff(ctx, str(diff_dir))
    assert (diff_dir / "cumulative.diff").read_text() == built
    assert "no longer matches" in caplog.text


def test_cumulative_diff_without_a_build_record_is_a_byte_comparison(tmp_path):
    ctx, diff_dir = _cumulative_ctx(tmp_path)
    phase3_online._write_cumulative_diff(ctx, str(diff_dir))
    text = (diff_dir / "cumulative.diff").read_text()
    assert "a/gen.c b/gen.c" in text and "+int g2;" in text
