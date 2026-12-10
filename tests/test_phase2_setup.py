import pathlib
import json
import os
import subprocess
from pathlib import Path
from subprocess import TimeoutExpired

import pytest

import phase2_setup


def test_make_phase2_profile_env_uses_seed_corpus_profiles_and_reserved_cpu(
    monkeypatch, tmp_path
):
    monkeypatch.setattr(phase2_setup.config, "RESERVED_CORES", 4)
    monkeypatch.setattr(
        phase2_setup.config, "PHASE2_CORPUS_BUILD_DURATION_SECS", 3600
    )

    experiment_dir = tmp_path / "results" / "exp" / "demo-CVE-1"
    diff_dir = experiment_dir / "optimized" / "source_diff"
    out_dir = tmp_path / "build" / "out" / "demo_opt"

    env = phase2_setup._make_phase2_profile_env(
        experiment_dir=experiment_dir,
        diff_output_dir=diff_dir,
        out_dir=out_dir,
    )

    assert env["FUZZ_SOURCE_FOLDS_CORPUS_DIR"] == str(
        experiment_dir / "seed_corpus" / "merged"
    )
    assert env["FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR"] == str(
        diff_dir / "profiles"
    )
    assert env["FUZZ_SOURCE_FOLDS_OUT_DIR"] == str(out_dir)
    assert env["FUZZ_SOURCE_FOLDS_CORPUS_BUILD_DURATION"] == "3600"
    assert env["FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR"] == str(
        diff_dir / "profiles" / "fixed_corpus"
    )
    assert env["FUZZ_SOURCE_FOLDS_PROFILE_CPU"] == "3"
    # The old evolving-corpus / refresh-profile wiring is gone in this loop.
    assert "FUZZ_SOURCE_FOLDS_EVOLVING_CORPUS_DIR" not in env
    assert "FUZZ_SOURCE_FOLDS_REFRESH_PROFILE_DURATION" not in env


def test_make_phase2_profile_env_respects_explicit_overrides(tmp_path):
    experiment_dir = tmp_path / "results" / "exp" / "demo-CVE-2"
    diff_dir = experiment_dir / "optimized" / "source_diff"
    out_dir = tmp_path / "build" / "out" / "demo_opt"

    env = phase2_setup._make_phase2_profile_env(
        experiment_dir=experiment_dir,
        diff_output_dir=diff_dir,
        out_dir=out_dir,
        profile_cpu=1,
        corpus_build_duration=1800,
    )

    assert env["FUZZ_SOURCE_FOLDS_PROFILE_CPU"] == "1"
    assert env["FUZZ_SOURCE_FOLDS_CORPUS_BUILD_DURATION"] == "1800"


def test_make_phase2_profile_env_sets_fixed_corpus_and_replay(tmp_path):
    experiment_dir = tmp_path / "results" / "exp" / "demo-CVE-3"
    diff_dir = experiment_dir / "optimized" / "source_diff"
    out_dir = tmp_path / "build" / "out" / "demo_opt"
    baseline_out = experiment_dir / "baseline" / "bin"

    env = phase2_setup._make_phase2_profile_env(
        experiment_dir=experiment_dir,
        diff_output_dir=diff_dir,
        out_dir=out_dir,
        baseline_out_dir=baseline_out,
    )

    # Fixed corpus snapshot lives under the profiles dir and is built once.
    assert env["FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR"] == str(
        diff_dir / "profiles" / "fixed_corpus"
    )
    assert "FUZZ_SOURCE_FOLDS_EVOLVING_CORPUS_DIR" not in env
    # Baseline binary is exposed for the replay-timing acceptance gate.
    assert env["FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR"] == str(baseline_out)
    assert "FUZZ_SOURCE_FOLDS_REPLAY_REPEATS" in env


def test_make_phase2_profile_env_omits_baseline_out_when_absent(tmp_path):
    env = phase2_setup._make_phase2_profile_env(
        experiment_dir=tmp_path / "exp",
        diff_output_dir=tmp_path / "diff",
        out_dir=tmp_path / "out",
    )
    assert "FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR" not in env


def test_phase2_corpus_source_bundled_only_no_gcs(tmp_path):
    # Policy: ONLY the seed corpus provided with the project (bundled), never GCS.
    #   seed_corpus/build -> bundled <target>_seed_corpus.zip -> local cache.
    import zipfile as _zip
    ed = tmp_path / "exp"
    entry = {"project": "p", "cve": "C", "fuzz_target": "demo_fuzzer"}

    # nothing usable -> merged fallback, duration 0 (no fuzz-generate anymore)
    (ed / "seed_corpus" / "merged").mkdir(parents=True, exist_ok=True)
    cdir, dur = phase2_setup._phase2_corpus_source(ed, entry)
    assert dur == 0 and Path(cdir).name == "merged"

    # bundled zip in baseline/bin -> extract to 'bundled', no grow
    bb = ed / "baseline" / "bin"
    bb.mkdir(parents=True, exist_ok=True)
    with _zip.ZipFile(bb / "demo_fuzzer_seed_corpus.zip", "w") as zf:
        zf.writestr("s0", "a")
        zf.writestr("s1", "b")
    cdir, dur = phase2_setup._phase2_corpus_source(ed, entry)
    assert dur == 0 and Path(cdir).name == "bundled"
    assert sum(1 for _ in Path(cdir).iterdir()) == 2

    # seed_corpus/build (the shipped default seed corpus) wins over the zip
    build = ed / "seed_corpus" / "build"
    build.mkdir(parents=True, exist_ok=True)
    (build / "b0").write_text("x")
    cdir, dur = phase2_setup._phase2_corpus_source(ed, entry)
    assert dur == 0 and Path(cdir).name == "build"

    # GCS present must be IGNORED now -> still 'build'
    gcs = ed / "seed_corpus" / "gcs"
    gcs.mkdir(parents=True, exist_ok=True)
    (gcs / "g0").write_text("x")
    cdir, dur = phase2_setup._phase2_corpus_source(ed, entry)
    assert dur == 0 and Path(cdir).name == "build"


def test_make_phase2_profile_env_adds_mutation_image_for_arvo_entry(monkeypatch, tmp_path):
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_ENABLED", True)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_CAP", 40000)
    # Legacy libFuzzer builders. Under PHASE2_SANDBOX (the default) the shim
    # is an AFL_CUSTOM_MUTATOR_LIBRARY .so loaded by the prework image -- see
    # test_afl_mutation_capture.py.
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", False)
    ed = tmp_path / "results" / "exp" / "selinux-CVE-1"
    diff_dir = ed / "optimized" / "source_diff"

    # ARVO reproducer entry (local_id) -> gcr.io/oss-fuzz/<id> + `compile`
    env = phase2_setup._make_phase2_profile_env(
        experiment_dir=ed, diff_output_dir=diff_dir, out_dir=tmp_path / "o",
        entry={"project": "selinux", "cve": "CVE-1", "fuzz_target": "t",
               "local_id": 42493454},
    )
    assert env["FUZZ_SOURCE_FOLDS_MUTATION_IMAGE"] == "gcr.io/oss-fuzz/42493454"
    assert env["FUZZ_SOURCE_FOLDS_MUTATION_COMPILE_CMD"] == "compile"
    assert env["FUZZ_SOURCE_FOLDS_MUTATION_CAP"] == "40000"

    # n132 image entry -> `arvo compile`
    env2 = phase2_setup._make_phase2_profile_env(
        experiment_dir=ed, diff_output_dir=diff_dir, out_dir=tmp_path / "o",
        entry={"project": "p", "cve": "C", "fuzz_target": "t",
               "image": "n132/arvo:10222-vul"},
    )
    assert env2["FUZZ_SOURCE_FOLDS_MUTATION_IMAGE"] == "n132/arvo:10222-vul"
    assert env2["FUZZ_SOURCE_FOLDS_MUTATION_COMPILE_CMD"] == "arvo compile"

    # OSV entry (no local_id/image) -> seed-only, no mutation image
    env3 = phase2_setup._make_phase2_profile_env(
        experiment_dir=ed, diff_output_dir=diff_dir, out_dir=tmp_path / "o",
        entry={"project": "p", "cve": "C", "fuzz_target": "t"},
    )
    assert "FUZZ_SOURCE_FOLDS_MUTATION_IMAGE" not in env3

    # feature flag off -> no mutation image even for ARVO
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_ENABLED", False)
    env4 = phase2_setup._make_phase2_profile_env(
        experiment_dir=ed, diff_output_dir=diff_dir, out_dir=tmp_path / "o",
        entry={"project": "p", "cve": "C", "fuzz_target": "t", "local_id": 1},
    )
    assert "FUZZ_SOURCE_FOLDS_MUTATION_IMAGE" not in env4


def test_augment_corpus_with_mutations_combines_seed_and_mutations(monkeypatch, tmp_path):
    import mutation_capture
    seed = tmp_path / "seed"
    seed.mkdir()
    (seed / "s0").write_text("a")
    (seed / "s1").write_text("b")
    profiles = tmp_path / "profiles"
    profiles.mkdir()
    env = {
        "FUZZ_SOURCE_FOLDS_MUTATION_IMAGE": "gcr.io/oss-fuzz/1",
        "FUZZ_SOURCE_FOLDS_CORPUS_DIR": str(seed),
        "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": str(profiles),
        "FUZZ_SOURCE_FOLDS_MUTATION_CAP": "10",
        "FUZZ_SOURCE_FOLDS_MUTATION_DURATION": "5",
    }

    def fake_capture(**kw):
        frozen = Path(kw["frozen_dir"])
        frozen.mkdir(parents=True, exist_ok=True)
        for i in range(4):
            (frozen / f"unit_{i:08d}").write_text(f"m{i}")
        return frozen, {"frozen_count": 4}

    monkeypatch.setattr(mutation_capture, "run_mutation_capture", fake_capture)
    combined = phase2_setup._augment_corpus_with_mutations(env, "t")
    assert combined is not None
    # Every input keeps its own name: no seed_/mut_ renumbering.
    names = sorted(p.name for p in Path(combined).iterdir())
    assert names == ["s0", "s1"] + [f"unit_{i:08d}" for i in range(4)]
    # env CORPUS_DIR is repointed to the combined corpus for build_corpus.py
    assert env["FUZZ_SOURCE_FOLDS_CORPUS_DIR"] == combined


def test_augment_corpus_required_hard_fails_without_image(monkeypatch, tmp_path):
    # New contract: mutation-augmented profiling is required (no seed-only fall-back).
    # No ARVO builder image => hard fail, not a silent seed-only degradation.
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_REQUIRED", True)
    env = {"FUZZ_SOURCE_FOLDS_CORPUS_DIR": str(tmp_path),
           "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": str(tmp_path)}
    with pytest.raises(phase2_setup.MutationAugmentationError):
        phase2_setup._augment_corpus_with_mutations(env, "t")


def test_augment_corpus_required_hard_fails_on_capture_failure(monkeypatch, tmp_path):
    import mutation_capture
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_REQUIRED", True)
    seed = tmp_path / "seed"; seed.mkdir(); (seed / "s0").write_text("a")
    profiles = tmp_path / "profiles"; profiles.mkdir()
    env = {"FUZZ_SOURCE_FOLDS_MUTATION_IMAGE": "img",
           "FUZZ_SOURCE_FOLDS_CORPUS_DIR": str(seed),
           "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": str(profiles)}

    def boom(**kw):
        raise RuntimeError("shim build failed")

    monkeypatch.setattr(mutation_capture, "run_mutation_capture", boom)
    # required => capture failure is a hard error; NO seed-only fall-back.
    with pytest.raises(phase2_setup.MutationAugmentationError):
        phase2_setup._augment_corpus_with_mutations(env, "t")
    assert env["FUZZ_SOURCE_FOLDS_CORPUS_DIR"] == str(seed)  # not repointed


def test_augment_corpus_required_hard_fails_on_zero_mutations(monkeypatch, tmp_path):
    import mutation_capture
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_REQUIRED", True)
    seed = tmp_path / "seed"; seed.mkdir(); (seed / "s0").write_text("a")
    profiles = tmp_path / "profiles"; profiles.mkdir()
    env = {"FUZZ_SOURCE_FOLDS_MUTATION_IMAGE": "img",
           "FUZZ_SOURCE_FOLDS_CORPUS_DIR": str(seed),
           "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": str(profiles)}

    def empty_capture(**kw):
        frozen = Path(kw["frozen_dir"]); frozen.mkdir(parents=True, exist_ok=True)
        return frozen, {"frozen_count": 0}  # captured nothing

    monkeypatch.setattr(mutation_capture, "run_mutation_capture", empty_capture)
    with pytest.raises(phase2_setup.MutationAugmentationError):
        phase2_setup._augment_corpus_with_mutations(env, "t")


def test_augment_corpus_seed_only_when_not_required(monkeypatch, tmp_path):
    # Legacy opt-out (PHASE2_MUTATION_REQUIRED=0): failures still degrade to
    # seed-only (return None) instead of hard-failing.
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_REQUIRED", False)
    env = {"FUZZ_SOURCE_FOLDS_CORPUS_DIR": str(tmp_path),
           "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": str(tmp_path)}
    assert phase2_setup._augment_corpus_with_mutations(env, "t") is None


def test_run_replay_speedup_freezes_snapshot_and_compares(monkeypatch, tmp_path):
    diff_dir = tmp_path / "diff"
    experiment_dir = tmp_path / "exp"
    # Provide a fixed corpus snapshot to be frozen and replayed.
    fixed = phase2_setup._phase2_fixed_corpus_dir(diff_dir)
    fixed.mkdir(parents=True)
    (fixed / "deep_a").write_text("aaaa")
    (fixed / "deep_b").write_text("bbbb")

    captured = {}

    def fake_measure(*, out_dir, corpus_dir, fuzz_target, cpu, repeats,
                     seed, memory, shm_size, run_timeout, min_partial_units=0):
        captured.setdefault("corpus_dirs", []).append(corpus_dir)
        captured.setdefault("out_dirs", []).append(out_dir)
        # baseline slower than optimized -> speedup > 1
        median = 10.0 if "baseline" in str(out_dir) else 4.0
        return {"median_time_s": median, "times_s": [median], "repeats": repeats,
                "executed_units": 2, "partial": False}

    result = phase2_setup.run_replay_speedup(
        diff_output_dir=diff_dir,
        baseline_bin_dir=tmp_path / "baseline" / "bin",
        optimized_bin_dir=tmp_path / "optimized" / "bin",
        fuzz_target="demo_fuzzer",
        experiment_dir=experiment_dir,
        profile_cpu=2,
        repeats=3,
        measure_fn=fake_measure,
    )

    assert result["replay_speedup"] == 2.5
    assert result["corpus_source"] == "fixed"
    assert result["corpus_file_count"] == 2
    # Both binaries replayed the SAME frozen snapshot directory.
    assert len(set(captured["corpus_dirs"])) == 1
    snapshot = Path(captured["corpus_dirs"][0])
    assert snapshot == diff_dir / "profiles" / "replay_snapshot"
    assert sorted(p.name for p in snapshot.iterdir()) == ["deep_a", "deep_b"]


def test_run_replay_speedup_afl_path_uses_one_timer_run(monkeypatch, tmp_path):
    """With an image and no measure_fn, the gate times the two builds in one
    afl-timer run; the speedup is its cost ratio (not the median of the
    per-pass ratios, which are kept as pair_ratios)."""
    diff_dir = tmp_path / "diff"
    fixed = phase2_setup._phase2_fixed_corpus_dir(diff_dir)
    fixed.mkdir(parents=True)
    (fixed / "u0").write_text("a")
    (tmp_path / "exp").mkdir()

    from lib import afl_replay
    seen = {}

    def fake_pair(**kw):
        seen.update(kw)
        base = {"median_time_s": 10.0, "executed_units": 1, "partial": False}
        opt = {"median_time_s": 4.0, "executed_units": 1, "partial": False}
        return {"baseline": base, "optimized": opt, "speedup": 2.5,
                "pair_ratios": [2.4, 2.7], "order_seed": "0x00000000000004d2"}

    monkeypatch.setattr(afl_replay, "measure_pair_interleaved", fake_pair)
    r = phase2_setup.run_replay_speedup(
        diff_output_dir=diff_dir, baseline_bin_dir=tmp_path / "b",
        optimized_bin_dir=tmp_path / "o", fuzz_target="t",
        experiment_dir=tmp_path / "exp", profile_cpu=2, repeats=2,
        image="bench-aflpp/x-arvo-1")
    assert r["replay_speedup"] == 2.5                 # 10.0 / 4.0, the cost ratio
    assert r["pair_ratios"] == [2.4, 2.7]
    assert r["order_seed"] == "0x00000000000004d2"    # the timer's input-order seed
    assert r["partial"] is False
    assert seen["baseline_out_dir"] == str(tmp_path / "b")
    assert seen["optimized_out_dir"] == str(tmp_path / "o")


def test_download_seed_corpus_falls_back_to_local_cache(monkeypatch, tmp_path):
    # No GCS (403), no build corpus, no local_id -> the local corpus cache
    # should be merged in as the seed source.
    monkeypatch.setattr(phase2_setup.config, "LOCAL_CORPUS_CACHE_DIR",
                        str(tmp_path / "cache"))
    cache = tmp_path / "cache" / "demo" / "tgt"
    cache.mkdir(parents=True)
    (cache / "seed1").write_bytes(b"abc")

    monkeypatch.setattr(phase2_setup.corpus_util, "download_corpus",
                        lambda *a, **k: False)
    monkeypatch.setattr(phase2_setup.corpus_util, "collect_build_corpus",
                        lambda *a, **k: 0)
    monkeypatch.setattr(phase2_setup.corpus_util, "ensure_fallback_seed",
                        lambda d: None)

    captured = {}

    def fake_merge(srcs, dst):
        captured["srcs"] = list(srcs)
        os.makedirs(dst, exist_ok=True)
        return len(srcs)

    monkeypatch.setattr(phase2_setup.corpus_util, "merge_corpus_dirs", fake_merge)

    exp = tmp_path / "exp"
    exp.mkdir()
    # no local_id -> ARVO branch skipped
    phase2_setup.download_seed_corpus({"project": "demo", "fuzz_target": "tgt"}, str(exp))

    assert any(str(cache) == s for s in captured.get("srcs", []))


def test_run_replay_speedup_uses_a_given_corpus_whole(monkeypatch, tmp_path):
    """Online rounds hand the gate their full filtered set and forbid the
    speed cap: the corpus was sized before the agent ran."""
    given = tmp_path / "full"
    given.mkdir()
    for i in range(5):
        (given / f"u{i}").write_text("x")
    monkeypatch.setattr(phase2_setup, "_replay_unit_cap", lambda *a, **k: 2)
    seen = []

    def fake_measure(*, out_dir, corpus_dir, **_):
        seen.append(len(list(Path(corpus_dir).iterdir())))
        return {"median_time_s": 2.0 if "base" in str(out_dir) else 1.0,
                "executed_units": 5, "partial": False}

    r = phase2_setup.run_replay_speedup(
        diff_output_dir=tmp_path / "diff", baseline_bin_dir=tmp_path / "base",
        optimized_bin_dir=tmp_path / "opt", fuzz_target="t",
        experiment_dir=tmp_path / "exp", profile_cpu=1, repeats=1,
        measure_fn=fake_measure, corpus_dir=given, cap=False)
    assert seen == [5, 5]
    assert r["corpus_source"] == "given" and r["partial"] is False
    assert r["replay_speedup"] == 2.0


def test_run_replay_speedup_returns_none_without_corpus(tmp_path):
    result = phase2_setup.run_replay_speedup(
        diff_output_dir=tmp_path / "diff",
        baseline_bin_dir=tmp_path / "b",
        optimized_bin_dir=tmp_path / "o",
        fuzz_target="demo_fuzzer",
        experiment_dir=tmp_path / "exp",
        measure_fn=lambda **k: {"median_time_s": 1.0},
    )
    assert result is None


def test_make_apply_fuzz_source_folds_prompt_uses_skill_name():
    prompt = phase2_setup._make_apply_fuzz_source_folds_prompt("fuzz/target.cc")

    assert "$profile-once-fuzz-folds" in prompt
    assert "current directory" in prompt
    assert "fuzz/target.cc" in prompt
    assert "outer phase 2 wrapper" in prompt
    assert "do not stop" in prompt
    assert "BLOCKED_LOW_CONFIDENCE" in prompt


def test_make_retry_prompt_references_codex_skill_and_build_errors():
    prompt = phase2_setup._make_retry_prompt(
        fuzz_target="demo_fuzzer",
        build_log="line 1\nline 2\nfatal build error",
    )

    assert "demo_fuzzer" in prompt
    assert "profile-once-fuzz-folds" in prompt
    assert "Build errors:" in prompt
    assert "fatal build error" in prompt
    assert "fold-deterministic-calls" not in prompt
    assert "outer phase 2 wrapper" in prompt


@pytest.mark.parametrize("backend", ["codex", "claude"])
@pytest.mark.parametrize("use_wrapper_validation", [False, True])
@pytest.mark.parametrize("retry", [False, True])
def test_optimizer_prompts_keep_bounded_variant_search_across_modes(
    backend, use_wrapper_validation, retry,
):
    kwargs = {"backend": backend, "use_wrapper_validation": use_wrapper_validation}
    if retry:
        prompt = phase2_setup._make_retry_prompt("demo_fuzzer", "compile failed", **kwargs)
        assert "same hypothesis/variant ledger" in prompt
    else:
        prompt = phase2_setup._make_apply_fuzz_source_folds_prompt_with_mode(
            "fuzz/target.cc", **kwargs,
        )

    # Both backends and validation paths must retain the same exploration and
    # acceptance policy, including when an outer build failure restarts the agent.
    assert phase2_setup._IMPLEMENTATION_SEARCH_POLICY in prompt
    assert "up to two meaningful revisions after the initial variant" in prompt
    assert "do not reset it on retries" in prompt
    assert "preserving earlier accepted changes" in prompt
    assert "measurably faster than the kept best" in prompt
    assert "beyond observed noise" in prompt
    assert "Never repeat unchanged timing until it passes" in prompt
    assert "budget deferred" in prompt
    assert "never re-profile" in prompt.lower() or "Do not re-profile" in prompt


@pytest.mark.parametrize("backend", ["codex", "claude"])
@pytest.mark.parametrize("use_wrapper_validation", [False, True])
@pytest.mark.parametrize("retry", [False, True])
def test_optimizer_prompts_name_the_carried_round_notes_file(
    monkeypatch, backend, use_wrapper_validation, retry,
):
    """Per-trial online rounds with the round-notes skill: initial and retry
    prompts name one notes file, say it reaches the next round of this trial,
    say to read it first and update it per change, and say the no-new-files
    rule covers the source tree, not the notes file."""
    from sandbox.launch import ROUND_NOTES_PATH
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", True)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_OPTIMIZER_SKILL",
                        phase2_setup.ROUND_NOTES_SKILL)
    kwargs = {"backend": backend, "use_wrapper_validation": use_wrapper_validation,
              "per_trial_online": True, "round_n": 3}
    if retry:
        prompt = phase2_setup._make_retry_prompt("demo_fuzzer", "compile failed", **kwargs)
    else:
        prompt = phase2_setup._make_apply_fuzz_source_folds_prompt_with_mode(
            "fuzz/target.cc", **kwargs)
        # The initial prompt's file rule is scoped to the source tree.
        assert ("Do not add, delete, rename or change permissions of files in "
                "the source tree (your round notes file is outside it).") in prompt
    assert prompt.count(ROUND_NOTES_PATH) == 1
    assert "outside the source tree, so the rule against adding files does not " \
        "cover it" in prompt
    assert "carried to the next round of this trial" in prompt
    assert "Read it first" in prompt
    assert "update it after every change you try, not only at the end" in prompt
    # Every session of the round, a retry included, heads the same section.
    assert prompt.count("This is round 3 of this trial; head your section "
                        "'Round 3'.") == 1
    # The agent's own notes only: no host gate data is pointed at.
    assert "ledger.json" not in prompt


def test_unconfined_prompts_promise_no_round_notes(monkeypatch):
    """PHASE2_SANDBOX=0 has no transcripts mount and no carry, so the prompts
    must not name a container path or promise the note reaches a next round --
    even per-trial with the round-notes skill."""
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", False)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_OPTIMIZER_SKILL",
                        phase2_setup.ROUND_NOTES_SKILL)
    for prompt in (
        phase2_setup._make_apply_fuzz_source_folds_prompt_with_mode(
            "fuzz/target.cc", backend="claude", use_wrapper_validation=True,
            per_trial_online=True),
        phase2_setup._make_retry_prompt(
            "demo_fuzzer", "compile failed", backend="claude",
            use_wrapper_validation=True, per_trial_online=True),
    ):
        assert "round notes" not in prompt
        assert "/home/agent" not in prompt
        assert phase2_setup._IMPLEMENTATION_SEARCH_POLICY in prompt


_NOTES_MARKERS = ("round notes", "notes file", "/home/agent", "outside the source tree",
                  "in the source tree (", "Round 7", "round 7")


def _both_prompts(**kw):
    return (
        phase2_setup._make_apply_fuzz_source_folds_prompt_with_mode(
            "fuzz/target.cc", extra_prompt_directives="LEDGER-X", **kw),
        phase2_setup._make_apply_fuzz_source_folds_prompt(
            "fuzz/target.cc", **kw),
        phase2_setup._make_retry_prompt(
            "demo_fuzzer", "line1\nerror: boom\n", extra_prompt_directives="LEDGER-X",
            **kw),
    )


@pytest.mark.parametrize("backend", ["codex", "claude"])
@pytest.mark.parametrize("use_wrapper_validation", [False, True])
@pytest.mark.parametrize("skill,per_trial_online", [
    ("profile-once-fuzz-folds", True),    # old skill, per-trial online loop
    ("profile-once-fuzz-folds", False),   # old skill, standalone / legacy loop
    ("find-and-remove-docs", False),      # new skill, standalone / legacy loop
])
def test_round_notes_text_only_for_the_new_skill_in_the_per_trial_loop(
        monkeypatch, backend, use_wrapper_validation, skill, per_trial_online):
    """Gating: without BOTH the round-notes skill and the per-trial online loop,
    the prompts carry no notes text, and the per-trial flag changes nothing --
    the prompts are exactly what they were before round notes existed."""
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", True)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_OPTIMIZER_SKILL", skill)
    kw = {"backend": backend, "use_wrapper_validation": use_wrapper_validation}
    assert phase2_setup.round_notes_enabled(per_trial_online) is False
    got = _both_prompts(per_trial_online=per_trial_online, round_n=7, **kw)
    assert got == _both_prompts(**kw) == _both_prompts(per_trial_online=False, **kw)
    assert phase2_setup._make_apply_fuzz_source_folds_prompt_with_mode(
        "fuzz/target.cc", extra_prompt_directives="LEDGER-X", same_round=True,
        per_trial_online=per_trial_online, round_n=7, **kw) == got[0]
    if skill == phase2_setup.ROUND_NOTES_SKILL:
        # ... and the new skill standalone is the old skill's text but its name.
        monkeypatch.setattr(phase2_setup.config, "PHASE2_OPTIMIZER_SKILL",
                            "profile-once-fuzz-folds")
        old = _both_prompts(per_trial_online=True, **kw)
        assert got == tuple(p.replace("profile-once-fuzz-folds", skill) for p in old)
    for prompt in got:
        for marker in _NOTES_MARKERS:
            assert marker not in prompt, marker
    # The file rule keeps its original wording.
    assert ("Do not add, delete, rename or change permissions of files. Protected "
            in got[0])


def test_round_notes_enabled_needs_skill_loop_and_sandbox(monkeypatch):
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", True)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_OPTIMIZER_SKILL", "find-and-remove-docs")
    assert phase2_setup.round_notes_enabled(True) is True
    assert phase2_setup.round_notes_enabled(False) is False
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", False)
    assert phase2_setup.round_notes_enabled(True) is False
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", True)
    for other in ("profile-once-fuzz-folds", "apply-fuzz-source-folds"):
        monkeypatch.setattr(phase2_setup.config, "PHASE2_OPTIMIZER_SKILL", other)
        assert phase2_setup.round_notes_enabled(True) is False


def _notes_optimize_harness(monkeypatch, tmp_path, agent_steps, *, skill, sandbox=True):
    """optimize_and_build with the prebuild stubbed and the agent replaced by
    ``agent_steps``: one callable per session, called with the source dir,
    returning the session result. A library file (lib.c) is there to edit.
    Returns (run, prompts); run(**kw) calls optimize_and_build."""
    # optimize_and_build sets os.environ["FUZZ_TARGET"]; restored after the test.
    monkeypatch.setenv("FUZZ_TARGET", os.environ.get("FUZZ_TARGET", ""))
    src, diff, _ = _optimize_and_build_harness(monkeypatch, tmp_path)
    (src / "lib.c").write_text("int lib(void) { return 0; }\n")
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", sandbox)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_OPTIMIZER_SKILL", skill)
    monkeypatch.setattr(phase2_setup, "_prebuild_phase2_corpus_and_profile",
                        lambda env, target: True)
    prompts, steps = [], iter(agent_steps)
    ok = {"ok": True, "timed_out": False, "stdout": "", "stderr": ""}

    def agent(src_dir, prompt, **k):
        prompts.append(prompt)
        return next(steps)(Path(src_dir)) or ok
    monkeypatch.setattr(phase2_setup, "_invoke_agent_capture", agent)

    def run(**kw):
        return phase2_setup.optimize_and_build(
            str(src), "demo_fuzzer", str(diff), project="demo",
            codex_extra_env=_prebuild_env(tmp_path), use_wrapper_validation=True, **kw)
    return run, prompts


_NOTES_GATES = [  # (skill, per_trial_online, sandbox) -> gated on?
    ("find-and-remove-docs", True, True, True),
    ("find-and-remove-docs", False, True, False),     # standalone / legacy loop
    ("find-and-remove-docs", True, False, False),     # unconfined
    ("profile-once-fuzz-folds", True, True, False),   # old skill
]


@pytest.mark.parametrize("skill,per_trial_online,sandbox,gated", _NOTES_GATES)
def test_optimize_and_build_threads_the_per_trial_flag_into_every_prompt(
        monkeypatch, tmp_path, skill, per_trial_online, sandbox, gated):
    """optimize_and_build hands per_trial_online to the initial AND the retry
    prompt builder, so only a gated agent is told about the notes file. Flow:
    the first session edits lib.c and the build fails -> retry prompt; that
    session reverts the edit -> no change, so the initial prompt is re-sent in
    the same round, and says so only when gated."""
    from sandbox.launch import ROUND_NOTES_PATH

    def edit(src):
        (src / "lib.c").write_text("int lib(void) { return 1 }\n")

    def revert(src):
        (src / "lib.c").write_text("int lib(void) { return 0; }\n")
    run, prompts = _notes_optimize_harness(
        monkeypatch, tmp_path, [edit, revert, lambda src: None], skill=skill,
        sandbox=sandbox)
    ok = run(build_fn=lambda: (False, "lib.c:1:27: error: expected ';' before '}'"),
             max_attempts=3, per_trial_online=per_trial_online, round_n=5)
    assert ok is False
    assert len(prompts) == 3
    initial, retry, again = prompts
    assert "Build errors:" in retry and "expected ';'" in retry
    assert "Build errors:" not in initial and "Build errors:" not in again
    for prompt in prompts:
        assert prompt.count(ROUND_NOTES_PATH) == (1 if gated else 0)
        # All three sessions of round 5 are told to head the same section.
        assert prompt.count("head your section 'Round 5'") == (1 if gated else 0)
    hint = phase2_setup._same_round_notes_hint(5)
    assert hint not in initial and hint not in retry
    assert (hint in again) is gated
    if not gated:
        assert "Round 5" not in "".join(prompts)
        assert again == initial      # re-sent unchanged, as before round notes


@pytest.mark.parametrize("skill,per_trial_online,sandbox,gated", _NOTES_GATES)
def test_auth_retry_resends_the_initial_prompt_as_the_same_round(
        monkeypatch, tmp_path, skill, per_trial_online, sandbox, gated):
    """An auth failure re-sends the initial prompt in the same round; a gated
    agent is told to continue this round's notes section and budget."""
    monkeypatch.setattr(phase2_setup, "_is_auth_failure", lambda out, err: True)
    monkeypatch.setattr(phase2_setup, "_reseed_credentials_after_auth_failure",
                        lambda: True)
    run, prompts = _notes_optimize_harness(
        monkeypatch, tmp_path,
        [lambda src: {"ok": False, "timed_out": False, "stdout": "401",
                      "stderr": "", "credential": "oauth_file"},
         lambda src: None], skill=skill, sandbox=sandbox)
    assert run(build_fn=lambda: (True, ""), max_attempts=2,
               per_trial_online=per_trial_online, round_n=5) is False
    assert len(prompts) == 2
    hint = phase2_setup._same_round_notes_hint(5)
    assert hint not in prompts[0]
    assert (hint in prompts[1]) is gated
    if gated:
        # The first session died at startup ("401") and wrote no section, so
        # the top section is the PREVIOUS round's: the hint names this round's
        # section by number and says to open it if it is missing.
        for prompt in prompts:
            assert prompt.count("head your section 'Round 5'") == 1
        assert ("continue the 'Round 5' section of your round notes, or open it "
                "if it does not exist yet; the variant budget does not reset."
                in prompts[1])
        assert "this round's section" not in prompts[1]
    else:
        assert prompts[1] == prompts[0]
        assert "Round 5" not in prompts[0]


@pytest.mark.parametrize("backend", ["codex", "claude"])
@pytest.mark.parametrize("use_wrapper_validation", [False, True])
@pytest.mark.parametrize("skill,per_trial_online,sandbox,gated", _NOTES_GATES)
def test_same_round_hint_is_one_line_and_only_when_gated(
        monkeypatch, backend, use_wrapper_validation, skill, per_trial_online,
        sandbox, gated):
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", sandbox)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_OPTIMIZER_SKILL", skill)
    kw = {"backend": backend, "use_wrapper_validation": use_wrapper_validation,
          "per_trial_online": per_trial_online, "round_n": 4}
    first = phase2_setup._make_apply_fuzz_source_folds_prompt_with_mode(
        "fuzz/target.cc", **kw)
    again = phase2_setup._make_apply_fuzz_source_folds_prompt_with_mode(
        "fuzz/target.cc", same_round=True, **kw)
    hint = phase2_setup._same_round_notes_hint(4)
    assert "'Round 4' section" in hint
    assert hint not in first
    if gated:
        lines = again.split("\n")
        assert lines.count(hint) == 1        # its own line
        lines.remove(hint)
        assert "\n".join(lines) == first    # nothing else differs
    else:
        assert again == first
    # Nothing about the target or the gate.
    for word in ("demo", "gate", "speedup", "kept", "rejected"):
        assert word not in hint.lower()


def test_round_notes_path_is_inside_the_carried_memory_dir():
    """The prompt's path must land in a dir _carry_forward_agent_memory copies:
    <transcripts mount>/<project dir>/memory/ (it globs */memory)."""
    from pathlib import PurePosixPath
    from sandbox import launch
    rel = PurePosixPath(launch.ROUND_NOTES_PATH).relative_to(launch.TRANSCRIPTS_MOUNT)
    assert len(rel.parts) == 3 and rel.parts[1] == "memory"
    # The CLI names its project dir after the agent's cwd (/work/src -> -work-src).
    assert rel.parts[0] == launch.SRC_MOUNT.replace("/", "-") == "-work-src"


def test_invoke_codex_uses_dangerous_bypass_and_model_env(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout="done",
            stderr="",
        )

    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)
    monkeypatch.setenv("BENCHMARK_CODEX_MODEL", "gpt-5-codex")

    ok = phase2_setup._invoke_codex(
        "/tmp/src",
        "Use $apply-fuzz-source-folds. harness.cc",
        timeout=123,
        project="demo-project",
    )

    assert ok is True
    assert len(calls) == 1

    cmd, kwargs = calls[0]
    assert cmd[0] == "codex"
    assert cmd[1] == "exec"
    assert "--dangerously-bypass-approvals-and-sandbox" in cmd
    assert "--model" in cmd
    assert cmd[cmd.index("--model") + 1] == "gpt-5-codex"
    assert cmd[-1] == "Use $apply-fuzz-source-folds. harness.cc"
    assert kwargs["cwd"] == "/tmp/src"
    assert kwargs["timeout"] == 123
    assert kwargs["env"]["OSS_FUZZ_PROJECT"] == "demo-project"
    assert kwargs["env"]["FUZZ_TARGET"] == ""


def test_invoke_codex_defaults_to_no_timeout(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="done", stderr="")

    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)

    ok = phase2_setup._invoke_codex(
        "/tmp/src",
        "Use $apply-fuzz-source-folds. harness.cc",
        project="demo-project",
    )

    assert ok is True
    assert len(calls) == 1
    _cmd, kwargs = calls[0]
    assert kwargs["timeout"] is None


def test_invoke_codex_includes_extra_env(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="done", stderr="")

    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)

    ok = phase2_setup._invoke_codex(
        "/tmp/src",
        "Use $apply-fuzz-source-folds. harness.cc",
        project="demo-project",
        extra_env={
            "FUZZ_SOURCE_FOLDS_VALIDATION_MODE": "wrapper",
            "FUZZ_SOURCE_FOLDS_BUILD_COMMAND": "echo build",
        },
    )

    assert ok is True
    assert len(calls) == 1
    _cmd, kwargs = calls[0]
    assert kwargs["env"]["FUZZ_SOURCE_FOLDS_VALIDATION_MODE"] == "wrapper"
    assert kwargs["env"]["FUZZ_SOURCE_FOLDS_BUILD_COMMAND"] == "echo build"


def test_invoke_claude_capture_uses_skip_permissions_and_model_env(monkeypatch):
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, stdout="done", stderr="")

    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)
    monkeypatch.setenv("BENCHMARK_CLAUDE_MODEL", "claude-opus-4-8")

    result = phase2_setup._invoke_claude_capture(
        "/tmp/src",
        "Use the apply-fuzz-source-folds skill. harness.cc",
        timeout=123,
        project="demo-project",
    )

    assert result["ok"] is True
    assert len(calls) == 1
    cmd, kwargs = calls[0]
    assert cmd[0] == "claude"
    assert "-p" in cmd
    assert "--dangerously-skip-permissions" in cmd
    assert "Use the apply-fuzz-source-folds skill. harness.cc" in cmd
    assert "--model" in cmd
    assert cmd[cmd.index("--model") + 1] == "claude-opus-4-8"
    assert kwargs["cwd"] == "/tmp/src"
    assert kwargs["timeout"] == 123
    assert kwargs["env"]["OSS_FUZZ_PROJECT"] == "demo-project"
    # Claude keeps the session env vars (unlike the Codex path).
    assert "codex" not in cmd[0]


def test_invoke_agent_capture_dispatches_by_backend(monkeypatch):
    """Backend dispatch applies only to the UNCONFINED path.

    With PHASE2_SANDBOX on (the default) every backend runs inside the same
    container via sandbox/session.py, so there is no claude-vs-codex branch to
    take -- see test_sandbox_session.py.
    """
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", False)

    monkeypatch.setattr(
        phase2_setup, "_invoke_claude_capture",
        lambda *a, **k: {"ok": True, "backend": "claude"},
    )
    monkeypatch.setattr(
        phase2_setup, "_invoke_codex_capture",
        lambda *a, **k: {"ok": True, "backend": "codex"},
    )

    assert phase2_setup._invoke_agent_capture(
        "/tmp/src", "p", backend="claude")["backend"] == "claude"
    assert phase2_setup._invoke_agent_capture(
        "/tmp/src", "p", backend="codex")["backend"] == "codex"

    # Default follows config/env.
    monkeypatch.setenv("BENCHMARK_OPTIMIZER", "claude")
    assert phase2_setup._invoke_agent_capture(
        "/tmp/src", "p")["backend"] == "claude"
    monkeypatch.setenv("BENCHMARK_OPTIMIZER", "codex")
    assert phase2_setup._invoke_agent_capture(
        "/tmp/src", "p")["backend"] == "codex"


def test_prompt_skill_mention_is_backend_aware():
    codex_prompt = phase2_setup._make_apply_fuzz_source_folds_prompt(
        "fuzz/target.cc", backend="codex")
    claude_prompt = phase2_setup._make_apply_fuzz_source_folds_prompt(
        "fuzz/target.cc", backend="claude")

    assert "$profile-once-fuzz-folds" in codex_prompt
    assert "$profile-once-fuzz-folds" not in claude_prompt
    assert "the profile-once-fuzz-folds skill" in claude_prompt

    claude_retry = phase2_setup._make_retry_prompt(
        "demo_fuzzer", "fatal error", backend="claude")
    assert "$profile-once-fuzz-folds" not in claude_retry
    assert "profile-once-fuzz-folds skill" in claude_retry


def test_is_rate_limited_ignores_successful_codex_runs():
    result = subprocess.CompletedProcess(
        ["codex", "exec"],
        0,
        stdout="DONE\n",
        stderr="The previous tool mentioned a usage limit, but this run succeeded.\n"
               "tokens used\n343,115\n",
    )

    assert phase2_setup._is_rate_limited(result) is False


def test_project_workdir_from_dockerfile_handles_relative_workdir(
    monkeypatch, tmp_path
):
    dockerfile = tmp_path / "projects" / "demo" / "Dockerfile"
    dockerfile.parent.mkdir(parents=True)
    dockerfile.write_text("FROM scratch\nWORKDIR demo/subdir\n")

    monkeypatch.setattr(phase2_setup.config, "OSS_FUZZ_DIR", str(tmp_path))

    assert phase2_setup._project_workdir_from_dockerfile("demo") == "/src/demo/subdir"


def test_merge_missing_support_tree_copies_non_source_files_only(tmp_path):
    support_src = tmp_path / "support" / "fuzz"
    support_src.mkdir(parents=True)
    (support_src / "oss_fuzz_build.sh").write_text("#!/bin/bash\n")
    (support_src / "meson.build").write_text("build rules\n")
    (support_src / "jpegsave_file_fuzzer.cc").write_text("new harness\n")

    source_fuzz = tmp_path / "source" / "fuzz"
    source_fuzz.mkdir(parents=True)
    (source_fuzz / "jpegsave_file_fuzzer.cc").write_text("historical harness\n")

    copied = phase2_setup._merge_missing_support_tree(support_src, source_fuzz)

    assert (source_fuzz / "oss_fuzz_build.sh").read_text() == "#!/bin/bash\n"
    assert (source_fuzz / "meson.build").read_text() == "build rules\n"
    assert (source_fuzz / "jpegsave_file_fuzzer.cc").read_text() == "historical harness\n"
    assert copied == ["meson.build", "oss_fuzz_build.sh"]


def test_make_apply_fuzz_source_folds_prompt_mentions_wrapper_validation():
    prompt = phase2_setup._make_apply_fuzz_source_folds_prompt(
        "fuzz/target.cc",
        use_wrapper_validation=True,
    )

    assert "FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND" in prompt
    assert "FUZZ_SOURCE_FOLDS_BUILD_COMMAND" in prompt
    assert "FUZZ_SOURCE_FOLDS_SMOKE_COMMAND" in prompt
    assert "wrapper-provided external validation commands" in prompt


def test_codex_output_is_low_confidence_detects_fallback_static_scan():
    stdout = (
        "Profiler: fallback static hotspot scan only.\n"
        "Lower confidence: yes\n"
        "Internal OSS-Fuzz build: failed for a pre-existing reason.\n"
        "Two-clean-pass stop condition: reached, heuristically.\n"
    )

    assert phase2_setup._codex_output_is_low_confidence(stdout, "")
    assert not phase2_setup._codex_output_is_low_confidence(
        "Profiler: perf.\nLower confidence: no\n", ""
    )


def test_codex_output_is_low_confidence_ignores_prompt_echo_in_stderr():
    stdout = (
        "Applied `apply-fuzz-source-folds` in `aggressive` mode.\n"
        "Profiling used `perf` throughout, so this is not a "
        "fallback/lower-confidence result.\n"
    )
    stderr = (
        "user\n"
        "Treat those commands as the real historical-image build/smoke loop "
        "for this extracted tree. If they remain unusable for a pre-existing "
        "reason, output exactly BLOCKED_LOW_CONFIDENCE and stop instead of "
        "silently falling back to static-only heuristics.\n"
    )

    assert not phase2_setup._codex_output_is_low_confidence(stdout, stderr)


def test_invoke_codex_capture_timeout_is_not_success(monkeypatch):
    def fake_run(*_args, **_kwargs):
        raise TimeoutExpired(cmd=["codex", "exec"], timeout=123)

    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)

    result = phase2_setup._invoke_codex_capture(
        "/tmp/src",
        "Use $apply-fuzz-source-folds. harness.cc",
        timeout=123,
        project="demo-project",
    )

    assert result["ok"] is False
    assert result["timed_out"] is True


def test_make_arvo_wrapper_validation_env_uses_historical_clone_container(
    tmp_path,
):
    source_root = tmp_path / "captured"
    (source_root / "src").mkdir(parents=True)
    state_root = tmp_path / "validator"

    env = phase2_setup._make_arvo_wrapper_validation_env(
        local_id=42477534,
        issue={"job_type": "libfuzzer_asan_x86_64"},
        source_dir=source_root,
        fuzz_target="demo_fuzzer",
        state_dir=state_root,
    )

    build_cmd = env["FUZZ_SOURCE_FOLDS_BUILD_COMMAND"]
    smoke_cmd = env["FUZZ_SOURCE_FOLDS_SMOKE_COMMAND"]
    validate_cmd = env["FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND"]

    assert env["FUZZ_SOURCE_FOLDS_VALIDATION_MODE"] == "wrapper"
    assert "gcr.io/oss-fuzz/42477534" in build_cmd
    assert f"{state_root / 'src-clone'}:/src" in build_cmd
    assert f"{source_root / 'src'}:/src" not in build_cmd
    assert f"{state_root / 'out'}:/out" in build_cmd
    assert f"{state_root / 'work'}:/work" in build_cmd
    assert "FUZZING_ENGINE=libfuzzer" in build_cmd
    assert "SANITIZER=address" in build_cmd
    assert "gcr.io/oss-fuzz-base/base-runner" in smoke_cmd
    assert f"{state_root / 'out'}:/out:ro" in smoke_cmd
    assert "/out/demo_fuzzer" in smoke_cmd
    assert build_cmd in validate_cmd
    assert smoke_cmd in validate_cmd
    assert env["FUZZ_SOURCE_FOLDS_OUT_DIR"] == str(state_root / "out")


# The skill is vendored in this repo under skills/.
PROFILE_ONCE_SKILL_DIR = Path(__file__).resolve().parents[1] / "skills" / "profile-once-fuzz-folds"
PROFILE_ONCE_SKILL_PATH = PROFILE_ONCE_SKILL_DIR / "SKILL.md"
PROFILE_ONCE_SKILL_PATH_CLAUDE = PROFILE_ONCE_SKILL_PATH
PROFILE_ONCE_SCRIPTS_DIRS = (PROFILE_ONCE_SKILL_DIR / "scripts",)


def test_profile_once_skill_documents_wrapper_validation():
    text = PROFILE_ONCE_SKILL_PATH.read_text()

    assert "FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND" in text
    assert "FUZZ_SOURCE_FOLDS_BUILD_COMMAND" in text
    assert "FUZZ_SOURCE_FOLDS_SMOKE_COMMAND" in text
    assert "wrapper-provided" in text


def test_profile_once_skill_does_not_document_claude_fallback():
    text = PROFILE_ONCE_SKILL_PATH.read_text()

    assert "../apply-fold-steps/scripts/invoke_fold_step.py" not in text
    assert "Treat Claude-reported source-file candidates exactly like Codex-found candidates" not in text
    assert "both Codex and Claude" not in text
    assert "Claude second-opinion" not in text


def test_profile_once_skill_does_not_document_codex_timeout_or_turn_cap():
    text = PROFILE_ONCE_SKILL_PATH.read_text()

    assert "APPLY_FOLD_STEPS_CODEX_TIMEOUT" not in text
    assert "APPLY_FOLD_STEPS_CODEX_MAX_TURNS" not in text


def test_profile_once_skill_documents_corpus_build_and_profile_env():
    text = PROFILE_ONCE_SKILL_PATH.read_text()

    assert "FUZZ_SOURCE_FOLDS_CORPUS_DIR" in text
    assert "FUZZ_SOURCE_FOLDS_PROFILE_CPU" in text
    assert "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR" in text
    assert "FUZZ_SOURCE_FOLDS_CORPUS_BUILD_DURATION" in text
    assert "FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR" in text


def test_profile_once_skill_documents_profile_once_loop():
    text = PROFILE_ONCE_SKILL_PATH.read_text()
    low = text.lower()

    assert "fixed corpus" in low
    assert "replay" in low
    assert "cumulative speedup" in low
    assert "previous best" in low
    assert "re-profile" in low  # appears as "do not re-profile"
    # The old always-on baseline-profile + refresh loop is not operative here.
    assert "Run one long baseline profile" not in text


def test_profile_once_skill_trees_are_identical():
    assert (
        PROFILE_ONCE_SKILL_PATH.read_text()
        == PROFILE_ONCE_SKILL_PATH_CLAUDE.read_text()
    )


def test_profile_once_skill_scripts_are_self_contained():
    # PHASE2_SKILL_SCRIPTS_DIR points here; the benchmark loads replay_timing.py
    # from this dir, and the new profiler imports real_fuzzer_profile from it.
    for scripts in PROFILE_ONCE_SCRIPTS_DIRS:
        assert (scripts / "replay_timing.py").is_file()
        assert (scripts / "verify_source_only_changes.py").is_file()
        assert (scripts / "phase2_build_check.py").is_file()
        assert (scripts / "real_fuzzer_profile.py").is_file()
        assert (scripts / "replay_fuzzer_profile.py").is_file()
        assert (scripts / "build_corpus.py").is_file()


def test_setup_cve_arvo_downloads_seed_corpus_before_optimize(
    monkeypatch, tmp_path
):
    call_order = []

    class FakeArvo:
        def __init__(self, source_root):
            self.source_root = source_root

        def fetch_arvo_issue(self, _local_id):
            return {"id": 1}

        def get_arvo_fuzz_target(self, _issue):
            return "demo_fuzzer"

        def get_arvo_crash_type(self, _issue):
            return "crash"

        def download_arvo_poc(self, _issue, poc_dir):
            poc_path = Path(poc_dir) / "poc"
            poc_path.parent.mkdir(parents=True, exist_ok=True)
            poc_path.write_text("poc")
            return poc_path

        def build_arvo_with_source_intercept(self, _local_id, _issue):
            return self.source_root

    source_root = tmp_path / "captured"
    harness = source_root / "src" / "libvips" / "fuzz" / "demo_fuzzer.cc"
    harness.parent.mkdir(parents=True, exist_ok=True)
    harness.write_text("int main() { return 0; }\n")

    monkeypatch.setattr(phase2_setup.config, "RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr(
        phase2_setup, "_lazy_import_arvo", lambda: FakeArvo(source_root)
    )

    def fake_copy_arvo_output(_local_id, bin_dir):
        Path(bin_dir).mkdir(parents=True, exist_ok=True)
        (Path(bin_dir) / "demo_fuzzer").write_text("binary")
        return True

    def fake_download_seed_corpus(entry, experiment_dir):
        call_order.append("download")
        merged = Path(experiment_dir) / "seed_corpus" / "merged"
        merged.mkdir(parents=True, exist_ok=True)
        (merged / "seed").write_text("seed")
        return True

    def fake_optimize(source_dir, fuzz_target, diff_output_dir, **kwargs):
        call_order.append("optimize")
        merged = (
            tmp_path / "results" / "exp-arvo" / "libvips-CVE-TEST"
            / "seed_corpus" / "merged"
        )
        assert merged.is_dir()
        env = kwargs["codex_extra_env"]
        assert env["FUZZ_SOURCE_FOLDS_CORPUS_DIR"] == str(merged)
        # Corpus policy: a real seed corpus is used as-is (no grow) -> duration 0.
        assert env["FUZZ_SOURCE_FOLDS_CORPUS_BUILD_DURATION"] == "0"
        assert "FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR" in env
        assert env["FUZZ_SOURCE_FOLDS_PROFILE_CPU"] == "3"
        assert env["FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR"].endswith(
            "optimized/source_diff/profiles"
        )
        Path(diff_output_dir).mkdir(parents=True, exist_ok=True)
        (Path(diff_output_dir) / "optimization.diff").write_text("diff")
        return True

    monkeypatch.setattr(phase2_setup, "copy_arvo_output", fake_copy_arvo_output)
    monkeypatch.setattr(phase2_setup, "verify_poc_crash", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(phase2_setup, "download_seed_corpus", fake_download_seed_corpus)
    monkeypatch.setattr(phase2_setup, "optimize_and_build", fake_optimize)
    # This test exercises download-before-optimize, not the replay gate; give it a
    # passing replay speedup so the strict no-speedup gate doesn't revert the fold.
    monkeypatch.setattr(phase2_setup, "run_replay_speedup",
                        lambda **_kw: {"replay_speedup": 1.5})

    entry = {
        "project": "libvips",
        "cve": "CVE-TEST",
        "local_id": 1,
    }

    ok = phase2_setup.setup_cve_arvo(entry, "exp-arvo")

    assert ok is True
    assert call_order[:2] == ["download", "optimize"]


def test_setup_cve_osv_downloads_seed_corpus_before_optimize(
    monkeypatch, tmp_path
):
    call_order = []
    oss_fuzz_dir = tmp_path / "oss-fuzz"
    (oss_fuzz_dir / "build" / "out" / "demo_opt").mkdir(parents=True, exist_ok=True)

    monkeypatch.setattr(phase2_setup.config, "RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr(phase2_setup.config, "OSS_FUZZ_DIR", str(oss_fuzz_dir))
    monkeypatch.setattr(phase2_setup, "resolve_vulnerable_commit", lambda entry: "deadbeef")
    monkeypatch.setattr(
        phase2_setup, "resolve_oss_fuzz_project_commit", lambda entry: "cafebabe"
    )
    monkeypatch.setattr(phase2_setup, "build_baseline_ossfuzz", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(phase2_setup, "restore_oss_fuzz_project", lambda *_args, **_kwargs: None)

    def fake_extract_source_from_build(_project, output_dir):
        harness = Path(output_dir) / "src" / "demo" / "fuzz" / "demo_fuzzer.cc"
        harness.parent.mkdir(parents=True, exist_ok=True)
        harness.write_text("int main() { return 0; }\n")
        return True

    def fake_download_seed_corpus(entry, experiment_dir):
        call_order.append("download")
        merged = Path(experiment_dir) / "seed_corpus" / "merged"
        merged.mkdir(parents=True, exist_ok=True)
        (merged / "seed").write_text("seed")
        return True

    def fake_optimize(source_dir, fuzz_target, diff_output_dir, **kwargs):
        call_order.append("optimize")
        merged = (
            tmp_path / "results" / "exp-osv" / "demo-CVE-TEST"
            / "seed_corpus" / "merged"
        )
        env = kwargs["codex_extra_env"]
        assert merged.is_dir()
        assert env["FUZZ_SOURCE_FOLDS_CORPUS_DIR"] == str(merged)
        assert env["FUZZ_SOURCE_FOLDS_OUT_DIR"] == str(
            oss_fuzz_dir / "build" / "out" / "demo_opt"
        )
        # Corpus policy: a real seed corpus is used as-is (no grow) -> duration 0.
        assert env["FUZZ_SOURCE_FOLDS_CORPUS_BUILD_DURATION"] == "0"
        assert "FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR" in env
        assert env["FUZZ_SOURCE_FOLDS_PROFILE_CPU"] == "3"
        Path(diff_output_dir).mkdir(parents=True, exist_ok=True)
        (Path(diff_output_dir) / "optimization.diff").write_text("diff")
        return True

    monkeypatch.setattr(phase2_setup, "extract_source_from_build", fake_extract_source_from_build)
    monkeypatch.setattr(phase2_setup, "prepare_optimized_project", lambda project: f"{project}_opt")
    monkeypatch.setattr(phase2_setup, "optimize_and_build", fake_optimize)
    monkeypatch.setattr(phase2_setup, "verify_crash_reproduction", lambda *_args, **_kwargs: {
        "baseline": True,
        "optimized": True,
    })
    monkeypatch.setattr(phase2_setup, "download_seed_corpus", fake_download_seed_corpus)
    # download-before-optimize test, not the replay gate: pass a real speedup.
    monkeypatch.setattr(phase2_setup, "run_replay_speedup",
                        lambda **_kw: {"replay_speedup": 1.5})

    entry = {
        "project": "demo",
        "cve": "CVE-TEST",
        "fuzz_target": "demo_fuzzer",
        "repo_url": "https://example.invalid/demo.git",
    }

    ok = phase2_setup.setup_cve_osv(entry, "exp-osv")

    assert ok is True
    assert call_order[:2] == ["download", "optimize"]


def test_setup_cve_arvo_fails_when_optimization_is_not_applied(
    monkeypatch, tmp_path
):
    class FakeArvo:
        def __init__(self, source_root):
            self.source_root = source_root

        def fetch_arvo_issue(self, _local_id):
            return {"id": 1}

        def get_arvo_fuzz_target(self, _issue):
            return "demo_fuzzer"

        def get_arvo_crash_type(self, _issue):
            return "crash"

        def download_arvo_poc(self, _issue, poc_dir):
            poc_path = Path(poc_dir) / "poc"
            poc_path.parent.mkdir(parents=True, exist_ok=True)
            poc_path.write_text("poc")
            return poc_path

        def build_arvo_with_source_intercept(self, _local_id, _issue):
            return self.source_root

    source_root = tmp_path / "captured"
    harness = source_root / "src" / "libvips" / "fuzz" / "demo_fuzzer.cc"
    harness.parent.mkdir(parents=True, exist_ok=True)
    harness.write_text("int main() { return 0; }\n")

    monkeypatch.setattr(phase2_setup.config, "RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr(
        phase2_setup, "_lazy_import_arvo", lambda: FakeArvo(source_root)
    )

    def fake_copy_arvo_output(_local_id, bin_dir):
        Path(bin_dir).mkdir(parents=True, exist_ok=True)
        (Path(bin_dir) / "demo_fuzzer").write_text("binary")
        return True

    monkeypatch.setattr(phase2_setup, "copy_arvo_output", fake_copy_arvo_output)
    monkeypatch.setattr(phase2_setup, "verify_poc_crash", lambda *_args, **_kwargs: True)
    monkeypatch.setattr(phase2_setup, "optimize_and_build", lambda *_args, **_kwargs: False)
    monkeypatch.setattr(phase2_setup, "download_seed_corpus", lambda *_args, **_kwargs: True)

    entry = {
        "project": "libvips",
        "cve": "CVE-TEST",
        "local_id": 1,
    }

    ok = phase2_setup.setup_cve_arvo(entry, "exp-test")

    assert ok is False


def test_setup_cve_arvo_writes_failure_metadata_when_baseline_build_fails(
    monkeypatch, tmp_path
):
    class FakeArvo:
        def fetch_arvo_issue(self, _local_id):
            return {"id": 1}

        def get_arvo_fuzz_target(self, _issue):
            return "demo_fuzzer"

        def get_arvo_crash_type(self, _issue):
            return "crash"

        def download_arvo_poc(self, _issue, poc_dir):
            poc_path = Path(poc_dir) / "poc"
            poc_path.parent.mkdir(parents=True, exist_ok=True)
            poc_path.write_text("poc")
            return poc_path

        def build_arvo_with_source_intercept(self, _local_id, _issue):
            return None

    monkeypatch.setattr(phase2_setup.config, "RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr(phase2_setup, "_lazy_import_arvo", lambda: FakeArvo())

    entry = {
        "project": "demo",
        "cve": "CVE-FAIL",
        "local_id": 1,
    }

    ok = phase2_setup.setup_cve_arvo(entry, "exp-fail")

    metadata_path = (
        tmp_path
        / "results"
        / "exp-fail"
        / "demo-CVE-FAIL"
        / "setup_metadata.json"
    )
    assert ok is False
    assert metadata_path.exists()
    metadata = json.loads(metadata_path.read_text())
    assert metadata["verification"]["baseline"] is False
    assert metadata["verification"]["optimized"] is False
    assert metadata["failure"]["stage"] == "baseline_build"
    assert "ARVO build failed" in metadata["failure"]["reason"]
    metadata_path = (
        tmp_path
        / "results"
        / "exp-test"
        / "libvips-CVE-TEST"
        / "setup_metadata.json"
    )
    if metadata_path.exists():
        metadata = json.loads(metadata_path.read_text())
        assert metadata["verification"]["optimization_applied"] is False
        assert metadata["verification"]["optimized"] is False


def _bins(tmp_path, opt_content="OPTIMIZED"):
    baseline = tmp_path / "baseline" / "bin"
    optimized = tmp_path / "optimized" / "bin"
    baseline.mkdir(parents=True); optimized.mkdir(parents=True)
    (baseline / "fuzzer").write_text("BASELINE")
    (optimized / "fuzzer").write_text(opt_content)
    return baseline, optimized


def test_reject_no_replay_speedup_reverts_when_no_speedup(tmp_path, monkeypatch):
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MIN_REPLAY_SPEEDUP", 1.0)
    baseline, optimized = _bins(tmp_path)
    ready, failure = phase2_setup._reject_if_no_replay_speedup(
        project="sleuthkit", cve="arvo-24893", optimization_ready=True,
        replay={"replay_speedup": 0.999},  # no speedup (slightly slower)
        baseline_bin_dir=str(baseline), optimized_bin_dir=str(optimized))
    assert ready is False
    assert failure["stage"] == "replay_no_speedup"
    assert (optimized / "fuzzer").read_text() == "BASELINE"  # reverted


def test_reject_no_replay_speedup_reverts_when_unmeasurable(tmp_path, monkeypatch):
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MIN_REPLAY_SPEEDUP", 1.0)
    baseline, optimized = _bins(tmp_path)
    # replay None (measurement crashed, e.g. libjxl SIGSEGV) -> not worth keeping
    ready, failure = phase2_setup._reject_if_no_replay_speedup(
        project="libjxl", cve="arvo-35172", optimization_ready=True, replay=None,
        baseline_bin_dir=str(baseline), optimized_bin_dir=str(optimized))
    assert ready is False
    assert failure["stage"] == "replay_no_speedup"
    assert "unmeasurable" in failure["reason"]
    assert "Candidate implementation rejected" in failure["reason"]
    assert "does not establish that the optimization hypothesis is exhausted" in failure["reason"]
    assert (optimized / "fuzzer").read_text() == "BASELINE"


def test_reject_no_replay_speedup_keeps_real_speedup(tmp_path, monkeypatch):
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MIN_REPLAY_SPEEDUP", 1.0)
    baseline, optimized = _bins(tmp_path)
    ready, failure = phase2_setup._reject_if_no_replay_speedup(
        project="yara", cve="arvo-3848", optimization_ready=True,
        replay={"replay_speedup": 1.35},
        baseline_bin_dir=str(baseline), optimized_bin_dir=str(optimized))
    assert ready is True
    assert failure is None
    assert (optimized / "fuzzer").read_text() == "OPTIMIZED"  # kept


def test_reject_no_replay_speedup_honors_margin(tmp_path, monkeypatch):
    # With a 2% margin, a 1.01x fold is not worth keeping.
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MIN_REPLAY_SPEEDUP", 1.02)
    baseline, optimized = _bins(tmp_path)
    ready, failure = phase2_setup._reject_if_no_replay_speedup(
        project="p", cve="c", optimization_ready=True,
        replay={"replay_speedup": 1.01},
        baseline_bin_dir=str(baseline), optimized_bin_dir=str(optimized))
    assert ready is False
    assert (optimized / "fuzzer").read_text() == "BASELINE"


def test_reject_no_replay_speedup_noop_when_not_ready(tmp_path):
    baseline, optimized = _bins(tmp_path)
    ready, failure = phase2_setup._reject_if_no_replay_speedup(
        project="p", cve="c", optimization_ready=False, replay=None,
        baseline_bin_dir=str(baseline), optimized_bin_dir=str(optimized))
    assert ready is False and failure is None
    assert (optimized / "fuzzer").read_text() == "OPTIMIZED"  # untouched


def test_reject_no_replay_speedup_partial_demands_wider_margin(tmp_path, monkeypatch):
    # A partial (crash-tolerant) measurement is weaker evidence: a 1.03x that
    # would pass the 1.02 clean gate is rejected under the 1.05 partial margin.
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MIN_REPLAY_SPEEDUP", 1.02)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MIN_REPLAY_SPEEDUP_PARTIAL", 1.05)
    baseline, optimized = _bins(tmp_path)
    ready, failure = phase2_setup._reject_if_no_replay_speedup(
        project="radare2", cve="arvo-10222", optimization_ready=True,
        replay={"replay_speedup": 1.03, "partial": True},
        baseline_bin_dir=str(baseline), optimized_bin_dir=str(optimized))
    assert ready is False
    assert failure["stage"] == "replay_no_speedup"
    assert "partial" in failure["reason"]
    assert (optimized / "fuzzer").read_text() == "BASELINE"  # reverted


def test_reject_no_replay_speedup_partial_kept_above_wider_margin(tmp_path, monkeypatch):
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MIN_REPLAY_SPEEDUP", 1.02)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MIN_REPLAY_SPEEDUP_PARTIAL", 1.05)
    baseline, optimized = _bins(tmp_path)
    ready, failure = phase2_setup._reject_if_no_replay_speedup(
        project="p", cve="c", optimization_ready=True,
        replay={"replay_speedup": 1.08, "partial": True},  # clears the 1.05 partial bar
        baseline_bin_dir=str(baseline), optimized_bin_dir=str(optimized))
    assert ready is True and failure is None
    assert (optimized / "fuzzer").read_text() == "OPTIMIZED"  # kept


def test_run_replay_speedup_rate_normalizes_partial(monkeypatch, tmp_path):
    # When both binaries crash (partial), speedup is rate-normalized by
    # executed_units so it stays fair even if the crash points differ slightly.
    diff_dir = tmp_path / "diff"
    fixed = phase2_setup._phase2_fixed_corpus_dir(diff_dir)
    fixed.mkdir(parents=True)
    (fixed / "a").write_text("aaaa")

    def fake_measure(*, out_dir, corpus_dir, fuzz_target, cpu, repeats,
                     seed, memory, shm_size, run_timeout, min_partial_units=0):
        # baseline: 2616 units in 9.34s; optimized: 2700 units in 9.25s (partial)
        if "baseline" in str(out_dir):
            return {"median_time_s": 9.34, "executed_units": 2616, "partial": True}
        return {"median_time_s": 9.25, "executed_units": 2700, "partial": True}

    result = phase2_setup.run_replay_speedup(
        diff_output_dir=diff_dir,
        baseline_bin_dir=tmp_path / "baseline" / "bin",
        optimized_bin_dir=tmp_path / "optimized" / "bin",
        fuzz_target="demo_fuzzer", experiment_dir=tmp_path / "exp",
        profile_cpu=2, repeats=3, measure_fn=fake_measure)
    assert result["partial"] is True
    expected = round((2700 / 9.25) / (2616 / 9.34), 4)  # rate ratio, not time ratio
    assert result["replay_speedup"] == expected


def test_bug_removal_is_recorded_not_reverted(tmp_path):
    """Bug survival is MEASURED, not enforced (2026-07-30 design spec).

    The gate that used to revert a bug-removing fold is gone: enforcing it tells
    you nothing about how often optimization removes bugs, and a gate the agent
    can observe is an oracle it can bisect against to localize the bug.
    """
    baseline = tmp_path / "baseline" / "bin"
    optimized = tmp_path / "optimized" / "bin"
    baseline.mkdir(parents=True)
    optimized.mkdir(parents=True)
    (baseline / "fuzzer").write_text("BASELINE")
    (optimized / "fuzzer").write_text("BUG_REMOVED")

    ready, record = phase2_setup._reject_if_optimization_removed_bug(
        project="lcms",
        cve="arvo-756",
        optimization_ready=True,
        baseline_reproduced=True,
        opt_crashes=False,  # optimized no longer reproduces the PoC
        baseline_bin_dir=str(baseline),
        optimized_bin_dir=str(optimized),
    )

    assert ready is True, "the fold must be kept, not rejected"
    assert record is not None
    assert record["stage"] == "optimized_poc_verify"
    assert record["outcome"] == "bug_removed"
    assert record["blocking"] is False
    # The optimized binary is left exactly as the optimizer built it.
    assert (optimized / "fuzzer").read_text() == "BUG_REMOVED"


def test_reject_keeps_optimization_that_still_crashes(tmp_path):
    baseline = tmp_path / "baseline" / "bin"
    optimized = tmp_path / "optimized" / "bin"
    baseline.mkdir(parents=True)
    optimized.mkdir(parents=True)
    (baseline / "fuzzer").write_text("BASELINE")
    (optimized / "fuzzer").write_text("OPTIMIZED")

    ready, failure = phase2_setup._reject_if_optimization_removed_bug(
        project="lcms",
        cve="arvo-756",
        optimization_ready=True,
        baseline_reproduced=True,
        opt_crashes=True,  # optimized still reproduces the PoC -> valid
        baseline_bin_dir=str(baseline),
        optimized_bin_dir=str(optimized),
    )

    assert ready is True
    assert failure is None
    assert (optimized / "fuzzer").read_text() == "OPTIMIZED"


def test_reject_noops_when_baseline_did_not_reproduce(tmp_path):
    baseline = tmp_path / "baseline" / "bin"
    optimized = tmp_path / "optimized" / "bin"
    baseline.mkdir(parents=True)
    optimized.mkdir(parents=True)
    (optimized / "fuzzer").write_text("OPTIMIZED")

    ready, failure = phase2_setup._reject_if_optimization_removed_bug(
        project="x",
        cve="CVE-x",
        optimization_ready=True,
        baseline_reproduced=False,  # no real bug to remove
        opt_crashes=False,
        baseline_bin_dir=str(baseline),
        optimized_bin_dir=str(optimized),
    )

    assert ready is True
    assert failure is None
    assert (optimized / "fuzzer").read_text() == "OPTIMIZED"


def test_claude_invocation_lifts_bash_tool_timeout(monkeypatch, tmp_path):
    captured = {}

    def fake_run_agent_cli(cmd, *, cwd, child_env, timeout, label, resume_cmd=None):
        captured["env"] = child_env
        captured["cmd"] = cmd
        captured["resume_cmd"] = resume_cmd
        return {"ok": True, "stdout": "", "stderr": "", "timed_out": False,
                "returncode": 0}

    monkeypatch.setattr(phase2_setup, "_run_agent_cli", fake_run_agent_cli)
    monkeypatch.delenv("BASH_MAX_TIMEOUT_MS", raising=False)
    monkeypatch.delenv("BASH_DEFAULT_TIMEOUT_MS", raising=False)

    phase2_setup._invoke_claude_capture(str(tmp_path), "optimize this", project="demo")

    env = captured["env"]
    # The default Claude Bash cap is 600000ms (10min) which forces the agent to
    # background long docker steps; we must lift it well above that.
    assert int(env["BASH_MAX_TIMEOUT_MS"]) > 600000
    assert int(env["BASH_DEFAULT_TIMEOUT_MS"]) > 600000

    # The initial cmd pins a --session-id; the resume cmd reuses that same id via
    # --resume so a usage-limit interruption continues the session, not restarts.
    cmd, resume = captured["cmd"], captured["resume_cmd"]
    assert "--session-id" in cmd
    sid = cmd[cmd.index("--session-id") + 1]
    assert resume is not None and "--resume" in resume
    assert resume[resume.index("--resume") + 1] == sid
    assert "--session-id" not in resume  # resuming, not creating


def test_run_agent_cli_continues_session_on_rate_limit(monkeypatch):
    # First call returns a session-limit notice; second (resume) succeeds.
    calls = []

    class R:
        def __init__(self, out, rc=0):
            self.stdout, self.stderr, self.returncode = out, "", rc

    seq = [R("You've hit your session limit · resets 2:50pm"),
           R("applied fold; done")]

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return seq[len(calls) - 1]

    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)
    monkeypatch.setattr(phase2_setup, "RATE_LIMIT_WAIT_SECS", 0)  # no real sleep

    res = phase2_setup._run_agent_cli(
        ["claude", "-p", "PROMPT", "--session-id", "abc"],
        cwd=".", child_env={}, timeout=None, label="Claude",
        resume_cmd=["claude", "-p", "NUDGE", "--resume", "abc"],
    )
    assert res["ok"] is True
    assert len(calls) == 2
    assert calls[0][:3] == ["claude", "-p", "PROMPT"]      # first = original
    assert "--resume" in calls[1]                           # retry = resume
    assert "NUDGE" in calls[1]


def test_honest_no_fold_not_flagged_low_confidence():
    # The agent denies a block; must NOT be treated as low-confidence.
    wolfssl = ("Cumulative speedup 1.00x. 1.00x is the honest, contract-compliant "
               "result - not a `BLOCKED_LOW_CONFIDENCE` (the pipeline, corpus, and "
               "profile all succeeded).")
    libxml2 = ("(Not `BLOCKED_LOW_CONFIDENCE`: corpus, profile, and build/smoke gate "
               "were all valid and usable - the result is a genuine 'no qualifying fold'.)")
    assert phase2_setup._codex_output_is_low_confidence(wolfssl, "") is False
    assert phase2_setup._codex_output_is_low_confidence(libxml2, "") is False


def test_genuine_blocked_status_is_flagged():
    assert phase2_setup._codex_output_is_low_confidence("BLOCKED_LOW_CONFIDENCE", "") is True
    assert phase2_setup._codex_output_is_low_confidence(
        "Status: BLOCKED_LOW_CONFIDENCE", "") is True
    # existing prose patterns still flag
    assert phase2_setup._codex_output_is_low_confidence(
        "Used the fallback static hotspot scan only.", "") is True


def test_is_rate_limited_catches_session_limit_even_on_exit_zero():
    from types import SimpleNamespace
    r0 = SimpleNamespace(returncode=0, stdout="You've hit your session limit · resets 2:50pm",
                         stderr="")
    assert phase2_setup._is_rate_limited(r0) is True
    ok = SimpleNamespace(returncode=0, stdout="all good, applied fold", stderr="")
    assert phase2_setup._is_rate_limited(ok) is False
    rl = SimpleNamespace(returncode=1, stdout="", stderr="429 Too many requests")
    assert phase2_setup._is_rate_limited(rl) is True


def _prebuild_env(tmp_path):
    return {
        "FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR": str(tmp_path / "baseline" / "out"),
        "FUZZ_SOURCE_FOLDS_CORPUS_DIR": str(tmp_path / "corpus"),
        "FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR": str(tmp_path / "fixed"),
        "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": str(tmp_path / "profiles"),
        "FUZZ_SOURCE_FOLDS_CORPUS_BUILD_DURATION": "0",
        "FUZZ_SOURCE_FOLDS_PROFILE_CPU": "0",
    }


def _write_hotspots(profile_dir, target_samples, total=None):
    """Stand in for the hotspots.json replay_fuzzer_profile.py writes."""
    profile_dir = pathlib.Path(profile_dir)
    profile_dir.mkdir(parents=True, exist_ok=True)
    total = total if total is not None else max(target_samples, 1) * 2
    (profile_dir / "hotspots.json").write_text(json.dumps({"totals": {
        "samples": total,
        "target_attributed": {"samples": target_samples},
        "outside_target": {"samples": total - target_samples}}}))


def _fake_scripts_dir(tmp_path, monkeypatch):
    sc = tmp_path / "scripts"
    sc.mkdir()
    (sc / "build_corpus.py").write_text("# stub")
    (sc / "replay_fuzzer_profile.py").write_text("# stub")
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SKILL_SCRIPTS_DIR", str(sc))
    # The profile builds afl-timer in the runner image first; no docker here.
    from lib import afl_timer
    monkeypatch.setattr(afl_timer, "ensure_timer", lambda image, cpu=None: afl_timer.TimerBinary(
        path=str(sc / "afl-timer"), version="", image_id="sha256:x"))
    return sc


def _proc(returncode=0, stderr=""):
    from types import SimpleNamespace
    return SimpleNamespace(returncode=returncode, stderr=stderr, stdout="")


def test_prebuild_sets_flag_and_runs_both_scripts_on_success(monkeypatch, tmp_path):
    _fake_scripts_dir(tmp_path, monkeypatch)
    # Isolate the corpus-build/profile mechanics from the mutation contract: no
    # mutation image in this env, so opt out of the required-mutation hard-fail.
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_REQUIRED", False)
    env = _prebuild_env(tmp_path)
    # fixed corpus is empty at the idempotent check, populated after build_corpus
    seq = iter([False, True])
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: next(seq, True))

    ran = []
    def fake_run(cmd, **kw):
        ran.append(cmd[1])
        # Stand in for what replay_fuzzer_profile.py writes. Without a
        # hotspots.json carrying enough target-source samples the prebuild
        # refuses the round -- a profile with no target samples means perf never
        # sampled the binary (it died before main, or perf missed the children).
        if "replay_fuzzer_profile.py" in cmd[1]:
            prof = pathlib.Path(env["FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR"])
            _write_hotspots(prof / "profile_once", 90000, 130000)
        return _proc(returncode=0)
    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)

    ok = phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer")
    assert ok is True
    assert env.get("FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS") == "1"
    assert phase2_setup.PREBUILD_FAILURE_KEY not in env
    assert any("build_corpus.py" in c for c in ran)
    assert any("replay_fuzzer_profile.py" in c for c in ran)
    status = json.loads((tmp_path / "profiles" / "prebuild_status.json").read_text())
    assert status["ok"] is True


def test_prebuild_refuses_a_profile_with_no_target_samples(monkeypatch, tmp_path):
    """The silent failure this guards: base-runner cannot load a target linked
    against the pinned LLVM's libc++, so it dies at exit 127 before main -- but
    `perf record` still exits 0 and writes a profile of the dynamic loader and
    the timing loop. Everything reports success and the optimizer would get a
    hotspot list with no target frames in it. The target-source sample floor
    catches it, and the round is a prebuild failure (no agent)."""
    _fake_scripts_dir(tmp_path, monkeypatch)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_REQUIRED", False)
    env = _prebuild_env(tmp_path)
    seq = iter([False, True])
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: next(seq, True))

    def fake_run(cmd, **kw):
        if "replay_fuzzer_profile.py" in cmd[1]:
            prof = pathlib.Path(env["FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR"])
            (prof / "profile_once").mkdir(parents=True, exist_ok=True)
            (prof / "profile_once" / "flat.txt").write_text(
                "# comment\n    13.60%  date  ld-2.31.so  [.] _dl_rtld_di_serinfo\n")
            _write_hotspots(prof / "profile_once", 3, 120000)
        return _proc(returncode=0)
    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)

    assert phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer") is False
    assert "FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS" not in env
    assert env[phase2_setup.PREBUILD_FAILURE_KEY].startswith("sanity:")
    assert "only 3 samples" in env[phase2_setup.PREBUILD_FAILURE_KEY]


def test_prebuild_profiles_in_the_prework_image_not_base_runner(monkeypatch, tmp_path):
    """The skill's scripts default to base-runner; the benchmark must point them
    at the image the binary was built in."""
    _fake_scripts_dir(tmp_path, monkeypatch)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_REQUIRED", False)
    env = _prebuild_env(tmp_path)
    env["PHASE2_PREWORK_IMAGE"] = "bench-aflpp/demo-arvo-1"
    seq = iter([False, True])
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: next(seq, True))

    envs = []
    def fake_run(cmd, **kw):
        envs.append((kw.get("env") or {}).get("FUZZ_SOURCE_FOLDS_RUNNER_IMAGE"))
        if "replay_fuzzer_profile.py" in cmd[1]:
            prof = pathlib.Path(env["FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR"])
            _write_hotspots(prof / "profile_once", 5000)
        return _proc(returncode=0)
    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)

    phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer")
    assert envs and all(e == "bench-aflpp/demo-arvo-1" for e in envs)


def test_prebuild_idempotent_when_corpus_and_profile_already_present(monkeypatch, tmp_path):
    _fake_scripts_dir(tmp_path, monkeypatch)
    env = _prebuild_env(tmp_path)
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: True)
    _write_hotspots(tmp_path / "profiles" / "profile_once", 5000)

    def boom(*a, **k):
        raise AssertionError("must not run scripts when corpus + profile are present")
    monkeypatch.setattr(phase2_setup.subprocess, "run", boom)

    ok = phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer")
    assert ok is True
    assert env.get("FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS") == "1"


def test_prebuild_reprofiles_a_resumed_corpus_without_a_usable_profile(monkeypatch, tmp_path):
    """A frozen corpus alone used to count as 'prebuilt' -- with no profile at
    all. The profile (hotspots.json + sample floor) must be present too."""
    _fake_scripts_dir(tmp_path, monkeypatch)
    env = _prebuild_env(tmp_path)
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: True)
    ran = []

    def fake_run(cmd, **kw):
        ran.append(cmd[1])
        _write_hotspots(tmp_path / "profiles" / "profile_once", 5000)
        return _proc(returncode=0)
    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)

    assert phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer") is True
    assert ran and all("replay_fuzzer_profile.py" in c for c in ran)


def test_prebuild_fails_without_fallback_when_build_fails(monkeypatch, tmp_path):
    _fake_scripts_dir(tmp_path, monkeypatch)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_REQUIRED", False)
    env = _prebuild_env(tmp_path)
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: False)
    monkeypatch.setattr(phase2_setup.subprocess, "run",
                        lambda cmd, **kw: _proc(returncode=1, stderr="boom"))

    ok = phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer")
    assert ok is False
    # No flag, and a recorded reason: the caller ends the round without an agent.
    assert "FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS" not in env
    assert env[phase2_setup.PREBUILD_FAILURE_KEY].startswith("corpus:")
    status = json.loads((tmp_path / "profiles" / "prebuild_status.json").read_text())
    assert status == {**status, "ok": False, "stage": "corpus"}


def test_prebuild_fails_when_the_profile_script_fails(monkeypatch, tmp_path):
    """e.g. the hotspot table could not be built: replay_fuzzer_profile.py exits
    non-zero, which is a prebuild failure (stage profile)."""
    _fake_scripts_dir(tmp_path, monkeypatch)
    env = _prebuild_env(tmp_path)
    env["FUZZ_SOURCE_FOLDS_PREBUILT_MUTATIONS"] = "1"
    live = tmp_path / "live"
    live.mkdir()
    (live / "m0").write_bytes(b"x")
    monkeypatch.setattr(phase2_setup, "_augment_corpus_with_mutations",
                        lambda e, t: str(live))
    monkeypatch.setattr(phase2_setup, "_freeze_corpus_snapshot",
                        lambda src, dst: (1, None))
    seq = iter([False])
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: next(seq, True))
    monkeypatch.setattr(phase2_setup.subprocess, "run", lambda cmd, **kw: _proc(
        returncode=1, stderr="HOTSPOT TABLE FAILED: no addr2line"))

    assert phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer") is False
    reason = env[phase2_setup.PREBUILD_FAILURE_KEY]
    assert reason.startswith("hotspots:") and "HOTSPOT TABLE FAILED" in reason
    assert env[phase2_setup.PREBUILD_STAGE_KEY] == "hotspots"
    assert "hotspots" in phase2_setup.DETERMINISTIC_PREBUILD_STAGES


def test_a_crash_in_mutation_augmentation_is_a_prebuild_failure(monkeypatch, tmp_path):
    """Only MutationAugmentationError (its own outcome) may escape the prebuild.
    An OSError there used to escape and kill the trial's optimizer for good."""
    _fake_scripts_dir(tmp_path, monkeypatch)
    env = _prebuild_env(tmp_path)
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: False)

    def boom(e, t):
        raise OSError("No space left on device")
    monkeypatch.setattr(phase2_setup, "_augment_corpus_with_mutations", boom)
    assert phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer") is False
    assert env[phase2_setup.PREBUILD_STAGE_KEY] == "mutations"
    assert "No space left" in env[phase2_setup.PREBUILD_FAILURE_KEY]

    def required(e, t):
        raise phase2_setup.MutationAugmentationError("no image")
    monkeypatch.setattr(phase2_setup, "_augment_corpus_with_mutations", required)
    with pytest.raises(phase2_setup.MutationAugmentationError):
        phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer")


def test_prebuild_timeout_and_exception_are_failures(monkeypatch, tmp_path):
    _fake_scripts_dir(tmp_path, monkeypatch)
    env = _prebuild_env(tmp_path)
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: True)

    def timeout(cmd, **kw):
        raise TimeoutExpired(cmd, 5)
    monkeypatch.setattr(phase2_setup.subprocess, "run", timeout)
    assert phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer") is False
    assert env[phase2_setup.PREBUILD_FAILURE_KEY].startswith("timeout:")

    def boom(cmd, **kw):
        raise OSError("disk full")
    monkeypatch.setattr(phase2_setup.subprocess, "run", boom)
    assert phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer") is False
    assert env[phase2_setup.PREBUILD_FAILURE_KEY].startswith("exception:")


def test_prebuild_passes_source_root_and_harness_to_the_profiler(monkeypatch, tmp_path):
    _fake_scripts_dir(tmp_path, monkeypatch)
    env = _prebuild_env(tmp_path)
    env["PHASE2_PROFILE_SOURCE_ROOT"] = "/src/demo"
    env["PHASE2_PROFILE_SOURCE_TREE"] = "/host/tree/demo"
    env["PHASE2_PROFILE_HARNESS"] = "/src/demo/fuzz/demo_fuzzer.c"
    env["PHASE2_PROFILE_EDITABLE_LIST"] = "/host/diff/editable_files.json"
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: True)
    cmds = []

    def fake_run(cmd, **kw):
        cmds.append(cmd)
        _write_hotspots(tmp_path / "profiles" / "profile_once", 5000)
        return _proc(returncode=0)
    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)

    assert phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer") is True
    cmd = cmds[0]
    assert cmd[cmd.index("--source-root") + 1] == "/src/demo"
    assert cmd[cmd.index("--source-tree") + 1] == "/host/tree/demo"
    assert cmd[cmd.index("--harness") + 1] == "/src/demo/fuzz/demo_fuzzer.c"
    assert cmd[cmd.index("--editable-list") + 1] == "/host/diff/editable_files.json"


def test_profile_sanity_floor_is_an_absolute_sample_count(monkeypatch, tmp_path):
    prof = tmp_path / "profile_once"
    monkeypatch.setattr(phase2_setup, "PHASE2_MIN_TARGET_SOURCE_SAMPLES", 500)
    _write_hotspots(prof, 499, 120000)
    ok, why = phase2_setup._check_profile_target_samples(prof, "demo_fuzzer")
    assert ok is False and "only 499 samples" in why
    _write_hotspots(prof, 500, 120000)
    assert phase2_setup._check_profile_target_samples(prof, "demo_fuzzer")[0] is True
    # No percentage gate: a 4% target-DSO share with plenty of target samples
    # (e.g. a large afl-showmap share) is still a valid profile.
    (prof / "dso.txt").write_text("    4.00%  demo_fuzzer\n    96.00%  afl-showmap\n")
    _write_hotspots(prof, 5000, 125000)
    assert phase2_setup._check_profile_target_samples(prof, "demo_fuzzer")[0] is True
    # Missing table = unusable profile (it is the agent's primary input).
    (prof / "hotspots.json").unlink()
    ok, why = phase2_setup._check_profile_target_samples(prof, "demo_fuzzer")
    assert ok is False and "hotspots.json" in why


def test_removed_target_dso_share_gate_is_gone():
    assert not hasattr(phase2_setup, "PHASE2_MIN_TARGET_DSO_SHARE")
    assert not hasattr(phase2_setup, "_profile_has_target_symbols")


def test_prebuild_hard_fails_when_mutation_required_and_no_image(monkeypatch, tmp_path):
    # New contract: with mutation required and no ARVO builder image, the prebuild
    # propagates MutationAugmentationError (no seed-only corpus is built).
    _fake_scripts_dir(tmp_path, monkeypatch)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_MUTATION_REQUIRED", True)
    env = _prebuild_env(tmp_path)  # no FUZZ_SOURCE_FOLDS_MUTATION_IMAGE
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: False)

    def must_not_run(*a, **k):
        raise AssertionError("build_corpus must not run when mutation capture is unavailable")
    monkeypatch.setattr(phase2_setup.subprocess, "run", must_not_run)

    with pytest.raises(phase2_setup.MutationAugmentationError):
        phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer")
    assert "FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS" not in env


def test_prebuild_fails_without_corpus_env(tmp_path):
    env = {"FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR": str(tmp_path)}  # missing the rest
    ok = phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer")
    assert ok is False
    assert "FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS" not in env
    assert env[phase2_setup.PREBUILD_FAILURE_KEY].startswith("env:")


def _optimize_and_build_harness(monkeypatch, tmp_path):
    """Run optimize_and_build up to the agent call, with the agent replaced by a
    tripwire. Returns (src_dir, diff_dir, agent_calls)."""
    src = tmp_path / "src" / "demo"
    (src / "fuzz").mkdir(parents=True)
    (src / "fuzz" / "demo_fuzzer.c").write_text(
        "int LLVMFuzzerTestOneInput(const char *d, long n) { return 0; }\n")
    agent_calls = []
    monkeypatch.setattr(phase2_setup, "_invoke_agent_capture",
                        lambda *a, **k: agent_calls.append(1) or {
                            "ok": True, "timed_out": False, "stdout": "", "stderr": ""})
    monkeypatch.setattr(phase2_setup, "_stage_project_fuzz_support", lambda *a: None)
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", False)
    return src, tmp_path / "diff", agent_calls


def test_optimize_and_build_never_starts_the_agent_when_prebuild_fails(monkeypatch, tmp_path):
    src, diff, agent_calls = _optimize_and_build_harness(monkeypatch, tmp_path)
    seen = {}

    def failing_prebuild(env, target):
        seen.update(env)
        env[phase2_setup.PREBUILD_FAILURE_KEY] = "sanity: only 3 samples"
        env[phase2_setup.PREBUILD_STAGE_KEY] = "sanity"
        return False
    monkeypatch.setattr(phase2_setup, "_prebuild_phase2_corpus_and_profile",
                        failing_prebuild)
    env = _prebuild_env(tmp_path)
    with pytest.raises(phase2_setup.PrebuildFailedError, match="only 3 samples") as ei:
        phase2_setup.optimize_and_build(
            str(src), "demo_fuzzer", str(diff), project="demo",
            build_fn=lambda: (True, ""), codex_extra_env=env,
            use_wrapper_validation=True)
    assert ei.value.stage == "sanity"
    assert agent_calls == [], "no agent session may start without the prebuilt profile"
    assert "No optimizer agent" in (diff / "prebuild_failed.txt").read_text()
    # The profiler is told where the project and its harness live in the image.
    assert seen["PHASE2_PROFILE_SOURCE_ROOT"] == "/src/demo"
    assert seen["PHASE2_PROFILE_HARNESS"] == "/src/demo/fuzz/demo_fuzzer.c"
    assert seen["PHASE2_PROFILE_SOURCE_TREE"] == str(src.resolve())
    # ... and which of its files are editable: the source-scope guard's own policy.
    listed = json.loads(Path(seen["PHASE2_PROFILE_EDITABLE_LIST"]).read_text())
    from lib.source_scope import editable_files
    assert listed == editable_files(src, harness=src / "fuzz" / "demo_fuzzer.c")


@pytest.mark.parametrize("empty_env", [None, {}])
def test_optimize_and_build_refuses_to_run_without_a_profiling_env(
        monkeypatch, tmp_path, empty_env):
    """An empty codex_extra_env used to skip the prebuild and start the agent
    with no corpus or profile ("build it yourself")."""
    src, diff, agent_calls = _optimize_and_build_harness(monkeypatch, tmp_path)
    with pytest.raises(phase2_setup.PrebuildFailedError):
        phase2_setup.optimize_and_build(
            str(src), "demo_fuzzer", str(diff), project="demo",
            build_fn=lambda: (True, ""), codex_extra_env=empty_env)
    assert agent_calls == []


def test_prompts_never_tell_the_agent_to_build_a_corpus_or_profile():
    for wrapper in (True, False):
        prompt = phase2_setup._make_apply_fuzz_source_folds_prompt(
            "fuzz/target.cc", use_wrapper_validation=wrapper, backend="claude")
        retry = phase2_setup._make_retry_prompt(
            "demo_fuzzer", "error", use_wrapper_validation=wrapper, backend="claude")
        for text in (prompt, retry):
            assert "Build the fixed corpus" not in text
            assert "fuzz the baseline" not in text
            assert "corpus build" not in text
            assert "hotspots.txt" in text
        assert "Never build or grow a corpus, run the fuzzer, or profile" in prompt


def test_setup_cve_arvo_records_bug_removal_and_keeps_the_fold(monkeypatch, tmp_path):
    """A fold that removes the bug is KEPT and recorded, not reverted.

    Bug survival is measured rather than enforced, so the fold still goes to
    phase 3 and the verdict is written to setup_metadata.json for phase 4 to
    separate "no finding because slower" from "no finding because the bug is
    not in the binary". The replay-speedup gate still runs -- it is unaffected."""
    source_root = tmp_path / "captured"
    harness = source_root / "src" / "libvips" / "fuzz" / "demo_fuzzer.cc"
    harness.parent.mkdir(parents=True, exist_ok=True)
    harness.write_text("int main() { return 0; }\n")

    class FakeArvo:
        def fetch_arvo_issue(self, _local_id):
            return {"id": 1}

        def get_arvo_fuzz_target(self, _issue):
            return "demo_fuzzer"

        def get_arvo_crash_type(self, _issue):
            return "crash"

        def download_arvo_poc(self, _issue, poc_dir):
            poc_path = Path(poc_dir) / "poc"
            poc_path.parent.mkdir(parents=True, exist_ok=True)
            poc_path.write_text("poc")
            return poc_path

        def build_arvo_with_source_intercept(self, _local_id, _issue):
            return source_root

    monkeypatch.setattr(phase2_setup.config, "RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr(phase2_setup, "_lazy_import_arvo", lambda: FakeArvo())

    def fake_copy_arvo_output(_local_id, bin_dir):
        Path(bin_dir).mkdir(parents=True, exist_ok=True)
        (Path(bin_dir) / "demo_fuzzer").write_text("BASELINE")
        return True

    def fake_optimize_and_build(_src, _target, diff_dir, **_kwargs):
        os.makedirs(diff_dir, exist_ok=True)
        with open(os.path.join(diff_dir, "optimization.diff"), "w") as f:
            f.write("--- a\n+++ b\n@@ fake fold @@\n")
        return True

    # Baseline crashes with the PoC; the optimized binary does not.
    def fake_verify(bin_dir, *_args, **_kwargs):
        return "optimized" not in str(bin_dir)

    replay_calls = []

    def fake_replay(*_args, **_kwargs):
        replay_calls.append(1)
        # key must match _reject_if_no_replay_speedup, which reads replay_speedup
        return {"replay_speedup": 1.5}

    monkeypatch.setattr(phase2_setup, "copy_arvo_output", fake_copy_arvo_output)
    monkeypatch.setattr(phase2_setup, "optimize_and_build", fake_optimize_and_build)
    monkeypatch.setattr(phase2_setup, "verify_poc_crash", fake_verify)
    monkeypatch.setattr(phase2_setup, "download_seed_corpus", lambda *_a, **_k: True)
    monkeypatch.setattr(phase2_setup, "run_replay_speedup", fake_replay)

    entry = {"project": "libvips", "cve": "CVE-REMOVED", "local_id": 1}

    ok = phase2_setup.setup_cve_arvo(entry, "exp-reject")

    assert ok is True, "a bug-removing fold is no longer a setup failure"
    assert replay_calls, "the replay-speedup gate must still run"
    metadata_path = (
        tmp_path / "results" / "exp-reject" / "libvips-CVE-REMOVED" / "setup_metadata.json"
    )
    metadata = json.loads(metadata_path.read_text())
    assert metadata["verification"]["baseline"] is True
    assert metadata["poc_verdict"] == "no_crash"
    assert "failure" not in metadata, "bug removal is not a blocking failure"
    # Nothing copied baseline over the optimized build. The fake build never
    # produces a binary, so under the OLD gate this path existed only because
    # the revert created it -- its absence is the evidence that no revert ran.
    optimized_bin = (
        tmp_path / "results" / "exp-reject" / "libvips-CVE-REMOVED"
        / "optimized" / "bin" / "demo_fuzzer"
    )
    assert not optimized_bin.exists() or optimized_bin.read_text() != "BASELINE"


def test_retry_prompt_passes_the_build_log_through_unscrubbed():
    """The retry prompt feeds the failed build's tail back to the agent as it
    is, sanitizer output included: the agent may see any bug the run has hit."""
    build_log = (
        "valid.c:120:5: error: use of undeclared identifier 'foo'\n"
        "==10==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7f\n"
        "SUMMARY: AddressSanitizer: stack-buffer-overflow /src/libxml2/valid.c:1279\n"
    )
    prompt = phase2_setup._make_retry_prompt("demo_fuzzer", build_log)
    assert "use of undeclared identifier" in prompt
    assert "valid.c:1279" in prompt


def test_retry_prompt_keeps_plain_compiler_errors():
    """Scrubbing must not blind the agent to its own compile break."""
    build_log = "parser.c:88:1: error: expected ';' after expression\n"
    prompt = phase2_setup._make_retry_prompt("demo_fuzzer", build_log)
    assert "expected ';' after expression" in prompt


# --- agent container cpuset (sandbox) -----------------------------------------

_HT80 = {c: frozenset({c % 40, c % 40 + 40}) for c in range(80)}


def _pertrial_cores(monkeypatch):
    import lib.core_lock as cl
    monkeypatch.setattr(phase2_setup.config, "ONLINE_TRIAL_CORES", "12-31")
    monkeypatch.setattr(phase2_setup.config, "ONLINE_OPTIMIZER_CORES", "2-11")
    monkeypatch.setattr(phase2_setup.config, "ONLINE_AGENT_CPUS", "")
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", True)
    monkeypatch.setattr(cl, "thread_siblings", lambda *a: _HT80)


def test_sandboxed_agent_gets_a_cpuset_off_trial_and_profile_cores(monkeypatch):
    """_invoke_agent_sandboxed -> run_sandboxed_optimizer(agent_cpus=...): the
    container's own cpuset, distinct from the broker's profile core."""
    import sandbox.session as s
    _pertrial_cores(monkeypatch)
    seen = {}
    monkeypatch.setattr(s, "run_sandboxed_optimizer",
                        lambda **kw: seen.update(kw) or {"ok": True})
    env = {"FUZZ_SOURCE_FOLDS_OUT_DIR": "/o", "FUZZ_SOURCE_FOLDS_CORPUS_DIR": "/c",
           "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": "/p",
           "PHASE2_PREWORK_IMAGE": "bench-aflpp/x-arvo-1", "FUZZ_TARGET": "t",
           "FUZZ_SOURCE_FOLDS_PROFILE_CPU": "4"}
    phase2_setup._invoke_agent_sandboxed("/src", "p", timeout=None, project="x",
                                         extra_env=env)
    assert seen["agent_cpus"] == "0-1,32-39"
    assert seen["cpu"] == 4


def test_optimizer_provenance_records_the_agent_cpuset(monkeypatch):
    _pertrial_cores(monkeypatch)
    assert phase2_setup.optimizer_provenance()["agent_cpus"] == "0-1,32-39"
    # Unresolvable -> recorded as an error, never raised out of provenance.
    monkeypatch.setattr(phase2_setup.config, "ONLINE_TRIAL_CORES", "0-39")
    assert phase2_setup.optimizer_provenance()["agent_cpus"].startswith("ERROR")
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", False)
    assert phase2_setup.optimizer_provenance()["agent_cpus"] is None


def test_agent_session_output_names_the_agent_cpuset(tmp_path):
    phase2_setup._save_agent_session_output(
        str(tmp_path), 1, {"ok": True, "timed_out": False, "stdout": "",
                           "agent_cpus": "0-1,32-39"})
    assert "[agent cpus] 0-1,32-39" in (tmp_path / "agent_attempt_1.txt").read_text()


def test_prebuild_live_mutations_skip_build_corpus_and_profile(monkeypatch, tmp_path):
    """Online rounds freeze the live mutations as-is and go straight to the
    profile. The profile step's env was once set only on the build_corpus
    branch, so every live round died on an unbound local and the agent had to
    build and profile on its own (libxml2 smoke, Oct 19)."""
    _fake_scripts_dir(tmp_path, monkeypatch)
    env = _prebuild_env(tmp_path)
    env["FUZZ_SOURCE_FOLDS_PREBUILT_MUTATIONS"] = "1"
    env["PHASE2_PREWORK_IMAGE"] = "prework:img"
    live = tmp_path / "live"
    live.mkdir()
    (live / "m0").write_bytes(b"x")
    monkeypatch.setattr(phase2_setup, "_augment_corpus_with_mutations",
                        lambda e, t: str(live))
    monkeypatch.setattr(phase2_setup, "_freeze_corpus_snapshot",
                        lambda src, dst: (1, None))
    seq = iter([False])
    monkeypatch.setattr(phase2_setup, "_dir_has_files", lambda d: next(seq, True))

    ran = []
    def fake_run(cmd, **kw):
        ran.append((cmd[1], kw.get("env", {}).get("FUZZ_SOURCE_FOLDS_RUNNER_IMAGE")))
        prof = pathlib.Path(env["FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR"])
        _write_hotspots(prof / "profile_once", 90000)
        return _proc(returncode=0)
    monkeypatch.setattr(phase2_setup.subprocess, "run", fake_run)

    assert phase2_setup._prebuild_phase2_corpus_and_profile(env, "demo_fuzzer") is True
    assert not any("build_corpus.py" in c for c, _ in ran)
    assert [img for c, img in ran if "replay_fuzzer_profile.py" in c] == ["prework:img"]


def _profile_cmd(monkeypatch, tmp_path, image, timer=None):
    from lib import afl_timer
    seen = []
    monkeypatch.setattr(afl_timer, "ensure_timer", timer or (
        lambda image, cpu=None: afl_timer.TimerBinary(
            path="/cache/afl-timer", version="", image_id="sha256:x")))
    monkeypatch.setattr(phase2_setup.subprocess, "run",
                        lambda cmd, **kw: seen.append(cmd) or _proc(returncode=1, stderr="x"))
    res = phase2_setup.run_baseline_profile(
        replay_profile="r.py", out_dir=str(tmp_path), corpus_dir="c",
        profile_dir=str(tmp_path), fuzz_target="t", min_sample_seconds=1, cpu=0,
        env={}, proc_env={"FUZZ_SOURCE_FOLDS_RUNNER_IMAGE": image})
    return (seen[0] if seen else None), res


def test_profile_replays_through_the_runner_images_afl_timer(monkeypatch, tmp_path):
    """The profiler gets the image's timer and the trials' -t; a FuzzBench
    image also the trials' harness argument, an ARVO one none."""
    cmd, _ = _profile_cmd(monkeypatch, tmp_path, "fb-aflpp/x")
    i = cmd.index("--afl-timer")
    assert cmd[i:i + 4] == ["--afl-timer", "/cache/afl-timer", "--exec-timeout-ms",
                            str(int(phase2_setup.config.AFL_TIMEOUT_FLAG))]
    assert cmd[cmd.index("--target-arg") + 1] == phase2_setup.config.FUZZBENCH_PERSISTENT_ARG
    cmd, _ = _profile_cmd(monkeypatch, tmp_path, "bench-aflpp/x-arvo-1")
    assert "--afl-timer" in cmd and "--target-arg" not in cmd


def test_profile_without_a_timer_fails_loudly(monkeypatch, tmp_path):
    from lib import afl_timer

    def no_timer(image, cpu=None):
        raise afl_timer.TimerBuildError("img carries no AFL++ source tree")
    cmd, (ok, stage, why) = _profile_cmd(monkeypatch, tmp_path, "img", timer=no_timer)
    assert cmd is None                                  # the profiler never ran
    assert (ok, stage) == (False, "profile") and "no AFL++ source" in why


@pytest.mark.parametrize("stderr,stage", [
    ("HOTSPOT TABLE FAILED: no addr2line", "hotspots"),
    ("RuntimeError: perf replay-profile failed after 2 attempts (last docker rc=125)",
     "profile-run"),
    ("target_libs.TargetLibsError: TARGET LIBS UNRESOLVED: the profiler image cannot "
     "load t: libfoo.so.1 (needed by /out/t; not in the target's image either)", "libs"),
    ("target_libs.TargetLibsProbeError: TARGET LIBS PROBE FAILED: ldd in the target's "
     "image failed twice (docker rc=125: ...)", "profile-run"),
    ("subprocess.TimeoutExpired: Command '['docker', 'run'...]' timed out", "timeout"),
    ("RuntimeError: replay-profile corpus is empty: /x", "corpus"),
    ("Traceback ... KeyError: 'x'", "profile"),
])
def test_profile_failures_are_staged_transient_or_deterministic(
        monkeypatch, tmp_path, stderr, stage):
    """Docker/perf trouble and timeouts are transient and never stop an
    optimizer; a table that cannot be built or a broken script is deterministic."""
    monkeypatch.setattr(phase2_setup.subprocess, "run",
                        lambda cmd, **kw: _proc(returncode=1, stderr=stderr))
    ok, got, why = phase2_setup.run_baseline_profile(
        replay_profile="r.py", out_dir="o", corpus_dir="c", profile_dir=str(tmp_path),
        fuzz_target="t", min_sample_seconds=1, cpu=0, env={})
    assert ok is False and got == stage
    transient = stage in phase2_setup.TRANSIENT_PREBUILD_STAGES
    assert transient != (stage in phase2_setup.DETERMINISTIC_PREBUILD_STAGES)
    assert transient == (stage in ("profile-run", "timeout", "corpus"))


def test_a_session_that_left_its_agent_running_touches_the_tree_no_further(monkeypatch, tmp_path):
    """docker could not confirm the agent gone: it may still be editing the
    tree, so no diff, build, reset or retry may happen -- the round ends with
    AgentNotRemovedError naming what is still there."""
    src, diff, _ = _optimize_and_build_harness(monkeypatch, tmp_path)
    monkeypatch.setattr(phase2_setup, "_prebuild_phase2_corpus_and_profile",
                        lambda env, target: True)

    def agent(*a, **k):
        (src / "edit.c").write_text("/* still being written */\n")
        return {"ok": False, "timed_out": True, "stdout": "", "stderr": "",
                "agent_container": "agent-1-abc", "agent_removed": False,
                "broker_leftovers": ["broker-1-2"]}
    monkeypatch.setattr(phase2_setup, "_invoke_agent_capture", agent)
    git = []
    inner = subprocess.run
    monkeypatch.setattr(phase2_setup.subprocess, "run", lambda cmd, **k: (
        git.append(cmd) if "git" in str(cmd[:1]) else None) or inner(cmd, **k))
    built = []
    with pytest.raises(phase2_setup.AgentNotRemovedError) as ei:
        phase2_setup.optimize_and_build(
            str(src), "demo_fuzzer", str(diff), project="demo",
            build_fn=lambda: built.append(1) or (True, ""),
            codex_extra_env=_prebuild_env(tmp_path), use_wrapper_validation=True)
    assert ei.value.containers == ["agent-1-abc", "broker-1-2"]
    assert built == [] and not (diff / "optimization.diff").exists()
    after_agent = git[[i for i, c in enumerate(git) if "commit" in c][-1] + 1:]
    assert not any(op in c for c in after_agent for op in ("reset", "clean", "diff"))
    assert (src / "edit.c").exists()


def test_an_unconfined_or_clean_session_reports_no_leftover_containers():
    assert phase2_setup._containers_left({"ok": True}) == []
    assert phase2_setup._containers_left(
        {"agent_container": "a", "agent_removed": True, "broker_leftovers": []}) == []


def test_standalone_phase2_installs_launcher_cleanup(monkeypatch, tmp_path,
                                                     launcher_cleanup_calls):
    """phase2_setup.main() is a launcher too (tests/conftest.py records the call)."""
    import sys
    manifest = tmp_path / "manifest.json"
    manifest.write_text("[]")
    monkeypatch.setattr(phase2_setup.config, "PHASE2_SANDBOX", True)
    monkeypatch.setattr(sys, "argv", ["phase2_setup.py", "--manifest", str(manifest),
                                      "--experiment-id", "e2"])
    with pytest.raises(SystemExit):          # an empty manifest builds nothing
        phase2_setup.main()
    assert launcher_cleanup_calls == ["e2"]


@pytest.mark.parametrize("dso_evidence", ["target", "build"])
def test_profile_sanity_diagnoses_zero_source_attribution(tmp_path, dso_evidence):
    prof = tmp_path / "profile_once"
    _write_hotspots(prof, 0, 30000)
    if dso_evidence == "target":
        (prof / "dso.txt").write_text("82.9%  demo_fuzzer\n17.1%  libc.so.6\n")
    else:
        path = prof / "hotspots.json"
        data = json.loads(path.read_text())
        data["totals"]["build_dso_samples"] = 25000
        path.write_text(json.dumps(data))
    ok, why = phase2_setup._check_profile_target_samples(prof, "demo_fuzzer")
    assert not ok
    assert "samples were collected but none mapped to target source" in why
    assert "symbolizer/file attribution" in why
    assert "almost certainly did not sample" not in why


def test_flat_names_keep_names_and_disambiguate_clashes_deterministically(tmp_path):
    from sandbox.broker import _SAFE_NAME_RE
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(); b.mkdir()
    files = [a / "x.xml", b / "x.xml", a / "we ird*name", b / "x.xml__2", a / "mut_00000007"]
    named = phase2_setup._flat_names(files)
    assert [n for _, n in named] == ["x.xml", "x.xml__2", "we_ird_name", "x.xml__2__2",
                                     "mut_00000007"]
    assert all(_SAFE_NAME_RE.match(n) for _, n in named)
    assert phase2_setup._flat_names(files) == named          # deterministic


def test_online_corpus_keeps_mutation_names_into_the_fixed_corpus(tmp_path):
    tuning = tmp_path / "tuning"
    tuning.mkdir()
    for n in ("mut_00000003", "mut_00000017", "mut_00029440"):
        (tuning / n).write_bytes(n.encode())
    env = {"FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": str(tmp_path / "profiles")}
    combined = phase2_setup._combine_seed_and_mutations(env, tuning, include_seeds=False)
    fixed = tmp_path / "fixed_corpus"
    count, capped = phase2_setup._freeze_corpus_snapshot(combined, fixed)
    assert count == 3 and not capped
    assert sorted(p.name for p in Path(combined).iterdir()) == \
        sorted(p.name for p in fixed.iterdir()) == ["mut_00000003", "mut_00000017",
                                                    "mut_00029440"]
    assert (fixed / "mut_00000017").read_bytes() == b"mut_00000017"


def test_standalone_combine_keeps_seed_names_and_suffixes_a_clashing_mutation(tmp_path):
    seeds, muts = tmp_path / "seeds", tmp_path / "muts"
    (seeds / "nested").mkdir(parents=True)
    muts.mkdir()
    (seeds / "a.bin").write_bytes(b"s1")
    (seeds / "nested" / "a.bin").write_bytes(b"s2")
    (muts / "a.bin").write_bytes(b"m1")
    (muts / "unit_00000000").write_bytes(b"m2")
    env = {"FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": str(tmp_path / "profiles"),
           "FUZZ_SOURCE_FOLDS_CORPUS_DIR": str(seeds)}
    combined = Path(phase2_setup._combine_seed_and_mutations(env, muts))
    got = {p.name: p.read_bytes() for p in combined.iterdir()}
    assert got == {"a.bin": b"s1", "a.bin__2": b"s2", "a.bin__3": b"m1",
                   "unit_00000000": b"m2"}


def test_capped_freeze_is_deterministic_and_keeps_names(tmp_path, monkeypatch):
    src = tmp_path / "src"
    src.mkdir()
    for i in range(50):
        (src / f"seed_name_{i:02d}" if i < 10 else src / f"mut_{i:08d}").write_bytes(b"x")
    a, b = tmp_path / "a", tmp_path / "b"
    assert phase2_setup._freeze_corpus_snapshot(src, a, max_units=12) == (12, True)
    assert phase2_setup._freeze_corpus_snapshot(src, b, max_units=12) == (12, True)
    names = sorted(p.name for p in a.iterdir())
    assert names == sorted(p.name for p in b.iterdir())
    assert set(names) <= {p.name for p in src.iterdir()}



def test_flat_names_stay_within_the_255_byte_name_limit_and_unique(tmp_path):
    a, b, c = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    long = "x" * 255
    files = [a / long, b / long, c / long]
    names = [n for _, n in phase2_setup._flat_names(files)]
    assert names[0] == long and len(set(names)) == 3
    assert all(len(n.encode()) <= 255 for n in names)
    assert names[1].endswith("__2") and names[2].endswith("__3")
    assert [n for _, n in phase2_setup._flat_names(files)] == names


def test_skill_flat_names_match_the_harness_rule(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "rfp", "skills/profile-once-fuzz-folds/scripts/real_fuzzer_profile.py")
    rfp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rfp)
    long = "y" * 255
    files = [tmp_path / "a" / long, tmp_path / "b" / long, tmp_path / "c" / "we ird"]
    assert [n for _, n in rfp.flat_names(files)] == \
        [n for _, n in phase2_setup._flat_names(files)]
