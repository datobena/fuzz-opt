# Brief: time replays inside the container, compare against the kept binary

Two changes to how fold speed is measured. Repo `/home/sefcom/fuzz-opt`, branch `feat/aflpp-sandboxed-optimizer`.

## Why
- Both timers (`sandbox/broker.py` `_timed_replay`, `lib/afl_replay.py` `measure_binary`) time the whole `docker run`. Container start-up (~0.37 s of a 0.6 s zlib pass, more under load) is inside the number: it compresses speedups toward 1.0 and adds noise. zlib test: whole-run timing 1.04x with 2.0% pair noise; timed inside the container 1.11x with 0.4%.
- The agent's timer compares each candidate to a scaled number: candidate × anchor / reference, where the reference is the session's first build and the stored "previous best" is an old number. That uses 4 timings per comparison instead of 2, assumes drift scales both binaries equally, and keeps a selection-biased (lucky) best. Timing the kept best binary side by side with the candidate fixes all three for the same number of passes.

## Change 1: timer inside the container (both timers)
- In `_replay_command` (`sandbox/broker.py:328`), wrap afl-showmap in the `bash -lc` string: `s=$(date +%s%N); <afl-showmap ...>; rc=$?; e=$(date +%s%N); echo "__REPLAY_NS__ $((e-s))" >&2; exit $rc`. The exit code must stay afl-showmap's.
- Add one shared parser in `broker.py`. Use it in `_timed_replay` (L669) and `measure_binary` (`lib/afl_replay.py:37`). A missing marker counts as a failed measurement (None / raise, like the existing "coverage of"/"Captured" check). Never fall back to the outer wall time.
- Keep the outer wall time for the audit log and result dicts only (e.g. `outer_s`). Add `"timer": "in-container"` to `measure_binary`'s result so analyses can tell new runs from old.
- Out of scope: running all passes in one container.

## Change 1b: gate alternates baseline and candidate
- **Today:** `run_replay_speedup` (`phase2_setup.py:1868-1869`) calls `measure` on the baseline (all repeats), then on the candidate (all repeats). The online gate reaches it via `phase3_online.py:1896`.
- **New:** on the afl-showmap path, run the repeats as pairs (baseline, candidate, then candidate, baseline, ...). Set `replay_speedup` = median over pairs of baseline_i / candidate_i. Add an interleaved helper next to `measure_binary` in `lib/afl_replay.py`.
- **Keep the same:**
  - the result shape (`baseline` / `optimized` dicts with `median_time_s`, `times_s`, `time_spread_pct`, `executed_units`), plus the per-pair ratios
  - the `partial` / capped-snapshot handling: both binaries replay the same snapshot, so the per-pair ratio stays valid
  - `_record_replay_rate`
- **Unchanged:** the legacy `measure_fn` / libFuzzer path and the noise-floor caller (`phase3_online.py:2756`). The noise floor gets the inner timer through `measure_binary`.

## Change 2: agent compares against its kept best binary (broker)
- Replace the reference/anchor machinery (`BrokerContext.baseline_ref_dir`, `ref_ready`, `ref_anchor_s`, `_capture_reference`, the anchor math in `_run_replay` L688-745) with a `best_dir`.
- Seed `best_dir` at session start by copying the round's current best binary (`previous_best_bin` in `phase3_online.py`, L1096/L1483). Plumb it through the phase-2 agent call (`phase2_setup.py:2878-2928`) into `run_sandboxed_optimizer` (`sandbox/session.py:499`, BrokerContext built ~L563-581). With no seed (non-online path), the first successful build becomes best, as today.
- New op `mark_best`, plus an agent tool `sandbox/agent_tools/fold-mark-best` shaped like `fold-build`. It copies the current `/out` into `best_dir`.
  - Refuse it (ok False, with the reason) unless the last ops were: a successful build, then smoke ok, then `replay_time` on that same build, with no build since.
  - Log every mark to `broker_audit.log`.
  - The agent still sends no paths; the op set stays a closed enum.
- `replay_time`, each repeat: time best and candidate back to back and alternate the order (B,C then C,B ...). Hold `core_lock` as now.
  - Reply: `{"ok", "speedup_vs_best": median(best_i / cand_i), "seconds": median(cand), "best_seconds": median(best), "repeats"}`.
  - Write the per-pair raw times to the audit log.
- Remove the `FOLD_BRACKET_REPLAY` env var (`sandbox/session.py:565-567`). Nothing sets it, and its "off" mode would bring back the stored-number comparison.

## Change 3: agent instructions
Update to the new contract.
- **Where:**
  - `skills/profile-once-fuzz-folds/SKILL.md` §6 (L374-378), §7 step 4 (L402-409), L429, L489
  - `references/fuzz_fold_heuristics.md` L558
  - `_IMPLEMENTATION_SEARCH_POLICY` (`phase2_setup.py:2465`)
  - the `fold-replay-time` docstring
- **Contract:**
  - The best starts as the round-start binary, so don't build the untouched tree first.
  - `fold-replay-time` reports the speedup of the current build against the kept best, measured now, side by side.
  - Keep a fold only if `speedup_vs_best` clears noise: the same "roughly 1–2% or observed jitter" wording as today. Then run `fold-mark-best`. On reject, restore the source and don't mark.
- **Do not change:** the noise wording, `PHASE2_MIN_REPLAY_SPEEDUP` (1.02), sanitizer env, afl-showmap flags, corpora, repeats defaults, or the profiler.

## Rules
- **Git:** do not commit. Never run `git checkout`, `git stash` or `git reset`.
- **No campaigns or smoke runs.**
  - Unit tests: update `tests/test_sandbox_broker.py` and any test touching `baseline_ref` (`tests/test_plot_charge_attribution.py`). Add tests for marker parsing, missing marker → failure, the `mark_best` guard, the alternating per-pair ratio, and seeding.
  - The unit tests mock docker, so they can't prove the marker really comes out of a real container. Besides them, run exactly one real measurement with docker: the new interleaved gate helper on two existing zlib binaries.
    - Binaries: `results/online-24h-cov-zlib-20261031-2220/zlib-fuzzbench-900003/baseline/bin` vs `.../optimized/online/trials/trial_00/iter_01/bin`
    - Corpus: `.../trial_00/iter_01/corpus/gate`. Image: `bench-aflpp/zlib-arvo-900003`.
    - Run on core 40 at `nice -n 19` with `-m 4g`, one container at a time. That is about 1 minute of CPU.
    - Expect a speedup near 1.11x, inner times around 0.2 s, and outer times around 0.6 s.
    - Nothing else that starts containers.
- **Leave the known docker-timeout container leaks alone.** Match the surrounding code's style and comment density.
- **Report:** files changed, test results, the real-check numbers, and anything you were unsure of or left undone.

## Auditor checks (second agent)
- Inner time used everywhere a decision is made; a missing marker fails loudly.
- Exit code unchanged.
- `mark_best` can't mark an untested or unsmoked build.
- Best is seeded from `previous_best_bin` on the online path.
- In both the broker and the gate, the ratio is computed per pair with alternating order.
- `FOLD_BRACKET_REPLAY` is gone.
- Threshold and noise wording unchanged.
- No commits; tests pass.
