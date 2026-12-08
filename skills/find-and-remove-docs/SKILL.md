---
name: find-and-remove-docs
description: Use when optimizing fuzz-target-reachable project source for fuzzing throughput by finding and removing discovery-orthogonal computation (DOCs) — work that costs time but does not affect bug finding — against a harness-frozen corpus and a single harness-built profile (hotspots.txt), where the optimized build is a fuzzing-only copy that must keep every bug and every input-dependent path but may change output, logs, ordering, and coverage edges. For OSS-Fuzz throughput work where edits stay source-only and harnesses, shared fuzz support code, build scripts, Dockerfiles, and project metadata are off-limits, including wrapper-provided extracted historical trees validated through external build and smoke commands.
---

# Find and Remove DOCs

## What this skill does

Make an OSS-Fuzz target's project source execute faster — more executions per second — while
keeping everything that matters for finding bugs. A DOC (discovery-orthogonal computation) is work
that costs execution time but does not change whether a bug fires or which code the fuzzer can
reach. This skill finds such work in the hot code and removes or replaces it.

The method is deliberately one-shot. The first two steps are done by the harness before you start;
you never do them yourself:

1. (harness) A fixed corpus of the fuzzer's own inputs is **frozen**.
2. (harness) The baseline is profiled **once**, by `perf`-recording it *replaying* that frozen
   corpus, and ranked into `hotspots.txt`.
3. (you) Walk that single ranked hotspot list. For each candidate, run the change check below,
   apply a source change, rebuild, and keep it only if a deterministic replay of the same frozen
   corpus is measurably faster than the best time so far. Otherwise revert that implementation,
   diagnose it, and try a justified revision within the bounded search below before abandoning the
   idea.

Profiling and internal replay use the same frozen **tuning** input set, so their measurements
are comparable and reproducible. In online rounds this is the 75% tuning partition (possibly
proportionally sampled), not the full snapshot. A separate 25% held-out partition is reserved for
the host's final replay gate and is unavailable to you. Never request its inputs or results inside
the optimization loop, tune against it, or attempt to optimize the gate. An internal tuning win
must still pass the final held-out gate; it does not guarantee acceptance. Standalone phase 2
retains its existing single-corpus behavior.

**Never re-profile.** There is no refresh window, no evolving corpus, and no post-refresh clean pass
in this skill.

## The build you change is a fuzzing-only copy

Read this first. It decides what "keeping behavior" means in this skill.

The build you optimize is used only for fuzzing. It never ships to users. Every crash it finds is
checked again on the original, unmodified program. So two things about it matter, and nothing else:

1. **Bugs.** On any input, the changed build must crash exactly when the original crashes. It must
   not hide a crash the original has, and it must not add one the original lacks. Hangs, timeouts,
   and running out of memory count as crashes here.
2. **Paths.** On any input, every check whose outcome depends on the input must come out the same
   way as in the original, so the fuzzer is driven through the same decisions.

Everything else may change:

- output bytes, and the contents of buffers nobody reads;
- log, warning, and error-message text on stdout or stderr;
- the order of output, or of entries that no decision depends on;
- how many allocations happen, and where;
- the coverage edges themselves — how many there are and what they mean.

Output that only a person or some other program would see does not count, even if real users of
the library see it in normal builds. The fuzzer never sees it, and the original program still has
it.

## Two things decide every change

1. **The change check** (next section) decides whether a change is *allowed*. It overrides every
   other instruction here, including a caller asking for "aggressive mode."
2. **Replay time on the frozen corpus** decides whether an allowed change is *kept*. Speed is the
   only judge among allowed changes. The gate does not look at coverage.

The timing gate cannot rescue a change the check rejects, and the check cannot rescue a change that
does not get faster.

## The change check

Run it on every change before you time it. You cannot see the target's known bugs or the held-out
inputs, so you cannot test for a hidden bug. You have to reason it out from the code. This check is
how.

1. **List what the code produces.** Return values and out-parameters. Writes to memory that outlive
   the call. Early returns, error codes, aborts, and halts. Output.
2. **Find every reader of each item.** Follow each one through the code until it reaches one of:
   - a condition (`if`, a loop test, `switch`);
   - a write that a later condition reads;
   - a crash, abort, error return, or halt;
   - a place where it is thrown away: printed, logged, freed unread, overwritten unread, or only
     counted.
3. **Mark each reader.** It *decides* if it reaches one of the first three. It is *thrown away* if it
   reaches only the last.
4. **Compare.** The change is allowed only if every reader that decides gets exactly the same value
   as before, on every input the fuzzer could send. Passing on the saved inputs is not enough.
   Readers that throw the value away may get anything.
5. **Check what you remove.** Removing or replacing code also removes any crash inside it. Ask
   whether the removed code could crash on some input: a bad pointer, an out-of-bounds access, an
   overflow, deep recursion, or division by an input value. If it could, that crash is a bug the
   fuzzer could find. Keep that code running, or show it cannot crash.
6. **When in doubt, no.** If you cannot find every reader, or you are unsure about any step, the
   change is not allowed.

### Safety rules by kind of change

These follow from the check. They are reminders of how the check applies, not a list of things to
try.

- **Removing output.** Keep every check, early return, error code, and state change around it.
  Remove only the output. Anything the removed output code computes must pass step 5.
- **Reusing a result** (a cache, or work done once and reused). The reuse key must include
  everything the result depends on. If the key leaves out anything, the change is not allowed, even
  if every saved input passes. Work done once at startup may use only values that do not come from
  the fuzzer's input. Keep any error the original would raise. Anything kept from one input to the
  next must give exactly what a fresh computation would give for the current input, and must not
  grow without limit.
- **Replacing an algorithm or data structure.** Every reader that decides must get the same values,
  including the same choice between equal items. Do not make large inputs slow enough to time out,
  or make memory use unbounded. Either keep the original method above a size limit, or state the
  bound on input size that makes the new method safe.
- **Replacing a result with a fixed value.** Every reader of that result must be one that throws it
  away.
- **Changing anything used in more than one place** — a shared default, a common helper, a global.
  List every user and run the check for each one.

### Never

- Never skip, weaken, or short-circuit a check whose outcome depends on the input — not by deleting
  it, returning early, adding a flag, or an `#ifdef`. "Fuzz inputs are usually small" is not a
  reason.
- Never make behavior depend on a fuzzing-mode switch: `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`,
  `FUZZING_BUILD_MODE`, `LIB_FUZZING_ENGINE`, or any flag or macro that exists only in the fuzz
  build. Make a change for all builds, or not at all. A fuzz-only switch lets the fuzzer skip the
  very code it should test, and the timing gate will not notice.
- Never replace or wrap the allocator to avoid sanitizer checks. Every real allocation the target
  still makes must keep its sanitizer checks.

### The change record (required)

Write this record for every change you try, kept or not, before you time it:

```
change:        <file:function — one line on what you changed>
produces:      <the items from step 1>
readers:       <each reader: file:line — decides | thrown away — why>
removed code:  <can it crash on some input? no, because … | yes, so it still runs>
reuse key:     <if any: the key, and why it covers everything the result depends on>
other users:   <if shared code: how many, all listed and checked>
unsure about:  <nothing | what>
verdict:       ALLOWED | NOT ALLOWED — <which step decided it>
```

If `unsure about` is anything but `nothing`, the verdict is NOT ALLOWED.

A NOT ALLOWED verdict is a normal outcome. It is not a failed round.

## What you check, and what the system checks

You run in a sandbox. You cannot see the target's known bugs, and you cannot see the held-out
inputs. Build, smoke, replay, and mark-best run on the host; you request them.

**You do:**

- the change check and its record, for every change;
- the `fold_` naming and coverage suppression on every function you insert;
- staying inside scope;
- reacting when the host refuses a build, a smoke run, or mark-best.

**The system does — you cannot see or run these:**

- the crash check at mark-best: it re-runs the round's tuning inputs on your build and on the kept
  best, and refuses your build if any input crashes on one but not the other;
- the final check at the end of the round, on held-out inputs you never see.

After the campaign, the experiment also measures coverage and checks that known bugs still
reproduce. Those are measurements of the results. They do not protect anything during your round.

The crash check sees only the tuning inputs. A change that breaks a path, or hides a crash, only on
other inputs passes it. The change check is the only thing that catches that.

## Inserted functions: `fold_` naming and coverage suppression

Every function you **insert** must be excluded from coverage instrumentation *and* named so the
build can exclude it. Existing functions whose body you change but whose name and signature stay
the same keep their instrumentation.

Why: coverage-guided fuzzers keep inputs that hit new instrumented edges and steer mutation toward
them. An inserted helper adds edges that have nothing to do with the program under test, and pulls
the fuzzer toward your own code. The acceptance gate ignores coverage, so nothing downstream will
catch a missed suppression for you.

**Name every inserted function with the prefix `fold_`.** The harness supplies a denylist that
excludes `fun:fold_*` from instrumentation; under AFL++'s LLVM-PCGUARD mode this prefix is the only
mechanism verified to work. A helper without the prefix is instrumented whatever attributes it
carries. Do not edit build scripts to add a denylist. Where no denylist is in play and the engine is
AFL++ PCGUARD, keep inserted functions few and small, or put the new code into an existing
function's body instead.

Also apply both attributes directly to the definition (not the declaration), on their own lines
above the return type. Neither is enough alone:

- `no_sanitize("coverage")` suppresses upstream SanitizerCoverage — libFuzzer's mechanism.
- `annotate("afl_coverage_skip")` is AFL++'s documented marker.

```c
__attribute__((no_sanitize("coverage")))
__attribute__((annotate("afl_coverage_skip")))
static int fold_example(const struct item *it) {
    ...
}
```

The same two lines go above a C++ definition. If the compiler is older than clang 9 / gcc 9 and
rejects that spelling, fall back to `__attribute__((no_sanitize_coverage))`. If that is also
rejected, wrap only the inserted functions in
`#pragma clang attribute push (__attribute__((no_sanitize("coverage"))), apply_to = function)` …
`#pragma clang attribute pop`.

Do not put these attributes on functions that already existed, on the harness, or on functions whose
body you changed but whose name and signature are unchanged.

Before declaring a pass clean: list every function definition you added (from the source-only diff),
confirm each is named `fold_*` and carries the attributes, and record
`inserted_funcs_annotated: N/N`. If the build passes `-fno-sanitize-coverage=trace-pc-guard`
globally, note that no per-function suppression is needed.

## Direct Execution Contract

If the user asks to optimize OSS-Fuzz project source for fuzzing throughput with a single up-front
profile, or names this skill:

1. Start executing after validating inputs and environment.
2. Restrict repo-tracked edits to source and header files only: `.c`, `.cc`, `.cpp`, `.cxx`, `.h`,
   `.hh`, `.hpp`, `.hxx`.
3. Read the harness first and mark harness-owned code out of scope. Treat the harness file plus
   shared fuzz-only support code and wrappers (for example, files under a `fuzz/` directory) as
   harness code.
4. Do not edit harness code, `build.sh`, Dockerfiles, metadata, corpora, or project config unless
   the user explicitly expands scope.
5. Apply only changes the change check allows. Never introduce obvious UB, non-termination,
   deadlock, or invalid lifetimes.
6. Use the harness-built fixed corpus and its one profile (`hotspots.txt`), then iterate the ranked
   hotspots from that single profile. Never build or grow a corpus, fuzz to collect inputs, or
   profile anything yourself; if the corpus or profile is missing, output `BLOCKED_LOW_CONFIDENCE`
   and stop.
7. Rebuild and smoke-run after every accepted pass, and keep a change only if it beats the previous
   best replay time.
8. **Never re-profile.** Stop when the ranked hotspot list is exhausted or the safety cap is hit,
   then report the cumulative speedup.

## Required Inputs

Required arguments:

- `source_dir`
- `harness_path`

Required environment unless wrapper-provided validation commands fully replace the helper path:

- `OSS_FUZZ_PROJECT`
- `OSS_FUZZ_DIR`

If either required variable is unset, infer and export it before stopping:

1. Infer `OSS_FUZZ_DIR` by walking upward from `source_dir` until a directory contains both
   `projects/` and `infra/helper.py`.
2. Infer `OSS_FUZZ_PROJECT` from `source_dir` relative to `OSS_FUZZ_DIR`:
   - if `source_dir` is under `OSS_FUZZ_DIR/local/<name>` or `OSS_FUZZ_DIR/projects/<name>`, use
     `<name>`
   - otherwise use `basename(source_dir)` only when `OSS_FUZZ_DIR/projects/<basename(source_dir)>`
     exists
3. Export inferred values into the command environment before running helper scripts or Docker.
4. If either inference fails or is ambiguous, stop and report the exact missing variables plus the
   attempted inferred values.

Optional environment:

- `FUZZ_TARGET`
- `FUZZ_SOURCE_FOLDS_MODE`
- `FUZZ_SOURCE_FOLDS_OUT_DIR` — `/out` of the build under test (the optimized build)
- `FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR` — `/out` of the baseline build the harness profiled; anchors
  the baseline replay time
- `FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR` — the harness-frozen fixed corpus (read it, never write it)
- `FUZZ_SOURCE_FOLDS_TUNING_ALL_DIR` (online rounds) — all of the round's tuning inputs, read-only,
  including those that crash the binary the round started with, which are listed in
  `FUZZ_SOURCE_FOLDS_TUNING_ALL_CRASHERS`
- `FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR` — holds `profile_once/`, the harness-built profile
- `FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS` — `1` when the harness prebuilt the corpus and profile. They
  are always prebuilt; nothing in this skill builds them
- `FUZZ_SOURCE_FOLDS_REPLAY_REPEATS` — replay repeats for the timing gate (default `3`)
- `FUZZ_SOURCE_FOLDS_PROFILE_CPU`
- `FUZZ_SOURCE_FOLDS_BUILD_TIMEOUT`, `FUZZ_SOURCE_FOLDS_SMOKE_RUNS`, `FUZZ_SOURCE_FOLDS_SMOKE_SEED`,
  `FUZZ_SOURCE_FOLDS_RUN_TIMEOUT`
- `FUZZ_SOURCE_FOLDS_VALIDATION_MODE`, `FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND`,
  `FUZZ_SOURCE_FOLDS_BUILD_COMMAND`, `FUZZ_SOURCE_FOLDS_SMOKE_COMMAND`,
  `FUZZ_SOURCE_FOLDS_REPLAY_COMMAND` (acceptance-gate timing vs the kept best),
  `FUZZ_SOURCE_FOLDS_MARK_BEST_COMMAND` (record the current build as the new best, after a
  two-way crash check against the kept best),
  `FUZZ_SOURCE_FOLDS_WORK_DIR`

Harness-only — they configure how the harness builds the corpus and profile before you start.
You may see them; never act on them (no corpus building, no fuzzing, no profiling):

- `FUZZ_SOURCE_FOLDS_CORPUS_DIR`, `FUZZ_SOURCE_FOLDS_CORPUS_BUILD_DURATION`,
  `FUZZ_SOURCE_FOLDS_CORPUS_REPLAY_BUDGET`, `FUZZ_SOURCE_FOLDS_MAX_CORPUS_FILES`,
  `FUZZ_SOURCE_FOLDS_REPLAY_PROFILE_SECONDS`

Accepted but ignored — this skill profiles once on a fixed corpus, so it never deepens a corpus or
refreshes a profile:

- `FUZZ_SOURCE_FOLDS_EVOLVING_CORPUS_DIR`
- `FUZZ_SOURCE_FOLDS_REFRESH_PROFILE_DURATION`
- `FUZZ_SOURCE_FOLDS_BASELINE_PROFILE_DURATION` / `FUZZ_SOURCE_FOLDS_PROFILE_DURATION`

Defaults:

- mode: the change check applies in every mode. `FUZZ_SOURCE_FOLDS_MODE=aggressive` (or a caller
  asking for aggressive mode) means: take on larger and harder changes. It never relaxes the check.
- replay repeats: `3`
- stop rule: ranked hotspot list exhausted, or the safety cap (max cycles / wall-clock) is hit

If `source_dir` or `harness_path` is missing, ask once. If wrapper-provided validation commands are
absent and the helper-path environment is still missing after inference, stop and report the exact
missing variables.

## Bundled Resources

Harness-only scripts. They ship here because the harness runs them before you start. **Never run
them yourself**, and never reproduce what they do by other means (no corpus building, no fuzzing,
no profiling):

- `scripts/build_corpus.py` — grows and freezes a fixed corpus by fuzzing
- `scripts/replay_fuzzer_profile.py`, `scripts/hotspot_table.py` and `scripts/target_libs.py` — the
  one baseline profile and its `hotspots.txt` / `hotspots.json`

Reuse these bundled helper scripts rather than recreating their logic (paths are relative to this
skill directory):

- `scripts/replay_timing.py --out-dir <optimized-out> --baseline-out-dir <baseline-out> --corpus-dir <fixed-corpus> --fuzz-target <target> --repeats <n> [--cpu <cpu>] [--min-partial-units <k>]`
  - Prefers a clean full-corpus replay. If a *deterministic* corpus crasher (one the per-unit filter
    cannot catch — it only crashes deep in the batch, not in isolation) aborts every pass, it
    salvages a **partial** measurement: the replay *rate* (`executed_units / time`) over the prefix
    both binaries reach. Because the crash is deterministic, both binaries stop at the same unit, so
    the rate ratio stays apples-to-apples. The result then carries `replay_partial: true`; treat such
    a speedup as weaker evidence and demand a wider margin. `--min-partial-units` (default `0`) sets
    the floor below which a truncated run is too startup-dominated to trust.
- `scripts/verify_source_only_changes.py <backup_root>`

When wrapper-provided validation commands are absent, also reuse:

- `scripts/phase2_build_check.py <source_dir>` — build check only. Never pass `--run-fuzzer`: you
  never run the fuzzer; the harness runs the authoritative smoke after you finish

## Workflow

### 1. Validate prerequisites

1. Confirm `source_dir` exists and `harness_path` resolves from it.
2. Infer and export `OSS_FUZZ_DIR` / `OSS_FUZZ_PROJECT` if unset (see Required Inputs); stop if
   ambiguous.
3. Derive `fuzz_target` from `FUZZ_TARGET` if set, otherwise from the harness filename stem.
4. Treat missing `python3` as a blocker, and missing `docker` only when no wrapper-provided
   validation commands are set.
5. Resolve the **baseline binary** as `FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR` if set, otherwise
   `FUZZ_SOURCE_FOLDS_OUT_DIR`. The baseline binary is already built by the wrapper — never rebuild
   it for the baseline.
6. If `FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND` is set, treat it as the authoritative wrapper-provided
   sequential validation gate and do not require `phase2_build_check.py`.
7. If only `FUZZ_SOURCE_FOLDS_BUILD_COMMAND` and `FUZZ_SOURCE_FOLDS_SMOKE_COMMAND` are set, they are
   still sequential gates: never run them in parallel, because the smoke command depends on build
   artifacts from the build command.

### 2. Protect existing work

If `source_dir/.git` exists:

1. Do not rewrite commits or revert unrelated user edits.
2. Before each cycle, create a cycle-local backup root under
   `/tmp/find-and-remove-docs/<timestamp>/`.
3. Before editing any file in that cycle, save its pre-cycle contents into the backup root.
4. Use those backups to revert only that cycle's edits when validation or the timing gate fails.

If `source_dir/.git` does not exist:

1. Initialize a throwaway local git repo in `source_dir`.
2. Commit a baseline snapshot with a local throwaway identity.
3. Before each cycle, save a fresh backup of the previous-best source state. Restore only that
   cycle's changes from this backup when needed; the initial commit may predate accepted changes.

### 3. Use the fixed corpus (harness-built)

The harness has already frozen the fixed corpus into `FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR` before
this session started. **Never build, grow, filter, or re-freeze a corpus, and never fuzz to
collect inputs** — not with `scripts/build_corpus.py`, not by running the target in fuzzing mode,
not any other way. (The smoke run inside the step-7 validation gate is not fuzzing.)

1. Confirm the snapshot dir exists and is non-empty. If it is missing or empty, output
   `BLOCKED_LOW_CONFIDENCE` and stop.
2. **That snapshot is the fixed corpus for every later step.** The replay-timing gate replays
   exactly it.
3. When `FUZZ_SOURCE_FOLDS_TUNING_ALL_DIR` is set, use that folder for your own crash checks: it
   also holds the inputs that crash the binary the round started with (listed in
   `FUZZ_SOURCE_FOLDS_TUNING_ALL_CRASHERS`). The fixed corpus is the filtered set that timing and
   profiling use. Inputs named in a smoke or mark-best refusal are files in that folder.

### 4. Read the baseline profile (harness-built, once)

The harness has already profiled the baseline once, replaying the fixed corpus, into
`<FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR>/profile_once/`:

- `hotspots.txt` — the **primary ranking input**: every target-source function, ranked by the cost
  it causes (its own code plus the sanitizer, std-library/third-party, allocator, libc, and kernel
  work it triggers).
  `hotspots.json` holds the same table, every function with at least one sample.
- `children.txt` (inclusive call trees), `callgraph.txt` (callee view), `flat.txt` (self time),
  `dso.txt` (share by binary), `metadata.json` — for drilling into a candidate.

**Never profile anything yourself**: do not run `scripts/replay_fuzzer_profile.py`, `perf`, or any
other profiler, and never re-profile. If `hotspots.txt` is missing or empty, output
`BLOCKED_LOW_CONFIDENCE` and stop. (The other reports are for drilling down; work without any that
are missing.)

Persist a small `current_profile.json` recording the artifact dir plus the top `hotspots.txt` rows.
**This is the only profile.**

### 5. Build the ranked hotspot working set (once)

1. Take candidates from the **top rows of `hotspots.txt`**, in rank order. Each row is one
   target-source function. Its `caused%` is the share of all samples that function causes
   directly — its own code plus the sanitizer/coverage, std-library/third-party, allocator, libc and
   kernel work it triggers, but not the work of other target functions it calls — so it is the most
   a change confined to that function can save. The other columns split `caused%` by where the time
   lands (`self%`, `san/cov%`, `3rdp%`, `alloc%`, `libc%`, `kern%`, `other%`); `incl%` counts the
   function anywhere on the call chain.
2. The `ed` column says whether you can edit the row's file. `y`: it is in your tree and is a C/C++
   source or header. `n`: the code lives in a generated file (`hotspots.json` gives the reason in
   `edit_note`). Never edit a generated file; the next build regenerates it and your change silently
   disappears. Find the function's real source in your tree and change it there, or change the
   editable C/C++ code that calls it, includes it, or hands it data.
3. A candidate — one row, or a group of rows that one change fixes together — needs a `caused%`
   (summed, for a group) at least as large as the keep bar of the acceptance gate in step 7 (about
   1%). A smaller row enters only as part of such a group. A row with high `incl%` but low `caused%`
   is a wrapper; its cost is in the rows of the functions it calls.
4. Use `children.txt` and `callgraph.txt` only to drill into a chosen candidate — who calls it,
   what it calls, and the readers you need for the change check — and `flat.txt` for self-time
   detail. Do not rank from them: their top rows are wrappers (`LLVMFuzzerTestOneInput`, the
   top-level parse entry) and runtime code nobody can edit.
5. Keep these out of your edit targets: functions in the harness or shared fuzz-only support code;
   kernel, dynamic-loader, and system-library frames; sanitizer and coverage-runtime frames, in both
   C spellings (`__asan_*`, `__sanitizer_cov_*`) and C++-namespaced ones (`__asan::*`,
   `__sanitizer::*`, `__lsan::*`, `__ubsan::*`).
6. Skip candidates that require harness edits, changes to shared harness support code, or
   non-source-file changes unless the user explicitly expands scope.
7. Record each candidate with: exact source location, its `hotspots.txt` row (rank, `caused%`, the
   dominant column), and its change record. Assign a hypothesis ID to the proposed way of removing
   cost, and a separate variant ID to each concrete implementation. Record which cost each variant
   should remove.

### 6. Anchor the baseline replay time (once)

The acceptance gate compares every candidate against a kept **best** binary, timed side by side on
the same pass. The best starts as the round-start binary (online: the previous round's best), so you
do **not** build or time the untouched tree first.

1. With a wrapper-provided replay command (`FUZZ_SOURCE_FOLDS_REPLAY_COMMAND`, e.g. `fold-replay-time`
   in the sandbox): the host has already seeded the best, and the command reports `speedup_vs_best`
   for the current build measured now — there is no separate baseline-anchoring step. Skip to
   iterating.
2. Otherwise (helper-path fallback): run `scripts/replay_timing.py` on the fixed corpus for the
   **baseline binary** to record `baseline_median`, and set `previous_best = baseline_median` — the
   value the first cycle must beat. Use `--repeats` from `FUZZ_SOURCE_FOLDS_REPLAY_REPEATS`
   (default `3`) and `--cpu` from `FUZZ_SOURCE_FOLDS_PROFILE_CPU`.

### 7. Iterate the hotspots (bounded implementation variants per hypothesis)

For each ranked hypothesis, in order, try an initial implementation and up to **two meaningful
revisions** when justified by a concrete diagnosis, within the existing session deadline. A cycle
is one implementation variant, not the entire hypothesis. Build/smoke repair attempts share this
revision budget. Carry the ledger and spent budget into follow-up sessions; retries do not reset it.
There is no requirement to spend all attempts when no credible alternative remains.

For each variant:

1. Run the change check and write its record. If the verdict is NOT ALLOWED, do not apply the
   change; record why and move on.
2. Apply the source change. Every function you **insert** must be named with the `fold_` prefix and
   carry both coverage-suppression attributes on its definition; existing functions whose body you
   edit keep their instrumentation. See "Inserted functions" above.
3. Run `verify_source_only_changes.py` on the cycle's backup root; if it fails, revert the offending
   edits and rerun verification.
4. Validate build and smoke run through the selected gate: `FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND` if
   set; otherwise `FUZZ_SOURCE_FOLDS_BUILD_COMMAND` then, only after it succeeds,
   `FUZZ_SOURCE_FOLDS_SMOKE_COMMAND`; otherwise `phase2_build_check.py <source_dir>` (build only,
   no `--run-fuzzer`). A build or smoke failure rejects this implementation. Diagnose the error
   and repair it within the revision budget, or restore the previous-best source state. Never
   retain a crashing variant, or one the change check rejects, while exploring another
   implementation.
5. **Acceptance gate (vs the kept best).** The timing gate runs only on changes the check allowed;
   it cannot rescue one the check rejected. Time the current build:
   - With `FUZZ_SOURCE_FOLDS_REPLAY_COMMAND` (sandbox: `fold-replay-time`): it replays the current
     `/out` and the kept best side by side and reports `speedup_vs_best`. Keep the change only if
     `speedup_vs_best` is measurably above 1.0 — past run-to-run noise, roughly 1–2% or the observed
     jitter, whichever is larger. On keep, run `FUZZ_SOURCE_FOLDS_MARK_BEST_COMMAND` (sandbox:
     `fold-mark-best`) to record this build as the new best; on no improvement, revert this cycle and
     do **not** mark. Mark-best first runs a crash check of this build over the round's whole
     tuning set (unfiltered) and compares it with the kept best on the same inputs in the same
     order. The mark is refused if this build crashes on inputs the kept best does not, or no
     longer crashes on inputs the kept best crashes on (a removed crash hides a bug). The reply
     lists every such input, with sanitizer reports for the first few: this build's for a new
     crash, the kept best's for a removed one. A refusal means this change is not kept. It also
     means your change check was wrong somewhere: a reader you marked "thrown away" actually
     decides, or removed code could crash. Redo the check, correct the record, then revert or fix
     the change you made since the kept best (earlier kept changes stay), and build, smoke, time
     and mark again. Smoke warns early about new crashes on its sample the same way, so a crash it
     shows is your edit's.
   - Otherwise (helper-path fallback): run `replay_timing.py` on the fixed corpus for the optimized
     `/out` (`FUZZ_SOURCE_FOLDS_OUT_DIR`). Keep the change only if `optimized_median` is measurably
     below `previous_best` by the same margin; on keep set `previous_best = optimized_median`, else
     revert this cycle and leave `previous_best` unchanged.

   Do not gate on coverage. Coverage edges may change freely when a change is allowed.
6. **Diagnose before abandoning the hypothesis.** A disappointing replay measures this concrete
   implementation; it does not by itself disprove the proposed way of removing cost. Record:
   - **measurement uncertainty:** the apparent delta is within observed jitter or timing failed.
     Use only bounded confirmation with the same fixed corpus and measurement settings; never
     keep repeating an unchanged binary until a favorable sample appears. Unresolved uncertainty
     is not a win.
   - **implementation unsuccessful:** identify a concrete cause, such as added allocation,
     copying, dispatch, or bookkeeping that offsets the removed work, or a fast path that fails
     to eliminate the intended work. Inspect source, existing call trees, and available compiler
     output; do not invent new profiles. If a specific revision addresses the cause and enough
     opportunity remains, restore the previous-best state and implement that revision.
   - **hypothesis exhausted:** existing evidence shows insufficient removable cost to clear the
     gate, no allowed implementation is available, or no justified alternative remains. Record the
     evidence; one slow variant alone is insufficient to establish this status.
7. Move to the next ranked hypothesis when it is exhausted or its variant/time budget is reached.
   Record unfinished ideas as **budget deferred**, including the best remaining revision and why
   it was not tested; do not report them as disproved. Preserve every earlier accepted change when
   restoring a variant, using a fresh previous-best backup for each cycle (also in a throwaway
   repo: do not restore the round-start snapshot over accepted work). A successful variant may
   be refined within the same budget, but every revision must beat the current kept best
   (`speedup_vs_best` above the noise margin, then marked), or the new `previous_best` on the
   helper path.
8. **Never re-profile**, change the fixed corpus, loosen the change check or scope rules, or lower
   the timing threshold to rescue a hypothesis. Continue using the same single profile.

### 8. Stop

Stop when every eligible hypothesis is exhausted or has a retained implementation with no
justified revision left, or when the session deadline or variant budget prevents further work.
Allow at most three implementation variants per hypothesis (initial plus two revisions), rather
than counting one failed cycle as an exhausted hotspot. Mark any untested or still-promising
hypotheses as budget deferred when a cap is reached. The replay acceptance gate remains strict.

## Scope rules

1. Do not edit harness-owned code, including shared fuzz-only support code or wrappers, unless the
   user explicitly expands scope.
2. Do not remove or freeze the primitive the harness is directly fuzzing.
3. Edit only C/C++ source and header files in the tree; never a generated file.

## Completion Criteria

Finish only when all are true:

1. the ranked hotspot list is exhausted or the safety cap was reached
2. source-only verification succeeds on the accumulated final tree
3. the selected final build succeeds
4. the wrapper's smoke run, when one is provided, succeeds through the selected validation gate
5. every change you tried has a change record, and every skipped, narrowed, or reverted
   implementation and every hypothesis stop reason is documented

## Reporting

Report:

1. **fixed corpus** — file count and median/maximum unit size of the harness-built corpus
2. **the single profile** — the `hotspots.txt` header split (target-attributed vs outside target)
   and the top rows you worked from
3. **headline cumulative speedup** — `baseline_median`, `final_optimized_median`, and
   `cumulative_speedup = baseline_median / final_optimized_median` as a multiplier and a percent
4. **per-variant table** — hypothesis/variant IDs, hotspot, intended cost removed, change-check
   verdict, kept or reverted, `speedup_vs_best` (or `previous_best → this_median` on the helper
   path), delta, diagnosis, and revision rationale
5. **changed files** — with each kept change's full change record
6. **hypothesis outcomes** — distinguish implementation unsuccessful, hypothesis exhausted,
   and budget deferred; include evidence and any untested next revision
7. source-only verification status, and `inserted_funcs_annotated: N/N`
8. final build status, and whether it used wrapper-provided commands or the OSS-Fuzz helper path
9. final harness smoke-run status
10. whether the stop condition was list-exhausted or cap-reached

If the harness-built fixed corpus is missing or empty, or the profile's `hotspots.txt` is missing
or empty, output `BLOCKED_LOW_CONFIDENCE` instead of claiming success.
Never build a corpus or profile to make up for it.
