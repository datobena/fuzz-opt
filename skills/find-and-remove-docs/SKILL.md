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
  bound on input size that makes the new method safe and the worst case at it. Our campaigns run
  AFL++ with no `-G`, so the engine cap is 1 MB (`MAX_FILE`) and the timeout is 1 s (`-t 1000`): at
  1 MB a linear scan is about 10^6 short steps, about a millisecond; a quadratic one times out.
  - *Tie-break trap:* Dijkstra and A\* both return a shortest path, but not always the same one when
    two are equally short. If a later branch reads the path and not just its length, the swap is NOT
    ALLOWED unless it picks the same path.
  - *Order:* if a decision reads iteration order, keep it. Never let it depend on pointer values
    (ASLR is on), time, or a random hash seed.
- **Replacing a result with a fixed value.** Every reader of that result must be one that throws it
  away. This covers time, clocks, random numbers, random keys, and `getpid` under a fork server.
  A timestamp that is only printed qualifies. A frozen value that reaches a condition, a check, a
  timeout, or cleanup is NOT ALLOWED, even though the original value was random. Never stub a lock,
  clock, random source, or system call just because it is hot; each one gets the full check.
- **Changing how memory is allocated.** Allocations may move, merge or be recycled. Any allocation
  you still make goes through the allocator the site already calls; where that allocator counts,
  limits or injects failures, change none of its allocations (it decides on the count). C++
  `new`/`delete` sites, if you pool them at all, call `operator new`/`operator delete` through the
  pool, not `malloc`/`free`. ASan must still report every overflow, use-after-free, double free and
  bad free the original reports, and a read of never-written bytes must see what it saw: ASan's
  `malloc` sets the first min(n, 4096) bytes to `0xbe` (`calloc` to 0). A lost report is a hidden
  crash (Bugs rule): NOT ALLOWED. In storage you lay out yourself (an inline buffer, merged
  allocations), start each `n`-byte object on a 16-byte boundary, as `malloc` does, with at least
  max(32, n + 16) poisoned bytes before and after it; ASan's own gap reaches up to that (24 B after
  40 B, 120 B after 200 B). Say how ASan still reports it in `removed code`.
  - *Inline buffer instead of an exact-size heap block* (shape c). Take the inline path only when
    the buffer holds that head and tail around `n`; poison both and fill with `0xbe`. `buf` must not
    escape: nothing frees, reallocs or keeps it past the call (otherwise a heap use-after-free
    becomes a stack-use-after-return or a bad free). The spill `malloc` must still be able to fail
    where the original's could.
  - *Merged allocations* (shape d): one fixed layout with one lifetime, not an arena. Merge only
    pieces the original frees together and that nothing frees or reallocs separately; otherwise a
    piece the original freed early stays valid. Give every piece the head, tail (the last piece's
    included) and fill above. Any other merge is NOT ALLOWED.
  - *Arenas*, meaning many objects handed out over time from one block (recycled, or freed with an
    owner), are NOT ALLOWED: they can hide overflows into neighbouring objects, hide leaks from
    LeakSanitizer, and change overflow and double-free labels.
  - *Pools* (class 6) are a suggestion, not a requirement: decide whether pooling removes
    discovery-orthogonal work for this target. ASan's `malloc`/`free` pair costs about 260-285 ns,
    much of it report stacks and general allocator work that decide nothing; a minimal pool costs
    about 35 ns but drops checks, and `scripts/pool_sketch.h`, which keeps them, about 90-110 ns.
    Reuse starts only after about 66 MB of pooled releases in one process, and each timing-gate pass
    starts a fresh fork server, so the gate sees the full gain only when one pass releases far more
    than that; a cold pool still measured about 15% cheaper (232 vs 275 ns). Don't bother when the
    sites you would redirect hold under about 5% of the allocator column; n is under 16 (the queued
    chunks take about 140 MB at n = 40, 400 MB at n = 8 and 3 GB at n = 1, in a 4 GB container, and
    an OOM is a crash); the type is freed at many or untraceable sites; its size varies; more than
    one thread allocates it; or the target's children restart every 1,000-3,000 execs.
    The only allowed shape is the sketch's: real `malloc(n)` chunks of one fixed size per pool,
    queued on release under ONE released-bytes counter shared by every pool, and handed out again
    only after 66 MB of requested bytes were released after them; never flushed per input or when
    idle. A hand-out unpoisons exactly `n` bytes and sets the first min(n, 4096) to `0xbe` (0 at
    calloc sites). Double, interior, foreign, global and stack releases reach ASan or the real
    `free()`, never `abort()`. A queued chunk that a plain `free()` released behind the pool's back
    is reported or dropped only when the pool reaches that entry, 66 MB or more later and on another
    input (so the report will not reproduce), or never; this does not replace routing every free.
    Pool only sites that always request exactly `n` bytes; `fold_realloc` sends any other size,
    unchanged, to `malloc`. The sketch's ASan-only `#if` (the ownership test; without ASan the pool
    is a pass-through) changes no decision, so it is not a fuzzing-mode switch. Route every malloc,
    free and realloc of the type through `fold_alloc`, `fold_free` and `fold_realloc`; list them and
    every `malloc_usable_size` site in `readers` (one you cannot trace makes it NOT ALLOWED). One
    thread or a lock; no address-taken local in the pool's functions.
    Before timing, run `scripts/pool_selftest.sh <file> <n>` for each pooled size. It copies the
    block between `FOLD_POOL_BEGIN` and `FOLD_POOL_END` out of the source tree, builds it alone
    under ASan as C or C++, and runs 20 cases: 14 planted bugs and 6 behaviour checks (about
    10-30 s). Any FAIL is NOT ALLOWED. A SKIP means a check could not run there (LeakSanitizer or
    objdump missing): it went untested, which is neither a pass nor a failure. A use of a queued
    chunk reports `use-after-poison`: allowed, crashes are re-checked on the original.

  Use `ASAN_POISON_MEMORY_REGION` / `ASAN_UNPOISON_MEMORY_REGION` (`<sanitizer/asan_interface.h>`).
  Both compile to nothing without ASan and change no decision, so they are not a fuzzing-mode
  switch. A hit on poisoned bytes reports `use-after-poison`, still a crash at the same access.
  Unpoison only bytes of your own inline, pooled or merged storage that the original handed out as
  valid, or that you poisoned yourself and are releasing (gcc builds keep stack poison after
  return); never memory ASan itself poisoned or that you passed to `free()`. Never turn ASan off
  (see "Never").
- **Changing anything used in more than one place** — a shared default, a common helper, a global.
  List every user and run the check for each one.

### Never

- Never skip, weaken, or short-circuit a check whose outcome depends on the input — not by deleting
  it, returning early, adding a flag, or an `#ifdef`. "Fuzz inputs are usually small" is not a
  reason.
- Never make behavior depend on a fuzzing-mode switch: `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`,
  `FUZZING_BUILD_MODE`, `LIB_FUZZING_ENGINE`, or any flag or macro that exists only in the fuzz
  build. Make a change for all builds, or not at all. A fuzz-only switch lets the fuzzer skip the
  very code it should test, and the timing gate will not notice. A real case: an agent set a
  library's own skip-this-pass flag under `#ifdef FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`. It ran
  1.3× faster only because the fuzzer stopped running that pass, so no bug in it could be found any
  more. On the same target, caching a table that was rebuilt identically on every input was
  allowed (reuse rule): 1.1× faster, with every pass still running.
- Never replace or wrap `malloc`, `free`, `new`, `delete`, or a project-wide allocation hook, and
  never move an allocation out of ASan's sight to skip its checks. Every allocation still made
  through the allocator keeps ASan's checks. The memory rule's chunk pool is the one exception: it
  recycles real ASan chunks and keeps every check.
- Never turn AddressSanitizer off for any function, including your own `fold_*` helpers: no
  `no_sanitize("address")` (or `"kernel-address"`, `"all"`), `no_sanitize_address`,
  `no_address_safety_analysis` or `disable_sanitizer_instrumentation`, in any attribute spelling,
  `#pragma clang attribute`, or macro that expands to one. The build refuses it.
  `no_sanitize("coverage")` on inserted functions (below) stays as it is.
- Never unpoison memory ASan itself poisoned: `ASAN_UNPOISON_MEMORY_REGION` is a second way to turn
  ASan off. Unpoison only bytes of your own inline, pooled or merged storage that the original
  handed out as valid, or that you poisoned yourself (memory rule); never memory you passed to
  `free()`.

### The change record (required)

Write this record for every change you try, kept or not, before you time it:

```
change:        <file:function — one line on what you changed>
trigger:       <the hotspots.txt row(s) and dominant column, or the shape or class that led here>
pattern:       <the rewrite: reset only used entries, inline buffer + spill, parse once, …>
expected:      <expected cut in replay time, and why: paid on every execution? share of caused%?>
produces:      <the items from step 1>
readers:       <each reader: file:line — decides | thrown away — why>
removed code:  <can it crash on some input? no, because … | yes, so it still runs>
               <a pool: shape, n, delay, fill, bad-release path, self-test result>
fuzz target:   <if you remove or freeze work: why it is not the primitive the harness fuzzes
                (Scope rule 2); else n/a>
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
  asking for aggressive mode) means: take on larger and harder changes, such as subsystem rewrites,
  changes across several files, and the candidate with the bigger expected win. It never relaxes
  the check.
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
- `scripts/pool_sketch.h` and `scripts/pool_selftest.sh <file> <n>` — only if you add a pool (memory
  rule): the sketch to copy, and the planted-bug test it must pass. The test builds the pool block
  alone in a temporary directory; it touches no target code, input or report.

When wrapper-provided validation commands are absent, also reuse:

- `scripts/phase2_build_check.py <source_dir>` — build check only. Never pass `--run-fuzzer`: you
  never run the fuzzer; the harness runs the authoritative smoke after you finish

## Round notes

Each round starts a fresh session. One notes file, named in the prompt, carries your own notes to
the next round of this trial. If the prompt names no notes file, skip this section. The file is
outside the source tree: the rule against adding files covers the source tree, not this file.

- **Read it first.** Before choosing hotspots (step 5), read what earlier rounds left. Do not redo
  an idea a note marks as closed (NOT ALLOWED, or hypothesis exhausted) unless you say what changed,
  for example its `hotspots.txt` row grew or a kept change rewrote the code around it.
  Budget-deferred ideas are open.
- **Trust the tree over the notes.** A change a note marks kept may be absent: the host can reject
  a round after its session ends. When a note and the source tree or the current `hotspots.txt`
  disagree, the tree and `hotspots.txt` are right.
- **Update it after every change you try**, before starting the next one, not only at the end, so
  a killed session still leaves notes. One short line per item:
  - each change tried: function or hotspot, hypothesis/variant ID, and the idea;
  - its result: kept, with your measured `speedup_vs_best`; reverted, with the measurement and why;
    or NOT ALLOWED, with the change-check step that decided it;
  - top `hotspots.txt` rows you did not attempt, and why;
  - ideas deferred to a later round, with the next revision to try.
- **No identifiers.** Never write the target's name, ARVO or OSS-Fuzz ids, bug ids, or CVE ids in
  the notes. Describe code by file and function only. File paths relative to the source tree are
  fine even when they contain the project's name, for example `<project>.c` or `include/<project>/`.
- **One section per round, headed `Round N`**, with the round number the prompt gives, newest
  first: put this round's section at the top. Every session of the round, a follow-up included,
  writes to that `Round N` section; open it if it does not exist yet.
- **Keep it concise.** Write only your own work and measurements, not logs or full change records.

## Where fuzzing time goes

This section says where to look. It allows nothing: every idea must still pass the change check,
and "unsure" still means NOT ALLOWED. The reuse, algorithm, fixed-value, and memory rules below are
the bullets in "Safety rules by kind of change"; step 5.2 says what a high `hotspots.txt` column
points to.

### Small inputs make constant costs matter

Production code is tuned for big inputs. Fuzz inputs are often much smaller, and the same short
work runs millions of times. How small varies: tuning-corpus medians in past campaigns ran from
39 B to 21.6 KB, and 5 of 13 targets were over 500 B, so judge from the corpus sample (step 5.1).
At small N, constants beat asymptotics: a hash map with a 64 KB zeroed bucket array, a seeded hash,
and three allocations can lose ten-fold to a linear scan over twelve entries, and the crossover is
often at N in the thousands. Fixed per-execution cost dominates too: with a 40-byte median, a
change that helps only inputs over 1 KB is worth nothing, while removing a `calloc` + `memset` from
per-input setup is worth a lot.

### Five shapes that pay most

Shapes a, b and e fall under the algorithm rule; c and d under the memory rule.

**a. Cost that scales with capacity, not use.** A table sized for production, cleared in full on
every input when eight entries were used:

```c
memset(t->buckets, 0, t->cap * sizeof *t->buckets);   /* before: O(capacity) per input */

for (size_t i = 0; i < t->nused; i++)                 /* after: O(used), same contents */
    t->buckets[t->used[i]] = (bucket_t){0};
t->nused = 0;
```

Other forms: a generation counter checked on read instead of clearing, a dirty list, or
grow-on-demand from a small start.

**b. Heavy container at small N.** A tree, hash map, or skip list holding a handful of items, where
a flat array with a linear scan, or small open addressing, gives the same answers. The usual safe
form keeps the original above a size limit.

**c. Per-call heap scratch buffer** replaced by an inline buffer that spills to the heap; `buf`
must not escape the call (memory rule):

```c
_Alignas(16) char ibuf[512];                /* alignas(16) in C++ */
int in = n <= 160;                          /* then head + n + gap <= 512; test n first */
size_t gap = n + 16 > 32 ? n + 16 : 32;     /* max(32, n+16) poisoned before and after */
size_t head = (gap + 15) & ~(size_t)15;     /* the object starts 16-aligned */
char *buf = in ? ibuf + head : malloc(n);
if (in) {
    ASAN_POISON_MEMORY_REGION(ibuf, head);
    ASAN_POISON_MEMORY_REGION(buf + n, sizeof ibuf - head - n);
    memset(buf, 0xbe, n);                   /* ASan's malloc fill */
}
...
if (in)  /* release your own poison; gcc builds keep it otherwise */
    ASAN_UNPOISON_MEMORY_REGION(ibuf, sizeof ibuf);
else
    free(buf);
```

**d. Several allocations merged into one** (a header and its payload): only pieces the original
frees together, each 16-byte aligned with max(32, n + 16) poisoned bytes around it and the `0xbe`
fill (memory rule).

**e. Repeated passes over the same buffer fused into one.** Fusing can move an access ahead of the
validation that would have returned first, which can add or hide a crash, not just reorder errors.
Error text may change; an error code or early return that a decision reads may not.

### Candidate classes

Ordered by typical yield. "Reject" names where the change check usually fails.

1. **Algorithm or data structure**: shapes a–e above. An `inline` hint on a tiny hot helper changes
   no behavior; it helps only if the helper has its own `hotspots.txt` row (it is not inlined yet).
2. **Setup state rebuilt on every input**: config files, static certificates or keys, lookup
   tables, canonical paths, environment strings, bundled blobs. Test: if you built it once and
   returned it forever, could any input, or anything an earlier input left behind, change it? If
   not, parse once and keep the result read-only, or serve a constant file from memory with the
   same EOF, short-read, and error results. Reject: the input feeds it, or later code changes it.
3. **Keys and session parameters generated per input** (keypairs, key-exchange parameters, test
   credentials). Keys come out the same every time only if the generator is reseeded with the same
   value before each generation. A seed set once gives a new key on every input in AFL++'s
   persistent loop, and freezing it falls under the fixed-value rule. (In one past campaign, about
   half of a reported speedup came from freezing a random generator's reseed.) Skipping a generation
   also shifts what a shared generator returns next. Reject when the harness fuzzes key generation,
   signing, verification, or their arithmetic (Scope rule 2). Tables precomputed for a fixed key are
   reuse; a check on fuzzer data (MAC, signature, integrity) stays exactly as it is.
4. **Time, randomness, and system calls** (`rand`, `getrandom`, `time`, `clock_gettime`, `getpid`,
   `getenv`, hostname): caching a call that returns the same value every time is the reuse rule;
   freezing one that changes is the fixed-value rule.
5. **Memoizing a hot pure helper** called with few distinct arguments: a lookup table that is exact
   for every value the input can produce, a map keyed on the full arguments, or a one-entry cache.
   Reject: side effects someone reads, an unbounded key space, a key that leaves out anything the
   result depends on (reuse rule), or callers that rely on the original's allocation or failure
   behavior. A cached pointer where the original returned a fresh allocation can cause a double
   free or hide a use-after-free, and failure paths are live (`allocator_may_return_null=1`).
6. **Object reuse and pools**: repeated decoding of constant bytes, building large helper structs,
   scratch objects of a fixed shape. Prefer static read-only objects or cloned prebuilt structs.
   Reuse must keep ASan's reports; a pool is a suggestion with its own conditions (memory rule).
7. **Sync and bookkeeping**: locks in a process that never creates a thread (check the harness and
   library setup), `fsync`-style durability nobody reads back, tracing, metrics, diagnostic
   formatting, network setup the harness already fakes. This is DOC removal at its plainest: remove
   the work, keep every check and error branch around it. Reject: the lock guards state another
   thread uses, or a failed write would take an error branch.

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

Read the round notes first, when the prompt names a notes file (see "Round notes").

1. **Know the target before ranking.** Read the harness's one-time setup and its per-input flow
   (`LLVMFuzzerTestOneInput` or equivalent): what it hands the library, and where that comes from.
   If you can see `projects/$OSS_FUZZ_PROJECT/build.sh` and the Dockerfile, read them (read-only)
   for the flags, sanitizer, engine, and whether coverage is off globally. Find the input-size
   bound: a harness cap or a format limit, else the engine cap (algorithm rule). Sample the fixed
   corpus: file count, median and maximum size. Read `metadata.json` and the `hotspots.txt` header:
   outside-target time (driver, harness, `afl-showmap`, loader) is a fixed cost that caps what any
   change can show, and "5% in parsing" differs from "5% in parsing plus 22% in ASan".
2. Take candidates from the **top rows of `hotspots.txt`**, in rank order. Each row is one
   target-source function. Its `caused%` is the share of all samples that function causes
   directly — its own code plus the sanitizer/coverage, std-library/third-party, allocator, libc and
   kernel work it triggers, but not the work of other target functions it calls — so it is the most
   a change confined to that function can save. The other columns split `caused%` by where the time
   lands (`self%`, `san/cov%`, `3rdp%`, `alloc%`, `libc%`, `kern%`, `other%`); `incl%` counts the
   function anywhere on the call chain; `of-tgt%` is `caused%` as a share of target-attributed
   samples. Inlined functions show under the non-inlined function that contains them. What a high
   column points to (confirm in the source and `callgraph.txt` first):
   - `alloc%`: many allocations per call. Look at fewer allocations, inline storage, merged
     allocations or a pool at this call site (shapes c, d; each only under the memory rule's
     conditions), never at the allocator. A project `malloc`/`strdup` wrapper whose row is nearly
     all `alloc%` points to its callers that allocate per call.
   - `san/cov%`: find the runtime function in `callgraph.txt`. `__asan_stack_malloc_*`: a local
     whose address is taken gets an ASan fake stack frame on every call (our campaigns run with
     `detect_stack_use_after_return=1`). Moving that buffer into a cold helper removes it; the
     helper is a `fold_` function with both coverage attributes and `__attribute__((noinline))`.
     An interceptor (`memcpy`, `strlen`, `strchr`, …) called per byte or on tiny inputs: call it
     less often, or on whole chunks.
   - `3rdp%`: std-library containers or vendored code you cannot edit: switch the container, or
     call it less. `self%`: the function's own instructions, including AFL++'s inlined coverage
     writes (`__afl_area_ptr`); running fewer edges, by an algorithm change or removed DOC code,
     cuts both.
   - `memset`, `calloc`, init/reset/clear/teardown rows near the top: capacity-proportional cost
     (shape a). Container internals (`hash`, `rehash`, `bucket`, tree rotations) above the project's
     own parsing: a container sized for inputs the fuzzer never sends (shape b).
3. The `ed` column says whether you can edit the row's file. `y`: it is in your tree, is a C/C++
   source or header, and is not gitignored; for code generated from a `.y`/`.l` input the row names
   the checked-in generated file (such as `y.tab.c`). `n`: the code lives in a file you may not edit
   — generated at build time, gitignored, a generator input, or protected (`hotspots.json` gives the
   reason in `edit_note`). Never edit an `n` file; the host rejects the edit or the next build
   regenerates it. Find the function's real source in your tree and change it there, or change the
   editable C/C++ code that calls it, includes it, or hands it data.
4. A candidate — one row, or a group of rows that one change fixes together — needs a `caused%`
   (summed, for a group) at least as large as the keep bar of the acceptance gate in step 7 (about
   1%). A smaller row enters only as part of such a group. A row with high `incl%` but low `caused%`
   is a wrapper; its cost is in the rows of the functions it calls. Group rows that share a cause:
   the same per-character helper family, buffer pattern, subsystem, or file. When cost is spread
   over a helper stack, plan one subsystem-level change, not several tiny ones. Also add candidates
   that the shapes and classes in "Where fuzzing time goes" point to, even when their cost is split
   across helpers or barely shows in one row; as a group they still need the bar.
5. **Rank by expected cut in replay time** on the fixed corpus, not by raw `caused%`. Weight cost
   paid on every execution above work only large inputs reach. Break ties by how easily build,
   smoke, and timing can validate the change, then by confidence that it will not destabilize the
   run. Within one subsystem, take the bigger win.
6. Use `children.txt` and `callgraph.txt` only to drill into a chosen candidate — who calls it,
   what it calls, and the readers you need for the change check — and `flat.txt` for self-time
   detail. Do not rank from them: their top rows are wrappers (`LLVMFuzzerTestOneInput`, the
   top-level parse entry) and runtime code nobody can edit.
7. **Read before judging.** For each candidate, read the full function (or the grouped helper
   stack), trace at least two levels of callers, and read the key callees. Then answer:
   - What does the code do?
   - Are its inputs the same every time for a given fuzz input?
   - Are they the same across inputs (setup state), or do they come from the input?
   - Does its result decide anything, or is it thrown away? (The change check settles this.)
   - Is its cost proportional to the input, or to a capacity chosen for production?
   - At the N this corpus produces, is a simpler structure or algorithm faster?
   - Can the work be removed, cached, done once, pooled, served from memory, or done by a cheaper
     method?
   - Is the cost split across adjacent helpers that one change should cover?

   Skip a change the compiler already makes at the build's `-O` level, such as hoisting a loop
   invariant or inlining a small static helper: it will time as noise.
8. Keep these out of your edit targets: functions in the harness or shared fuzz-only support code;
   kernel, dynamic-loader, and system-library frames; sanitizer and coverage-runtime frames, in both
   C spellings (`__asan_*`, `__sanitizer_cov_*`) and C++-namespaced ones (`__asan::*`,
   `__sanitizer::*`, `__lsan::*`, `__ubsan::*`).
9. Skip candidates that require harness edits, changes to shared harness support code, or
   non-source-file changes unless the user explicitly expands scope.
10. Record each candidate with: exact source location, its `hotspots.txt` row (rank, `caused%`, the
    dominant column), a representative caller chain from `children.txt` or `callgraph.txt`, and its
    change record. Assign a hypothesis ID to the proposed way of removing cost, and a separate
    variant ID to each concrete implementation. Record which cost each variant should remove. Top
    rows you pass over, and why, go in the round notes when the prompt names one (see "Round
    notes").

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
revision budget; retries within the same round do not reset it. When the prompt names a notes file,
keep the ledger and spent budget in this round's section of it, so a follow-up session in the same
round picks them up. Each new round starts with a fresh variant budget: earlier rounds' sections are
history, not spent budget. There is no requirement to spend all attempts when no credible
alternative remains.

For each variant (when the prompt names a notes file, update it when the variant ends, whether
kept, reverted, or NOT ALLOWED):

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
3. Edit only C/C++ source and header files in the tree; never a gitignored or build-generated
   file (`ed` = `n`).

## Completion Criteria

Finish only when all are true:

1. the ranked hotspot list is exhausted or the safety cap was reached
2. source-only verification succeeds on the accumulated final tree
3. the selected final build succeeds
4. the wrapper's smoke run, when one is provided, succeeds through the selected validation gate
5. every change you tried has a change record, and every skipped, narrowed, or reverted
   implementation and every hypothesis stop reason is documented
6. the round notes, when the prompt names a file, have this round's section covering every change
   you tried, the top rows you did not attempt, and deferred ideas, with no target name and no ARVO,
   OSS-Fuzz, bug or CVE ids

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
