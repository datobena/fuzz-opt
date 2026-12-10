# Pipeline modifications, Nov 25 to Dec 4 2026

This file records recent changes to the online optimizer pipeline, in which an LLM agent proposes source-level throughput optimizations ("folds") that are hot-swapped into 24 h AFL++ campaigns while they run. It covers branch `feat/repo-separation`: the two commits after `10b7dd3` (a2441ae, Nov 25 2026; d1839b8, Nov 30 2026) in Part I, and the uncommitted working tree as of Dec 4 2026 in Part II. Statements are facts from code, commit messages or the cited measurements unless marked as inference. Numbers taken from a document name that document. "The audit" means the 58-agent run audit of Nov 18 2026 (docs/RUN_AUDIT_20261118.md). Each block ends with a source line that can be deleted.

Terms. The *replay gate* is the host-side check that keeps a round's build only if its replay speedup over the trial's previous best exceeds `PHASE2_MIN_REPLAY_SPEEDUP` = 1.02. No change below alters that threshold. The *kept best* is the best build so far within one agent session. *Charged (cost-adjusted) throughput* is raw × T/(T + c), where raw is the median optimized-arm `execs_done` over the median baseline `execs_done`, T = 24 h, and c is the counted optimizer core-hours from the CPU ledger divided by the number of optimized trials. It credits the baseline with c extra hours of fuzzing (analysis/plot_bug_campaign_summary.py). Counted ledger rows include broker operations, rebuilds, profiling, crash checks, the gate, the ccache template builds and, since a2441ae, `agent_cpu`. Time spent waiting on the model and the shared baseline build are not counted.

---

## Part I. Committed changes

### 1. Gate timing and measurement

#### 1.1 Replays are timed inside the container, not around `docker run`

Both replay timers, the host gate (`lib/afl_replay.py`) and the broker that times folds for the agent (`sandbox/broker.py`), measured the wall time of the whole `docker run` call, so container start-up was inside every measurement. The audit measured this fixed cost at 0.5–0.8 s per pass, or 25–60% of a 7.5k-input gate pass on fast targets. It compresses speedups toward 1.0: on zlib's round-1 folds the gate reported 1.07, 1.10–1.13 and 1.07–1.09, where afl-showmap timed inside the container gave 1.10, 1.28 and 1.21 (audit §2.3). A controlled zlib test gave 1.04x with 2.0% pair-to-pair noise for whole-run timing and 1.11x with 0.4% noise for in-container timing (docs/TIMING_FIX_BRIEF.md).

The replay command now wraps afl-showmap in an in-container timer that prints a `__REPLAY_NS__` marker, and both timers use that value. A missing marker fails the measurement. The outer wall time is never used as a fallback; it is kept only for logging. Results carry `timer: "in-container"` so analyses can tell them apart from older runs.

Gate ratios from campaigns before this commit are biased toward 1.0 and are not directly comparable with later ones. This is a bias correction, not a threshold change, but it changes which folds clear 1.02 (inference: more folds clear it, mostly on fast targets). The afl-showmap timer itself is being replaced by afl-timer (Part II, 4.1).

`Source: commit a2441ae; lib/afl_replay.py (measure_binary), sandbox/broker.py (_replay_command, _parse_replay_ns, _timed_replay); audit §2.3; docs/TIMING_FIX_BRIEF.md`

#### 1.2 Baseline and candidate are timed in alternating pairs

The gate timed all repeats of the baseline and then all repeats of the candidate, so machine drift between the two blocks entered the ratio and never cancelled.

The gate now times the two builds as interleaved pairs over the same frozen input snapshot, alternating which build goes first (baseline then candidate, then candidate then baseline). The speedup is the median of the per-pair ratios, which are returned with the gate result (`pair_ratios`). The broker times the agent's candidate against the kept best the same way.

Within-pair drift cancels without extra passes. Gate results from before this commit hold each build's unpaired per-pass times (`times_s`, `time_spread_pct`), and their speedup is the ratio of the two medians, with no per-pair ratios.

`Source: commit a2441ae; lib/afl_replay.py (measure_pair_interleaved), phase2_setup.py (run_replay_speedup), sandbox/broker.py (_run_replay)`

#### 1.3 The agent compares each build with its kept best, measured side by side

The agent's timer reported a candidate's time rescaled by a reference: candidate × anchor / reference, where the reference was the session's first build and the stored "previous best" was a number from an earlier measurement. This used four timings per comparison instead of two, assumed that drift scales both binaries equally, and kept a selection-biased stored best, since a lucky measurement survives (docs/TIMING_FIX_BRIEF.md). The agent also had to rebuild the unchanged round-start tree to obtain the reference. The audit costed that first build at 25.7 of 350.3 optimizer core-h (7.3%) across the six working ARVO runs (radare2 excluded) and about 16% on rnp and tor (audit §2b). Each session also waited for that build before its first fold attempt: a median of 11–23 min on libredwg, rnp and tor, and about 3.5 min on libxml2 (audit raw results).

The broker now keeps a copy of the kept-best binary, seeded at session start from the round's previous best, which is the same binary the host gate uses as its baseline. `fold-replay-time` returns `speedup_vs_best`, the median per-pair ratio of kept best to candidate. A new `fold-mark-best` operation promotes the current build to kept best. It is refused unless that build passed build, smoke and replay timing, in that order, with no build since. The reference/anchor code and the `FOLD_BRACKET_REPLAY` switch were removed.

The agent's acceptance test and the host gate now compare against the same binary. Because the kept best is seeded, the agent is told not to build the untouched tree first. Inference: this should remove most of the reference-build cost above, but it has not yet been measured in a campaign.

`Source: commit a2441ae; sandbox/broker.py (seed_best_dir, _run_replay, _run_mark_best), sandbox/agent_tools/fold-mark-best, sandbox/session.py, phase3_online.py (FUZZ_SOURCE_FOLDS_BEST_BIN_DIR), skills/profile-once-fuzz-folds/SKILL.md; docs/TIMING_FIX_BRIEF.md; audit §2b`

### 2. CPU-cost accounting (charged throughput)

#### 2.1 Setup builds are charged the CPU they used, not cores × wall

The CPU ledger charged every build as nominal cores × wall time. Multi-core setup builds (the ccache template builds) were therefore billed for every core for their whole duration, even after parallel make had tailed off. In the php r2 template build, all compiles but one had finished by 376 s, and one cmplog compile then ran alone until 1479 s. The audit put the real cost at no more than 4.3 core-h, against 15.7 core-h billed (audit §1.5).

Setup builds now read the container's own cgroup-v2 `cpu.stat` (`usage_usec`) after the build and print it on stderr. The read preserves the build's exit status and writes nothing to /out, so the binary is byte-identical. The ledger charges the measured value (`cpu_source: "cgroup"`). When the reading is missing, it falls back to cores × wall and flags the row `cpu_source: "estimated"`. The reading is missing for ARVO's bare `compile` entry point (no shell to carry the read), for older images and for builds killed early.

Per the audit, php r2's charged 1.32x is conservative and would be about 1.46–1.50x under measured accounting; other runs move by at most 0.005x. ARVO campaigns have no charged setup build: there is no ARVO ccache template, and their only setup build is the shared baseline build, which is not counted for either arm (its row still falls back to `cpu_source: "estimated"`).

`Source: commit a2441ae; lib/cgroup_cpu.py, lib/cpu_ledger.py (core_s override), phase3_online.py (_setup_build), prework/prework_build.py, prework/fuzzbench_image.py; audit §1.5`

#### 2.2 The agent's CPU inside its own sandbox is charged

Work the agent did inside its own container (local compiles, differential test drivers, timing loops) went through no broker operation and was never charged; only the builds, smoke runs and replays it requested from the broker were. The audit's re-check estimated that charging it lowers charged throughput by 1.3% on jsoncpp, 1.7% on zlib (lower bound 0.5%) and 1.4% on r2-libxml2, by under 0.5% on eight other runs, and judged the realistic effect to be under 1% for most runs (audit §1.5 and raw results).

A host-side sampler now polls the agent container's cgroup `cpu.stat` once per second while the session runs. It has to sample from the host because `docker run --rm` deletes the cgroup when the container exits, before any end-of-session read could reach it. The last reading is recorded as a counted `agent_cpu` ledger row. Broker operations run in separate containers, so they are not counted twice. If the sampler obtained no reading, the row has zero cost and `cpu_source: "unavailable"`.

Charged results after this commit include agent-side CPU. Earlier charged results omit it. For jsoncpp, zlib and r2-libxml2 they are optimistic by the amounts above; applying a similar figure to other runs would be extrapolation. This correction and 2.1 move charged numbers in opposite directions. An `unavailable` row under-charges, so analyses should check for it.

`Source: commit a2441ae; lib/cgroup_cpu.py (CgroupCpuSampler), sandbox/session.py (_record_agent_cpu); audit §1.5`

### 3. Crash checking

#### 3.1 Crash lists are taken per partition, on unfiltered sets, in the order later checks use

On some targets, whether an input crashes depends on which inputs ran before it. AFL++'s persistent driver passes each input to the target through one reused shared-memory buffer, so bytes of an earlier, longer input remain past the end of the current one. On libredwg (ARVO 31419), the likely mechanism, described in the code but not traced instruction by instruction, is that `strtod`, which this ASan build does not intercept, consumes those leftover digits and decides whether the parser reaches the over-read that ASan reports.

The pre-round filter scanned the previous best over a different batch (a 1,125-input smoke sample plus 28,875 other inputs) than the later crash check used, and that check ran only the new binary. The audit found that all 12 of libredwg's "new crash" rejections, out of 55 rounds, were false: the previous best crashed on the same inputs of the same gate directory in 12 of 12 cases. This cost 18.1 core-h (19.8% of libredwg's optimizer CPU), and trial_01 kept none of its 6 rounds (audit §2.1).

The filter now stages each partition's selected inputs unfiltered (`tuning_all/`, `gate_all/`) and scans the previous best over each set whole and separately, in the order the later checks use. It saves the crash and timeout lists for both sets (`crash_lists.json`, also recorded in the split manifest). The filtered `tuning/` and `gate/` sets (hard links, with crashers removed) remain the timing and profiling sets, and smoke inputs are sampled from the filtered tuning set. Inputs keep their original file names instead of being renumbered. The online agent also sees `tuning_all/` read-only, with the list of its inputs that crash the round's starting binary. A crash list is now valid for exactly the directory and order it was taken in, which is what 3.2 compares against. `ONLINE_GATE_FULL_SET` no longer has an effect.

`Source: commit d1839b8; phase3_online.py (prepare_round_corpus), sandbox/broker.py (scan_for_crashers; differential_crash_scan docstring), skills/profile-once-fuzz-folds/scripts/real_fuzzer_profile.py (flat_names); audit §2.1`

#### 3.2 Crash checks are two-way and fail closed

The crash checks were one-way: they scanned only the new build and rejected it for any crash, on the assumption that the filter had already removed the previous best's crashers. That assumption fails on order-dependent targets (3.1). No check rejected a build that stopped crashing on a corpus input, although such a fold hides a bug from the fuzzer. (For ARVO targets a separate PoC bug-survival check runs each round, but by design it only records whether a fold removed the target bug; it does not reject the build.)

Each check now scans the new build over a `*_all` set and compares the result with the saved list for that set. A build is refused if it crashes on an input the reference does not (a new crash) or no longer crashes on an input the reference does (a removed crash). The old binary is rescanned over the same directory only when the lists differ, and the decision then rests on that rescan. The agent's `fold-mark-best` checks `tuning_all/` against the kept best, which serves as the crash reference only if it came from the session seed or a successful keep. The host checks `gate_all/` before the replay gate runs.

Timeouts are a separate state. An input that times out on either binary decides nothing, except that an old crash that becomes a timeout counts as removed, because timing never runs old crashers and the speed gate would not notice. Scans run afl-showmap non-quietly with `AFL_PRINT_FILENAMES` and count as complete only if every run finished and afl-showmap printed its closing count. An incomplete scan fails closed. Rejections are recorded as `rejected-new-crashes`, `rejected-removed-crashes` or `crash-check-failed`. The agent's smoke check stays a one-way early warning.

Campaigns before this commit could reject valid folds on order-dependent targets, and could keep folds that removed crashes; the new check addresses both within the scanned `tuning_all/` and `gate_all/` sets. The code states its limits. Both scans see a byte-identical input buffer at every input only if the target merely reads its input (the libFuzzer contract, not enforced) and takes it through the AFL++ shared-memory driver. Even then, after a restart on one side only, the two target processes' own state (heap, globals, caches) can differ, so a crash that depends on that state can still differ between the scans.

`Source: commit d1839b8; sandbox/broker.py (differential_crash_scan, _mark_best_crash_check, _crash_baseline_dir), lib/afl_replay.py (find_new_crashers), phase3_online.py (_gate_crash_check), README.md`

---

## Part II. Not yet committed (working tree as of Dec 4 2026)

Status labels: *in progress* means the code is being written now; *done, uncommitted* means implemented but not committed; *decision only* means no code change.

### 4. Gate timing: afl-timer

**Status: in progress.** The code is uncommitted and was under active revision on Dec 4 2026. The description below reflects the working tree at that time. Pre-fix measurements are deliberately not reported.

#### 4.1 The gate times only the target's own work

After a2441ae the gate still timed `afl-showmap -C`, which classifies and merges the whole coverage map after every input; live afl-fuzz instead skips zero words with SIMD. On large-map targets this bookkeeping dominates. The audit measured openssl (50,750 edges) at 111 µs per input in replay against 36.7 µs per live execution (audit §2.4), and the timer's source comment records 91.7 µs against 37 µs. The overhead dilutes every measured fold gain. The rationale for the change is that the optimizer changes the target's own work, so the gate should measure that work and not the replay tool's.

A new tool, afl-timer, replays the input set through the target's fork server in persistent, shared-memory mode, from the same snapshot point the live fuzzer uses. It times each input with `CLOCK_MONOTONIC` around writing the test case and running it (`afl_fsrv_write_to_testcase` plus `afl_fsrv_run_target`). That interval holds the copy into shared memory, the coverage-map reset, the pipe round trip to the fork server and the target's execution. It holds none of afl-showmap's or afl-fuzz's post-run map work, and no file I/O, since inputs are read into memory first. This follows the method of UnTracer and ZAFL, which time inside `run_target()`, adapted to persistent mode (reports/Timing fuzz targets on fixed inputs.md). The tool is compiled inside each target image against that image's own AFL++ source (4.21a for FuzzBench, 5.02c for ARVO, 4.34a for upstream), cached per image, and refuses a build whose afl-fuzz is a different AFL++ version. Where afl-showmap's fork-server settings differ from afl-fuzz's, for example the persistent-mode flag that enables AFL++ 5.x's futex hand-off, it copies afl-fuzz. It uses the trials' exec timeout (`-t 1000`) and harness argument.

One afl-timer run times both builds (baseline and candidate) over the same inputs, with their whole passes alternating. After each fork-server start, and after each restart of the persistent child (crash, timeout or exit), an untimed tiny input runs, so a fresh child's start-up normally stays out of the timed intervals. If no such input leaves a live child, the tool warns that the next timed run includes a fresh child's start-up and counts the event (`absorb_failures`). Each input's time is its median over passes. The speedup is the ratio of the two builds' summed costs over a common input set: an input that crashes in any pass of either build is dropped from both builds (the handling of timeouts is changing; see 4.3). Crash differences are caught separately by the two-way crash check (3.2), which runs before the replay gate. The two builds are mounted at paths of equal length, so neither build's argument vector shifts its initial stack. The same code path serves the host gate, the agent's `fold-replay-time` (kept best and candidate in one container) and the noise floor. Crash scans stay on afl-showmap.

Scope: like the afl-showmap gate before it, afl-timer times only the normal build. When the target has a cmplog build (FuzzBench targets; ARVO and upstream trials run without `-c`), afl-fuzz runs it on its own fork server, and those runs are not counted in `execs_done` but do take wall time (docs/CMPLOG_VS_NORMAL_INSTRUMENTATION.md; lib/afl_launch.py). Neither gate measures a fold's effect on the cmplog build.

Expected effect (inference until re-measured). On large-map targets, afl-timer ratios should exceed afl-showmap ratios for the same builds, so more folds will clear 1.02. Gate ratios will not be comparable with any earlier campaign, including those after a2441ae. Because afl-timer excludes afl-fuzz's own per-execution work, gate ratios will also overstate live exec/s gains, which fuzzer overhead dilutes (Amdahl). Live throughput therefore has to be reported as a separate result.

`Source: tools/afl_timer/afl-timer.c, tools/afl_timer/build.sh, lib/afl_timer.py, lib/afl_replay.py (parse_timer_output, analyze_timer_run, time_builds), sandbox/broker.py (_timer_command, _run_replay), phase2_setup.py (run_replay_speedup), config.py (AFL_TIMER_CACHE_DIR); audit §2.4; reports/Timing fuzz targets on fixed inputs.md`

#### 4.2 The profiler profiles the same replay

The hotspot profile was taken over the afl-showmap replay, so on large-map targets afl-showmap's map work dominated it. The audit found openssl's x509 code at about 14% of the profile, against roughly 30–46% of live time (audit §2.4).

The profiler now runs the replay through afl-timer under `perf record -D -1` (events start disabled), controlled through a FIFO. afl-timer runs one unprofiled pass to find inputs that crash or hang, and skips them from then on. It then starts a fresh fork server, sends `enable`, replays until at least the requested number of passes and seconds have elapsed, and sends `disable`. Reports and the hotspot table keep only samples from processes with the target's name, so afl-timer itself never appears. afl-timer's per-pass record also lets the profiler report perf's own slowdown.

Expected effect (inference): hotspot shares should approach the target's live shares, steering agents toward code that matters during fuzzing.

`Source: skills/profile-once-fuzz-folds/scripts/replay_fuzzer_profile.py, skills/profile-once-fuzz-folds/scripts/hotspot_table.py (keep_comm), phase2_setup.py (profile command); audit §2.4`

#### 4.3 Approved fixes being implemented

The following fixes were approved and are being implemented. The first comes from the ASLR analysis (6.1); the others come from an audit of the first afl-timer implementation, which found two profiler bugs and several measurement risks.

- **A fresh fork server for each pass** (from the ASLR analysis). Under ASLR, a process's memory layout is drawn at exec and inherited by its forks, so one fork server is one layout draw. The first version kept one fork server per build for all passes, and so timed one draw per build over and over. Only one fork server is alive at a time.
- **Alternating which build runs first in each pass** (from the audit, which proposed either alternating the order or an untimed warm-up pass per build). The first version always ran the baseline first. On libredwg, 8 of 9 same-build (A/A) runs favoured the build that ran second; A/A runs on openssl and rnp showed no such bias.
- **Charging timeouts at the trials' `-t` (1000 ms) instead of dropping them.** Dropping timed-out inputs from both builds, together with a crash check that treats timeouts as non-decisive, would let a fold that makes inputs hang pass the gate. The afl-showmap gate charged such inputs up to its 5 s limit.
- **No perf toggling during child restarts.** A perf `disable` also stops perf's fork and process-name tracking, so after the first crash or timeout every later sample lost the target's name and was discarded. A libredwg profile with five crashing inputs failed outright.
- **Sizing round input sets from the crash scan's rate.** Sets were sized from the gate's measured rate. With afl-timer that is the bare execution rate, up to about 2.5x faster on large-map targets than the afl-showmap crash scans and smoke runs that the time budget (`PHASE2_REPLAY_BUDGET_SECS`, 180 s) actually bounds, so those scans would overrun it.
- **A noise floor over one common clean input set.** Each rebuild was measured over its own clean set, so a flaky timeout on one rebuild dropped an input from that rebuild only and inflated the measured spread.

At the time of writing, most of these fixes are already partly in the working tree, but none is finished or re-measured. Update this list when the work is committed.

> **[RESULTS PLACEHOLDER: afl-timer. Fill in after the fixes land and are re-measured.]** Suggested contents: A/A bias check (same build timed twice); afl-timer vs afl-showmap gate ratios on the same build pairs; noise floor; profile target share vs live share; held-out timing of final binaries.

`Source: timer audit report (timer_audit_report.md, session scratchpad, not in the repo); reports/ASLR in fuzzing evaluations.md; tools/afl_timer/afl-timer.c (fork-server and absorb comments); phase3_online.py (_crash_scan_rate); lib/afl_replay.py (analyze_timer_run)`

### 5. Round scheduling

#### 5.1 No new round starts in the last 2 h of the budget

**Status: done, uncommitted.** Approved Dec 3 2026.

The audit found that rounds kept starting until about 23 h; its report puts FuzzBench rounds started at or after 16 h at 225 core-h (27.6% of optimizer CPU) (audit §2b). By start time, its raw results show FuzzBench rounds started in 0–12 h kept 70% of the time, with a median of 16.6 h left after the swap. Rounds started in 16–20 h kept 46% (3.6 h left), in 20–22 h 35% (1.9 h left), and in 22–24 h 30% (0.7 h left).

The default of `ONLINE_ROUND_MIN_LEAD_SECS` changes from 3600 to 7200, so no new round starts with 2 h or less of the 24 h budget left. Rounds already running are still capped at the budget end, as before. Per the audit, a 2 h lead would have blocked 54 FuzzBench rounds (36.7 core-h) and 10 of the 11 rounds that were cut at the deadline. A 16 h cutoff would save more CPU but cost vorbis 5–12% charged throughput, and was not adopted.

Campaigns launched between Oct 6 2026, when commit 1b6ba1a added the guard at 3600 s, and Dec 3 2026 used a 1 h lead; campaigns launched before Oct 6 had no guard. Their late-round CPU and round counts are therefore not directly comparable with later campaigns. Inference from the audit's estimate: charged throughput should improve slightly.

`Source: config.py (ONLINE_ROUND_MIN_LEAD_SECS); phase3_online.py (run_online, run_optimizer_loop; guard logic unchanged); commit 1b6ba1a; audit §2b and raw results (scratchpad audit/final_results.json, not in the repo)`

### 6. Measurement environment

#### 6.1 ASLR stays on

**Status: decision only (Dec 4 2026).** No code change. The host runs with `kernel.randomize_va_space = 2` (full randomization).

FuzzBench, Magma and OSS-Fuzz leave ASLR on (OSS-Fuzz lowers mmap entropy to 28 bits for sanitizer builds), so turning it off would break parity with those platforms. AFL++'s `afl-system-config` does turn it off, and almost no fuzzing paper states its setting (reports/ASLR in fuzzing evaluations.md). The performance-measurement literature gives no simple on/off rule. The three core methodology papers it reviews (Mytkowicz et al. 2009, Stabilizer 2013, Kalibera and Jones 2013) agree that ASLR moves only whole segments and never randomizes the code placement that differs between two builds; their remedy is to randomize setups or builds and report confidence intervals (same report).

Reasoning (inference, not measured). A fork copies its parent's layout exactly, so one fork-server start is one layout draw (the report labels this step inference). Turning ASLR off therefore does not remove layout effects; it freezes one layout per build, so a lucky layout would repeat on every pass and look like a real speedup. A same-build (A/A) check could not reveal this, because both sides would share the one frozen layout; this last point is ours, not the report's. We also reason that turning ASLR off would not make campaigns reproducible, because AFL++'s own randomness dominates run-to-run variation.

Mitigations: a fresh fork server for each pass, so that each pass samples a new layout, is one of the timer fixes now being implemented (4.3). Both builds' fork servers start from the same environment, apart from per-build shared-memory ids, map size and persistent/deferred-mode flags. Gate results will be reported with confidence intervals.

`Source: reports/ASLR in fuzzing evaluations.md; tools/afl_timer/afl-timer.c (fork-server comment); /proc/sys/kernel/randomize_va_space`

### 7. Build and image reproducibility

#### 7.1 Double-rebuild check for ARVO and upstream images

**Status: done, uncommitted (Nov 30 2026).**

FuzzBench and ARVO build each source tree once, in a fresh container. The optimized arm rebuilds one tree many times: the baseline build, each host rebuild and each agent build. A build script that cannot run twice on the same tree passes prework and then fails every optimized rebuild. radare2 (ARVO 10222) does this. Its build.sh zips each seed-corpus directory, and on a second build `ls corpora` also lists the zip from the first build, so zip exits with status 12. The audit found that every radare2 rebuild failed and that 86 of the run's 126.5 optimizer core-h went to 103 retry sessions (audit §2.2); the run is in effect an A/A comparison (audit §1.2).

`prework/rebuild_check.py` builds the same tree twice with the campaign's own rebuild helper, into the same /out, with the fuzz-target binary removed in between. Build 2 must exit 0 and produce the binary. A multi-core failure is retried once on one core, as campaign rebuilds run on one core, so a parallel-make race is not reported as non-repeatable. ARVO images are checked fully. Upstream images are checked for /out reuse only, because their tree is copied into the container but /out is reused across a session's builds. FuzzBench images are exempt, because their build script copies the tree in and empties /out, so a second build equals the first.

Results are recorded per image and fuzz target in `prework/rebuild_check_results.json`. A blocking result persists across image rebuilds until a conclusive re-check replaces it. `run_online`, `run_online_pertrial.sh` (in the foreground, before launch), `tools/preflight_online.py` and `bootstrap_server.py --check` refuse or flag a blocking target; `ALLOW_UNREPEATABLE_REBUILD=1` overrides the refusal. Check builds carry a docker label and a 32 GiB memory cap, and the check refuses to run on campaign cores while a campaign is running.

The check changes no campaign measurement; it prevents launching campaigns whose optimized arm cannot rebuild. Two results are recorded so far: radare2-arvo-10222 is not repeatable (exit 12 on both the multi-core and the single-core attempt), and libredwg-arvo-31419 passes.

`Source: prework/rebuild_check.py, prework/rebuild_check_results.json, tests/test_rebuild_check.py, phase3_online.py (run_online), run_online_pertrial.sh, tools/preflight_online.py, bootstrap_server.py, prework/prework_build.py (memory_cap_args, labels), tests/conftest.py, tests/test_upstream_online.py; audit §2.2`

#### 7.2 Prework verifies the PoC on a build made the campaign's way

**Status: done, uncommitted (Nov 30 2026).**

Prework step 3 used to run the image's `compile` over the source baked into the image (`prework/verify.compile_command`), and step 4 verified the ARVO proof-of-concept input on that binary. The campaign builds its baseline differently: from a copy of the extracted tree, bind-mounted over `$SRC/<project>`, through `rebuild_with_prework_image`.

Step 3 now builds a scratch copy of the extracted tree through that same path, with the setup builds' one-core retry. Step 4 verifies the PoC on the result, and a new step 5 runs the double-rebuild check (7.1), reusing step 3 as its first build. Prework builds now default to cores 40–79 with a 32 GiB memory cap, and refuse to start while a campaign is running unless forced. New exit codes: 7 (not repeatable), 8 (campaign running), 9 (compile killed at the memory cap), 10 (results file unreadable).

Verifying the PoC on a campaign-built baseline is not itself new. Every campaign has done it at launch since commit d2f407e (Aug 27 2026), and drops the target if the PoC does not reproduce. What is new is that prework now does it before launch, as a consequence of step 5 reusing step 3's build (the code says the reuse means the check adds only one build); no code or commit states earlier verification as a goal. The old image-internal build used different inputs from the campaign path: the campaign path adds the fold denylist (`AFL_LLVM_DENYLIST`) and its mount, `FUZZER_LIB`, `FUZZER=afl`, an optional `-O` override, and a VCS-stripped, bind-mounted copy of the tree. The binaries could therefore differ (inference; they were never compared byte for byte). This does not affect past campaigns, because each re-verified the PoC on its own baseline at launch.

`Source: prework/run_prework.py, prework/rebuild_check.py (first_build, copy_tree, check_tree), prework/verify.py (compile_command, no longer called by run_prework), prework/prework_build.py (arvo_compile_args), phase3_online.py (_build_afl_baseline); commit d2f407e`
