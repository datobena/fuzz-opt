# Why the mruby and libxml2 r2 campaigns did not pay off

Written 2026-10-26 from three agent investigations of the two finished 24 h FuzzBench
parity campaigns. Section 10 lists which numbers were independently cross-checked and
which still rest on one analysis.

| Campaign | Results dir | Log |
|---|---|---|
| mruby r2 (bug benchmark, fuzzbench-900026) | `results/online-24h-r2-mruby-20261024-1941/mruby-fuzzbench-900026` | `.online-24h-r2-mruby-20261024-1941.log` |
| libxml2 r2 (bug benchmark, fuzzbench-900025) | `results/online-24h-r2-libxml2-20261022-1756/libxml2-fuzzbench-900025` | `.online-24h-r2-libxml2-20261022-1756.log` |

Each campaign has 10 baseline and 10 online-optimized trials, 24 h each, on the
FuzzBench-parity build (aflplusplus flags, cmplog, dict).

## 1. Bottom line

Nothing broke, and the optimizer did find real folds: 43 kept rounds in each campaign.
The problems are three:

1. **The gate overstates the speedup.** Multiplying each kept round's gate ratio gives
   a claimed final speedup of 2.28x (mruby) and 1.41x (libxml2), medians per trial.
   Measured directly, the final binaries are **1.2x faster on inputs no round ever saw**,
   and 1.2–1.8x on fresh mutations from the trial's own stream.
2. **Only part of that reaches live fuzzing.** AFL spends a lot of time on slow and
   hanging inputs (network fetches in libxml2, OOM-ing inputs in mruby) that the folds
   do not touch. Live exec/s rose 1.35x (mruby) and 1.12x (libxml2) over hours 4–24.
3. **The optimizer's CPU cost eats the gain.** It used about 400–440 CPU-minutes per
   trial, 27–31% of the day. With that charged, mruby breaks even and libxml2 is below
   baseline.

| | mruby | libxml2 |
|---|---|---|
| **Cost-adjusted throughput, repo definition** (`plot_bug_campaign_summary.py`: median exec ratio × 24/(24 + optimizer core-h per trial)) | **1.00x** | **0.82x** |
| Cost-adjusted, stricter method (total execs minus charge × own rate) | 0.86x | 0.77x |
| Raw total execs over 24 h, opt/base | 1.28x (278.8M vs 217.1M) | 1.07x (452.3M vs 423.3M) |
| Raw execs, hours 4–24 | 1.35x (95% CI 1.08–1.63) | 1.12x (95% CI 0.76–1.64) |
| Raw execs, hours 0–3 (same binary in both arms) | 0.99x | 0.95x |
| Final coverage (common instrument), opt vs base | 9,859 vs 9,692 edges (+1.7%, n.s.) | 11,325 vs 11,312 (tied) |

So this was not "no folds found". It was "folds smaller than the gate said, diluted by
time the target does not control, then cancelled (mruby) or outweighed (libxml2) by the
optimizer's own cost".

## 2. What the optimizer did

| Outcome | mruby | libxml2 |
|---|---|---|
| kept | 43 | 43 |
| rejected-no-speedup | 9 | 11 |
| rejected-new-crashes | 4 | 0 |
| no-fold | 4 | 5 |
| agent-failed (all at the 24 h deadline) | 4 | 1 |

Kept-round gate speedups:
- **mruby:** 1.02–2.00x, median about 1.15x. Fifteen rounds were at least 1.25x.
- **libxml2:** 1.02–1.42x, plus one 4.97x outlier (section 3.4). Median about 1.07x.

Claimed per-trial speedup is the product of that trial's kept speedups:

| Trial | t00 | t01 | t02 | t03 | t04 | t05 | t06 | t07 | t08 | t09 | median |
|---|---|---|---|---|---|---|---|---|---|---|---|
| mruby | 2.30 | 2.14 | 6.80 | 1.86 | 2.29 | 2.26 | 2.49 | 1.78 | 2.95 | 1.81 | 2.28 |
| libxml2 | 5.76 | 1.88 | 1.45 | 1.35 | 1.51 | 1.37 | 1.67 | 1.28 | 1.33 | 1.30 | 1.41 |

## 3. Gate speedup vs real speedup

### 3.1 The final binaries, measured directly

The held-out timing agent timed each trial's final deployed binary (`optimized/bin_NN`,
hash-checked against the last kept iter) against `baseline/bin`. It used the gate's own
replay command (`sandbox.broker._replay_command`, afl-showmap with a forkserver), on one
pinned core, alternating A B A B A B, with each container capped at 4 GB. Run-to-run
spread was at most 5.4%.

| Input set | What it is | mruby median | libxml2 median |
|---|---|---|---|
| held-out | 5,000 inputs from the 10 baseline queues; anything any round saw was excluded by hash | **1.21x** | **1.18x** |
| late-mut | 5,000 of the trial's own final mutations that no round used | **1.79x** | **1.22x** |
| last-gate | the trial's last kept round's gate set | 1.93x | 1.29x |
| claimed | product of kept gate ratios | 2.28x | 1.41x |
| round 1 only | iter_01 binary on the held-out set | 1.12x | 1.08x |

Per trial (held-out / late-mut / last-gate / claimed):

| mruby | held-out | late-mut | last-gate | claimed |
|---|---|---|---|---|
| t00 | 1.23 | 1.06 | 1.85 | 2.30 |
| t01 | 1.21 | 11.49 | 9.49 | 2.14 |
| t02 | 1.21 | 2.30 | 3.02 | 6.80 |
| t03 | 1.25 | 1.33 | 1.88 | 1.86 |
| t04 | 1.19 | 2.03 | 2.11 | 2.29 |
| t05 | 1.21 | 1.66 | 1.81 | 2.26 |
| t06 | 1.26 | 1.75 | 2.15 | 2.49 |
| t07 | 1.18 | 1.95 | 1.99 | 1.78 |
| t08 | 1.19 | 1.82 | 1.70 | 2.95 |
| t09 | 1.16 | 1.60 | 1.49 | 1.81 |

| libxml2 | held-out | late-mut | last-gate | claimed |
|---|---|---|---|---|
| t00 | 1.18 | 1.10 | 1.24 | 5.76 |
| t01 | 1.13 | 1.34 | 1.68 | 1.88 |
| t02 | 1.19 | n/a | 1.35 | 1.45 |
| t03 | 1.17 | 1.28 | 1.23 | 1.35 |
| t04 | 1.13 | 1.50 | 1.62 | 1.51 |
| t05 | 1.20 | 1.27 | 1.28 | 1.37 |
| t06 | 1.18 | 1.22 | 1.33 | 1.67 |
| t07 | 1.18 | 1.16 | 1.23 | 1.28 |
| t08 | 1.22 | 1.09 | 1.30 | 1.33 |
| t09 | 1.15 | 1.18 | 1.12 | 1.30 |

No final binary was slower than baseline on any set.

A second, independent method gives similar numbers. The analysis agent ran the binaries
natively on 2,000 inputs from another trial's late window and got a median of 1.30x in
both campaigns.

### 3.2 Three separate reasons the claim is inflated

1. **Multiplying per-round ratios overstates the end-to-end gain.** Even on a set the
   final binary was gated on, 2.28x becomes 1.93x (mruby) and 1.41x becomes 1.29x
   (libxml2). Each round's ratio is measured on that round's own window. Folds that win
   big on one window often do nothing on the next, so the product double-counts.
2. **Tuning and gating on the same inputs costs only about 5–7%.** In 72 of 86 kept
   rounds the gate set was exactly the agent's tuning set (33/43 mruby, 39/43 libxml2;
   see the held-out-gate question in section 9). But fresh unseen mutations from the
   same live stream reproduce most of the gate-set gain: 1.79x vs 1.93x for mruby, 1.22x
   vs 1.29x for libxml2. Overfitting to the exact files is a small effect.
3. **Which inputs you measure on matters most.** Gate sets are drawn from the optimized
   trial's own mutation stream. That stream is rich in input families the folds speed up.
   For example, mruby t01's last gate set takes 762 s on baseline and 80 s on the final
   binary. Baseline-queue inputs rarely contain those families, and there every trial
   lands at about 1.2x whatever it claimed.

Inference: real fuzzing gain likely lies between held-out (1.2x) and late-mut
(1.2–1.8x). The mutation stream is closer to what the fuzzer executes. But it was produced
by the optimized fuzzer, which may drift toward inputs its own binary runs fast.

### 3.3 Each round's gain on the inputs fuzzed right after it

The analysis agent replayed each kept round's binary against its predecessor on the
trial's next window, the inputs it fuzzed after that swap. About 76% of the log-gain held
in both campaigns.
- Rounds with gate ≥ 1.25x: median next-window 1.36x (mruby, n=15) and 1.21x (libxml2, n=4).
- Rounds with gate < 1.10x: median next-window 1.02x (mruby) and 1.04x (libxml2). These
  folds are close to noise.
- Clear misses (gate → next window):
  - mruby: t02 i1 1.72 → 1.01, t08 i4 1.64 → 1.03, t05 i3 1.36 → 1.05.
  - libxml2: t00 i1 4.97 → 1.00, t01 i3 1.42 → 1.07.

Inference: each round's sample was dominated by one input family. Examples are a
bigint-shift-heavy window in mruby t02 i2 and a DTD-literal-heavy one in libxml2 t00 i1.
The fold sped up that family. The next window had a different mix.

### 3.4 libxml2's 4.97x round (trial_00 iter_01)

This is a real algorithmic fix, not a measurement error. In push mode,
`xmlParseTryOrFinish` rescanned the whole internal DTD subset on every chunk while a
quoted literal was open, which is quadratic. The fold stores a resume point (4 new fields
in the public struct in `include/libxml/parser.h`) and adds memchr and 8-byte skipping.
It reproduces natively on its own set (6.0x). On the next window and on other trials'
inputs it gives 1.00x, because inputs with long open literals were rare after that window.

Note: it adds fields to a public struct, which matters if anything outside the fuzzer
depends on the ABI.

## 4. Live throughput

### 4.1 Hour by hour

**mruby:**
- Hours 0–3: opt/base about 1.0 (same binary in both arms).
- Hours 4–6: it jumps to 1.49–1.66, close to the 1.53 the gate predicted at that point.
- After that it stays at 1.1–1.67, while the gate's expectation climbs from 1.6 to 2.7.

**libxml2:** the ratio swings between 0.51 and 1.92 hour to hour. The baseline group's
own sd/mean is 0.5–1.0 per hour, so most of that swing is noise.

Per trial, realized gain does not track claimed gain (correlation −0.36 mruby, −0.08
libxml2). Example: mruby t02, with a claimed 6.8x, ran at about 1.0x of its own first
segment.

### 4.2 Step at each hot swap

Each step compares the 60 min before the swap with 10–70 min after, normalized by the
baseline group over the same windows.
- **mruby:** swaps with gate ≥ 1.25 have a median step of 1.45 (n=15). Swaps with gate
  < 1.10 have a median step of 0.99 (n=12).
- **Restart control:** the 34 mruby baseline OOM restarts, on the same binary, have a
  median step of 1.015 (IQR 0.86–1.11). Unlike php r2, a restart alone does not raise
  mruby's rate, so the 1.45 is the fold.
- **libxml2:** steps range from 0.02 to 26x. They are dominated by AFL getting stuck on,
  or freed from, slow inputs, so they tell us nothing about the folds.

### 4.3 Excluding stalls

Using only 5 s rows at ≥ 50 exec/s, and skipping 10 min after each restart:
- **mruby:** opt/base 1.39–1.68 per 4 h block. Per-trial medians are 498 vs 310 exec/s
  (Mann-Whitney p < 0.001). This roughly matches the next-window binary speedup, so when
  AFL is running fast inputs, the folds do show up.
- **libxml2:** 1.04 (p = 0.79). No detectable gain.

## 5. Where live fuzzing time goes

### 5.1 Stalls: time at < 10 exec/s

| Share of run time, per 4 h block | mruby baseline | mruby opt | libxml2 baseline | libxml2 opt |
|---|---|---|---|---|
| range | 6–15% | 9–17% | 4–16% | 24–33% from 8 h on |

libxml2's median 5 s rate is 42 exec/s against a mean of about 480. More than half its
wall time is spent in slow execs, which the folds cannot speed up.

**The stalls are not caused by the folds.** The analysis agent replayed 1,470 saved hang
inputs. Every one of them also times out on the baseline binary:
- libxml2 t07: 155/155
- libxml2 t09: 304/304
- mruby t00/t01/t02/t06 post-swap hangs: 1011/1011

Why the libxml2 optimized arm stalls more often is open. One guess is that its mutation
stream drifts toward the slow families. Another is plain chance: t07 and t09 got stuck for
about 14 h at 128–162 exec/s.

### 5.2 libxml2's slow inputs look like network fetches (inference, check this)

92% (baseline, 933/1012) and 96% (opt, 3845/4000) of libxml2's saved hang inputs
contain http or ftp URLs, in XInclude or DTD references. The trial `docker run`
(`phase3_runner.py:476-502`) has no `--network` flag, so trials are on Docker's default
bridge and have network access.

This is weaker evidence than it looks:
- 62–64% of all queue inputs also contain URLs, so the base rate is high.
- The harness calls `xmlReadMemory(..., 0)` with no parser options, which may or may not
  fetch external entities. Whether network calls actually cause the hangs is unproven.
- AFL rotates the hang directory on every resume, so the optimized arm keeps about 4x
  more saved hangs. Hang counts are not comparable between arms. The current `hangs/` dirs
  alone give 758/770 (98.4%) for the optimized arm.

A direct test would replay some hang inputs with and without `--network none` and compare
times. If network is the cause, it is environmental and hits both arms. It also raises a
parity question: does FuzzBench give the runner network access?

### 5.3 cmplog

The hot swap deploys an optimized cmplog binary too. `_overwrite_binary` swaps the
target, `cmplog/<t>`, `afl++.dict` and the runtime libs. Every kept iter has a new cmplog
hash, and the live `bin_NN/cmplog` matches the last kept iter. So cmplog is not why the
gains are missing.

fuzzer_stats cannot separate cmplog time:
- calibration_time is 0.3–1.9% of run_time.
- trim_time is 0 (AFL_DISABLE_TRIM).
- AFL++ 4.21a has no cmplog timer.

### 5.4 Amdahl estimate (inference)

- **mruby:** about 0.66 of live wall time scales with the binary (1.35x live vs 1.64x on
  its own inputs). Outside stalls it is about 0.9.
- **libxml2:** point estimate about 0.5, with a confidence interval too wide to rely on.

## 6. Cost

### 6.1 Downtime

| | mruby opt | mruby base | libxml2 opt | libxml2 base |
|---|---|---|---|---|
| wall minus run_time at end, median | 48 min (3.4%) | 26 min | 25.5 min (1.8%) | 0 |
| of which hot swaps | 27 min | 0 | 25.5 min | 0 |
| of which deaths and relaunches | 22 min | 26 min (OOM) | 0 | 0 |

Hot-swap downtime is almost all AFL's resume dry-run, which re-runs the whole queue. It
grows with the queue: 1–2.5 min at the first swap, 6–12.5 min late in the run. The stop
and relaunch themselves take 1–10 s.

Relaunch-to-resume is 92% (mruby) and 89% (libxml2) of swap downtime, and on every swap
the resumed run_time equals the run_time at the stop. That fits the dry-run explanation.
It is still inferred, because only the AFL++ 4.09a source is on disk and the run used
4.21a. After 16 h a swap stops the trial for 4.5–12.6 min (mruby, median 9.0) and
7.0–12.9 min (libxml2).

The coverage plot's caption for mruby trial_09 ("86.7 min stopped for 6 hot swaps")
reproduces exactly, but only 39.2 min of it is swap downtime. The other 47.5 min comes
from 7 silent relaunches. `axis_windows` in `analysis/plot_coverage_growth.py` measures each
stop as the change in offset to the next segment's end, so death downtime gets folded
into the swap stops.

A swap stop is a SIGKILL (`phase3_online.py:686-693`), so each restart also loses the execs
since AFL's last stats write: median 28 s, at most 60 s. That is well under 1% of the
totals.

### 6.2 Optimizer CPU

| | mruby | libxml2 |
|---|---|---|
| charged per trial, median | 444 min (31% of 24 h) | 396 min (27.5%) |
| range | 351–636 min | 340–557 min |

That charge is what takes the raw gain away. How much depends on the definition:
- **Repo definition** (`analysis/plot_bug_campaign_summary.py`, docstring and ~line 196):
  median exec ratio × 24/(24 + per-trial optimizer core-h), with core-h = ledger total ÷ 10.
  - mruby: 1.335 × 24/31.98 = **1.00x**.
  - libxml2: 1.064 × 24/31.02 = **0.82x**.
  - On total sums instead of medians: 0.96x / 0.83x.
- **Stricter method** used by the first analysis: total execs minus the charged CPU time ×
  the arm's own mean exec rate, (T−c)/T. That gives 0.86x / 0.77x. It is harsher than the
  repo's T/(T+c) because it assumes the charged CPU would otherwise have fuzzed at full
  rate.

Use the repo definition in the paper so these campaigns stay comparable with earlier ones.
The per-trial charges leave out the shared iter-0 setup (5,081 / 2,385 core-s), which is
small.

Note: the ledger includes work by leftover agents after their round timed out (commit
`7f937a2` fixed the leak; evidence in `results/online-24h-r2-mruby-20261024-1941/postmortem_orphan_agents/`).
For mruby that is about 3 core-h of roughly 80 core-h, mostly after the 24 h mark. If the
cost-adjusted method counted it, the result is slightly pessimistic.

## 7. Coverage saturation

| | mruby | libxml2 |
|---|---|---|
| baseline edges at 3 h → 24 h | 7,812 → 9,692 | 10,578 → 11,311 |
| baseline execs at 3 h → 24 h | 3.0M → 21.8M | 9.5M → 42.3M |
| late slope, edges per e-fold of execs | about 999 | about 480 |
| predicted gain from 1.5x execs | +4.2% | +1.7% |
| predicted from the realized exec gain | about +3% (1.35x) | +0.3–0.5% (1.07–1.12x) |
| observed | +1.7% (sd 235 / 393, n.s.) | +0.1% |

libxml2 is saturated. Even a true 1.5x would be borderline detectable with 10 trials
(between-trial sd 180 edges, t ≈ 2). mruby's observed gain matches its exec gain but is
not significant.

## 8. Things that went wrong or need attention

1. **Crash-check rejections that were not sanitizer crashes (mruby, 4 rounds: t00 i4,
   t00 i5, t05 i2, t08 i2).** Each had exactly one "crasher" out of 20k (t08 i2: 1 of
   19,999). None of the four `source_diff/new_crashes.txt` files has a sanitizer report.
   - t00 i4, t00 i5 and t05 i2 exited 137, a SIGKILL. `timeout 60` would give 124, so this
     is most likely the 4 GB container memory kill. The inputs are giant bigint shifts in
     loops, e.g. `537.times{|x| ... <<888 <<8888888883...}`. They passed the round's filter
     on the previous best binary, so the new build may use somewhat more memory on them,
     or they sit right at the limit. Natively, with no cap, they run past 5 s on both
     binaries.
   - t08 i2 printed "Execution successful." with exit 0 on rerun, so it did not reproduce.
   - So the crash check treats a memory-limit kill as a new crash. Those folds may have
     been fine, and were thrown away.
2. **mruby OOM deaths.**
   - Baselines died 34 times, 32 of them OOMKilled at the 4 GB limit (t04 died 11 times).
   - Optimized trials had 37 relaunches that were not swaps (t01 9, t06 8, t07 7, t09 7).
     `_monitor_online_trial` relaunches them silently: there is no log line besides
     "Started trial", no exit code or OOM flag, they are not in `swap_timeline`, and every
     optimized trial's metadata says `early_deaths=0`. So the optimized arm's deaths are
     invisible in the records.
   - 400 of 428 mruby crash files are `sig:09`, the memory blowups.
   - Question: what memory limit does FuzzBench itself use for mruby?
3. **AFL restart artifacts in the counters.**
   - On resume, run_time and execs_done are restored from the last periodic stats write,
     which can be up to 60 s stale. run_time excludes the downtime and the resume dry-run.
   - The first plot row after a resume includes the dry-run execs.
   - pending_total resets to the queue size.
   - Hang and crash dedup is not restored, so the optimized arm's saved_hangs and crash
     counts are inflated. Use `analysis/dedup_crashes.py` for any crash comparison.
4. **Plot caption mislabels relaunches as swap downtime** (section 6.1).
5. **A round kept in the last seconds of the budget.** libxml2 t02 i6 was kept at
   18:02:37 (24.07 h). The log says "swap complete" at 18:05:48, but the relaunch never
   happened: its swap row has no `relaunch_ts` or `resumed_ts`, and the trial's
   `end_time` is 18:02:50. So it never went live, and its CPU was charged for nothing.
   The 60 min lead rule stops new rounds from starting, but a round already in flight can
   still finish too late to matter.
6. **Leftover agents at the deadline.** mruby had 4 and libxml2 1. They kept building and
   replaying after the harness gave up on them, and their work is in the CPU ledger. This
   is fixed as of commit `7f937a2`; future campaigns are not affected.
7. **Auth.**
   - libxml2 had 5 "OAuth access token has been revoked" errors around 18.6 h; each was
     refreshed and retried.
   - mruby had no auth errors.
   - Neither log has weekly-limit messages.
8. **Crash/bug summary plot not made yet.** `plot_bug_campaign_summary.py` needs
   `dedup_crashes.json`. That needs the crash replays to run with a memory cap: the
   uncapped run OOM-killed the host session on Oct 25.

## 9. Open questions to look into

1. **Gate design.** The gate set equals the tuning set when the harvest fits the replay
   budget. A held-out gate would cut the product-of-ratios inflation only partly, since
   section 3.2 shows fitting to exact files is only 5–7%. The bigger issue is per-window
   input mix. Options:
   - gate on a broader set, e.g. last window plus a fixed sample of the trial's queue;
   - require a fold to win on two different windows before keeping it;
   - raise the keep bar for small gains: gate < 1.10x is about 1.02x next window.
2. **Optimizer cost.** At about 30% of the day it cancels a 1.2–1.35x speedup. Options:
   - fewer rounds;
   - stop a trial's rounds once gains fall below a threshold (late rounds are mostly
     1.02–1.07x);
   - cheaper rounds: smaller replay budget, fewer agent iterations.
3. **Network access in fuzz containers.** Confirm whether libxml2 hangs are network
   fetches (section 5.2). Decide whether `--network none` is consistent with FuzzBench.
4. **Crash check counts memory-limit kills as crashes.** Only a sanitizer report, or a
   crash that reproduces N times, should reject a round. A SIGKILL from the memory cap or
   a timeout should not. It is also worth checking whether a fold raised memory use on
   those bigint inputs.
5. **mruby memory.** Should the 4 GB trial limit match FuzzBench's? The deaths cost the
   baseline 26 min per trial and the optimized arm 22 min.
6. **Resume dry-run cost.** It grows to 6–12 min per swap late in the run. AFL++ has
   options to skip or limit resume calibration; check whether one is parity-safe.
7. **Why the optimized libxml2 arm stalls more** (24–33% vs 4–16% of time at < 10
   exec/s from 8 h on). Is it chance, or does the optimized stream drift into slow
   families?

## 10. Verification status

- **Final-binary speedups (section 3.1):** measured once, by the held-out timing agent,
  with the gate's own replay method. An independent native replay by the analysis agent
  gave a consistent 1.30x on another trial's inputs.
- **Gate/tuning overlap (72 of 86 kept rounds):** found by both agents independently.
- **Exec totals, cost-adjusted totals, deaths, network hangs, crash rejections, downtime
  and the late kept round:** first found by one analysis agent, then re-derived from the
  raw files by a verifier agent. See section 11. The sections above already include its
  corrections.

## 11. Verifier results

The verifier recomputed eight claims from raw files. Its scripts are in
`results/r2-analysis-20261026/verify/`.

| Claim | Verdict |
|---|---|
| Exec totals 1.28x / 1.07x; first 3 h 0.99 / 0.95 | Confirmed. Final `execs_done` sums give 280.5M vs 218.4M and 455.0M vs 423.4M. Restarts don't double-count. |
| Cost-adjusted 0.86x / 0.77x | **Charges confirmed, but the definition was wrong.** By the repo's definition it is **1.00x / 0.82x**. |
| Gate equals tuning set in 33/43 and 39/43 kept rounds | Confirmed. In 9 of the 10 mruby exceptions, only 2,698 of 11,349 gate inputs overlap tuning. |
| mruby deaths: 34 baseline (32 OOM), 37 silent optimized relaunches; libxml2 none | Confirmed. |
| libxml2 hangs contain URLs (92% / 96%); trials have network access | Confirmed, but the base rate is 62–64% and causation is unproven (section 5.2). |
| Four rejected-new-crashes rounds had 1 crasher each | Confirmed. Three were SIGKILL (exit 137, likely the memory cap) and one did not reproduce. No sanitizer reports. |
| Swap downtime is mostly resume dry-run; the trial_09 caption includes relaunches | Confirmed: 39.2 of 86.7 min is swaps, 47.5 min is relaunches. |
| libxml2 t02 i6 never went live | Confirmed. It was kept at 24.07 h, in the last seconds of the budget, and never relaunched. |

The method problems it found that change a headline number:
- The cost-adjusted definition (fixed above). It turns mruby from a 14% loss into
  break-even.
- The plot caption folds death-relaunch time into swap downtime (section 6.1).

## Appendix: where the data is

Agent outputs are copied to `results/r2-analysis-20261026/` (114 MB):
- `why/tables.txt`: every table from the live-throughput analysis (per-trial segments,
  swap steps, hourly ratios, downtime, saturation, stalls, held-out and next-window).
  Scripts: `why/*.py`. Native replay raw results: `why/bench/`.
- `heldout/analyze2.py`: prints the final-binary tables. Raw timings are in
  `heldout/timing*/`.
- The held-out input sets (2.7 GB) were not copied. They are still in the session
  scratchpad,
  `/tmp/claude-1000/-home-sefcom-fuzz-opt/16b2ecc0-257d-4576-b178-96d1c673ddbc/scratchpad/heldout/{mruby,libxml2}/`,
  until `/tmp` is cleaned.

Plots: `plots/online-24h-r2-mruby-20261024-1941_mruby-fuzzbench-900026_coverage_execs.png`
and `plots/online-24h-r2-libxml2-20261022-1756_libxml2-fuzzbench-900025_coverage_execs.png`.
Coverage CSVs are under `coverage_growth/<experiment>/`.

Method notes:
- The analysis agent ran target binaries natively on the host, outside docker, to check
  replays, with no memory cap. Nothing went wrong, but future runs must be capped.
- That native work briefly interfered with the timing agent's first attempt, which was
  discarded and redone on isolated cores.
