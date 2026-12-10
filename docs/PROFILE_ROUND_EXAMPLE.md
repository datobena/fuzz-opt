# One optimizer round, from profile to hot swap (real data)

**Campaign:** `online-24h-r2-libxml2-20261022-1756`, trial_01, round 1. Files are in
`results/online-24h-r2-libxml2-20261022-1756/libxml2-fuzzbench-900025/optimized/online/trials/trial_01/iter_01/`.

**Result:** the agent kept 5 folds in 4 files (+140/−48 lines). The harness gate measured
**1.128x**, and the trial was hot-swapped onto the new binary.

## Timeline

| Time (Oct 22) | Step | Done by |
|---|---|---|
| 17:58 | trial_01 starts fuzzing on the baseline binary | harness |
| 20:01 | Round 1 starts (2 h interval + 120 s stagger). The harness harvests 20,000 of the trial's own mutations (a reservoir sample), and the crash filter removes 0 of them | harness |
| 20:01–20:04 | The baseline is profiled while it replays those 20,000 inputs (perf, 120 s minimum) | harness |
| 20:10–~21:10 | The agent reads the profile, builds its hotspot list and tries 8 folds one at a time | agent (Opus 5, 122 tool calls) |
| 21:10–21:14 | The final source is rebuilt, the crash check runs on all 20,000 inputs, then the speed gate | harness |
| 21:14 | Kept → hot swap: the trial restarts on its own new binary | harness |

## Step 1 — what the profiler produces

perf records the full replay: `afl-showmap`, the target, libc, the kernel and all their
call stacks. Its share by binary is 85.9% `xml` (the target, *including* the ASan runtime
and AFL's coverage callback, both compiled into it), plus libc, the kernel and
`afl-showmap`.

The agent gets four text files: `children.txt`, `flat.txt`, `callgraph.txt` and
`dso.txt`. **`children.txt` is the main ranking input.** It lists each function's
inclusive time (its own time plus everything it calls), followed by the call tree under
it. Here are the first rows the agent sees:

```
 inclusive  self
   89.59%  0.04%  LLVMFuzzerTestOneInput        <- harness entry: everything runs under it
   43.07%  0.15%  xmlParseChunk
   42.15%  2.33%  xmlParseTryOrFinish
   29.45%  0.07%  xmlParseMarkupDecl
   21.24% 18.26%  __sanitizer_cov_trace_pc_guard <- AFL coverage callback: not editable
   15.94%  0.64%  __interceptor_malloc           <- ASan allocator: not editable
   ...
    9.36%  0.30%  __xmlRaiseError
```

The top rows are wrappers that sit above everything else, or runtime code nobody can
edit. The agent has to skip past them.

## Step 2 — the agent builds its own hotspot list

No script ranks the target functions. The agent reads the files and writes its own list,
following `references/profile_guided_analysis.md`. Its final report gives that list:

> Top editable hotspots by inclusive time: `xmlParseTryOrFinish` 42.15%,
> `xmlParseMarkupDecl` 29.45%, `__xmlRaiseError` 9.36%, `xmlSAX2StartElement` 8.99%,
> `xmlParseEntityValue` 8.81%, `xmlSkipBlankChars` 7.83%, `xmlStringLenDecodeEntities`
> 6.86%, `xmlStrdup` 5.08%, `xmlNextChar` 4.83%. Set aside as unfoldable:
> `__sanitizer_cov_trace_pc_guard` 18.26% self and the ASan allocator/quarantine stack
> ≈ 29% inclusive.

## Step 3 — two hotspots that were cheap in themselves but expensive through the sanitizer

### H1: an ASan cost that shows up under no target function by name

`flat.txt` row 15 is `__asan_stack_malloc_2`, at 3.74% self. That is ASan building a
"fake stack frame". `callgraph.txt` shows who calls it:

```
3.76%  __asan_stack_malloc_2
   |--1.41%--xmlNextChar            <- per-character function
   |     --1.18%--xmlSkipBlankChars
   |--1.34%--xmlStringCurrentChar   <- per-character function
    --0.74%--xmlCurrentChar         <- per-character function
```

The cause is in the source: each of these per-character functions declares a 150-byte
`char buffer[150]`, used only on a rare error path. Because the buffer's address is
taken, ASan sets up a full sanitizer stack frame on **every call**, so on every
character.

**Fold:** move the buffer and the error report into a cold helper that is never
inlined, `fold_xmlErrNotUtf8Bytes`. The hot functions keep only scalars, and the
diagnostics are byte-identical. **Result:** replay time −5.7%, the biggest single win
of the round.

### H2: the error reporter formats every message twice

The tree under `__xmlRaiseError` in `children.txt`, 9.36% inclusive and 0.30% self:

```
9.36%  0.30%  __xmlRaiseError
   |--2.28%--xmlCopyError --1.72%--xmlStrdup --1.08%--malloc --1.01%--__asan::Allocator::Allocate
   |--1.50%--xmlReportError
   |--1.39%--__interceptor_vsnprintf
   |--1.12%--__interceptor_realloc --1.07%--__asan::Allocator::Reallocate
    --0.90%--xmlResetError --0.73%--free
```

Almost all of the 9.36% sits in calls it makes: `vsnprintf`, `realloc`, `malloc`/`free`.
Reading `error.c`, the agent found that `XML_GET_VAR_STR` always formats twice: with
`prev_size == -1` the first successful pass is ignored, so it widens the buffer
(`realloc`) and calls `vsnprintf` again.

**Fold:** if the first `vsnprintf` already fits in 150 bytes, stop there. Anything else
goes to the original loop. **Result:** −1.3%.

## Step 4 — the agent's keep/revert loop

Each candidate is edited, built, smoke-tested and timed on the 20,000-input replay. All
three go through the broker, on the trial's optimizer core. The agent measured ±0.34%
jitter, so it used a 1% keep bar.

| # | Hotspot | Verdict | Replay median |
|---|---|---|---|
| — | baseline | | 26.23 s |
| H1 | `__asan_stack_malloc_2` from per-char functions | kept | 24.73 s (−5.7%) |
| H2 | `__xmlRaiseError` double format | kept | 24.40 s (−1.3%) |
| H3 | `xmlStringLenDecodeEntities` / `xmlStringCurrentChar` ASCII fast path | kept | 23.88 s (−2.1%) |
| H4 | `xmlNextChar` ASCII short-circuit | reverted | −0.5%, under bar |
| H5 | `xmlSkipBlankChars` inline advance | kept | 23.55 s (−1.1%) |
| H6 | `xmlCurrentChar` inline at 37 sites | reverted | −0.2%, under bar |
| H7 | `xmlStrdup` → `strlen`, `xmlStrchr` → `strchr` | kept | 23.19 s (−0.8…1.5%) |
| H8 | `xmlDictCreate` smaller bucket count | reverted | +0.1%, slower |

The agent stopped once its list reached about 3% inclusive. It also rejected ideas it
judged unsafe. For example, a smaller `xmlHashCreate` default would change hash
iteration order, which shows up in DTD serialization output. Pooling parser contexts
would hide ASan use-after-free reports.

## Step 5 — the harness checks, independent of the agent

1. It rebuilds the final source (ccache: 172 hits, 0 misses).
2. **Crash check:** 0 of 20,000 inputs crash the new binary.
3. **Speed gate:** both binaries replay the same 20,000 inputs, 3 runs each.
   - Baseline 26.36 / 26.46 / 26.59 s, optimized 23.45 / 23.40 / 23.66 s, so
     **speedup 1.128x**. That matches the agent's own 1.126x.
4. `outcome=kept` → hot swap at 21:14.

## What this example shows about the current design

- **The sanitizer-driven costs were found, but by hand.** H1 worked because the agent
  started from an ASan leaf in `flat.txt` and walked up `callgraph.txt`. H2 worked
  because it read the tree under `__xmlRaiseError`. Nothing pointed it at these. A ranked
  list of target functions, each with "sanitizer/allocator cost it triggers" already
  summed, would put both near the top.
- **The tops of the files are noise.** Wrappers (`LLVMFuzzerTestOneInput` 89.6%,
  `xmlParseChunk` 43%) and uneditable runtime (`__sanitizer_cov_trace_pc_guard` 21%)
  rank above the real candidates.
- **Small branches are cut.** Every report drops rows and branches under 0.5% of all
  samples, so many small sanitizer costs spread across call sites are invisible.
- **The gate is not held out.** Tuning and gate used the same 20,000 inputs
  (`gate_overlap_with_tuning: 20000`). The agent tuned on exactly what it was then
  judged on.
