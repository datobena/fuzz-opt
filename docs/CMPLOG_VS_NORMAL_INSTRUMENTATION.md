# CmpLog vs normal AFL++ instrumentation

FuzzBench's aflplusplus recipe builds every target twice from the same source. The normal binary has edge coverage only: each instrumented block bumps a byte counter inline. The cmplog binary has edge coverage too, but its edges are not identical to the normal binary's. On top of that it calls a hook before nearly every integer or float comparison of 16 bits or more and before every switch case. It also hooks every direct call whose first two arguments are pointers of the same type, whether or not the callee compares anything. The hook writes the operands into an 84 MiB shared-memory table. The cmplog binary is also compiled with `-fno-inline`.

afl-fuzz runs the cmplog binary on its own persistent forkserver. Each input-to-state (redqueen) stage runs it at most twice, and a queue entry completes that stage at most once. The rest of the stage (colorization and every candidate mutation) runs on the normal binary. The cmplog runs are not counted in `execs_done` or `execs_per_sec` and never change the queue, but their wall time is still part of the run.

Source: AFL++ 4.21a (`VERSION "++4.21a"`, include/config.h:29; commit 56d5aa31, pinned at prework/fuzzbench_upstream/fuzzers/aflplusplus/builder.Dockerfile:40), copied from `/afl` in the `fb-aflpp/openssl_x509` image. AFL++ paths are relative to that tree. `fuzzer.py` means prework/fuzzbench_upstream/fuzzers/aflplusplus/fuzzer.py.

## 1. Build

**Normal binary.** A coverage benchmark such as openssl_x509 gets FuzzBench's default modes `tracepc, cmplog, dict2file` (fuzzer.py:47-48). `tracepc` sets `AFL_LLVM_USE_TRACE_PC=1` (fuzzer.py:102-103). afl-cc maps that to PCGUARD mode (src/afl-cc.c:828-832), which uses AFL++'s own SanitizerCoveragePCGUARD pass (src/afl-cc.c:2088, 3445-3447). At each instrumented block the pass inserts inline code with no function call. The code loads the block's 32-bit guard ID and `__afl_area_ptr`, then loads the counter byte, adds 1 with a "never zero" carry, and stores it back (instrumentation/SanitizerCoveragePCGUARD.so.cc:1213-1256). A `select` gets two guards, and the condition picks which one counts (same file, 849-886). Bug benchmarks use clang's own trace-pc-guard instead (fuzzer.py:53-57; src/afl-cc.c:2020).

**Cmplog binary.** `AFL_LLVM_CMPLOG=1` turns on cmplog mode (src/afl-cc.c:1382). afl-cc then:

- adds `-fno-inline` and loads the cmplog-switches and split-switches passes (src/afl-cc.c:3417-3425);
- adds `-fno-builtin-` for strcmp, strncmp, strcasecmp, strncasecmp, memcmp, bcmp, strstr and strcasestr, so these stay real calls (src/afl-cc.c:2567-2580);
- still loads the normal coverage pass, because that branch does not check cmplog mode (src/afl-cc.c:3441-3457). **The cmplog binary keeps edge coverage,** but over different code (see the pass-order note at the end);
- loads the cmplog-instructions and cmplog-routines passes (src/afl-cc.c:3461-3465).

What gets hooked:

- **Comparisons:** every `icmp` and `fcmp` gets a load of `__afl_cmp_map` and a branch on null (instrumentation/cmplog-instructions-pass.cc:290-309, 317-329). The width filter runs only after that guard exists (474-479). So compares of 16 bits or more get a call to `__cmplog_ins_hook{2,4,8,16,N}(a, b, attr)` inside the guard. Narrower compares, including `i1`, `i8` and pointer compares, keep the guard with no call in it.
- **Switches** with at least 2 cases and a condition of 16+ bits: one hook call per case value (cmplog-switches-pass.cc:253-256, 279, 347-405).
- **Routines:** any direct C-calling-convention call that returns a value and whose first two parameters have the same pointer type, whether or not it compares anything (cmplog-routines-pass.cc:316-326). Also named memcmp, strcmp and strncmp variants (including `CRYPTO_memcmp` and `OPENSSL_strcasecmp`) and std::string compares (350-472). Each kind calls its own `__cmplog_rtn_*` hook (493-739).

**Where operands go.** A hook hashes its own return address to one of 65,536 slots. It updates a 2-byte header (hits, shape, type, attribute) and writes the operand pair into that slot's 32-entry ring (afl-compiler-rt.o.c:2000-2036). Routine hooks copy up to 32 bytes from each pointer instead (2437-2491). The layout is in include/cmplog.h:35-81: `headers[65536]` of 2 bytes, plus `log[65536][32]` of 42-byte `cmp_operands`. That is 88,211,456 bytes, about 84 MiB. afl-fuzz creates the segment and exports its id as `__AFL_CMPLOG_SHM_ID` (src/afl-sharedmem.c:288-322; include/config.h:493). The target runtime attaches it at startup (afl-compiler-rt.o.c:652-715). The normal forkserver deletes that variable before it execs its target (src/afl-forkserver.c:857-861), so only the cmplog forkserver's process attaches the map.

**Our pipeline.** prework/fb_build.sh runs FuzzBench's own `fuzzer.build()` inside the fb-aflpp image (fb_build.sh:4-8, 571-576). It wraps `utils.build_benchmark` only to time each build and, optionally, to add ccache (fb_build.sh:543-571). FuzzBench first does the main build. It then copies the environment, sets `AFL_LLVM_CMPLOG=1` and `OUT=/out/cmplog`, and builds again (fuzzer.py:174-197). Both builds use the same source tree, including any optimizer folds. They also share `/afl/afl-clang-fast`, `FUZZER_LIB=/libAFLDriver.a`, `AFL_LLVM_DICT2FILE=/out/afl++.dict` and the fold `AFL_LLVM_DENYLIST` (fuzzer.py:91-92, 117-119, 161; fb_build.sh:229-237). ccache keeps main and cmplog objects apart (fb_build.sh:20-28, 268-270).

## 2. How afl-fuzz runs it

**A second forkserver.** `-c <path>` sets cmplog mode, and `-c -` turns it off (src/afl-fuzz.c:638-656). At startup afl-fuzz copies the main forkserver's settings into `cmplog_fsrv` and points its `trace_bits` at the same coverage map. It then starts that forkserver with `cmplog_exec_child`, which execs the cmplog binary (src/afl-fuzz.c:2332-2410; src/afl-fuzz-cmplog.c:32-50).

**Persistent mode and shm input: yes, same as the main binary.** Both binaries link the same `libAFLDriver.a`, which loops on `__afl_persistent_loop` and reads `__afl_fuzz_ptr` (utils/aflpp_driver/aflpp_driver.c:401-438). The input segment's id is in afl-fuzz's environment before either forkserver starts (src/afl-fuzz-init.c:2821-2838; src/afl-fuzz.c:2209). `cmplog_fsrv` inherits `support_shmem_fuzz` (src/afl-forkserver.c:270), and cmplog runs write their input through the same `write_to_testcase` (src/afl-fuzz-cmplog.c:55). They also use the main `-t` timeout (src/afl-fuzz-cmplog.c:67).

**When the stage runs.** `fuzz_one_original` runs it before the deterministic and havoc stages, if all of these hold (src/afl-fuzz-one.c:520-541):

- cmplog mode is on, `colorized < cmplog_lvl`, `4 <= len <= cmplog_max_filesize`;
- and at least one of these is true: the entry is favored; `-l 3`; at level 2 (the default, src/afl-fuzz-state.c:103) the entry has `tc_ref` (it is top-rated for some edge) or `total_execs % queued_items <= 10`; or **more than 250 s have passed since the last new queue entry** (:534; `add_to_queue` updates `last_find_time`, src/afl-fuzz-queue.c:647).

When the stage completes it sets `colorized` to `LVL2 = 2`, or to 3 under `-l 3` (src/afl-fuzz-redqueen.c:69-71, 3151-3173). Exits after an empty taint or a failed cmplog run set it to the maximum (:2976, 3019, 3042). So at the default level **each entry completes the stage at most once**. The exception is a colorization abort (:2968), which leaves `colorized` alone, so that entry can try again later. `AFL_CMPLOG_ONLY_NEW` marks every seed as already colorized during the dry run (src/afl-fuzz-init.c:925), so only entries found during the campaign qualify. At level 2, `cmplog_max_filesize` starts at the smallest seed's size, rounded up to whole KiB with a 1 KiB minimum (src/afl-fuzz-init.c:835-842, 882-892). It grows 16x after every queue cycle with no finds (src/afl-fuzz.c:2672-2677).

**What one stage executes,** for an input of L bytes:

1. *Colorization, normal binary:* 1 baseline run plus up to 2L runs. Each run replaces a range of bytes and checks that the path hash does not change (src/afl-fuzz-redqueen.c:310-317, 335-357). By default `type_replace` swaps each byte for a different byte of the same kind, for example digit for digit or upper case for upper case (:200-291, 325-333). Fully random bytes need `-l R` (src/afl-fuzz.c:1193-1195). A run more than 3x slower than usual also counts as a path change, but this check is off when `-s` is given (:355-357; `-s` sets `fixed_seed`, src/afl-fuzz.c:666).
2. *Up to two cmplog-binary runs:* the original input, then the colorized input, after clearing the whole cmp map (:3016-3017, 3038-3040). If colorization finds no bytes it can change, the stage marks the entry done and returns before any cmplog run (:2971-2977). If the first cmplog run fails, the stage stops after one (:3017-3028).
3. *Candidates, normal binary:* when a logged operand's bytes appear in a colorized (tainted) position, the stage patches in the other operand and its encodings. Each try is one run through `its_fuzz` → `common_fuzz_stuff` (:553-563, 1875-2186). The count depends on the input. The source gives no bound tighter than sites × up to 32 logged pairs × matching positions × encodings. A comparison site is dropped for the rest of the run after 96 visits (:3092-3101, 2179-2185; include/config.h:86). Loop-counter compares are dropped immediately (:2172-2176).
4. If the stage found 2 or more new entries, one more run tries all the patches combined (:3188-3197).

Cmplog mode also adds one extra normal-binary run to every calibration (src/afl-fuzz-run.c:413, 458-475).

**Counting and side effects.** Only `common_fuzz_cmplog_stuff` runs `cmplog_fsrv` (src/afl-fuzz-cmplog.c:67). `afl_fsrv_run_target` increments the counter of whichever forkserver it is given (src/afl-forkserver.c:1996). `execs_done` and `execs_per_sec` read only the main forkserver's counter (src/afl-fuzz-stats.c:388-389). So the cmplog runs (up to two per stage) are left out of the count while their time stays in the denominator. Colorization, candidate, combined and calibration-dummy runs all happen on the normal binary and are counted.

A cmplog run checks only for timeouts and never calls `save_if_interesting` (src/afl-fuzz-cmplog.c:52-99). Its coverage and any crash it hits are ignored. Its coverage does land in the shared map, which is cleared before every run (src/afl-forkserver.c:1882). Colorization and candidate runs do go through `save_if_interesting` (src/afl-fuzz-run.c:1186), so they add queue entries and crashes as usual. Operands that stay the same between the two cmplog runs (constants) go into the auto-dictionary, which havoc uses later (src/afl-fuzz-redqueen.c:2150-2159). fuzzer_stats has no cmplog counters. Only the TTY UI shows colorization and ITS finds and execs (src/afl-fuzz-stats.c:1308-1317).

## 3. Why a cmplog execution costs more

Read from source:

- `-fno-inline` and the `-fno-builtin-*` flags change code generation across the whole binary (src/afl-cc.c:3419, 2567-2580).
- Every compare instruction, whatever its width, gets a load, a null check and a branch in the IR. Compares of 16 bits or more also get a call while the map is attached (cmplog-instructions-pass.cc:317-329, 474-479). A switch costs one call per case.
- Each call hashes the return address and writes a header and operands into a slot of the 84 MiB map (afl-compiler-rt.o.c:2000-2036).
- Most routine hooks check pointers with `area_is_valid`, which issues one `write()` syscall to /dev/urandom per check (afl-compiler-rt.o.c:664, 2283-2318). memcmp-style, generic two-pointer and strncmp-family hooks do two checks per call (2331-2335, 2454-2455, 2498-2501). The four std::string hooks do two checks and then call the generic hook, which does two more, so up to four syscalls per call (2603-2640). Only the strcmp/strstr-family hook (`_str`) uses `strnlen` alone (2383-2392).
- Once per stage, afl-fuzz clears and copies the 84 MiB map (src/afl-fuzz-redqueen.c:3016, 3038).

A cmplog run shares the forkserver protocol, persistent loop, shm input, timeout and edge-coverage code with a normal run. It skips everything afl-fuzz normally does after a run: coverage classification, queue updates and crash saving.

## 4. Relevance to our setup

Live trials pass FuzzBench's `-c /out/cmplog/x509` with no `-l`, so the default level 2 applies. They also set FuzzBench's environment, including `AFL_CMPLOG_ONLY_NEW=1`, `AFL_FAST_CAL=1` and `AFL_DISABLE_TRIM=1` (lib/afl_launch.py:412-419; config.py:621-634). Unlike FuzzBench, which passes no `-s`, our trials pass `-s` (lib/afl_launch.py:424-425; phase3_runner.py:469). That turns off colorization's 3x-slow check.

Hot-swap relaunches reuse the same output directory with `AFL_AUTORESUME=1` (lib/afl_launch.py:361-364; phase3_runner.py:720-724). afl-fuzz then renames `queue/` to `_resume/` and reads it back as the input (src/afl-fuzz-init.c:1856-1859, 1898-1904). The dry run marks every resumed entry as already colorized (src/afl-fuzz-init.c:925). An entry queued before a swap that had not yet completed the stage therefore never gets it. The stage runs at most once per entry found since the **latest** (re)launch that passes the gate. Each relaunch also resets the stage's in-memory state:

- `pass_stats` is reallocated on the first stage (src/afl-fuzz-redqueen.c:2941-2944), so the 96-visit drop count restarts.
- `cmplog_max_filesize` is recomputed from the smallest resumed entry (src/afl-fuzz-init.c:835-842, 882-892).
- The dry run recalibrates every entry, with cmplog's extra run each time (src/afl-fuzz-run.c:458-475).

Our capture shim hooks `afl_custom_post_process` (mutation_dump_afl.c:184). afl-fuzz calls it inside `write_to_testcase` (src/afl-fuzz-run.c:97-122) for every run: normal runs, calibration runs and cmplog runs (src/afl-fuzz-cmplog.c:55). The recorded batches therefore already contain colorization, candidate and calibration inputs in proportion, and the replay times them on the normal binary. Without `-c`, the replay leaves out:

- the cmplog binary's own execution cost, because the inputs live sent to it are replayed on the normal binary instead;
- afl-fuzz's redqueen bookkeeping, including the 84 MiB clear and copy per stage;
- the second forkserver and its map.

That is intended: the replay times the normal binary on recorded inputs only.

`AFL_CUSTOM_MUTATOR_ONLY` alone would **not** turn cmplog off. It sets `custom_only` and `skip_deterministic` (src/afl-fuzz.c:2034-2058). `custom_only` only cuts the entry short after the custom-mutator stage (src/afl-fuzz-one.c:1995-2002). The redqueen stage runs earlier (:520-541) and never checks that flag. afl-fuzz even accepts `AFL_CUSTOM_MUTATOR_ONLY` with no custom mutator loaded, "to allow experiments with CMPLOG" (src/afl-fuzz.c:2036-2043). So with `-c`, the replay would also run colorization and redqueen candidates for each new queue entry, and for the seeds too unless `AFL_CMPLOG_ONLY_NEW` is set. Only leaving out `-c`, or passing `-c -`, disables it.

## Inference, not confirmed from source

- **Many routine hooks.** The FuzzBench builder ships clang 15 (config.py:656), which uses opaque pointers. So "first two parameters have the same pointer type" probably matches almost any function taking two pointers. `-fno-inline` keeps more of those calls in the binary.
- **Size of the slowdown.** The source does not say. AFL++'s docs say that using the cmplog binary as the *main* target costs about 15% (docs/fuzzing_in_depth.md:934-936). As the main target its map is never attached (src/afl-forkserver.c:857-861), so that figure covers only `-fno-inline`, the builtins, split switches and the null-check guards. A real cmplog run, with the hooks firing, should cost more. The gap should be largest in memcmp-heavy code such as X.509 parsing, where every memcmp costs two syscalls.
- **Share of live time.** This depends on how fast the queue grows. It is bounded because each entry runs the stage at most once. AFL++ does not report it, so it would have to be measured.
- **Cmplog inputs in the replay.** Live trials send at most two inputs per stage to the cmplog binary. They are probably a tiny share of a recorded batch, so timing them on the normal binary should matter little.
- **Folds.** Both binaries are built from the same folded tree. Under `-fno-inline`, though, a fold that relies on inlining may speed up the cmplog binary less than the normal one.
- **Pass order and edges.** The FuzzBench image ships clang 15 (`/usr/local/lib/clang/15.0.0`). Below LLVM 16, PCGUARD, split-switches and all the cmplog passes register at OptimizerLast (SanitizerCoveragePCGUARD.so.cc:217-221; split-switches-pass.so.cc:140-144; cmplog-switches-pass.cc:121; cmplog-instructions-pass.cc:126; cmplog-routines-pass.cc:121). afl-cc passes them as `-fpass-plugin` in this order: cmplog-switches, split-switches, PCGUARD, cmplog-instructions, cmplog-routines (src/afl-cc.c:253, 3417-3465). If LLVM runs same-point callbacks in load order, which is LLVM behavior not visible in this source, then:
  - PCGUARD instruments the split-switch trees and the cmplog-switches hook blocks, so the cmplog binary has extra edges;
  - the cmplog-instructions guards come after PCGUARD and get no counters;
  - switch cases are not hooked twice. split-switches builds its trees from 8-bit byte compares (split-switches-pass.so.cc:189, 238-250, 265-267, 371-373), and cmplog-instructions guards those but calls no hook for them.
- **Empty guards.** The guards on sub-16-bit compares are empty branches in the IR. The backend may remove them; this was not checked.
