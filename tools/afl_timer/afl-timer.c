/*
   afl-timer -- time a fuzz target's own work per input, from the fork-server
   snapshot, with no coverage bookkeeping.

   The replay-speedup gate, the agent's replay_time (sandbox/broker.py), the
   noise floor and the hotspot profiler used to time builds with
   `afl-showmap -C`. afl-showmap classifies and merges the whole coverage map
   after every input; on large-map targets that work dominates (openssl: 91.7 us
   per input under afl-showmap against 37 us in live fuzzing) and halves every
   measured fold gain. This program times what the fuzzer pays for an input --
   the target and its sanitizer -- the way UnTracer (S&P 2019, sec. VI) and ZAFL
   (USENIX Sec 2021, sec. 7.3.4) measure overhead: per input, around the
   fork-server run call and outside any coverage processing. Adapted to AFL++
   persistent, shared-memory-input mode.

   It is built inside each target image against that image's own AFL++ source
   (build.sh), so the fork-server protocol is the one the target speaks. The
   set-up follows afl-showmap's -i path (afl-showmap.c ~L1085-1600 in 4.21a):
   afl_fsrv_init, afl_shm_init for the map, the shared-memory testcase buffer
   (SHM_FUZZ_ENV_VAR), check_binary_signatures, afl_fsrv_get_mapsize,
   afl_fsrv_start. Where afl-showmap's fork-server settings differ from
   afl-fuzz's, this copies afl-fuzz; each such place says so ("afl-fuzz:").

   Per input: clock_gettime(CLOCK_MONOTONIC) around afl_fsrv_write_to_testcase
   + afl_fsrv_run_target. That interval holds the testcase memcpy into shared
   memory, the trace_bits memset afl_fsrv_run_target does before every run (as
   it does in afl-fuzz), the pipe round trip to the fork server and the target's
   own execution. It holds none of afl-showmap's or afl-fuzz's post-run map
   work (classify_counts, has_new_bits, hashing). All inputs are read into
   memory first, so no file I/O happens while timing.

   Usage:
     afl-timer -i <dir> -b <target> [-b <target2>] [-t <ms>] [-k <passes>]
               [-s <seed>] [-o <file>|-] [-P <ctl-fifo>[,<ack-fifo>] [-S <secs>]]
               [-- args]

     -b    a target binary; give it twice to time two builds in one run. The
           builds' passes alternate whole, and so does which build goes
           first: pass 0 b0 then b1, pass 1 b1 then b0, pass 2 b0 then b1, ...
     -t    per-exec timeout in ms (the trials' afl-fuzz -t; default 1000)
     -k    timed passes per build (gate mode), or the minimum number of
           profiled passes (profiler mode)
     -s    gate mode: the base seed of the per-pass input orders (decimal,
           or hex with 0x), instead of the input set's hash (below)

   Input order (gate mode): every input gets a fixed ID, its place in name
   order (the I lines). Before each pass the IDs are shuffled (Fisher-Yates,
   driven by splitmix64 seeded with base seed + pass number), and both builds
   run that pass in that same order. A target whose work depends on its own
   unseeded rand() (libredwg's harness picks an output format with it, and
   one format costs ~50x another) restarts the rand() sequence on every fresh
   fork server; with one fixed order, input k would get the same draw in
   every pass and the gate would time one draw over and over. A new order
   per pass gives each input a new draw per pass, and the same order for both
   builds keeps the draws paired between them. The base seed is a hash of the
   input set (FNV-1a 64 over every input in name order: its relative path,
   a NUL, its length as 8 little-endian bytes, its bytes -- the bytes the
   target is given, at most MAX_FILE), so rerunning the same set gives the
   same orders and another set gives others; -s overrides it. Profiler mode
   never shuffles: it runs the inputs in name order, as before.
     -P    profiler mode (one build only): perf record's --control fifo(s).
           One unprofiled pass first finds the inputs that crash or hang;
           they are skipped from then on. Then a fresh fork server is started,
           "enable" is written to perf, passes run until at least -k passes
           and -S seconds have elapsed, and "disable" is written. Nothing
           else is ever written to perf: a "disable" also stops perf's
           fork/comm tracking, and every process started while it is off
           loses its name in the profile.
     -S    profiler mode: minimum seconds of profiled passes (default 0)
     --    arguments passed to every target (the trials' harness argument)

   Fork servers: one start per build only to learn its map size (the setup,
   then killed). After that every gate pass of every build runs on a fork
   server started for it alone -- started, an untimed tiny input run, the
   pass, killed and waited for -- so only one fork server is alive at a time.
   ASLR picks a process's memory layout at execve and its forks inherit it,
   so one fork server is one layout draw; a fresh one per pass samples a new
   layout each pass instead of timing one draw per build over and over. Each
   build's fork server always starts from the same environment: this
   process's own, plus that build's values (shared-memory ids, map size,
   persistent/deferred flags) in a fixed order. Profiler mode starts one for
   the unprofiled pass and one for the profiled passes, and none between
   profiled passes (a restart's start-up would land in the profile).

   Output (tab separated, written only after all timing is done):
     M  <key>  <value...>                        metadata; among them
                                                  order (shuffled | sorted),
                                                  input_hash, and in gate mode
                                                  order_seed (the base seed,
                                                  0x + 16 hex digits) and
                                                  order_seed_from (inputs | -s)
     I  <idx>  <size>  <relative path>            the inputs: their IDs, in
                                                  name order
     O  <pass> <idx>,<idx>,...                    gate mode: the order pass
                                                  <pass> ran the inputs in,
                                                  both builds alike
     R  <pass> <build> <idx> <O|C|T> <ns>         one run: OK / CRASH / TIMEOUT
     P  <pass> <build> <ok> <crash> <tmout> <skipped> <ok_ns> <wall_ns>
        <profiled> <n_passes>                     per-pass totals, run order
     S  <pass> <build> <fsrv_pid> <start_ns> <kill_ns>
                                                  one fork-server start, in
                                                  start order (pass -1: the
                                                  setup); start_ns includes
                                                  the untimed absorb, kill_ns
                                                  the wait for its exit
     A  <build> <absorbs> <absorb_failures>
     E  <number of R lines>                        written last: output complete
   R lines are written by pass, build and input ID, not in run order (the O
   lines have that). Gate mode writes an R line for every run. Profiler mode writes them for the
   unprofiled pass 0 only, and one P line (pass 1, n_passes = how many) summing
   all profiled passes: their count is open-ended (a 1-file seed corpus
   repeats ~10^5 times in 30 s), and nothing needs them per input. A timed-out
   run's R line holds its measured time; the reader charges it at -t.

   Build-time feature macros (build.sh probes the image's AFL++ headers, so
   this one file serves 4.21a, 4.34a and 5.02c):
     AFLT_SHM_INIT_5ARG      afl_shm_init(shm, size, non_instr, perm, gid)
     AFLT_CHILD_SYNC         5.x futex child sync (sharedmem child_sync_offset)
     AFLT_USES_ASAN_BITS     fsrv->uses_asan is a bit set (1 asan, 2 lsan, 4 msan)
*/

#ifndef _GNU_SOURCE
  #define _GNU_SOURCE                                 /* memmem in string.h */
#endif
#define AFL_MAIN

#include "config.h"
#include "types.h"
#include "debug.h"
#include "alloc-inl.h"
#include "sharedmem.h"
#include "forkserver.h"
#include "common.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern char **environ;

#define MAX_BUILDS 2
/* Restart absorbers tried before giving up on one restart: the synthetic
   1-byte input, then the smallest inputs of the set. */
#define MAX_ABSORBERS 4

/* The environment variables whose values belong to one build: what the
   set-up exports for that build's fork server (check_binary_signatures, the
   two shared-memory segments, the map-size handshake). Every start of a
   build's fork server gets exactly the values its set-up start had, appended
   in this order to the process's own environment. */
static const char *const build_env_names[] = {

    PERSIST_ENV_VAR, DEFER_ENV_VAR,
#ifdef SHM_FUZZ_MAP_SIZE_ENV_VAR
    SHM_FUZZ_MAP_SIZE_ENV_VAR,
#endif
    SHM_FUZZ_ENV_VAR, SHM_ENV_VAR, "AFL_MAP_SIZE"};

#define N_BUILD_ENV (sizeof(build_env_names) / sizeof(build_env_names[0]))
/* afl_fsrv_start exports the last fork server's pid under one of these; no
   fork server is ever started with them. */
static const char *const pid_env_names[] = {"__AFL_TARGET_PID1",
                                            "__AFL_TARGET_PID2"};

/* How long a killed fork server (then its persistent child) may take to
   exit before the wait gives up, in ns. */
#define FSRV_EXIT_WAIT_NS (10ULL * 1000000000ULL)

enum { ST_OK = 'O', ST_CRASH = 'C', ST_TMOUT = 'T', ST_SKIP = 0 };

typedef struct {

  char *name;                           /* path relative to -i              */
  u8   *data;
  u32   len;

} input_t;

typedef struct {

  afl_forkserver_t fsrv;
  sharedmem_t      shm;                 /* coverage map                     */
  sharedmem_t      shm_fuzz;            /* shared-memory testcase buffer    */
  char            *path;
  char           **argv;
  char             stdin_file[PATH_MAX];
  int              persistent;
  int              absorber;            /* sticky index into absorbers[]    */
  u32              absorbs, absorb_failures;
  char            *env[N_BUILD_ENV];    /* "NAME=value" or NULL (unset)     */
  s32              launch;              /* its live fork server's launches[]
                                           entry, -1 when none is alive     */

} build_t;

static volatile u8 stop_soon;
static build_t     builds[MAX_BUILDS];
static u32         n_builds;
static input_t    *inputs;
static u32         n_inputs;
static u8          debug_child;

/* This process's environment without any build's values or the fork-server
   pid exports: the base every fork server starts from. */
static char **base_env;

/* Every fork-server start, in order (the S lines). */
typedef struct {

  s32 pass;                             /* -1: the set-up start             */
  u32 build;
  s32 fsrv_pid;
  u64 start_ns, kill_ns;

} launch_t;

static launch_t *launches;
static u32       n_launches;

/* Absorber inputs: absorbers[0] is a synthetic 1-byte input, the rest point
   at the smallest inputs of the set. */
static input_t absorbers[MAX_ABSORBERS];
static u32     n_absorbers;

/* Per-run records, [pass][build][input], for the passes that keep them. */
static u8  *rec_status;
static u64 *rec_ns;
static u32  rec_passes;

typedef struct {

  u32 pass, build, n_passes;
  u8  profiled;
  u64 ok, crash, tmout, skipped, ok_ns, wall_ns;

} pass_stats_t;

static pass_stats_t *stats;
static u32           n_stats;

static int perf_ctl_fd = -1, perf_ack_fd = -1;

/* Gate mode's per-pass input orders, orders[pass * n_inputs + position] =
   input ID, and the base seed they come from ("Input order" at the top). */
static u32 *orders;
static u64  input_hash, order_seed;
static u8   seed_given;

static u64 now_ns(void) {

  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (u64)ts.tv_sec * 1000000000ULL + (u64)ts.tv_nsec;

}

static void handle_stop_sig(int sig) {

  (void)sig;
  stop_soon = 1;
  afl_fsrv_killall();

}

static void setup_signal_handlers(void) {

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_stop_sig;
  sa.sa_flags = SA_RESTART;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGHUP, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);
  sigaction(SIGTERM, &sa, NULL);

}

static void at_exit_handler(void) {

  afl_fsrv_killall();
  for (u32 b = 0; b < n_builds; b++) {

    if (builds[b].stdin_file[0]) unlink(builds[b].stdin_file);
    if (builds[b].shm.map) afl_shm_deinit(&builds[b].shm);
    if (builds[b].shm_fuzz.map) afl_shm_deinit(&builds[b].shm_fuzz);

  }

}

/* ---------------------------------------------------------------- inputs */

static u32 inputs_cap;

static void add_input(const char *rel, const char *full, off_t size) {

  if (n_inputs == inputs_cap) {

    inputs_cap = inputs_cap ? inputs_cap * 2 : 1024;
    inputs = ck_realloc(inputs, inputs_cap * sizeof(input_t));

  }

  /* afl-showmap reads at most MAX_FILE bytes of a larger file ("partial
     reading"), and afl_fsrv_write_to_testcase caps the shared-memory
     testcase at MAX_FILE anyway. */
  u32 len = size > MAX_FILE ? MAX_FILE : (u32)size;
  int fd = open(full, O_RDONLY);
  if (fd < 0) PFATAL("Unable to open '%s'", full);
  u8 *data = ck_alloc_nozero(len);
  ck_read(fd, data, len, full);
  close(fd);

  inputs[n_inputs].name = ck_strdup((u8 *)rel);
  inputs[n_inputs].data = data;
  inputs[n_inputs].len = len;
  n_inputs++;

}

/* Walk like afl-showmap's execute_testcases: descend into subdirectories
   except dot-directories, take regular non-empty files (lstat, so symlinks
   are skipped). */
static void walk(const char *root, const char *rel) {

  char dir[PATH_MAX];
  snprintf(dir, sizeof(dir), "%s%s%s", root, rel[0] ? "/" : "", rel);
  DIR *d = opendir(dir);
  if (!d) PFATAL("Unable to open directory '%s'", dir);
  struct dirent *e;
  while ((e = readdir(d))) {

    if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
    char sub[PATH_MAX], full[PATH_MAX];
    snprintf(sub, sizeof(sub), "%s%s%s", rel, rel[0] ? "/" : "", e->d_name);
    snprintf(full, sizeof(full), "%s/%s", root, sub);
    struct stat st;
    if (lstat(full, &st)) PFATAL("Unable to access '%s'", full);
    if (S_ISDIR(st.st_mode)) {

      if (e->d_name[0] != '.') walk(root, sub);
      continue;

    }

    if (!S_ISREG(st.st_mode) || !st.st_size) continue;
    add_input(sub, full, st.st_size);

  }

  closedir(d);

}

static int cmp_name(const void *a, const void *b) {

  return strcmp(((const input_t *)a)->name, ((const input_t *)b)->name);

}

static int cmp_len(const void *a, const void *b) {

  const input_t *x = *(input_t *const *)a, *y = *(input_t *const *)b;
  if (x->len != y->len) return x->len < y->len ? -1 : 1;
  return strcmp(x->name, y->name);

}

static void load_inputs(const char *dir) {

  walk(dir, "");
  if (!n_inputs) FATAL("No non-empty input files in '%s'", dir);
  /* Sorted by name: an input's index here is its fixed ID (the I lines, the
     R lines' <idx>), and the order the hash and profiler mode take them in. */
  qsort(inputs, n_inputs, sizeof(input_t), cmp_name);

  static u8 one_byte[1] = {0};
  absorbers[0].name = "<1-byte>";
  absorbers[0].data = one_byte;
  absorbers[0].len = 1;
  n_absorbers = 1;

  input_t **by_len = ck_alloc(n_inputs * sizeof(input_t *));
  for (u32 i = 0; i < n_inputs; i++)
    by_len[i] = &inputs[i];
  qsort(by_len, n_inputs, sizeof(input_t *), cmp_len);
  for (u32 i = 0; i < n_inputs && n_absorbers < MAX_ABSORBERS; i++)
    absorbers[n_absorbers++] = *by_len[i];
  ck_free(by_len);

}

/* ----------------------------------------------------------- input order */

#define FNV64_OFFSET 0xcbf29ce484222325ULL
#define FNV64_PRIME 0x100000001b3ULL

static u64 fnv1a64(u64 h, const u8 *p, size_t n) {

  for (size_t i = 0; i < n; i++) {

    h ^= p[i];
    h *= FNV64_PRIME;

  }

  return h;

}

/* The input set's identity: FNV-1a 64 over every input in name (ID) order --
   its relative path, a NUL, its length as 8 little-endian bytes, its bytes
   (as loaded: what the target is given). Call after load_inputs. */
static u64 hash_inputs(void) {

  u64 h = FNV64_OFFSET;
  for (u32 i = 0; i < n_inputs; i++) {

    const input_t *in = &inputs[i];
    h = fnv1a64(h, (const u8 *)in->name, strlen(in->name) + 1);
    u8 len[8];
    for (u32 k = 0; k < 8; k++)
      len[k] = (u8)((u64)in->len >> (8 * k));
    h = fnv1a64(h, len, sizeof(len));
    h = fnv1a64(h, in->data, in->len);

  }

  return h;

}

/* splitmix64 (Steele, Lea, Flood 2014; Vigna's reference constants): the
   order's own generator, so nothing here touches libc rand() or AFL++'s
   generator state. */
static u64 sm64_next(u64 *s) {

  u64 z = (*s += 0x9e3779b97f4a7c15ULL);
  z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
  z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
  return z ^ (z >> 31);

}

/* Uniform in [0, bound), bound >= 1, without modulo bias: draws below
   2^64 mod bound are rejected, so the rest divide evenly into bound
   classes. */
static u32 sm64_below(u64 *s, u32 bound) {

  u64 threshold = (0 - (u64)bound) % bound;
  for (;;) {

    u64 r = sm64_next(s);
    if (r >= threshold) return (u32)(r % bound);

  }

}

/* Pass p's order into ord[0 .. n_inputs): the IDs 0..n-1 in a Fisher-Yates
   shuffle seeded with order_seed + p. Each pass starts from the identity, so
   its order depends on the seed and p alone. */
static void shuffle_order(u32 p, u32 *ord) {

  u64 s = order_seed + (u64)p;
  for (u32 i = 0; i < n_inputs; i++)
    ord[i] = i;
  for (u32 i = n_inputs - 1; i > 0; i--) {

    u32 j = sm64_below(&s, i + 1);
    u32 t = ord[i];
    ord[i] = ord[j];
    ord[j] = t;

  }

}

/* ---------------------------------------------------------------- builds */

static void set_map_size_env(u32 size) {

  char buf[16];
  snprintf(buf, sizeof(buf), "%u", size);
  setenv("AFL_MAP_SIZE", buf, 1);

}

static u8 *init_cov_shm(build_t *bd, u32 size) {

#ifdef AFLT_SHM_INIT_5ARG
  u8 *map = afl_shm_init(&bd->shm, size, 0, DEFAULT_PERMISSION, -1);
#else
  u8 *map = afl_shm_init(&bd->shm, size, 0);
#endif
  if (!map) FATAL("afl_shm_init failed for the coverage map");
#ifdef AFLT_CHILD_SYNC
  bd->fsrv.child_sync_offset = bd->shm.child_sync_offset;
#endif
  return map;

}

/* afl-fuzz (check_binary in afl-fuzz-init.c) marks sanitizer builds so that
   afl_fsrv_run_target counts MSAN/LSAN's special exit codes as crashes;
   afl-showmap never sets uses_asan. */
static u8 detect_uses_asan(const char *path) {

  int fd = open(path, O_RDONLY);
  if (fd < 0) PFATAL("Unable to open '%s'", path);
  struct stat st;
  if (fstat(fd, &st) < 0) PFATAL("Unable to fstat '%s'", path);
  u8 *data = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
  if (data == MAP_FAILED) PFATAL("Unable to mmap '%s'", path);
  close(fd);
  int asan = !!memmem(data, st.st_size, "__asan_init", 11);
  int lsan = !!memmem(data, st.st_size, "__lsan_init", 11);
  int msan = !!memmem(data, st.st_size, "__msan_init", 11);
  munmap(data, st.st_size);
#ifdef AFLT_USES_ASAN_BITS
  return (u8)((asan ? 1 : 0) | (lsan ? 2 : 0) | (msan ? 4 : 0));
#else
  return (u8)((asan || lsan || msan) ? 1 : 0);
#endif

}

/* Whether a "NAME=value" entry is one of build_env_names or pid_env_names. */
static int is_build_env(const char *entry) {

  for (u32 k = 0; k < N_BUILD_ENV + 2; k++) {

    const char *name =
        k < N_BUILD_ENV ? build_env_names[k] : pid_env_names[k - N_BUILD_ENV];
    size_t n = strlen(name);
    if (!strncmp(entry, name, n) && entry[n] == '=') return 1;

  }

  return 0;

}

/* base_env: the environment minus build_env_names and pid_env_names,
   NULL-terminated, in its current order. */
static void capture_base_env(void) {

  size_t n = 0;
  while (environ[n])
    n++;
  base_env = calloc(n + 1, sizeof(char *));
  if (!base_env) PFATAL("calloc");
  size_t m = 0;
  for (size_t i = 0; i < n; i++)
    if (!is_build_env(environ[i])) base_env[m++] = strdup(environ[i]);
  base_env[m] = NULL;

}

/* Remember this build's values as they are right now: the environment its
   set-up fork server is about to start with. */
static void capture_build_env(build_t *bd) {

  for (u32 k = 0; k < N_BUILD_ENV; k++) {

    free(bd->env[k]);
    bd->env[k] = NULL;
    const char *v = getenv(build_env_names[k]);
    if (v && asprintf(&bd->env[k], "%s=%s", build_env_names[k], v) < 0)
      PFATAL("asprintf");

  }

}

/* Install the environment every start of this build's fork server gets: the
   base, then the build's values in build_env_names order. A fresh pointer
   array each time -- setenv/unsetenv edit the array environ points to, and
   afl_fsrv_start setenv()s the new pid after its fork. */
static void apply_build_env(build_t *bd) {

  size_t n = 0;
  while (base_env[n])
    n++;
  char **e = calloc(n + N_BUILD_ENV + 1, sizeof(char *));
  if (!e) PFATAL("calloc");
  memcpy(e, base_env, n * sizeof(char *));
  for (u32 k = 0; k < N_BUILD_ENV; k++)
    if (bd->env[k]) e[n++] = bd->env[k];
  e[n] = NULL;
  environ = e;

}

/* Set-up: everything a build needs once (shared memory, signatures, the
   map-size handshake, which starts its first fork server). */
static void start_build(u32 b, char **target_args, u32 n_args, u32 tmout_ms,
                        int dev_null_fd, u32 base_map_size) {

  build_t          *bd = &builds[b];
  afl_forkserver_t *fsrv = &bd->fsrv;

  bd->launch = -1;
  afl_fsrv_init(fsrv);
  fsrv->target_path = find_binary((u8 *)bd->path);
  fsrv->exec_tmout = tmout_ms;
  /* afl-fuzz: init_tmout is AFL_FORKSRV_INIT_TMOUT, else exec_tmout times
     FORK_WAIT_MULT (afl-showmap keeps the library's fixed default). */
  if (getenv("AFL_FORKSRV_INIT_TMOUT")) {

    s32 t = atoi(getenv("AFL_FORKSRV_INIT_TMOUT"));
    if (t < 1) FATAL("Bad value specified for AFL_FORKSRV_INIT_TMOUT");
    fsrv->init_tmout = (u32)t;

  } else {

    fsrv->init_tmout = tmout_ms * FORK_WAIT_MULT;

  }

  fsrv->mem_limit = 0;                                         /* -m none */
  fsrv->debug = getenv("AFL_DEBUG") != NULL;
  fsrv->dev_null_fd = dev_null_fd;

  bd->argv = ck_alloc((n_args + 2) * sizeof(char *));
  bd->argv[0] = bd->path;
  for (u32 i = 0; i < n_args; i++)
    bd->argv[i + 1] = target_args[i];

  /* stdin fallback for a target without shared-memory input, as afl-showmap
     sets it up -- one file per build, since each fork server reads its own. */
  snprintf(bd->stdin_file, sizeof(bd->stdin_file), "/tmp/.afl-timer-%u-%u",
           (u32)getpid(), b);
  unlink(bd->stdin_file);
  fsrv->out_file = bd->stdin_file;
  fsrv->out_fd =
      open(bd->stdin_file, O_RDWR | O_CREAT | O_EXCL, DEFAULT_PERMISSION);
  if (fsrv->out_fd < 0) PFATAL("Unable to create '%s'", bd->stdin_file);

  /* check_binary_signatures exports __AFL_PERSISTENT / __AFL_DEFER_FORKSRV
     for the fork server and never unsets them; clear them first so one
     build's signature cannot leak into the other's environment. */
  unsetenv(PERSIST_ENV_VAR);
  unsetenv(DEFER_ENV_VAR);
  bd->persistent = (check_binary_signatures(fsrv->target_path) & 1) ? 1 : 0;
  /* afl-fuzz sets fsrv.persistent_mode for a persistent binary; afl-showmap
     never does. In AFL++ 5.x the library uses it to turn on the futex child
     sync (AFL_CHILD_SYNC_SHM), which afl-fuzz therefore gets and afl-showmap
     does not. Unused by the 4.x library. */
  fsrv->persistent_mode = bd->persistent;
  fsrv->uses_asan = detect_uses_asan((char *)fsrv->target_path);

  configure_afl_kill_signals(fsrv, NULL, NULL, SIGTERM);

  /* The testcase buffer, as afl-fuzz's setup_testcase_shmem and afl-showmap
     create it. The env var is read at fork time, so each build's buffer is
     exported just before its fork server starts. */
#ifdef SHM_FUZZ_MAP_SIZE_DEFAULT
  size_t shm_fuzz_size = SHM_FUZZ_MAP_SIZE_DEFAULT;
#else
  size_t shm_fuzz_size = MAX_FILE + sizeof(u32);
#endif
#ifdef AFLT_SHM_INIT_5ARG
  u8 *map = afl_shm_init(&bd->shm_fuzz, shm_fuzz_size, 1, DEFAULT_PERMISSION, -1);
#else
  u8 *map = afl_shm_init(&bd->shm_fuzz, shm_fuzz_size, 1);
#endif
  if (!map) FATAL("afl_shm_init failed for the testcase buffer");
  bd->shm_fuzz.shmemfuzz_mode = 1;
#ifdef SHM_FUZZ_MAP_SIZE_ENV_VAR
  {

    char sz[32];
    snprintf(sz, sizeof(sz), "%zu", shm_fuzz_size);
    setenv(SHM_FUZZ_MAP_SIZE_ENV_VAR, sz, 1);

  }

#endif
#ifdef USEMMAP
  setenv(SHM_FUZZ_ENV_VAR, bd->shm_fuzz.g_shm_file_path, 1);
#else
  {

    char id[32];
    snprintf(id, sizeof(id), "%d", bd->shm_fuzz.shm_id);
    setenv(SHM_FUZZ_ENV_VAR, id, 1);

  }

#endif
  fsrv->support_shmem_fuzz = 1;
  fsrv->shmem_fuzz_len = (u32 *)map;
  fsrv->shmem_fuzz = map + sizeof(u32);

  /* The coverage map and the map-size handshake, as afl-fuzz does it
     (afl-fuzz.c, after check_binary): a map of the configured size, a
     temporary DEFAULT_SHMEM_SIZE limit while the target reports its real
     size, and a re-created map plus a restarted fork server only when the
     target needs more. fsrv->map_size ends as the target's own (rounded) map
     size either way, which is what afl_fsrv_run_target memsets per run.
     afl-showmap's 4.21a variant re-creates the map without restarting the
     fork server and so needs AFL_MAP_SIZE exported beforehand; this needs
     nothing. */
  fsrv->map_size = base_map_size;
  fsrv->trace_bits = init_cov_shm(bd, base_map_size);
  if (base_map_size <= DEFAULT_SHMEM_SIZE) {

    fsrv->map_size = DEFAULT_SHMEM_SIZE;            /* temporary, as afl-fuzz */
    set_map_size_env(DEFAULT_SHMEM_SIZE);

  }

  /* afl_fsrv_start exports the previous fork server's pid as
     __AFL_TARGET_PID1; clear it so the two builds start from the same
     environment (its size shifts the target's initial stack). */
  unsetenv("__AFL_TARGET_PID1");
  unsetenv("__AFL_TARGET_PID2");

  capture_build_env(bd);
  u64 t0 = now_ns();
  u32 new_map_size =
      afl_fsrv_get_mapsize(fsrv, bd->argv, &stop_soon, debug_child);
  if (base_map_size < new_map_size) {

    afl_fsrv_kill(fsrv);
    afl_shm_deinit(&bd->shm);
    fsrv->map_size = new_map_size;
    fsrv->trace_bits = init_cov_shm(bd, new_map_size);
    unsetenv("__AFL_TARGET_PID1");
    unsetenv("__AFL_TARGET_PID2");
    capture_build_env(bd);
    afl_fsrv_start(fsrv, bd->argv, &stop_soon, debug_child);

  }

  if (stop_soon) FATAL("Interrupted while starting '%s'", bd->path);
  launches = ck_realloc(launches, (n_launches + 1) * sizeof(launch_t));
  launches[n_launches] = (launch_t){.pass = -1,
                                    .build = b,
                                    .fsrv_pid = fsrv->fsrv_pid,
                                    .start_ns = now_ns() - t0};
  bd->launch = (s32)n_launches++;

}

/* ------------------------------------------------------------------ perf */

static void perf_open(char *spec) {

  char *ack = strchr(spec, ',');
  if (ack) *ack++ = 0;
  /* perf record opens both fifos O_RDWR before it starts the workload, so
     neither open blocks. */
  perf_ctl_fd = open(spec, O_WRONLY);
  if (perf_ctl_fd < 0) PFATAL("Unable to open perf control fifo '%s'", spec);
  if (ack && *ack) {

    perf_ack_fd = open(ack, O_RDONLY);
    if (perf_ack_fd < 0) PFATAL("Unable to open perf ack fifo '%s'", ack);

  }

}

/* "enable" / "disable", waiting for perf's "ack" when an ack fifo was given,
   so the events are on (off) before the next run starts. */
static void perf_cmd(const char *cmd) {

  if (perf_ctl_fd < 0) return;
  char   line[16];
  size_t n = (size_t)snprintf(line, sizeof(line), "%s\n", cmd);
  if (write(perf_ctl_fd, line, n) != (ssize_t)n)
    PFATAL("Unable to write '%s' to the perf control fifo", cmd);
  if (perf_ack_fd < 0) return;
  char c;
  do {

    ssize_t r = read(perf_ack_fd, &c, 1);
    if (r < 0 && errno == EINTR) continue;
    if (r != 1) FATAL("perf closed its ack fifo after '%s'", cmd);

  } while (c != '\n');

}

/* ------------------------------------------------------------------- run */

/* One run of one input: exactly the work the timer brackets. */
static u8 exec_input(build_t *bd, const input_t *in) {

  afl_fsrv_write_to_testcase(&bd->fsrv, in->data, in->len);
  fsrv_run_result_t r =
      afl_fsrv_run_target(&bd->fsrv, bd->fsrv.exec_tmout, &stop_soon);
  if (stop_soon) FATAL("Interrupted");
  switch (r) {

    case FSRV_RUN_OK:
      return ST_OK;
    case FSRV_RUN_TMOUT:
      return ST_TMOUT;
    case FSRV_RUN_CRASH:
      return ST_CRASH;
    default:
      FATAL("Error running '%s' (fork-server result %d)", bd->path, (int)r);

  }

  return 0;

}

/* A persistent target serves every run from one long-lived child forked at
   the snapshot. A crash, a timeout or a target exit ends that child, and the
   next run would pay the fresh child's fork and first-run start-up. Run one
   tiny input untimed so that cost never lands in a timed interval. Absorbers
   are tried in turn until one leaves a live child; the one that works is
   reused. Non-persistent targets fork for every run anyway, so they need
   none. No perf commands here: a "disable" turns off perf's fork tracking
   too, so the child forked by the absorber would never be named in the
   profile -- nor any child after it. In profiler mode the profiled passes
   skip every input that crashed or hung in the unprofiled pass, so an
   absorb inside the profiled window is rare (an input that crashes only
   sometimes) and is profiled like any run. */
static void absorb(build_t *bd) {

  if (!bd->persistent || bd->fsrv.child_pid > 0) return;
  for (u32 t = 0; t < n_absorbers; t++) {

    u32 a = (bd->absorber + t) % n_absorbers;
    if (exec_input(bd, &absorbers[a]) == ST_OK && bd->fsrv.child_pid > 0) {

      bd->absorber = a;
      bd->absorbs++;
      return;

    }

  }

  bd->absorb_failures++;
  WARNF("No absorber input left '%s' with a live child; the next timed run "
        "includes a fresh child's start-up",
        bd->path);

}

/* Reap pid, waiting at most max_ns for it to exit. 1 once it is reaped or
   is not a child of this process (nothing left to wait for), 0 on time-out. */
static int reap(pid_t pid, u64 max_ns) {

  u64 t0 = now_ns();
  for (;;) {

    pid_t r = waitpid(pid, NULL, WNOHANG);
    if (r == pid || (r < 0 && errno == ECHILD)) return 1;
    if (r < 0 && errno == EINTR) continue;
    if (now_ns() - t0 > max_ns) return 0;
    usleep(100);

  }

}

/* Kill build b's fork server and its child, and wait until both are gone:
   a dying sanitizer process tears down gigabytes of shadow mappings, and on
   this one CPU that would run into the next build's timed pass. The child is
   the fork server's, not ours; this process is a child subreaper (main), so
   the child is handed to it once the fork server is gone and can be waited
   for here. */
static void kill_build(u32 b) {

  build_t          *bd = &builds[b];
  afl_forkserver_t *fsrv = &bd->fsrv;
  pid_t             fs = fsrv->fsrv_pid, child = fsrv->child_pid;
  if (fs <= 0) return;
  u64 t0 = now_ns();
  afl_fsrv_kill(fsrv);
  /* 4.21a's afl_fsrv_kill leaves the closed descriptors' numbers in place,
     and its next call (afl_fsrv_killall at exit) would close them again. */
  fsrv->fsrv_ctl_fd = -1;
  fsrv->fsrv_st_fd = -1;
  if (!reap(fs, FSRV_EXIT_WAIT_NS)) {

    kill(fs, SIGKILL);
    if (!reap(fs, FSRV_EXIT_WAIT_NS))
      WARNF("Fork server %d of '%s' did not exit", (int)fs, bd->path);

  }

  if (child > 0 && !reap(child, FSRV_EXIT_WAIT_NS))
    WARNF("Child %d of '%s' did not exit", (int)child, bd->path);
  /* Anything else handed to this process (an earlier child the fork server
     had not reaped yet). */
  while (waitpid(-1, NULL, WNOHANG) > 0)
    ;
  if (bd->launch >= 0) launches[bd->launch].kill_ns = now_ns() - t0;
  bd->launch = -1;

}

/* Start a fresh fork server for build b, for pass p (its set-up must have
   run, and no fork server of it be alive), and absorb its first child's
   start-up on an untimed tiny input. */
static void launch_build(u32 b, u32 p) {

  build_t          *bd = &builds[b];
  afl_forkserver_t *fsrv = &bd->fsrv;
  if (fsrv->fsrv_pid > 0) FATAL("Fork server of '%s' still alive", bd->path);
  u64 t0 = now_ns();
  apply_build_env(bd);
  afl_fsrv_start(fsrv, bd->argv, &stop_soon, debug_child);
  if (stop_soon) FATAL("Interrupted while starting '%s'", bd->path);
  s32 pid = fsrv->fsrv_pid;
  exec_input(bd, &absorbers[0]);
  absorb(bd);
  launches = ck_realloc(launches, (n_launches + 1) * sizeof(launch_t));
  launches[n_launches] = (launch_t){
      .pass = (s32)p, .build = b, .fsrv_pid = pid, .start_ns = now_ns() - t0};
  bd->launch = (s32)n_launches++;

}

static void grow_records(void) {

  rec_passes++;
  size_t cells = (size_t)rec_passes * n_builds * n_inputs;
  rec_status = ck_realloc(rec_status, cells);
  rec_ns = ck_realloc(rec_ns, cells * sizeof(u64));

}

static size_t cell(u32 p, u32 b, u32 i) {

  return ((size_t)p * n_builds + b) * n_inputs + i;

}

/* One whole pass of build b over every input not in skip, its totals added to
   st, in the order ord (input IDs; NULL: ID order). With keep, each run is
   also recorded as pass p (grow_records first). */
static void run_pass(u32 p, u32 b, const u8 *skip, int keep,
                     pass_stats_t *st, const u32 *ord) {

  build_t *bd = &builds[b];
  u64      w0 = now_ns();
  for (u32 k = 0; k < n_inputs; k++) {

    u32    i = ord ? ord[k] : k;
    size_t c = keep ? cell(p, b, i) : 0;
    if (skip && skip[i]) {

      if (keep) rec_status[c] = ST_SKIP;
      st->skipped++;
      continue;

    }

    u64 t0 = now_ns();
    u8  s = exec_input(bd, &inputs[i]);
    u64 dt = now_ns() - t0;
    if (keep) {

      rec_status[c] = s;
      rec_ns[c] = dt;

    }

    if (s == ST_OK) {

      st->ok++;
      st->ok_ns += dt;

    } else if (s == ST_CRASH) {

      st->crash++;

    } else {

      st->tmout++;

    }

    absorb(bd);

  }

  st->wall_ns += now_ns() - w0;

}

static pass_stats_t *new_stats(u32 p, u32 b, u8 profiled) {

  stats = ck_realloc(stats, (n_stats + 1) * sizeof(pass_stats_t));
  pass_stats_t *st = &stats[n_stats++];
  memset(st, 0, sizeof(*st));
  st->pass = p;
  st->build = b;
  st->profiled = profiled;
  return st;

}

/* ---------------------------------------------------------------- output */

static void write_output(FILE *f, u32 tmout_ms) {

  fprintf(f, "M\tversion\t%s\n", VERSION);
  fprintf(f, "M\tbuilds\t%u\n", n_builds);
  fprintf(f, "M\tpasses\t%u\n", rec_passes);
  fprintf(f, "M\tinputs\t%u\n", n_inputs);
  fprintf(f, "M\texec_timeout_ms\t%u\n", tmout_ms);
  fprintf(f, "M\tprofiler\t%d\n", perf_ctl_fd >= 0);
  /* This output's layout: a fork server per pass, the first build of each
     pass alternating (gate mode). */
  fprintf(f, "M\tfsrv_per_pass\t1\n");
  fprintf(f, "M\torder\t%s\n", orders ? "shuffled" : "sorted");
  fprintf(f, "M\tinput_hash\t0x%016llx\n", (unsigned long long)input_hash);
  if (orders) {

    fprintf(f, "M\torder_seed\t0x%016llx\n", (unsigned long long)order_seed);
    fprintf(f, "M\torder_seed_from\t%s\n", seed_given ? "-s" : "inputs");

  }
  for (u32 b = 0; b < n_builds; b++) {

    afl_forkserver_t *fsrv = &builds[b].fsrv;
    int               futex = 0;
#ifdef AFLT_CHILD_SYNC
    futex = fsrv->use_futex && fsrv->persistent_mode;
#endif
    fprintf(f,
            "M\tbuild\t%u\t%s\tpersistent=%d\tmap_size=%u\tshmem_fuzz=%d"
            "\tfutex=%d\tuses_asan=%u\n",
            b, builds[b].path, builds[b].persistent, fsrv->map_size,
            (int)fsrv->use_shmem_fuzz, futex, (u32)fsrv->uses_asan);

  }

  for (u32 i = 0; i < n_inputs; i++)
    fprintf(f, "I\t%u\t%u\t%s\n", i, inputs[i].len, inputs[i].name);

  if (orders)
    for (u32 p = 0; p < rec_passes; p++) {

      const u32 *ord = orders + (size_t)p * n_inputs;
      fprintf(f, "O\t%u\t", p);
      for (u32 k = 0; k < n_inputs; k++)
        fprintf(f, k ? ",%u" : "%u", ord[k]);
      fputc('\n', f);

    }

  u64 n_rec = 0;
  for (u32 p = 0; p < rec_passes; p++)
    for (u32 b = 0; b < n_builds; b++)
      for (u32 i = 0; i < n_inputs; i++) {

        size_t c = cell(p, b, i);
        if (rec_status[c] == ST_SKIP) continue;
        fprintf(f, "R\t%u\t%u\t%u\t%c\t%llu\n", p, b, i, rec_status[c],
                (unsigned long long)rec_ns[c]);
        n_rec++;

      }

  for (u32 s = 0; s < n_stats; s++) {

    pass_stats_t *st = &stats[s];
    fprintf(f, "P\t%u\t%u\t%llu\t%llu\t%llu\t%llu\t%llu\t%llu\t%d\t%u\n",
            st->pass, st->build, (unsigned long long)st->ok,
            (unsigned long long)st->crash, (unsigned long long)st->tmout,
            (unsigned long long)st->skipped, (unsigned long long)st->ok_ns,
            (unsigned long long)st->wall_ns, (int)st->profiled, st->n_passes);

  }

  for (u32 l = 0; l < n_launches; l++)
    fprintf(f, "S\t%d\t%u\t%d\t%llu\t%llu\n", launches[l].pass,
            launches[l].build, launches[l].fsrv_pid,
            (unsigned long long)launches[l].start_ns,
            (unsigned long long)launches[l].kill_ns);

  for (u32 b = 0; b < n_builds; b++)
    fprintf(f, "A\t%u\t%u\t%u\n", b, builds[b].absorbs,
            builds[b].absorb_failures);
  fprintf(f, "E\t%llu\n", (unsigned long long)n_rec);

}

/* ------------------------------------------------------------------ main */

static void usage(const char *argv0) {

  SAYF(
      "Usage: %s -i <dir> -b <target> [-b <target2>] [-t <ms>] [-k <passes>]\n"
      "          [-s <seed>] [-o <file>|-] [-P <ctl-fifo>[,<ack-fifo>] "
      "[-S <secs>]] [-- target args]\n",
      argv0);
  exit(1);

}

int main(int argc, char **argv) {

  char *in_dir = NULL, *out_path = "-", *perf_spec = NULL;
  u32   tmout_ms = 1000, passes = 3;
  u64   min_profile_ns = 0;
  int   opt;

  while ((opt = getopt(argc, argv, "+i:o:t:k:b:P:S:s:")) > 0) {

    switch (opt) {

      case 'i':
        in_dir = optarg;
        break;
      case 'o':
        out_path = optarg;
        break;
      case 't':
        tmout_ms = (u32)atoi(optarg);
        if (tmout_ms < 5) FATAL("Bad -t value");
        break;
      case 'k':
        passes = (u32)atoi(optarg);
        if (passes < 1) FATAL("Bad -k value");
        break;
      case 'b':
        if (n_builds == MAX_BUILDS) FATAL("At most %d builds", MAX_BUILDS);
        builds[n_builds++].path = optarg;
        break;
      case 'P':
        perf_spec = optarg;
        break;
      case 'S':
        min_profile_ns = (u64)atoll(optarg) * 1000000000ULL;
        break;
      case 's': {

        char *end = NULL;
        errno = 0;
        unsigned long long v = strtoull(optarg, &end, 0);
        if (!optarg[0] || optarg[0] == '-' || errno || !end || *end)
          FATAL("Bad -s value '%s'", optarg);
        order_seed = (u64)v;
        seed_given = 1;
        break;

      }

      default:
        usage(argv[0]);

    }

  }

  if (!in_dir || !n_builds) usage(argv[0]);
  if (perf_spec && n_builds != 1) FATAL("Profiler mode (-P) takes one build");
  if (perf_spec && seed_given)
    FATAL("-s sets the gate's input order; profiler mode (-P) never shuffles");
  char **target_args = argv + optind;
  u32    n_args = (u32)(argc - optind);

  load_inputs(in_dir);
  input_hash = hash_inputs();
  if (!seed_given) order_seed = input_hash;

  /* afl-showmap: the target need not send its autodictionary, which nothing
     here would use. It only shortens the start-up handshake. */
  setenv("AFL_NO_AUTODICT", "1", 1);
  set_sanitizer_defaults();
  setup_signal_handlers();
  atexit(at_exit_handler);
  debug_child =
      (get_afl_env("AFL_DEBUG_CHILD") || get_afl_env("AFL_DEBUG_CHILD_OUTPUT"))
          ? 1
          : 0;
  /* Orphaned descendants come to this process (kill_build waits for a
     killed fork server's child). Already so when it runs as a container's
     pid 1. */
  if (prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0))
    WARNF("PR_SET_CHILD_SUBREAPER failed; killed children are not waited for");

  int dev_null_fd = open("/dev/null", O_RDWR);
  if (dev_null_fd < 0) PFATAL("Unable to open /dev/null");

  /* Read once, before start_build exports AFL_MAP_SIZE for its handshake:
     every build starts from the map size the process was given (MAP_SIZE
     unless AFL_MAP_SIZE is set, as for the trials' afl-fuzz). */
  u32 base_map_size = get_map_size();
  capture_base_env();
  /* Set-up, one build at a time; its fork server only reports the map size
     and is killed. */
  for (u32 b = 0; b < n_builds; b++) {

    start_build(b, target_args, n_args, tmout_ms, dev_null_fd, base_map_size);
    kill_build(b);

  }

  if (!perf_spec) {

    /* Gate mode: whole passes alternate between the builds, so machine
       drift hits both alike, and which build goes first alternates too
       (even passes b0 first, odd passes b1 first), so neither build always
       runs right after the other. Each build's pass runs on a fork server
       started for it and killed after it, over the pass's own shuffled
       input order -- the same order for every build of the pass. */
    orders = ck_alloc((size_t)passes * n_inputs * sizeof(u32));
    for (u32 p = 0; p < passes; p++) {

      grow_records();
      u32 *ord = orders + (size_t)p * n_inputs;
      shuffle_order(p, ord);
      for (u32 k = 0; k < n_builds; k++) {

        u32 b = (p & 1) ? n_builds - 1 - k : k;
        launch_build(b, p);
        pass_stats_t *st = new_stats(p, b, 0);
        st->n_passes = 1;
        run_pass(p, b, NULL, 1, st, ord);
        kill_build(b);

      }

    }

  } else {

    perf_open(perf_spec);
    /* Pass 0, unprofiled (perf record -D -1 starts with events disabled):
       which inputs crash or hang. They are skipped from here on, so the
       profile holds no crash handling and no restarts. */
    launch_build(0, 0);
    grow_records();
    pass_stats_t *st0 = new_stats(0, 0, 0);
    st0->n_passes = 1;
    run_pass(0, 0, NULL, 1, st0, NULL);
    kill_build(0);
    u8 *skip = ck_alloc(n_inputs);
    for (u32 i = 0; i < n_inputs; i++)
      skip[i] = rec_status[cell(0, 0, i)] != ST_OK;
    if (!st0->ok) FATAL("No input ran clean in the unprofiled pass");

    /* The profiled passes run on one fresh fork server, started (and its
       start-up absorbed) before the events go on. perf's fork/comm tracking
       stays on throughout -- it is only ever switched off by the final
       "disable" -- so this fork server and every child it forks, before or
       after a restart, carry the target's name. */
    launch_build(0, 1);
    pass_stats_t *st = new_stats(1, 0, 1);
    perf_cmd("enable");
    u64 start = now_ns();
    while (st->n_passes < passes || now_ns() - start < min_profile_ns) {

      run_pass(1, 0, skip, 0, st, NULL);
      st->n_passes++;

    }

    perf_cmd("disable");
    kill_build(0);
    ck_free(skip);

  }

  /* AFL++'s own messages (SAYF/ACTF/WARNF) go to stdout too; they are
     complete lines, all printed before this point, and the reader takes only
     lines in the format above. The leading newline ends any partial line. */
  FILE *f = strcmp(out_path, "-") ? fopen(out_path, "w") : stdout;
  if (!f) PFATAL("Unable to open '%s'", out_path);
  fputc('\n', f);
  write_output(f, tmout_ms);
  if (fflush(f) || (f != stdout && fclose(f))) PFATAL("Unable to write output");
  return 0;

}

