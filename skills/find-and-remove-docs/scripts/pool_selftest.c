/* Planted-bug self-test for a chunk-recycling pool (find-and-remove-docs memory rule, "Pools").
 * Run it through pool_selftest.sh, which copies the pool block out of the source tree into
 * pool_block.h and builds this file around it (as C or C++) with -fsanitize=address -DPOOL_N=<n>.
 *
 * Every case is one process. "./t list" prints the cases and what each must do:
 *   ok     exit 0, no ASan report
 *   crash  print ARMED, then die with an ASan report (not ABRT/ILL) at the planted bug
 *   leak   with detect_leaks=1, LeakSanitizer reports the leak the case names (EXPECT_LEAK <bytes>)
 *   noleak with detect_leaks=1, no leak report
 * A case that finds a fault itself prints "FAIL: ..." and exits 3.
 * The block must provide struct fold_pool, FOLD_POOL(n), fold_alloc(), fold_free() and
 * fold_realloc(), as in scripts/pool_sketch.h. Nothing here reads target code, inputs or reports. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>
#include "pool_block.h"

#ifndef POOL_N
#error "build with -DPOOL_N=<pooled object size>"
#endif
#define N ((size_t)(POOL_N))
#define M ((size_t)(N == 4000 ? 3000 : 4000))   /* a second pool of another size */
#define MB ((size_t)1 << 20)
#define DELAY (66 * MB)                          /* required reuse delay, in requested bytes */
#define FILL (N < 4096 ? N : 4096)

#ifdef __cplusplus
extern "C" {
#endif
int __sanitizer_get_ownership(const volatile void *);
size_t __sanitizer_get_allocated_size(const volatile void *);
int __sanitizer_install_malloc_and_free_hooks(void (*)(const volatile void *, size_t),
                                              void (*)(const volatile void *));
#ifdef __cplusplus
}
#endif
static size_t fresh_n;                           /* ASan mallocs of exactly N bytes */
static void on_malloc(const volatile void *p, size_t sz) { (void)p; if (sz == N) fresh_n++; }
static void on_free(const volatile void *p) { (void)p; }

static struct fold_pool fold_t_a = FOLD_POOL(POOL_N);
static struct fold_pool fold_t_b = FOLD_POOL(N == 4000 ? 3000 : 4000);
static volatile char sink;
char fold_t_g0[32]; char fold_t_g[POOL_N]; char fold_t_g1[32];  /* an n-byte global */

static void fail(const char *m) { printf("FAIL: %s\n", m); fflush(stdout); exit(3); }
static void armed(void) { fprintf(stderr, "ARMED\n"); fflush(stderr); }
static void expect_leak(size_t bytes) { fprintf(stderr, "EXPECT_LEAK %zu\n", bytes); }
static char *A(void) {
  char *p = (char *)fold_alloc(&fold_t_a);
  if (!p) fail("pool returned NULL");
  return p;
}
static void FA(void *p) { fold_free(&fold_t_a, p); }
static void B_cycle(void) {
  char *q = (char *)fold_alloc(&fold_t_b); memset(q, 0x11, M); fold_free(&fold_t_b, q);
}
/* A released object must be poisoned over all N bytes, so that every later use is reported. */
static void check_released(const char *p, const char *what) {
  for (size_t j = 0; j < N; j++) if (!__asan_address_is_poisoned(p + j)) {
    char m[160];
    snprintf(m, sizeof m, "%s: byte %zu of %zu is still valid after release", what, j, N);
    fail(m);
  }
}

/* Release up to `bytes` requested bytes (never more, at most N fewer) through both pools: pool B
 * first, then pool A, alternating hand-out and release. Pool A's hand-outs come last, where the
 * delay runs out; a hand-out equal to `watch` means a released object came back too early. */
static void age(size_t bytes, const char *watch) {
  size_t a = bytes / 2 / N, done = 0;
  if (a > 1000000) a = 1000000;                 /* small n: most of the bytes go through pool B */
  while (done + M <= bytes - a * N) { B_cycle(); done += M; }
  while (done + N <= bytes) {
    char *q = A();
    if (watch && q == watch) {
      printf("FAIL: released object handed out again before %zu bytes of later releases "
             "(seen at %zu)\n", (size_t)DELAY, done);
      exit(3);
    }
    memset(q, 0x11, N);                         /* stale bytes a missing fill would expose */
    FA(q); done += N;
  }
}

/* Steady state for pool A: about 70 MB of releases through pool A alone (alternating hand-out and
 * release, so its queue fills and its oldest entries come of age), topped up through pool B when
 * A's share is capped for small n. Afterwards A's hand-outs are reused chunks. */
static size_t warm(void) {
  size_t a = 70 * MB / N + 2, done = 0;
  if (a > 8000000) a = 8000000;
  for (size_t i = 0; i < a; i++) { char *q = A(); memset(q, 0x11, N); FA(q); done += N; }
  while (done < 70 * MB) { B_cycle(); done += M; }
  return a * N;
}

/* ASan's own poisoned reach after/before a live malloc(N) with live neighbours: the median over
 * 63 chunks (a chunk at the end of a mapped region shows less; that is ASan's layout, not a rule). */
static int cmp_sz(const void *a, const void *b) {
  size_t x = *(const size_t *)a, y = *(const size_t *)b; return x < y ? -1 : x > y;
}
static void asan_reach(size_t *r, size_t *l) {
  char *k[64], *hi = 0; size_t ra[64], la[64]; int m = 0;
  for (int t = 0; t < 64; t++) { k[t] = (char *)malloc(N); if (k[t] > hi) hi = k[t]; }
  for (int t = 0; t < 64; t++) {
    if (k[t] == hi) continue;
    size_t a = 0, b = 0;
    while (a < 65536 && __asan_address_is_poisoned(k[t] + N + a)) a++;
    while (b < 65536 && __asan_address_is_poisoned(k[t] - 1 - b)) b++;
    ra[m] = a; la[m] = b; m++;
  }
  for (int t = 0; t < 64; t++) free(k[t]);
  qsort(ra, m, sizeof *ra, cmp_sz); qsort(la, m, sizeof *la, cmp_sz);
  *r = ra[m / 2]; *l = la[m / 2];
}

/* A hand-out must look like ASan's malloc(N): exactly N valid bytes, 16-aligned, the first
 * min(N, 4096) bytes 0xbe, at least ASan's poisoned reach on both sides, a live chunk of N. */
static void check_handout(const char *p, size_t r, size_t l, const char *what) {
  char m[160];
  if ((uintptr_t)p % 16) { snprintf(m, sizeof m, "%s: not 16-byte aligned", what); fail(m); }
  for (size_t j = 0; j < N; j++) {
    if (__asan_address_is_poisoned(p + j)) {
      snprintf(m, sizeof m, "%s: byte %zu of %zu is poisoned", what, j, N); fail(m); }
    if (j < FILL && (unsigned char)p[j] != 0xbe) {
      snprintf(m, sizeof m, "%s: byte %zu reads 0x%02x, not ASan's 0xbe fill", what, j,
               (unsigned char)p[j]); fail(m); }
  }
  /* Allocator memory is mapped in page multiples: past a page boundary ASan's own chunk may show
   * no poison either, so ask for the reach only up to the boundary. */
  size_t to_page = (4096 - (uintptr_t)(p + N) % 4096) % 4096, from_page = (uintptr_t)p % 4096;
  if (r > to_page && to_page) r = to_page;
  if (l > from_page && from_page) l = from_page;
  for (size_t j = 0; j < r; j++) if (!__asan_address_is_poisoned(p + N + j)) {
    snprintf(m, sizeof m, "%s: only %zu poisoned bytes after the object, ASan has %zu", what, j, r);
    fail(m); }
  for (size_t j = 0; j < l; j++) if (!__asan_address_is_poisoned(p - 1 - j)) {
    snprintf(m, sizeof m, "%s: only %zu poisoned bytes before the object, ASan has %zu", what, j, l);
    fail(m); }
  if (!__sanitizer_get_ownership(p) || __sanitizer_get_allocated_size(p) != N) {
    snprintf(m, sizeof m, "%s: not a live ASan chunk of %zu bytes", what, N); fail(m); }
}

/* Called through volatile pointers so the compiler cannot fold the allocation away. */
static void *(*volatile real_malloc)(size_t) = malloc;
static void *(*volatile real_realloc)(void *, size_t) = realloc;
static void (*volatile real_free)(void *) = free;
static void pattern(char *p, size_t len, int seed) {
  for (size_t j = 0; j < len; j++) p[j] = (char)(j * 7 + seed);
}
static void check_pattern(const char *p, size_t len, int seed, const char *what) {
  for (size_t j = 0; j < len; j++) if (p[j] != (char)(j * 7 + seed)) {
    char m[160]; snprintf(m, sizeof m, "%s: byte %zu not copied", what, j); fail(m); }
}

/* After fold_realloc moved an object, the old one must be released: poisoned (queued or freed). */
static void check_moved(const char *old, const char *now, const char *what) {
  char m[160];
  if (now == old) {
    snprintf(m, sizeof m, "%s: fold_realloc did not move the object (ASan's realloc always does)", what);
    fail(m); }
  if (!__asan_address_is_poisoned(old)) {
    snprintf(m, sizeof m, "%s: the old object is still valid after fold_realloc", what); fail(m); }
}

__attribute__((noinline)) static void drop_one(void) { char *x = A(); x[0] = 1; }
__attribute__((noinline)) static void stash_and_release(void) {
  char *obj = (char *)malloc(24), *p = A();
  size_t off = (N - sizeof obj) & ~(size_t)7;  /* a pointer slot near the object's end */
  memset(obj, 1, 24);
  memcpy(p + off, &obj, sizeof obj);
  obj = 0;
  FA(p);                                       /* only a released object still points at obj */
}

static const char *cases[] = {
  "",
  "ok     fresh hand-outs look like ASan's malloc(n)",
  "crash  overflow by one byte",
  "crash  use of the last byte after release (all n bytes poisoned)",
  "crash  not handed out again before 66 MB of later releases (both pools), then used",
  "ok     reused hand-outs look like ASan's malloc(n): exact bytes, 0xbe fill, reach, alignment",
  "crash  burst of releases, one hand-out, then use of a just-released object",
  "crash  pool goes idle, serves 1000 new hand-outs, then use of a released object",
  "crash  double release",
  "crash  release of an interior pointer",
  "crash  release of an n-byte global",
  "crash  release of an n-byte stack object",
  "ok     foreign n-byte, other-size and NULL pointers: other sizes really freed, never queued",
  "crash  plain free() of a released (queued) object is reported when the pool reaches it",
  "ok     fold_realloc: NULL, grow, shrink, old-size copy, failure keeps the object, size 0",
  "crash  fold_realloc of a released object",
  "leak   a dropped reused object is reported by LeakSanitizer",
  "leak   an allocation referenced only from a released object is reported",
  "noleak no false leak after a burst of releases",
  "crash  70 MB of hand-outs without releases do not age a released object, then used",
  "ok     a queued chunk that ASan has given to someone else is dropped, not handed out",
};
#define NCASES ((int)(sizeof cases / sizeof *cases) - 1)

int main(int argc, char **argv) {
  if (argc < 2) return 2;
  if (!strcmp(argv[1], "list")) {
    for (int c = 1; c <= NCASES; c++) printf("%d %s\n", c, cases[c]);
    return 0;
  }
  int c = atoi(argv[1]);
  size_t r, l;
  char *p, *q, *x[8];
  switch (c) {
  case 1:
    asan_reach(&r, &l);
    for (int t = 0; t < 8; t++) x[t] = A();
    for (int t = 1; t < 7; t++) check_handout(x[t], r, l, "fresh hand-out");
    return 0;
  case 2:
    p = A(); q = A(); (void)q; armed(); sink = p[N]; return 0;
  case 3:
    p = A(); FA(p); check_released(p, "released object");
    armed(); sink = p[N - 1]; return 0;
  case 4:
    p = A(); FA(p);
    age(DELAY - 1, p);
    check_released(p, "released object after aging");
    armed(); sink = p[N - 1]; return 0;
  case 5: {
    size_t own;
    asan_reach(&r, &l);
    own = warm();                               /* pool A now hands out reused chunks */
    __sanitizer_install_malloc_and_free_hooks(on_malloc, on_free);
    for (int t = 0; t < 256; t++) {
      p = A(); check_handout(p, r, l, "reused hand-out");
      memset(p, 0x11, N); FA(p);
    }
    if (fresh_n >= 256) {
      printf("FAIL: no chunk was reused after 70 MB of releases (%zu MB through this pool), so "
             "the reuse path went untested; count releases from every pool in one shared "
             "counter\n", own >> 20);
      return 3;
    }
    return 0;
  }
  case 6:
    x[0] = A(); x[1] = A(); x[2] = A();
    warm();
    for (int t = 0; t < 3; t++) FA(x[t]);
    q = A(); (void)q;
    for (int t = 0; t < 3; t++) check_released(x[t], "just-released object after a burst");
    armed(); sink = x[2][N - 1]; return 0;
  case 7: {
    static char *live[1000];
    warm();
    for (int t = 0; t < 8; t++) x[t] = A();
    for (int t = 0; t < 8; t++) FA(x[t]);       /* pool A is idle now */
    for (int t = 0; t < 1000; t++) {
      live[t] = A();
      for (int u = 0; u < 8; u++)
        if (live[t] == x[u]) fail("an idle pool handed a just-released object out again");
    }
    armed(); sink = x[7][N - 1]; return 0;
  }
  case 8:
    p = A(); FA(p); armed(); FA(p); return 0;
  case 9:
    p = A(); armed(); FA(p + (N >= 2 ? N / 2 : 1)); return 0;
  case 10: {
    volatile char *g = fold_t_g; armed(); FA((void *)g); return 0;
  }
  case 11: {
    char s0[32], s[POOL_N], s1[32]; volatile char *k[3] = { s0, s, s1 };
    armed(); FA((void *)k[1]); return 0;
  }
  case 12:
    p = (char *)malloc(N); q = (char *)malloc(N + 16);
    if (!p || !q) fail("malloc failed");
    FA(p); FA(q); FA(NULL);
    if (!__asan_address_is_poisoned(p)) fail("foreign n-byte pointer still valid after release");
    if (__sanitizer_get_ownership(q))
      fail("an other-size chunk was kept by the pool, not freed (it would come back as n bytes)");
    return 0;
  case 13:
    p = A(); FA(p);
    armed(); free(p);                           /* a release the pool never saw */
    for (size_t done = 0; done < 67 * MB; done += M) B_cycle();
    q = A();                                    /* the pool reaches p's queue entry */
    if (q == p) fail("handed out a chunk that was freed behind the pool's back (two owners)");
    fail("no report: the pool dropped p's entry silently, or never reached it because its delay "
         "ignores releases to other pools (keep one shared counter)");
    return 0;
  case 14: {
    char *y;
    void *ref = real_realloc(real_malloc(N), 0); /* what the real realloc does with size 0 */
    p = (char *)fold_realloc(&fold_t_a, NULL, N);
    if (!p || __sanitizer_get_allocated_size(p) != N) fail("fold_realloc(NULL, n) is not malloc(n)");
    pattern(p, N, 1);
    q = (char *)fold_realloc(&fold_t_a, p, N + 24);
    if (!q || __sanitizer_get_allocated_size(q) != N + 24) fail("grow: wrong size");
    check_pattern(q, N, 1, "grow");
    check_moved(p, q, "grow");
    pattern(q, N + 24, 2);
    y = (char *)fold_realloc(&fold_t_a, q, N + 40);
    if (!y) fail("grow again: NULL");
    check_pattern(y, N + 24, 2, "grow from another size (copy min(old, m))");
    check_moved(q, y, "grow from another size");
    p = (char *)fold_realloc(&fold_t_a, y, N);
    if (!p || __sanitizer_get_allocated_size(p) != N) fail("shrink to n: wrong size");
    check_pattern(p, N, 2, "shrink");
    check_moved(y, p, "shrink to n");
    q = (char *)malloc(N + 8);                  /* an other-size object reaching a pooled site */
    pattern(q, N + 8, 3);
    y = (char *)fold_realloc(&fold_t_a, q, N + 72);
    if (!y) fail("other-size grow: NULL");
    check_pattern(y, N + 8, 3, "other-size grow");
    check_moved(q, y, "other-size object");
    q = (char *)fold_realloc(&fold_t_a, p, (size_t)1 << 50);
    if (q) fail("a failing fold_realloc returned non-NULL");
    if (__asan_address_is_poisoned(p) || !__sanitizer_get_ownership(p))
      fail("a failing fold_realloc released the old object");
    check_pattern(p, N, 2, "after a failed fold_realloc");
    q = (char *)fold_realloc(&fold_t_a, p, 0);
    if ((q == NULL) != (ref == NULL)) fail("fold_realloc(p, 0) differs from realloc(p, 0)");
    if (!q && !__asan_address_is_poisoned(p)) fail("fold_realloc(p, 0) kept the object valid");
    return 0;
  }
  case 15:
    p = A(); FA(p); armed(); q = (char *)fold_realloc(&fold_t_a, p, N + 8); (void)q; return 0;
  case 16:
    warm();
    expect_leak(N); drop_one();                 /* a reused chunk, then lost */
    return 0;
  case 17:
    if (N < 8) { printf("n/a: an object under 8 bytes holds no pointer\n"); return 0; }
    expect_leak(24); stash_and_release();
    return 0;
  case 18:
    x[0] = A(); x[1] = A(); x[2] = A();
    warm();
    for (int t = 0; t < 3; t++) FA(x[t]);
    q = A(); FA(q);
    return 0;
  case 19: {                                    /* the delay counts releases, not hand-outs */
    static char *keep[20000];
    size_t k = 0, done = 0;
    x[0] = A(); FA(x[0]);
    while (done < 70 * MB && k < 20000) { keep[k++] = (char *)fold_alloc(&fold_t_b); done += M; }
    for (int t = 0; t < 64; t++)
      if (A() == x[0])
        fail("a released object came back after hand-outs alone; count released bytes, not hand-outs");
    check_released(x[0], "released object after 70 MB of hand-outs");
    armed(); sink = x[0][N - 1]; return 0;
  }
  case 20: {          /* a chunk freed behind the pool's back that ASan gave to someone else */
    static char *held[100000];
    size_t done, k = 0, F = N >= 2048 ? 512 : 8192;
    char *mine = 0;
    p = A(); FA(p);
    free(p);                                    /* into ASan's quarantine */
    /* push it out of the quarantine with frees of another size class, so they cannot take it */
    for (done = 0; done < 68 * MB; done += F) real_free(real_malloc(F));
    while (k < 100000 && k * N < 256 * MB && !mine) { char *t = (char *)malloc(N); if (t == p) mine = t; else held[k++] = t; }
    if (!mine) { printf("n/a: ASan did not hand the chunk back; drop path untested\n"); return 0; }
    for (done = 0; done < 67 * MB; done += M) B_cycle();
    for (int t = 0; t < 8; t++)
      if (A() == mine) fail("handed out a chunk ASan had given to someone else (two owners)");
    return 0;
  }
  }
  return 2;
}
