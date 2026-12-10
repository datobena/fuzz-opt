/* Chunk-recycling pool sketch for the find-and-remove-docs memory rule ("Pools"). C and C++.
 *
 * Copy the block between the two marker lines into the edited source file, markers included, and
 * keep the names: scripts/pool_selftest.sh finds the block by its markers and calls FOLD_POOL(n),
 * fold_alloc(), fold_free() and fold_realloc(). Declare one pool per pooled size after the block:
 *
 *     static struct fold_pool fold_node_pool = FOLD_POOL(sizeof(struct node));
 *
 * Pool only sites that always request exactly n bytes with plain malloc/calloc/realloc/free;
 * fold_realloc sends any other size, unchanged, to malloc. A site that uses a project allocator or
 * C++ new/delete needs the pool to call that same allocator (operator new/delete) instead:
 *   malloc(n)       -> fold_alloc(&fold_node_pool)
 *   calloc(1, n)    -> fold_alloc(&fold_node_pool), then memset(p, 0, n)   (calloc reads 0)
 *   free(p)         -> fold_free(&fold_node_pool, p)
 *   realloc(p, m)   -> fold_realloc(&fold_node_pool, p, m)   (moves, as ASan's realloc does)
 *   malloc_usable_size(p) on a live chunk works unchanged: the chunk is a real ASan chunk.
 * One thread, or put a lock around all three functions. Without ASan the pool is a pass-through.
 * gcc does not know the coverage attributes (-Wattributes); fuzz builds use clang, but a gcc
 * -Werror build needs them under #ifdef __clang__.
 */
/* FOLD_POOL_BEGIN */
#include <stdlib.h>
#include <string.h>
#include <sanitizer/asan_interface.h>   /* poison macros (no-ops without ASan); __has_feature for gcc */
#if defined(__SANITIZE_ADDRESS__) || __has_feature(address_sanitizer)
#define FOLD_ASAN 1
#if defined(__has_include)
#if __has_include(<sanitizer/allocator_interface.h>)
#include <sanitizer/allocator_interface.h>
#define FOLD_HAVE_ALLOCATOR_INTERFACE 1
#endif
#endif
#ifndef FOLD_HAVE_ALLOCATOR_INTERFACE     /* gcc ships no allocator_interface.h */
#ifdef __cplusplus
extern "C" {
#endif
int __sanitizer_get_ownership(const volatile void *);
size_t __sanitizer_get_allocated_size(const volatile void *);
#ifdef __cplusplus
}
#endif
#endif
#else
#define FOLD_ASAN 0
#endif
#define FOLD_DELAY ((size_t)66 << 20)   /* ASan's 64 MB quarantine + 1 MB thread batch + margin */
struct fold_pool { size_t n, cap, h, cnt; void **p; size_t *at; };  /* one per pooled size */
#define FOLD_POOL(N) { (N), FOLD_DELAY / (N) + 2, 0, 0, 0, 0 }      /* +2: room to age */
__attribute__((unused)) static size_t fold_released;   /* ONE counter for every pool: bytes released */

__attribute__((no_sanitize("coverage")))
__attribute__((annotate("afl_coverage_skip")))
__attribute__((unused))
static void *fold_pop(struct fold_pool *q) {    /* oldest entry; the slot is cleared for LSan */
  void *x = q->p[q->h];
  q->p[q->h] = 0;
  if (++q->h == q->cap) q->h = 0;
  q->cnt--;
  return x;
}

__attribute__((no_sanitize("coverage")))
__attribute__((annotate("afl_coverage_skip")))
__attribute__((noinline, unused))
static void *fold_alloc(struct fold_pool *q) {  /* replaces malloc(q->n) */
#if FOLD_ASAN
  while (q->cnt && fold_released - q->at[q->h] >= FOLD_DELAY) {
    void *x = fold_pop(q);
    if (!__sanitizer_get_ownership(x)) {        /* freed outside the pool meanwhile: */
      free(x);                                  /* ASan reports that double free here */
      continue;
    }
    if (!__asan_address_is_poisoned(x)) continue;   /* ASan gave it to someone else: drop */
    ASAN_UNPOISON_MEMORY_REGION(x, q->n);       /* exactly the bytes ASan's malloc unpoisons */
    return memset(x, 0xbe, q->n < 4096 ? q->n : 4096);   /* ASan's malloc fill */
  }
#endif
  return malloc(q->n);                          /* nothing old enough: ASan's own malloc */
}

__attribute__((no_sanitize("coverage")))
__attribute__((annotate("afl_coverage_skip")))
__attribute__((noinline, unused))
static void fold_free(struct fold_pool *q, void *x) {   /* replaces free(x) */
  (void)q;
#if FOLD_ASAN
  if (x) (void)*(volatile char *)x;             /* released twice: ASan reports it right here */
  if (x && __sanitizer_get_ownership(x) && __sanitizer_get_allocated_size(x) == q->n &&
      (q->p || (q->p = (void **)calloc(q->cap, sizeof *q->p))) &&
      (q->at || (q->at = (size_t *)calloc(q->cap, sizeof *q->at)))) {
    size_t t;
    if (q->cnt == q->cap) free(fold_pop(q));    /* full: oldest goes to ASan's own quarantine */
    ASAN_POISON_MEMORY_REGION(x, q->n);         /* all n bytes, so every use is reported */
    t = q->h + q->cnt++;
    if (t >= q->cap) t -= q->cap;
    q->p[t] = x;
    q->at[t] = fold_released += q->n;           /* never reset per input or when idle */
    return;
  }
#endif
  free(x);   /* NULL, another size, interior, global, stack, no ASan: the original free() decides */
}

__attribute__((no_sanitize("coverage")))
__attribute__((annotate("afl_coverage_skip")))
__attribute__((noinline, unused))
static void *fold_realloc(struct fold_pool *q, void *x, size_t m) {   /* replaces realloc(x, m) */
  (void)q;
#if FOLD_ASAN
  if (!x) return m == q->n ? fold_alloc(q) : malloc(m);
  if (__sanitizer_get_ownership(x)) {           /* a live chunk: move it, as ASan's realloc does */
    size_t old = __sanitizer_get_allocated_size(x);
    void *y;
    if (!m) { fold_free(q, x); return 0; }      /* ASan frees and returns NULL for size 0 */
    y = m == q->n ? fold_alloc(q) : malloc(m);
    if (!y) return 0;                           /* failed: x stays valid, as with realloc */
    memcpy(y, x, old < m ? old : m);            /* a released x is poisoned: ASan reports here */
    fold_free(q, x);
    return y;
  }
#endif
  return realloc(x, m);                         /* anything else: the real realloc decides */
}
/* FOLD_POOL_END */
