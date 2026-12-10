#!/usr/bin/env bash
# Planted-bug self-test for a chunk-recycling pool (find-and-remove-docs memory rule, "Pools").
#
#   pool_selftest.sh <file> <n> [c|c++]
#
# <file> holds the pool between "FOLD_POOL_BEGIN" and "FOLD_POOL_END" marker lines (your edited
# source file, or scripts/pool_sketch.h). <n> is the pooled object size in bytes; run once per
# pooled size. The block is copied to a temporary directory outside the source tree and built
# alone, with pool_selftest.c around it, under AddressSanitizer and the campaign's ASAN_OPTIONS.
# The language follows the file's suffix (.cc/.cpp/.cxx/.hh/.hpp/.hxx: C++; .c: C; .h: C, then
# C++ if C does not build); a third argument forces it. Nothing in the source tree, build files or
# harness is touched. Takes about 10-30 s. Exit 0 only when no case fails.
# A SKIP means a check could not run here (LeakSanitizer or objdump missing): neither a pass nor
# a failure for that check.
# CC / CXX override the compilers (default: clang, then gcc; clang++, then g++).
set -u
here=$(cd "$(dirname "$0")" && pwd)
if [ $# -lt 2 ] || [ $# -gt 3 ] || ! [ "$2" -ge 1 ] 2>/dev/null; then
  echo "usage: $0 <file with FOLD_POOL_BEGIN/END block> <n> [c|c++]" >&2; exit 2
fi
src=$1; n=$2; lang=${3:-}
work=$(mktemp -d "${TMPDIR:-/tmp}/pool_selftest.XXXXXX") || exit 2
trap 'rm -rf "$work"' EXIT

awk '/FOLD_POOL_BEGIN/ { inb = 1; next } /FOLD_POOL_END/ { inb = 0 } inb' "$src" > "$work/pool_block.h"
if ! [ -s "$work/pool_block.h" ]; then
  echo "FAIL: no FOLD_POOL_BEGIN ... FOLD_POOL_END block in $src"; exit 1
fi

pick() { for c in "$@"; do command -v "$c" >/dev/null 2>&1 && { echo "$c"; return; }; done; }
build() {   # build <c|c++>; the log goes to build.<c|c++>.log
  local comp log="$work/build.$1.log"
  if [ "$1" = c++ ]; then comp=${CXX:-$(pick clang++ g++ c++)}; else comp=${CC:-$(pick clang gcc cc)}; fi
  [ -n "$comp" ] || { echo "no $1 compiler found" > "$log"; return 1; }
  used="$comp ($1): $("$comp" --version 2>/dev/null | head -1)"
  "$comp" -x "$1" -O1 -g -fsanitize=address -fno-omit-frame-pointer -Wno-attributes \
    -DPOOL_N="$n" -I"$work" "$here/pool_selftest.c" -o "$work/t" > "$log" 2>&1
}
case $lang in
  c|c++) ;;
  "") case $src in
        *.cc|*.cpp|*.cxx|*.C|*.c++|*.hh|*.hpp|*.hxx) lang=c++ ;;
        *.h) lang=c-then-c++ ;;
        *) lang=c ;;
      esac ;;
  *) echo "language must be c or c++" >&2; exit 2 ;;
esac
if [ "$lang" = c-then-c++ ]; then
  build c || build c++ || {
    for l in c c++; do echo "--- build as $l:"; sed -n 1,30p "$work/build.$l.log"; done
    echo "FAIL: build (neither C nor C++)"; exit 1; }
else
  build "$lang" || { sed -n 1,40p "$work/build.$lang.log"; echo "FAIL: build"; exit 1; }
fi

# The campaign's fuzzing ASAN_OPTIONS (config.py FUZZ_ASAN_OPTIONS); detect_leaks is set per case.
base="abort_on_error=1:alloc_dealloc_mismatch=0:allocator_may_return_null=1:\
allocator_release_to_os_interval_ms=500:allow_user_segv_handler=0:check_malloc_usable_size=0:\
detect_odr_violation=0:detect_stack_use_after_return=1:fast_unwind_on_fatal=0:handle_abort=2:\
handle_segv=2:handle_sigbus=2:handle_sigfpe=2:handle_sigill=2:max_uar_stack_size_log=16:\
quarantine_size_mb=64:strict_memcmp=1:symbolize=0:symbolize_inline_frames=0"
ulimit -c 0
to=""; command -v timeout >/dev/null 2>&1 && to="timeout 300"

echo "pool self-test: n=$n, $used"
pass=0; failn=0; skip=0; ran=0; nas=0; start=$(date +%s)

# An address-taken local in a pool function costs an ASan fake-stack frame on every call.
if ! command -v objdump >/dev/null 2>&1; then
  echo "SKIP  0  build  no address-taken local in the pool's functions  [objdump not found]"
  skip=$((skip + 1))
else
  fs=$(objdump -d "$work/t" 2>/dev/null | awk '/^[0-9a-f]+ <.*>:$/ { f = $2; gsub(/[<>:]/, "", f) }
        f ~ /^fold_/ && /__asan_stack_malloc/ { print f }' | sort -u | tr '\n' ' ')
  if [ -n "$fs" ]; then
    echo "FAIL  0  build  no address-taken local in the pool's functions  [fake-stack frame in $fs]"
    failn=$((failn + 1))
  fi
fi

list=$(ASAN_OPTIONS="$base:detect_leaks=0" "$work/t" list 2>"$work/list.err")
lrc=$?
while read -r num kind desc; do
  [ -n "$num" ] || continue
  ran=$((ran + 1))
  leaks=0; case $kind in leak|noleak) leaks=1 ;; esac
  out="$work/case$num.log"
  (ASAN_OPTIONS="$base:detect_leaks=$leaks" $to "$work/t" "$num" > "$out" 2>&1; exit $?) 2>/dev/null
  rc=$?
  err=$(grep -m1 -o 'ERROR: AddressSanitizer: [A-Za-z-]*\( [A-Za-z-]*\)\?' "$out" | sed 's/^ERROR: AddressSanitizer: //')
  case $err in attempting*) ;; *) err=${err%% *} ;; esac
  own=$(grep -m1 '^FAIL:' "$out")
  na=$(grep -m1 '^n/a:' "$out")
  verdict=FAIL; why=""
  case $kind in
    ok)
      if [ $rc -eq 0 ] && [ -z "$err" ]; then verdict=PASS; why=$na
      else why=${own:-"exit $rc ${err:+(ASan: $err)}"}; fi ;;
    crash)
      if [ -n "$own" ]; then why=$own
      elif ! grep -q '^ARMED' "$out"; then why="died before the planted bug (exit $rc ${err:+, $err})"
      elif [ $rc -eq 0 ]; then why="no crash: ASan did not see the planted bug"
      elif [ -z "$err" ]; then why="crashed without an ASan report (exit $rc)"
      elif [ "$err" = ABRT ] || [ "$err" = ILL ]; then why="abort/trap ($err) instead of an ASan report"
      else verdict=PASS; why=$err; fi ;;
    leak|noleak)
      want=$(sed -n 's/^EXPECT_LEAK \([0-9]*\)$/\1/p' "$out" | head -1)
      if grep -q 'LeakSanitizer has encountered a fatal error\|LeakSanitizer does not work' "$out"; then
        verdict=SKIP; why="LeakSanitizer cannot run here"
      elif [ -n "$own" ]; then why=$own
      elif [ -n "$na" ] && [ $rc -eq 0 ]; then verdict=PASS; why=$na
      elif [ "$kind" = leak ]; then
        if [ -n "$want" ] && grep -q "ERROR: LeakSanitizer" "$out" && grep -q "leak of $want byte" "$out"; then
          verdict=PASS
        else why="the leak of ${want:-?} bytes was not reported (queue entry kept, or released bytes left valid?)"; fi
      else
        if [ -z "$err" ] && ! grep -q "ERROR: LeakSanitizer" "$out" && [ $rc -eq 0 ]; then verdict=PASS
        else why="false leak or error (exit $rc ${err:+, $err})"; fi
      fi ;;
  esac
  case $verdict in PASS) pass=$((pass + 1)) ;; SKIP) skip=$((skip + 1)) ;; *) failn=$((failn + 1)) ;; esac
  [ "$verdict" = PASS ] && [ -n "$na" ] && nas=$((nas + 1))
  printf '%-4s %2s  %-6s %s%s\n' "$verdict" "$num" "$kind" "$desc" "${why:+  [$why]}"
done <<< "$list"

if [ $ran -eq 0 ]; then
  echo "FAIL: test binary did not run (exit $lrc${list:+, output: $list}): $(head -3 "$work/list.err" | tr '\n' ' ')"
  exit 1
fi
note=""; [ $skip -gt 0 ] && note=" (a SKIP is untested: neither a pass nor a failure)"
nanote=""; [ $nas -gt 0 ] && nanote=" ($nas n/a: passed without running its check)"
echo "result: $pass/$((pass + failn + skip)) passed$nanote, $failn failed, $skip skipped$note," \
     "$(( $(date +%s) - start )) s"
[ $failn -eq 0 ]
