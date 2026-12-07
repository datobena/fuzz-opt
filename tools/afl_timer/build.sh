#!/bin/bash
# Build afl-timer inside a target image, against that image's own AFL++ source,
# so the timer speaks the fork-server protocol of the AFL++ the target was
# built with. Run by lib/afl_timer.py:
#
#   docker run ... -v tools/afl_timer:/timer-src:ro -v <out>:/timer-out <image> \
#       bash /timer-src/build.sh /timer-out
#
# Writes <out>/afl-timer and <out>/afl-timer.version ("<version> <tree>").
# Exits 3, naming the paths it looked at, when the image carries no AFL++ tree:
# the caller reports that rather than fetching a source from anywhere.
set -euo pipefail
OUT=${1:?usage: build.sh <out dir>}

# FuzzBench images (fb-aflpp/*) carry two trees: /afl, FuzzBench's AFL++ 4.21a
# that built the target and supplies /out/afl-fuzz, and /src/aflplusplus, the
# OSS-Fuzz base-builder's 4.03a that built nothing here. /afl first, then.
# ARVO (5.02c) and upstream (4.34a) images have only /src/aflplusplus.
AFL=
for d in /afl /src/aflplusplus; do
  if [ -f "$d/include/config.h" ] && [ -f "$d/src/afl-forkserver.c" ]; then
    AFL=$d
    break
  fi
done
if [ -z "$AFL" ]; then
  echo "AFL_TIMER_NO_SOURCE: no AFL++ source tree in this image (looked for" \
       "/afl and /src/aflplusplus with include/config.h and src/afl-forkserver.c)" >&2
  exit 3
fi
VERSION=$(sed -n 's/^#define VERSION "++\([^"]*\)".*/\1/p' "$AFL/include/config.h" | head -n 1)
[ -n "$VERSION" ] || { echo "AFL_TIMER_BUILD: no VERSION in $AFL/include/config.h" >&2; exit 4; }

# One source for every version: probe the API differences instead of keying on
# version numbers (see the feature macros at the top of afl-timer.c).
FEAT=()
grep -q 'non_instrumented_mode,' "$AFL/include/sharedmem.h" && FEAT+=(-DAFLT_SHM_INIT_5ARG)
grep -q 'child_sync_offset' "$AFL/include/sharedmem.h" && FEAT+=(-DAFLT_CHILD_SYNC)
grep -q 'uses_asan |= 2' "$AFL/src/afl-fuzz-init.c" && FEAT+=(-DAFLT_USES_ASAN_BITS)

# The system gcc by full path: the image's CC/CFLAGS (afl-clang-fast, OSS-Fuzz
# sanitizer flags) must not instrument or sanitize the timer itself.
CC=/usr/bin/gcc
[ -x "$CC" ] || CC=$(command -v gcc || command -v cc || command -v clang)
work=$(mktemp -d)
"$CC" -O2 -g -std=gnu11 -pthread -I "$AFL/include" \
  -w \
  -DAFL_PATH='"/usr/local/lib/afl"' -DBIN_PATH='"/usr/local/bin"' \
  -DDOC_PATH='"/usr/local/share/doc/afl"' "${FEAT[@]}" \
  "$AFL/src/afl-common.c" "$AFL/src/afl-sharedmem.c" \
  "$AFL/src/afl-forkserver.c" "$AFL/src/afl-performance.c" \
  /timer-src/afl-timer.c -o "$work/afl-timer" -ldl -lrt -lm
rc=0; "$work/afl-timer" >/dev/null 2>&1 || rc=$?   # usage text, exit 1: it loads and runs
[ "$rc" -eq 1 ] || { echo "AFL_TIMER_BUILD: built binary exits $rc" >&2; exit 5; }
cp "$work/afl-timer" "$OUT/afl-timer"
echo "$VERSION $AFL ${FEAT[*]}" > "$OUT/afl-timer.version"
echo "afl-timer built against AFL++ $VERSION ($AFL) ${FEAT[*]}"
