"""Crash LOCATION: which code a sanitizer report says crashed, label aside.

The label ASan prints ("heap-buffer-overflow", "use-after-poison", ...) names
the kind of memory the bad pointer landed in. That changes while the bug stays
the same:

  * the harness: libFuzzer hands the input over in a heap buffer, AFL++
    persistent mode in a shared-memory buffer whose tail is poisoned, so one
    over-read is heap-buffer-overflow under one and use-after-poison under the
    other (yara, c-blosc2, libredwg; see prework.verify.matches_reference);
  * an optimizer fold: a heap buffer turned into inline stack storage with its
    tail poisoned (ASAN_POISON_MEMORY_REGION) reports use-after-poison, or
    stack-buffer-overflow past the inline size; merged allocations with
    poisoned gaps give use-after-poison or unknown-crash; a pool turns a
    use-after-free into use-after-poison.

So post-campaign tools identify a bug by WHERE it fires: the top in-project
frames of the crash stack. The label is carried for reporting and never decides
a match.

What a location is
------------------
The crash stack is the FIRST stack after the report line (``ERROR: <San>:``,
MSan's ``WARNING:``, or UBSan's ``runtime error:``); the free/alloc stacks ASan
prints below it never enter. From it, in order:

  * frames printed with one pc are one PHYSICAL frame: the function the code
    is compiled into (the last of them), with the functions inlined into it at
    that point (its inline chain, innermost first);
  * sanitizer runtime, interceptor, libc, libc++/libstdc++ and libFuzzer frames
    are dropped, by function name and by source path / module (compiler-rt's
    ``StrtolFixAndCheck`` or ``strcat`` carry no ``__interceptor`` prefix);
  * ``fold_*`` frames are dropped (see below), also namespaced ones
    (``bloaty::fold_node_pool::fold_pool_take``, seen in a bloaty fold);
  * consecutive frames of one function count once: recursion depth depends on
    the input, not on where the bug is;
  * the stack ends at ``LLVMFuzzerTestOneInput``: what is below it is the
    driver (aflpp_driver ``main`` vs libFuzzer's ``fuzzer::*``), which differs
    between builds of the same target;
  * on an ALLOCATION stack -- the report's stack starts in malloc/calloc/
    realloc/new (allocation-size-too-big, out-of-memory, a leak) -- the
    project's generic allocation wrappers on top are dropped, recognised by
    name (``alloc``/``strdup``/``memdup`` in the function's last component),
    all but the last one, which the real code called: mruby's
    mrb_default_allocf <- mrb_realloc_simple <- mrb_realloc go, mpz_realloc
    (above mpz_div_2exp) stays, as png_alloc_rows would. A FREE stack
    (double-free, bad-free) keeps every frame. Classification replays run
    with fast_unwind_on_malloc=0, or the malloc stack stops at the first
    wrapper;
  * a frame is (function, file basename, line). The function drops argument
    lists, template arguments, a return type and clone suffixes (``.cold``,
    ``.part.0``) and keeps an operator's name (``operator unsigned int``); the
    path is cut to its basename for comparison, so builds under different
    roots compare equal (the full path is kept only to find the file in a
    round's diff, LineMap).

UBSan without a stack (FuzzBench's print_stacktrace=0) has one frame with no
function: its compiled-in ``file:line``. With a stack (print_stacktrace=1, the
PoC references), that ``file:line`` is attached to frame #0, so the two shapes
of one finding match. An assert message gives (function, file, line) through
``assert_location``. A location is ``complete`` when its stack reached the
harness entry or the process/thread bottom, or is one exact source line; a
cut-short stack (the fast malloc unwinder, ASan's cap on a stack overflow)
never matches a longer stack on its prefix alone.

N = KEY_DEPTH = 3 frames, the existing practice for this question:
prework.verify.matches_reference (ARVO reference stack vs replay, verified
frame-for-frame on yara and c-blosc2), tools/triage_upstream_crashes.KEY_DEPTH,
and analysis/dedup_crashes' 3-frame bracket. Tools that deliberately keyed on
one frame (dedup's 1-frame bracket, verify_crash_signatures, cross_check_bugs,
bug_discovery_curve) pass depth=1 and keep their granularity.

Two ways to compare
-------------------
``CrashLocation.key(depth)`` -- a hashable tuple of physical ``function@file``
(or ``file:line``) -- is for grouping reports from ONE binary, where it is
exact. It is the granularity the tools always had (with inline frames off the
symbolizer printed exactly these physical functions), so an inlined one-line
accessor does not split a function's crashes into two bugs. Lines are left out
of it: an edit to a file moves every line below it, and the tools compare keys
of the same bug found through different inputs.

``match_location(a, b, depth)`` (``same_location`` is its "match" case) is for
comparing reports from DIFFERENT builds (an optimized binary vs the baseline,
our build vs an ARVO reference). It compares the SOURCE-LEVEL stacks
(``flat``: every function printed, inlined or not), anchored on the crash
frame, and tolerates:

  * agent-made helpers. The fold contract names every inserted function
    ``fold_*``. A fold frame is never key material: a helper the code was moved
    into is attributed to its caller (the original function). When the helper
    REPLACED the original crashing function, the folded stack's first real
    frame is the baseline's second; that one-frame shift is accepted only when
    the folded stack had a fold frame on top (``fold_on_top``; an inlined fold
    is seen through the inline chain) and the caller calls it from the same
    PRISTINE line: the folded build's line is mapped back through its
    round's cumulative diff (``a_lines``, a LineMap; lib/live_binary
    .source_line_map finds it for a campaign binary) -- agents insert their
    helper above the caller, which moves every line below. Without a diff
    for the folded build the shift is SHIFT_UNVERIFIED, reported apart by
    every tool, never silently a find or a miss. Callers that must not
    mistake a fold-made crash for an old one (triage_upstream's
    optimizer-induced check) pass ``fold_shift=False``. Skipping is chosen over "first frame
    shared with the baseline" because it gives a key from one report alone,
    which the grouping tools need (they have no baseline report to compare
    with), and because it is what dedup_crashes, triage_upstream_crashes and
    lib/provenance already did.
  * inlining. The source-level stack is the same whatever the inliner
    decided (h inlined into g inlined into F, or all three out of line).
    Below the crash frame, the next depth-1 frames of one stack must appear
    in order within the other's next 2*(depth-1) frames, so a frame a tail
    call removed does not split the bug. This needs INLINE-ON reports on both
    sides: every classification replay symbolizes inline frames
    (crash_classify.replay_sanitizer_env), as do the PoC check and ARVO's
    libFuzzer references. A report printed with symbolize_inline_frames=0
    shows only physical functions (with the INNERMOST file:line) and hides
    an inlined fold_* frame; comparing it with an inline-on one is not
    supported (tests/test_crash_location pins that).

The source-level window alone would let generic inlined helpers decide: the
harfbuzz reference starts BEInt::operator unsigned int <- IntType::operator
unsigned int <- Offset::is_null <- OffsetTo::operator(), which any other
out-of-bounds offset read also starts with. So each side's PHYSICAL crash
function (the one flat[0] is compiled into) must also appear in the other
side's first max(3, 2*depth - 1) physical frames from the anchor (both
names, inlined or not, count), unless the two are the same function. A fold
helper in the MIDDLE of the crash chain (h inlined into fold_x, called from
F; fold_on_top is False because h is on top) may have replaced the other
side's crash function G (h <- G <- F): that is accepted only when F calls
the helper from the pristine line that called G, through the same diff
check as a fold shift, and is SHIFT_UNVERIFIED without a diff.

Allocation stacks match on the first real caller only when the wrappers
agree: none on either side, or one side's last wrapper in the other's
chain. Wrappers on one side only (a fold that allocates through malloc or
its own pool) is SHIFT_UNVERIFIED, not a miss.

Frames compare by function name and, when both have one, file (two static
``read_header`` in png.c and gif.c are different places). The fold shift
needs the caller's pristine call site within FOLD_LINE_WINDOW lines, so a
fold helper that crashes elsewhere in F is not F's original callee. A frame
with no function (UBSan without a stack, an assert site) matches by file and
line, against the other frame's own line or its innermost one.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

from lib.crash_classify import ubsan_identity

KEY_DEPTH = 3
OPTIMIZER_INSERTED = ("fold_",)
HARNESS_ENTRY = "LLVMFuzzerTestOneInput"

_REPORT_RE = re.compile(
    r"ERROR: (\w*Sanitizer): ([A-Za-z][A-Za-z0-9_\-]*)"
    r"|WARNING: (MemorySanitizer): ([A-Za-z][A-Za-z0-9_\-]*)")
_UBSAN_LINE_RE = re.compile(r"^[^\n]*: runtime error: ", re.M)
_FRAME_LINE_RE = re.compile(r"^\s*#(\d+)\s+(0x[0-9a-fA-F]+)\s*(.*?)\s*$")
_BUILD_ID_RE = re.compile(r"\s*\(BuildId: [0-9a-fA-F]+\)\s*$")
_MODULE_RE = re.compile(r"\s*\(([^()]*?)\+0x[0-9a-fA-F]+\)\s*$")
_LOC_RE = re.compile(r"^(?P<path>.+?)(?::(?P<line>\d+))?(?::(?P<col>\d+))?$")
_GLIBC_ASSERT_RE = re.compile(
    r"(?P<file>[^\s:]+):(?P<line>\d+): (?P<func>[^\n]*?): Assertion\s+`")
_PAREN_ASSERT_RE = re.compile(
    r"assert(?:ion)?[^\n]*?failure[^\n]*?in\s+(\S+?)\((\d+)\)", re.I)

# Never the bug's location. Reserved prefixes always; libc names and
# compiler-rt helper names only when the frame has no project source path
# (a project may ship its own qsort or StrCmp in its own file).
_RUNTIME_PREFIXES = (
    "__asan", "__sanitizer", "__interceptor", "___interceptor", "__lsan",
    "__ubsan", "__msan", "__tsan", "__hwasan", "__dfsan", "__sancov",
    "__cxa_", "__cxxabiv1", "_Unwind_", "__gxx_personality", "std::",
    "__gnu_cxx::", "__libc_", "__GI_", "__assert_", "fuzzer::", "__afl_",
)
_ALLOCATORS = frozenset({
    "malloc", "free", "cfree", "calloc", "realloc", "reallocarray", "memalign",
    "posix_memalign", "aligned_alloc", "valloc", "pvalloc", "strdup", "strndup",
    "operator new", "operator new[]", "operator delete", "operator delete[]",
})
_RUNTIME_EXACT = _ALLOCATORS | frozenset({
    "abort", "raise", "exit", "_exit", "_start", "start_thread", "clone",
    "clone3", "__clone",
    # libc functions ASan intercepts; their frames sit above the project caller.
    "memcpy", "memmove", "memset", "memcmp", "memchr", "memrchr", "bcmp",
    "strlen", "strnlen", "strcpy", "strncpy", "strcat", "strncat", "strcmp",
    "strncmp", "strcasecmp", "strncasecmp", "strchr", "strrchr", "strstr",
    "strcasestr", "strspn", "strcspn", "strpbrk",
    "strtol", "strtoll", "strtoul", "strtoull", "strtod", "strtof", "strtold",
    "atoi", "atol", "atoll", "sprintf", "snprintf", "vsprintf", "vsnprintf",
    "printf", "fprintf", "vfprintf", "sscanf", "vsscanf", "fread", "fwrite",
    "fgets", "fputs", "puts", "wcslen", "wcscpy", "wcsncpy", "qsort", "bsearch",
})
# Directory components (never a file name) that hold runtime / toolchain code.
_RUNTIME_DIRS = frozenset({
    "compiler-rt", "sanitizer_common", "libcxx", "libcxxabi", "libunwind",
    "sysdeps", "aflpp_driver", "AFLplusplus", "libstdc++-v3",
})
_RUNTIME_DIR_RE = re.compile(r"^glibc-[\w.]+$")
# compiler-rt symbolized from the symbol table only (no source path): the
# "file" is the runtime's object or source name, or there is none and the
# helper's name is all there is (seen on the libredwg ARVO build:
# "StrtolFixAndCheck(...) asan_interceptors.cpp.o",
# "MemcmpInterceptorCommon(...) (/out/llvmfuzz+0x..)").
_RUNTIME_FILE_RE = re.compile(
    r"^(?:asan|lsan|ubsan|msan|tsan|hwasan|dfsan|sanitizer|interception)_\w+"
    r"\.(?:cpp|cc|c|h|inc)(?:\.o)?$")
_RUNTIME_HELPER_RE = re.compile(
    r"^(?:\w*InterceptorCommon|StrtolFixAndCheck|FixRealStrtolEndptr|"
    r"ReportStringFunction\w*)$")
_RUNTIME_MODULE_RE = re.compile(
    r"^(?:libc|libc\+\+|libc\+\+abi|libstdc\+\+|libpthread|libm|libdl|librt|"
    r"libgcc_s|libunwind|ld-linux[\w.-]*|ld|linux-vdso|libclang_rt[\w.-]*)(?:[.-]|$)")
# Where a stack is known to be whole: the harness entry, or the process /
# thread bottom. A stack that reaches none of them was cut short (the fast
# malloc unwinder, ASan's frame cap on a stack overflow).
_STACK_BOTTOM = frozenset({HARNESS_ENTRY, "main", "_start", "__libc_start_main",
                           "__libc_start_call_main", "start_thread", "clone",
                           "clone3", "__clone"})
# A project's own allocation wrapper, recognised by name (generic, no
# per-target list): on an allocation stack (an allocation error, a bad or
# double free, a leak) the frames above the code that asked for the memory
# are these, e.g. mruby's mrb_default_allocf <- mrb_realloc_simple <-
# mrb_realloc <- mpz_realloc above mpz_div_2exp.
_ALLOC_WRAPPER_RE = re.compile(r"(?i)alloc|strdup|memdup")
# Allocation (not deallocation) entry points: only an allocation stack has
# wrapper frames to skip. A free stack (double-free, bad-free) keeps every
# frame: xmlFreeNode and xmlFreeProp are where two different bugs are.
_ALLOCATING = frozenset({
    "malloc", "calloc", "realloc", "reallocarray", "memalign", "posix_memalign",
    "aligned_alloc", "valloc", "pvalloc", "strdup", "strndup",
    "operator new", "operator new[]",
})
_SUMMARY_CLASS_RE = re.compile(r"SUMMARY: \w*Sanitizer: ([A-Za-z][A-Za-z0-9_\-]*)")


@dataclass(frozen=True)
class Frame:
    func: str | None   # physical function, normalized; None for a bare source line
    file: str          # its source file's basename, "" when unknown
    line: int | None
    pc: str | None = None
    # functions inlined at this pc, innermost first, as (function, file)
    inlined: tuple[tuple[str, str], ...] = ()
    # the innermost source line this frame executed: of its innermost inlined
    # function, or (UBSan with a stack) the runtime error's own file:line
    inner: tuple[str, int | None] | None = None
    # the source path as the report printed it (normalized), "" when unknown:
    # a LineMap finds the file's hunks by it, not by the basename
    path: str = field(default="", compare=False)
    # (flat frames) this frame called an optimizer-inserted fold_* helper
    # that the stack dropped: the helper sat between it and the frame above
    after_fold: bool = field(default=False, compare=False)

    @property
    def ident(self) -> str:
        """``function@file`` (``function`` with no file), or ``file:line``."""
        if self.func:
            return f"{self.func}@{self.file}" if self.file else self.func
        return f"{self.file}:{self.line}" if self.line is not None else (self.file or "?")

    @property
    def names(self) -> tuple[tuple[str, str], ...]:
        """(function, file) of everything printed at this pc: chain, then physical."""
        return self.inlined + (((self.func, self.file),) if self.func else ())

    def __str__(self) -> str:
        if self.inlined and self.inner:
            return (f"{self.inlined[0][0]} (inlined in {self.func}) "
                    f"{self.inner[0]}:{self.inner[1]}")
        where = f"{self.file}:{self.line}" if self.line is not None else self.file
        return f"{self.func} {where}".strip() if self.func else (where or "?")


@dataclass(frozen=True)
class CrashLocation:
    kind: str | None              # sanitizer label: REPORTING ONLY
    frames: tuple[Frame, ...]     # in-project crash-stack frames, top first
    fold_on_top: bool = False     # a fold_* frame sat above frames[0]
    # The stack is whole: it reached the harness entry or the process/thread
    # bottom, or the location is one exact source line (UBSan without a stack,
    # an assert site). A cut-short stack never matches on its prefix alone.
    complete: bool = True
    # The same stack at source level: every function printed, inlined or
    # not, innermost first (fold_*/runtime dropped, recursion collapsed). It
    # does not depend on what the inliner decided, so builds compare on it.
    flat: tuple[Frame, ...] = ()
    # On an allocation stack: the project's allocation-wrapper names dropped
    # from the top of ``flat`` (top first; the last one is what the real code
    # called). Two locations with wrappers match only when they agree on them
    # (see match_location); the physical key keeps the last one.
    wrappers: tuple[str, ...] = ()

    def key(self, depth: int = KEY_DEPTH) -> tuple[str, ...]:
        return tuple(f.ident for f in self.frames[:depth])

    def signature(self, depth: int = KEY_DEPTH) -> str:
        """``f1@a.c<-f2@b.c<-...``, ``?`` with no frame."""
        return "<-".join(self.key(depth)) or "?"

    @property
    def where(self) -> str:
        """Top frame for humans: ``function file:line``."""
        return str(self.frames[0]) if self.frames else "?"

    def physical_index(self, f: "Frame") -> int | None:
        """Index of the physical frame that executes source frame ``f``."""
        for k, p in enumerate(self.frames):
            if any(n == f.func and _same_file(fl, f.file) for n, fl in p.names):
                return k
        return None

    @property
    def crash_function(self) -> "Frame | None":
        """The PHYSICAL function the crash is compiled into: the physical frame
        that executes flat[0] (after any allocation wrappers). None for a bare
        source line."""
        if not self.flat or not self.flat[0].func:
            return None
        k = self.physical_index(self.flat[0])
        return self.frames[k] if k is not None else None


# --------------------------------------------------------------------------- #
# parsing
# --------------------------------------------------------------------------- #
def normalize_function(name: str | None) -> str | None:
    """Function name without argument list, template arguments or clone suffix.

    ``ODDLParser::OpenDDLParser::parseIdentifier(char*, char*, ...)`` ->
    ``ODDLParser::OpenDDLParser::parseIdentifier``; ``foo.cold.1`` -> ``foo``;
    a return type goes too (``void* ns::take<80ul>()`` -> ``ns::take``);
    operators keep their name (``BEInt<unsigned int, 4>::operator unsigned
    int() const`` -> ``BEInt::operator unsigned int``, a lambda's
    ``foo()::$_0::operator()(int) const`` -> ``foo::$_0::operator()``).
    """
    if not name:
        return None
    s = name.strip().replace("(anonymous namespace)", "{anon}")
    s = s.replace("operator()", "operator\x00")         # keep the call operator's ()
    s = re.sub(r"\s*\[abi:[^\]]*\]", "", s)
    s = re.sub(r"\+0x[0-9a-fA-F]+$", "", s)              # symbol+offset (no line info)
    prev = None
    while prev != s:          # template arguments, innermost first; spare operator<, <<
        prev, s = s, re.sub(r"(?<!operator)(?<!operator<)<[^<>]*>", "", s)
    s = re.sub(r"\)(?:\s*(?:const|volatile|noexcept|&&|&))+\s*$", ")", s)  # qualifiers
    if s.endswith(")"):       # the parameter list
        depth, i = 0, len(s) - 1
        while i >= 0:
            depth += {")": 1, "(": -1}.get(s[i], 0)
            if depth == 0:
                break
            i -= 1
        s = s[:i] if i > 0 else s
    prev = None
    while prev != s:          # an enclosing function's parameters (lambdas, locals)
        prev, s = s, re.sub(r"\([^()]*\)(?=::)", "", s)
    s = s.strip().replace("operator\x00", "operator()")
    head, sep, last = s.rpartition("::")
    last = re.sub(r"\.(?:cold|part|constprop|isra|llvm|specialized|lto_priv|"
                  r"localalias)\b.*$", "", last)          # clone suffixes
    s = head + sep + last
    m = re.search(r"(?:^|\s)(\S*\boperator\b.*)$", s)
    if m:                     # drop a return type before an operator
        s = m.group(1)
    elif " " in s:            # a return type ("void* ns::f" for a template)
        s = s.split()[-1]
    s = s.strip().lstrip("*&")
    return s or None


def is_optimizer_inserted(func: str | None) -> bool:
    """A fold_* helper, also inside a namespace or class (ns::fold_pool::take,
    Alloc::fold_allocate): any ``::`` component starting with fold_."""
    return bool(func) and any(part.startswith(OPTIMIZER_INSERTED)
                              for part in func.split("::"))


def _parse_frame(line: str) -> tuple[int, str, str | None, str, int | None, str] | None:
    """(number, pc, function, path, line, module) of one ``#N 0x...`` line."""
    m = _FRAME_LINE_RE.match(line)
    if not m:
        return None
    num, pc, rest = int(m.group(1)), m.group(2).lower(), m.group(3)
    rest = _BUILD_ID_RE.sub("", rest)
    func_text, path, lno, module = "", "", None, ""
    mod = _MODULE_RE.search(rest)
    if mod:
        module = os.path.basename(mod.group(1))
        rest = rest[:mod.start()]
    if rest.startswith("in "):
        rest = rest[3:].strip()
        if not mod and " " in rest:
            head, last = rest.rsplit(" ", 1)
            lm = _LOC_RE.match(last)
            if lm and ("/" in lm.group("path") or re.search(r"\.\w+$", lm.group("path"))):
                func_text, path = head, lm.group("path")
                lno = int(lm.group("line")) if lm.group("line") else None
            else:
                func_text = rest
        else:
            func_text = rest
    return num, pc, normalize_function(func_text), path, lno, module


def _first_stack(text: str, start: int) -> list[tuple]:
    """Parsed frames of the first stack at or after ``start``."""
    frames: list[tuple] = []
    for line in text[max(start, 0):].splitlines():
        f = _parse_frame(line)
        if f is None:
            if frames:
                break
            continue
        if frames and f[0] == 0:      # the next stack starts
            break
        frames.append(f)
    return frames


def _is_runtime(func: str | None, path: str, module: str) -> bool:
    if func and func.startswith(_RUNTIME_PREFIXES):
        return True
    if path:
        norm = os.path.normpath(path)
        dirs = norm.split("/")[:-1]
        if any(d in _RUNTIME_DIRS or _RUNTIME_DIR_RE.match(d) for d in dirs):
            return True
        if "include" in dirs and "c++" in dirs[dirs.index("include") + 1:]:
            return True       # libc++ / libstdc++ headers: .../include/c++/v1/string
        if _RUNTIME_FILE_RE.match(os.path.basename(norm)):
            return True
        return False          # a project source file: its function is the project's
    if func and (func in _RUNTIME_EXACT or _RUNTIME_HELPER_RE.match(func)):
        return True
    if module and _RUNTIME_MODULE_RE.match(module):
        return True
    return False


def _chains(raw: list[tuple]) -> list[list[tuple]]:
    """Consecutive parsed frames with one pc: one physical frame each."""
    out: list[list[tuple]] = []
    for f in raw:
        if out and f[1] == out[-1][-1][1]:
            out[-1].append(f)
        else:
            out.append([f])
    return out


def _is_alloc_stack(raw: list[tuple]) -> bool:
    """The stack starts in an ALLOCATOR (malloc/calloc/realloc/new): an
    allocation error or a leak -- the frames below are who asked for memory.
    A stack starting in free/delete is not one (see _ALLOCATING)."""
    for _n, _pc, func, _path, _lno, _mod in raw:
        if func is None:
            continue
        return re.sub(r"^_*interceptor_", "", func) in _ALLOCATING
    return False


def _drop_wrappers(items, names_of):
    """Leading allocation-wrapper items, all but the last one: the wrapper the
    real code called stays (it tells mpz_realloc from png_alloc_rows), the
    generic ones above it (mrb_default_allocf <- mrb_realloc_simple <-
    mrb_realloc) go. Nothing goes unless a non-wrapper follows."""
    k = 0
    while k < len(items) and all(_ALLOC_WRAPPER_RE.search(n.rsplit("::", 1)[-1])
                                 for n in names_of(items[k])):
        k += 1
    if k < 2 or k == len(items):
        return items
    return items[k - 1:]


def project_frames(raw: list[tuple]):
    """(physical frames, flat frames, fold_on_top, complete, wrappers).

    See the module doc. ``complete``: the raw stack reached the harness entry
    or the process/thread bottom.
    """
    out: list[Frame] = []
    flat: list[Frame] = []
    fold_on_top = False
    complete = any(f[2] in _STACK_BOTTOM for f in raw)

    def base(path):
        return os.path.basename(os.path.normpath(path)) if path else ""

    def norm(path):
        return os.path.normpath(path) if path else ""
    pending_fold = False
    for chain in _chains(raw):
        entries = [(func, path, lno) for _n, _pc, func, path, lno, module in chain
                   if (func is not None or path)            # unsymbolized: nothing to key on
                   and not _is_runtime(func, path, module)]
        if not entries:
            continue
        kept = [e for e in entries if not is_optimizer_inserted(e[0])]
        if not out and (not kept or entries[0] is not kept[0]):
            fold_on_top = True        # a fold_* helper (inlined or not) on top
        for func, path, lno in entries:
            if is_optimizer_inserted(func):
                pending_fold = True
            elif not (func and flat and flat[-1].func == func):
                flat.append(Frame(func, base(path), lno, chain[0][1], path=norm(path),
                                  after_fold=pending_fold))
                pending_fold = False
        if not kept:
            continue
        func, path, lno = kept[-1]
        frame = Frame(func, base(path), lno, chain[0][1],
                      tuple((e[0], base(e[1])) for e in kept[:-1] if e[0]),
                      (base(kept[0][1]), kept[0][2]) if len(kept) > 1 else None,
                      norm(path))
        if func and out and out[-1].func == func:
            continue                  # recursion: its depth depends on the input
        out.append(frame)
        if any(n == HARNESS_ENTRY for n, _ in frame.names):
            break
    if any(f.func == HARNESS_ENTRY for f in flat):
        flat = flat[:next(i for i, f in enumerate(flat) if f.func == HARNESS_ENTRY) + 1]
    wrappers: tuple[str, ...] = ()
    if _is_alloc_stack(raw):
        out = _drop_wrappers(out, lambda f: [n for n, _ in f.names])
        k = 0
        while k < len(flat) and _ALLOC_WRAPPER_RE.search((flat[k].func or "").rsplit("::", 1)[-1]):
            k += 1
        # only when a real (non-harness) caller remains below the wrappers
        if 0 < k < len(flat) and any(f.func != HARNESS_ENTRY for f in flat[k:]):
            wrappers, flat = tuple(f.func for f in flat[:k]), flat[k:]
    return tuple(out), tuple(flat), fold_on_top, complete, wrappers


def _report_start(text: str) -> tuple[str | None, int, dict | None]:
    """(label, offset of the report line, UBSan identity or None)."""
    m = _REPORT_RE.search(text)
    if m:
        san, word = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
        return _label(text, san, word), m.start(), None
    ub = ubsan_identity(text)
    if ub:
        lm = _UBSAN_LINE_RE.search(text)
        return ub["kind"], (lm.start() if lm else 0), ub
    return None, -1, None


def _label(text: str, sanitizer: str, word: str) -> str:
    """The report's class for the record. The ERROR line's first word is the
    class for most reports ("heap-buffer-overflow", "SEGV"), but an allocation
    error starts with prose ("requested allocation size", "allocator is out of
    memory", "attempting double-free"): use the SUMMARY class there."""
    if "-" in word or word.isupper():
        return word
    if sanitizer == "LeakSanitizer" or word == "detected":
        return "memory-leak"
    m = _SUMMARY_CLASS_RE.search(text)
    return m.group(1) if m else word


def crash_location(blob: str | None) -> CrashLocation | None:
    """Location of the first sanitizer finding in a report, or None if there is none.

    ``frames`` may be empty (a report whose stack is unsymbolized or entirely
    runtime): such a location matches nothing.
    """
    text = blob or ""
    kind, start, ub = _report_start(text)
    if kind is None:
        return None
    return _locate(kind, _first_stack(text, start), ub)


def _locate(kind, raw, ub) -> CrashLocation:
    frames, flat, fold_on_top, complete, wrappers = project_frames(raw)
    if ub is not None and ub.get("file") not in (None, "?"):
        here = (os.path.basename(ub["file"]), ub.get("line"))
        if not frames:
            # No stack (print_stacktrace=0): the compiled-in source line.
            line = (Frame(None, here[0], here[1], path=os.path.normpath(ub["file"])),)
            return CrashLocation(kind, line, fold_on_top, True, line)
        # With a stack, frame #0 executed the runtime error's own line; record
        # it so this report and a stackless one of the same finding agree.
        f0, g0 = frames[0], flat[0]
        frames = (Frame(f0.func, f0.file, f0.line, f0.pc, f0.inlined, here, f0.path),) \
            + frames[1:]
        flat = (Frame(g0.func, g0.file, g0.line, g0.pc, (), here, g0.path, g0.after_fold),) \
            + flat[1:]
    return CrashLocation(kind, frames, fold_on_top, complete, flat, wrappers)


def crash_locations(blob: str | None) -> list[CrashLocation]:
    """Every finding's location: one per leak for LeakSanitizer (whose report
    lists each leaked allocation's stack), else ``[crash_location(blob)]``."""
    text = blob or ""
    kind, start, ub = _report_start(text)
    if kind is None:
        return []
    if kind != "memory-leak":
        return [_locate(kind, _first_stack(text, start), ub)]
    out = []
    for m in re.finditer(r"^(?:Direct|Indirect) leak of [^\n]*\n", text[start:], re.M):
        out.append(_locate(kind, _first_stack(text, start + m.end()), None))
    return out or [_locate(kind, _first_stack(text, start), None)]


def assert_location(blob: str | None) -> CrashLocation | None:
    """Location of a failed assert() from its message, or None.

    glibc: ``<prog>: <file>:<line>: <function>: Assertion `...' failed.``
    gives all three; ``assertion failure in <file>(<line>)`` gives no function.
    The caller decides whether the run actually aborted.
    """
    text = blob or ""
    m = _GLIBC_ASSERT_RE.search(text)
    if m:
        f = (Frame(normalize_function(m.group("func")), os.path.basename(m.group("file")),
                   int(m.group("line")), path=os.path.normpath(m.group("file"))),)
        return CrashLocation("assert", f, False, True, f)
    m = _PAREN_ASSERT_RE.search(text)
    if m:
        f = (Frame(None, os.path.basename(m.group(1)), int(m.group(2)),
                   path=os.path.normpath(m.group(1))),)
        return CrashLocation("assert", f, False, True, f)
    return None


def location_key(blob: str | None, depth: int = KEY_DEPTH) -> tuple[str, ...] | None:
    """``crash_location(blob).key(depth)``; None when there is no report."""
    loc = crash_location(blob)
    return None if loc is None else loc.key(depth)


# --------------------------------------------------------------------------- #
# comparing reports from different builds
# --------------------------------------------------------------------------- #
def _lines(f: Frame) -> set[tuple[str, int | None]]:
    """Source lines a frame stands for: its own, and its innermost one."""
    out = {(f.file, f.line)} if f.file and f.line is not None else set()
    if f.inner and f.inner[0] and f.inner[1] is not None:
        out.add(f.inner)
    return out


def _same_file(a: str, b: str) -> bool:
    return not a or not b or a == b


def _same_function(x: Frame, y: Frame) -> bool:
    return bool(x.func) and x.func == y.func and _same_file(x.file, y.file)


def same_frame(x: Frame, y: Frame) -> bool:
    """Same function (and file, when both have one). A frame without a
    function matches on file and line."""
    if x.func and y.func:
        return _same_function(x, y)
    return bool(_lines(x) & _lines(y))


def _as_location(x) -> CrashLocation | None:
    return x if isinstance(x, CrashLocation) or x is None else crash_location(x)


class LineMap:
    """Line numbers of a build's sources -> the pristine sources' lines, from
    the cumulative unified diff the build was made from (an optimizer round's
    source_diff/cumulative.diff). An added line maps to the pristine line it
    replaced (the last removed line of its change block), or to where it was
    inserted. A hunk ends when its header's line counts are used up, so the
    next file's ``--- a/...`` header or an added line starting ``++`` never
    reads as part of it.

    Lookup is by the frame's source PATH, made relative to the project
    root the diff's paths are relative to (``root``, e.g. ``/src/yara``:
    ``/src/yara/libyara/modules/pe.c`` -> ``libyara/modules/pe.c``). A path
    in the project the diff does not edit maps 1:1. Root unknown: OSS-Fuzz's
    ``/src/<project>/`` stands in for it. A path that cannot be placed
    under the root but shares the basename of an edited file -> None.

    With only a basename, it is placed only when exactly one diff file has
    it and the source tree (``tree_duplicates``: basenames the project holds
    more than once, when known) has no other file of that name; otherwise
    None -- another file of that name may be the one that ran.

    Files the diff does not describe at all (gitignored edits: a known
    defect of older recorded diffs) map 1:1 -- the diff gives no way to know.
    """

    def __init__(self, diff_text: str = "", tree_duplicates=None, root: str | None = None):
        self.hunks: dict[str, list] = {}          # diff path -> hunks
        self.tree_duplicates = set(tree_duplicates or ())
        self.root = os.path.normpath(root) if root else None
        cur, hunk, left = None, None, (0, 0)
        for ln in (diff_text or "").splitlines():
            if hunk is not None and (left[0] > 0 or left[1] > 0):
                k = ln[:1]
                if k == " " or (ln == "" and left[0] > 0 and left[1] > 0):
                    hunk[2].append(" ")
                    left = (left[0] - 1, left[1] - 1)
                elif k == "-":
                    hunk[2].append("-")
                    left = (left[0] - 1, left[1])
                elif k == "+":
                    hunk[2].append("+")
                    left = (left[0], left[1] - 1)
                elif k == "\\":
                    pass                                 # "\ No newline at end of file"
                else:
                    hunk, left = None, (0, 0)            # malformed: close it
                continue
            hunk = None
            if ln.startswith("+++ "):
                path = ln[4:].strip().split("\t")[0]
                path = path[2:] if path.startswith("b/") else path
                cur = None if path == "/dev/null" else self.hunks.setdefault(
                    os.path.normpath(path), [])
                continue
            m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", ln)
            if m and cur is not None:
                hunk = (int(m.group(1)), int(m.group(3)), [])
                left = (int(m.group(2) or 1), int(m.group(4) or 1))
                cur.append(hunk)
        names = [os.path.basename(p) for p in self.hunks]
        # basenames the diff edits in more than one directory
        self.ambiguous = {n for n in names if names.count(n) > 1}

    def _hunks_of(self, file: str):
        """The hunks for a frame's file: [] for an unedited file, None when
        it cannot be told which file it is."""
        base = os.path.basename(file)
        edited = [p for p in self.hunks if os.path.basename(p) == base]
        if not edited:
            return []                       # no file of that name was edited
        if "/" in file:
            rel = None
            if self.root:
                if file.startswith(self.root + "/"):
                    rel = file[len(self.root) + 1:]
            else:
                m = re.match(r"/src/[^/]+/(.+)$", file)
                rel = m.group(1) if m else (file if not file.startswith(("/", "..")) else None)
            if rel is not None:
                return self.hunks.get(rel, [])
            return None                     # outside the known project root
        if len(edited) > 1 or base in self.tree_duplicates:
            return None
        return self.hunks[edited[0]]

    def __call__(self, file: str, line: int | None) -> int | None:
        if line is None or not file:
            return None
        hunks = self._hunks_of(file)
        if hunks is None:
            return None
        offset = 0
        for old_start, new_start, kinds in sorted(hunks, key=lambda h: h[1]):
            if line < new_start:
                break
            o, n, removed = old_start, new_start, None
            for k in kinds:
                if k == " ":
                    if n == line:
                        return o
                    o, n, removed = o + 1, n + 1, None
                elif k == "-":
                    removed, o = o, o + 1
                else:
                    if n == line:
                        return removed if removed is not None else o
                    n += 1
            offset = o - n
        return line + offset


PRISTINE = LineMap()          # the pristine build itself: every line maps 1:1

MATCH, NO_MATCH, SHIFT_UNVERIFIED = "match", "no_match", "shift_unverified"
FOLD_LINE_WINDOW = 3


def _call_site(x: Frame, x_map, y: Frame, y_map):
    """Does folded-side frame x call from the same pristine line as reference
    frame y? True / False, or None when it cannot be told: no source diff for
    x's build and the raw lines differ, or a file the diff makes ambiguous."""
    if x.line is None or y.line is None:
        return None
    yl = y.line if y_map is None else y_map(y.path or y.file, y.line)
    if x_map is None:
        if yl is not None and abs(x.line - yl) <= FOLD_LINE_WINDOW:
            return True               # the very same line: no edit moved it
        return None
    xl = x_map(x.path or x.file, x.line)
    if xl is None or yl is None:
        return None
    return abs(xl - yl) <= FOLD_LINE_WINDOW


def _anchors(a: CrashLocation, b: CrashLocation, fold_shift: bool, a_map, b_map):
    """(i, j, verified): a.flat[i] and b.flat[j] are the same crash frame;
    tails compare from i + 1 and j + 1. ``verified`` is True, or None for a
    fold shift whose call site could not be checked."""
    A, B = a.flat, b.flat
    if same_frame(A[0], B[0]):
        yield 0, 0, True
    if not fold_shift:
        return
    # A fold_* helper replaced the function the other stack crashed in: the
    # caller must call it from the same pristine line (FOLD_LINE_WINDOW slack).
    if a.fold_on_top and len(B) > 1 and _same_function(A[0], B[1]):
        v = _call_site(A[0], a_map, B[1], b_map)
        if v is not False:
            yield 0, 1, v
    if b.fold_on_top and len(A) > 1 and _same_function(B[0], A[1]):
        v = _call_site(B[0], b_map, A[1], a_map)
        if v is not False:
            yield 1, 0, v


def _same_wrappers(wa: tuple[str, ...], wb: tuple[str, ...]):
    """Allocation stacks agree on the project's allocation wrappers: True when
    there are none on either side, or the one one side's real code called is
    in the other's chain (mpz_realloc / mrb_realloc ...: a fold that inlined
    mpz_realloc still allocates through mrb_realloc); False when both have
    wrappers and disagree (png_alloc_rows vs png_alloc_text_chunk). None when
    exactly one side has any: a fold may allocate straight through malloc or
    its own pool, or the other side's "wrapper" is the buggy allocating
    function -- cannot be told, so never a firm answer."""
    if not wa and not wb:
        return True
    if wa and wb:
        return wa[-1] in wb or wb[-1] in wa
    return None


def _subsequence(xs, ys) -> bool:
    it = iter(ys)
    return all(any(same_frame(x, y) for y in it) for x in xs)


def match_location(a, b, depth: int = KEY_DEPTH, fold_shift: bool = True,
                   a_lines: LineMap | None = None, b_lines: LineMap | None = None) -> str:
    """MATCH, NO_MATCH or SHIFT_UNVERIFIED for two reports (CrashLocation or
    report text) from different builds; see the module docstring.

    The stacks are compared at source level (``flat``): the same functions in
    order, whatever was inlined. ``a_lines`` / ``b_lines`` map a side's source
    lines to the pristine sources (its build's cumulative diff; PRISTINE for
    the pristine build; None when not known). They matter only for the fold
    shift: a folded side whose call site cannot be put on the reference's line
    gives SHIFT_UNVERIFIED -- reported apart, never silently a match or a miss.
    The labels are never compared. A side with no frames matches nothing; a
    cut-short stack (``complete`` False) matches on its prefix only when the
    other side is cut equally short.
    """
    a, b = _as_location(a), _as_location(b)
    if a is None or b is None or not a.flat or not b.flat:
        return NO_MATCH
    wrappers = _same_wrappers(a.wrappers, b.wrappers)
    if wrappers is False:
        return NO_MATCH
    n = max(depth - 1, 0)
    result = NO_MATCH
    for i, j, verified in _anchors(a, b, fold_shift, a_lines, b_lines):
        ta, tb = a.flat[i + 1:], b.flat[j + 1:]
        if n:
            xa, xb = ta[:n], tb[:n]
            if len(xa) < n and not a.complete and len(xb) != len(xa):
                continue
            if len(xb) < n and not b.complete and len(xa) != len(xb):
                continue
            if not (_subsequence(xa, tb[:2 * n]) or _subsequence(xb, ta[:2 * n])):
                continue
        agree = _crash_functions_agree(a, b, i, j, n, fold_shift, a_lines, b_lines)
        if agree is False:
            continue
        if verified and wrappers and agree:
            return MATCH
        result = SHIFT_UNVERIFIED
    return result


def _crash_functions_agree(a: CrashLocation, b: CrashLocation, i: int, j: int, n: int,
                           fold_shift: bool = True, a_map=None, b_map=None):
    """True when each side's physical crash function appears in the other's
    compared window, counted in PHYSICAL frames (max(3, 1 + 2n) of them from
    the one that executes the anchor), or both are the same function; False
    when not; None when only a fold could explain it and the fold's call
    site cannot be checked.

    The source-level stacks alone let a chain of generic inlined accessors
    decide (harfbuzz: BEInt::operator unsigned int <- IntType::operator
    unsigned int <- Offset::is_null <- OffsetTo::operator() tops both
    avar::map_coords and a GPOS SinglePosFormat1::apply bug), and a shared
    helper h hide the different function it was inlined into (h<-G<-F vs h
    in F).

    Folds: under a fold-on-top shift the function the fold replaced (the
    other side's flat[0]) is gone by construction. A fold in the MIDDLE of
    the crash chain (h inlined into fold_x, called from F) may have replaced
    the other side's crash function G (h<-G<-F): accepted only when F calls
    the fold from the line that called G (the cumulative diff maps it there),
    unverified without a diff, refused when the diff says another line."""
    pa, pb = a.crash_function, b.crash_function
    if pa is None or pb is None or _same_function(pa, pb):
        return True
    width = max(3, 1 + 2 * n)

    def window(loc, anchor):
        k = loc.physical_index(loc.flat[anchor])
        if k is None:
            return []
        return [(name, fl) for f in loc.frames[k:k + width] for name, fl in f.names]

    def within(f, names):
        return any(name == f.func and _same_file(fl, f.file) for name, fl in names)

    def replaced(x, ix, x_map, y, iy, py, y_map):
        """Did a fold on x's path (between x.flat[ix] and its caller) replace
        y's crash function py? True / None / False."""
        if not fold_shift:
            return False
        t = next((t for t in range(ix + 1, min(len(x.flat), ix + 2 + n))
                  if x.flat[t].after_fold), None)
        k = next((k for k in range(iy, len(y.flat) - 1)
                  if _same_function(y.flat[k], py)), None)
        if t is None or k is None or not _same_function(x.flat[t], y.flat[k + 1]):
            return False
        return _call_site(x.flat[t], x_map, y.flat[k + 1], y_map)

    def ok(x, ix, x_map, y, iy, py, y_map, jy):
        if within(py, window(x, ix)) or (jy == 1 and _same_function(py, y.flat[0])):
            return True
        return replaced(x, ix, x_map, y, iy, py, y_map)
    ok_b = ok(a, i, a_map, b, j, pb, b_map, j)
    ok_a = ok(b, j, b_map, a, i, pa, a_map, i)
    if ok_a is False or ok_b is False:
        return False
    return True if ok_a and ok_b else None


def same_location(a, b, depth: int = KEY_DEPTH, fold_shift: bool = True,
                  a_lines: LineMap | None = None, b_lines: LineMap | None = None) -> bool:
    """match_location(...) == MATCH."""
    return match_location(a, b, depth, fold_shift, a_lines, b_lines) == MATCH


def first_match(loc, references, depth: int = KEY_DEPTH):
    """The first of ``references`` at the same location as ``loc``, else None."""
    for ref in references:
        if same_location(loc, ref, depth):
            return ref
    return None
