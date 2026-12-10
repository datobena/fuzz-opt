"""lib/crash_location: a bug is WHERE it crashes, never which label ASan printed."""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib.crash_location import (KEY_DEPTH, assert_location, crash_location,  # noqa: E402
                                first_match, normalize_function, same_location)

FIX = Path(__file__).resolve().parent / "fixtures" / "sanitizer"


def asan(kind, frames, path="/src/p/a.c", pcs=None, interceptor=True):
    """An ASan report: interceptor on top, ``frames`` (name or (name, file)),
    then a free stack that must never enter the location."""
    lines = [f"==1==ERROR: AddressSanitizer: {kind} on address 0x602 at pc 0x1",
             "READ of size 1 at 0x602 thread T0"]
    n = 0
    if interceptor:
        lines.append("    #0 0x49d in __asan_memcpy /src/llvm-project/compiler-rt/lib/asan/"
                     "asan_interceptors_memintrinsics.cpp:22:3")
        n = 1
    for i, f in enumerate(frames):
        name, file = f if isinstance(f, tuple) else (f, path)
        pc = pcs[i] if pcs else f"0x{0x4d0 + i:x}"
        lines.append(f"    #{n + i} {pc} in {name} {file}:{10 + i}:3")
    lines += ["", "freed by thread T0 here:",
              "    #0 0x49e in free /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:52",
              "    #1 0x4e0 in free_site /src/p/z.c:1:1", "",
              f"SUMMARY: AddressSanitizer: {kind} {path}:10:3 in x"]
    return "\n".join(lines) + "\n"


FR = ["parse_header", "read_chunk", "decode_image", "LLVMFuzzerTestOneInput"]


# --------------------------------------------------------------------------- #
# the key
# --------------------------------------------------------------------------- #
def test_key_is_top_n_in_project_frames_of_the_crash_stack():
    loc = crash_location(asan("heap-buffer-overflow", FR))
    assert KEY_DEPTH == 3
    assert loc.key() == ("parse_header@a.c", "read_chunk@a.c", "decode_image@a.c")
    assert loc.key(1) == ("parse_header@a.c",)
    assert loc.kind == "heap-buffer-overflow"
    assert loc.where == "parse_header a.c:10"
    # the free stack never enters, even when the crash stack is short
    assert crash_location(asan("heap-use-after-free", ["only"])).key() == ("only@a.c",)


@pytest.mark.parametrize("kind", ["heap-buffer-overflow", "use-after-poison",
                                  "stack-buffer-overflow", "unknown-crash",
                                  "heap-use-after-free", "SEGV"])
def test_relabelled_crash_has_the_same_key_and_location(kind):
    """Inline stack storage with a poisoned tail, merged allocations, pools and
    AFL++'s poisoned input buffer relabel one bug; the location does not move."""
    ref = asan("heap-buffer-overflow", FR)
    got = asan(kind, FR)
    assert crash_location(got).key() == crash_location(ref).key()
    assert same_location(got, ref)


def test_same_label_at_another_location_does_not_match():
    a = asan("heap-buffer-overflow", FR)
    b = asan("heap-buffer-overflow", ["walk_tree", "visit", "LLVMFuzzerTestOneInput"])
    assert crash_location(a).key() != crash_location(b).key()
    assert not same_location(a, b)
    # same crash function, different callers: a different bug at depth 3 ...
    c = asan("heap-buffer-overflow", ["parse_header", "read_text", "decode_text"])
    assert not same_location(a, c)
    # ... the same one at depth 1, the granularity the 1-frame tools keep
    assert same_location(a, c, depth=1)


def test_runtime_interceptor_libc_and_libcxx_frames_are_skipped():
    blob = "\n".join([
        "==8==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x612",
        # compiler-rt interceptors without an __interceptor prefix (real libredwg ref)
        "    #0 0x4d7886 in StrtolFixAndCheck(void*, char const*, char**, char*, int) "
        "/src/llvm-project/compiler-rt/lib/asan/../sanitizer_common/"
        "sanitizer_common_interceptors.inc:3412:3",
        "    #1 0x50ebd2 in strtol /src/llvm-project/compiler-rt/lib/asan/asan_interceptors.cpp:497:3",
        "    #2 0x7f in std::__1::basic_string<char>::size() const "
        "/usr/local/bin/../include/c++/v1/string:1234:5",
        "    #3 0x7f1 in memchr (/lib/x86_64-linux-gnu/libc.so.6+0x18b2a1) (BuildId: abc123)",
        "    #4 0x2729923 in dxf_read_rs /src/libredwg/src/in_dxf.c:308:7",
        "    #5 0x27171ba in dxf_read_pair /src/libredwg/src/in_dxf.c:533:23",
        "    #6 0x554102 in LLVMFuzzerTestOneInput /src/libredwg/examples/llvmfuzz.c:58:14",
        "    #7 0x45 in main /src/aflplusplus/utils/aflpp_driver/aflpp_driver.c:300:5",
        "    #8 0x7f2 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x24082)",
        "    #9 0x41 in _start (/out/llvmfuzz+0x41c30d)"]) + "\n"
    assert crash_location(blob).key(5) == (
        "dxf_read_rs@in_dxf.c", "dxf_read_pair@in_dxf.c", "LLVMFuzzerTestOneInput@llvmfuzz.c")


def test_runtime_symbolized_without_source_paths_is_skipped():
    """libredwg's ARVO build: compiler-rt symbolized from the symbol table only."""
    blob = "\n".join([
        "==8==ERROR: AddressSanitizer: use-after-poison on address 0x7f",
        "    #0 0x4d in StrtolFixAndCheck(void*, char const*, char**, char*, int) "
        "asan_interceptors.cpp.o",
        "    #1 0x50 in strtol (/out/llvmfuzz+0x50ebd2) (BuildId: 22f7)",
        "    #2 0x27 in dxf_read_rs /src/libredwg/src/in_dxf.c:308:7",
        "    #3 0x28 in dxf_read_pair /src/libredwg/src/in_dxf.c:533:23",
        "", "==8==ERROR: AddressSanitizer: x"]) + "\n"
    assert crash_location(blob).key(1) == ("dxf_read_rs@in_dxf.c",)
    blob2 = ("==8==ERROR: AddressSanitizer: use-after-poison on address 0x7f\n"
             "    #0 0x4d in MemcmpInterceptorCommon(void*, int (*)(void const*, void const*, "
             "unsigned long), void const*, void const*, unsigned long) (/out/llvmfuzz+0x4d) "
             "(BuildId: 22f7)\n"
             "    #1 0x50 in bcmp (/out/llvmfuzz+0x50) (BuildId: 22f7)\n"
             "    #2 0x51 in decode_R13_R2000 /src/libredwg/src/decode.c:10:3\n")
    assert crash_location(blob2).key(1) == ("decode_R13_R2000@decode.c",)


def test_stack_ends_at_the_harness_entry():
    """Below LLVMFuzzerTestOneInput is the driver: libFuzzer's fuzzer::* in an
    ARVO reference, aflpp_driver's main in our builds."""
    lib = asan("SEGV", ["deref", "LLVMFuzzerTestOneInput",
                        "fuzzer::Fuzzer::ExecuteCallback", "fuzzer::RunOneTest"])
    afl = asan("SEGV", ["deref", "LLVMFuzzerTestOneInput", ("main", "/src/afl/aflpp_driver.c")])
    assert crash_location(lib).key() == crash_location(afl).key() == (
        "deref@a.c", "LLVMFuzzerTestOneInput@a.c")


def test_paths_reduce_to_basenames_so_build_roots_compare_equal():
    a = asan("SEGV", [("r_bin_mdmp_get_mem_info", "/src/radare2/libr/..//libr/bin/p/../format/mdmp/mdmp.c")])
    b = asan("SEGV", [("r_bin_mdmp_get_mem_info", "/work/optimized/src/libr/bin/format/mdmp/mdmp.c")])
    assert crash_location(a).key() == crash_location(b).key() == ("r_bin_mdmp_get_mem_info@mdmp.c",)


def test_function_names_drop_arguments_templates_and_clone_suffixes():
    assert normalize_function(
        "ODDLParser::OpenDDLParser::parseIdentifier(char*, char*, ODDLParser::Text**)") == \
        "ODDLParser::OpenDDLParser::parseIdentifier"
    assert normalize_function("hb_sanitize_context_t::check_range<OT::IntType<unsigned short, 2u>>"
                              "(void const*, unsigned int) const") == "hb_sanitize_context_t::check_range"
    assert normalize_function("decode_block.cold.1") == "decode_block"
    assert normalize_function("decode_block+0x1a2") == "decode_block"
    assert normalize_function("(anonymous namespace)::Reader::next()") == "{anon}::Reader::next"
    assert normalize_function("") is None
    # demangled templates carry their return type
    assert normalize_function("void bloaty::dwarf::DIEReader::ReadAttributes<Fn>(Fn&&)") == \
        "bloaty::dwarf::DIEReader::ReadAttributes"
    assert normalize_function("void* bloaty::fold_node_pool::fold_pool_take<80ul>()") == \
        "bloaty::fold_node_pool::fold_pool_take"
    assert normalize_function("operator new(unsigned long)") == "operator new"
    assert normalize_function("Foo::operator delete(void*)") == "Foo::operator delete"


def test_recursion_counts_once():
    deep = asan("stack-buffer-overflow", ["xmlSnprintfElementContent"] * 5 + ["xmlValidateElementDecl"])
    shallow = asan("stack-buffer-overflow", ["xmlSnprintfElementContent", "xmlValidateElementDecl"])
    assert crash_location(deep).key() == crash_location(shallow).key()


def test_unsymbolized_report_has_no_location_and_matches_nothing():
    blob = (FIX / "asan_heap_overflow_fuzzopts.txt").read_text()
    loc = crash_location(blob)
    assert loc.kind == "heap-buffer-overflow" and loc.frames == ()
    assert not same_location(blob, blob)
    assert crash_location("Execution successful.\n") is None


def test_real_fixtures():
    assert crash_location((FIX / "asan_heap_overflow_classify.txt").read_text()).key() == (
        "heap_read@ub.c", "main@ub.c")
    ub = crash_location((FIX / "ubsan_signed_overflow_fuzzopts.txt").read_text())
    assert (ub.kind, ub.key()) == ("ubsan:signed-integer-overflow", ("ub.c:8",))
    ub_stack = crash_location((FIX / "ubsan_signed_overflow_stacktrace.txt").read_text())
    assert ub_stack.key() == ("add_lengths@ub.c", "main@ub.c")
    assert same_location(ub, ub_stack)               # same finding, with and without a stack
    abrt = crash_location((FIX / "assert_handle_abort.txt").read_text())
    assert (abrt.kind, abrt.key()) == ("ABRT", ("main@as.c",))


def test_assert_location():
    out = ("php-fuzz-parser: /src/php-src/Zend/zend_compile.c:9852: void "
           "zend_compile_const_expr_magic_const(zend_ast **): Assertion `x' failed.\n")
    loc = assert_location(out)
    assert loc.kind == "assert" and loc.key() == ("zend_compile_const_expr_magic_const@zend_compile.c",)
    assert loc.frames[0].line == 9852
    assert assert_location((FIX / "assert_handle_abort.txt").read_text()).key() == ("main@as.c",)
    assert assert_location("no assert here") is None


def test_ubsan_frame_matches_by_file_and_line():
    asan_segv = asan("SEGV", [("bloaty::dwarf::CU::ReadTopLevelDIE()", "/src/bloaty/src/dwarf/debug_info.h")])
    ub = ("/src/bloaty/src/dwarf/debug_info.h:10:7: runtime error: member access within null "
          "pointer of type 'X'\nSUMMARY: UndefinedBehaviorSanitizer: undefined-behavior "
          "/src/bloaty/src/dwarf/debug_info.h:10:7 in\n")
    assert same_location(ub, asan_segv)
    assert not same_location(ub.replace(":10:7", ":99:7"), asan_segv)


# --------------------------------------------------------------------------- #
# agent-made fold_* helpers
# --------------------------------------------------------------------------- #
def test_fold_frame_on_top_is_attributed_to_its_caller():
    """The crashing code was moved into a helper: the original function is the key."""
    base = asan("heap-buffer-overflow", FR)
    folded = asan("use-after-poison", ["fold_parse_fast"] + FR)
    loc = crash_location(folded)
    assert loc.fold_on_top and loc.key() == crash_location(base).key()
    assert same_location(folded, base)


def test_namespaced_fold_frames_are_dropped():
    """Seen in a real bloaty fold: helpers inside a fold_ namespace or named
    fold_* inside an agent-made class."""
    base = asan("heap-buffer-overflow", FR)
    folded = asan("heap-buffer-overflow", [
        "void* bloaty::fold_node_pool::fold_pool_take<80ul>()",
        "bloaty::FoldNodeAllocator<int>::fold_allocate(unsigned long)"] + FR)
    loc = crash_location(folded)
    assert loc.fold_on_top and loc.key() == crash_location(base).key()


def test_fold_frame_in_the_middle_is_dropped():
    base = asan("heap-buffer-overflow", FR)
    folded = asan("heap-buffer-overflow", ["parse_header", "fold_chunk_loop", "read_chunk",
                                           "decode_image"])
    assert crash_location(folded).key() == crash_location(base).key()


def test_fold_that_replaced_the_crash_function_matches_the_baseline():
    """fold_parse_header_fast REPLACED parse_header: the folded stack's first
    real frame is the baseline's second. Accepted only with the fold frame."""
    base = asan("heap-buffer-overflow", FR)
    folded = asan("stack-buffer-overflow", ["fold_parse_header_fast", "read_chunk",
                                            "decode_image", "LLVMFuzzerTestOneInput"])
    assert same_location(folded, base) and same_location(base, folded)
    # no fold frame: a crash IN read_chunk is a different bug from one in parse_header
    caller_bug = asan("heap-buffer-overflow", ["read_chunk", "decode_image", "LLVMFuzzerTestOneInput"])
    assert not same_location(caller_bug, base)


def test_fold_frame_inlined_and_shown_as_an_inline_chain():
    """With inline frames symbolized (classification replays), an inlined
    fold_* helper is printed at the caller's pc and still skipped."""
    base = asan("heap-buffer-overflow", FR, interceptor=False)
    inl = asan("heap-buffer-overflow", ["fold_fast"] + FR, interceptor=False,
               pcs=["0x4d0", "0x4d0", "0x4e0", "0x4f0", "0x500"])
    assert crash_location(inl).key() == crash_location(base).key()


# --------------------------------------------------------------------------- #
# inlining
# --------------------------------------------------------------------------- #
def test_inline_on_reports_from_builds_that_inlined_differently_match():
    """Both reports symbolized WITH inline frames: one build inlined inner and
    outer_inl, the other did not. The source-level stack is the same."""
    inlined = asan("heap-buffer-overflow", ["inner", "middle", "outer_inl", "top",
                                            "LLVMFuzzerTestOneInput"],
                   interceptor=False, pcs=["0x10", "0x10", "0x20", "0x20", "0x30"])
    outlined = asan("use-after-poison", ["inner", "middle", "outer_inl", "top",
                                         "LLVMFuzzerTestOneInput"], interceptor=False)
    assert same_location(inlined, outlined) and same_location(outlined, inlined)


def test_cross_build_comparison_needs_inline_frames_and_every_replay_has_them():
    """Comparisons across builds assume inline-on reports (a report printed
    with symbolize_inline_frames=0 shows only physical functions, whose names
    depend on the inliner). Every classification replay and the PoC check
    symbolize inline frames; ARVO references come from libFuzzer's default."""
    import importlib.util

    from lib import crash_classify
    env = crash_classify.replay_sanitizer_env("detect_leaks=0")
    assert env["UBSAN_OPTIONS"].endswith("symbolize_inline_frames=1")
    spec = importlib.util.spec_from_file_location("cfp", ROOT / "tools" / "check_fuzzbench_pocs.py")
    cfp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cfp)
    assert "symbolize_inline_frames=0" not in cfp.UBSAN + cfp.ASAN
    off = asan("heap-buffer-overflow", ["middle", "top", "LLVMFuzzerTestOneInput"],
               interceptor=False, pcs=["0x10", "0x20", "0x30"])
    on = asan("heap-buffer-overflow", ["inner", "middle", "top", "LLVMFuzzerTestOneInput"],
              interceptor=False, pcs=["0x10", "0x10", "0x20", "0x30"])
    assert not same_location(off, on)        # documented: not supported


def test_key_is_the_physical_function_so_an_inlined_accessor_does_not_split_a_bug():
    """Inline frames are printed, but the key keeps the granularity the tools
    always had: the function the code is compiled into."""
    in_accessor = asan("SEGV", ["CU::dwarf", "ReadIndirectAddress", "ReadTopLevelDIE"],
                       interceptor=False, pcs=["0x10", "0x10", "0x20"])
    in_body = asan("SEGV", ["ReadIndirectAddress", "ReadTopLevelDIE"],
                   interceptor=False, pcs=["0x14", "0x20"])
    a, b = crash_location(in_accessor), crash_location(in_body)
    assert a.key() == b.key() == ("ReadIndirectAddress@a.c", "ReadTopLevelDIE@a.c")
    assert a.frames[0].inlined == (("CU::dwarf", "a.c"),)
    assert "CU::dwarf (inlined in ReadIndirectAddress)" in a.where
    # the same accessor inlined into a DIFFERENT function is a different place
    other = asan("SEGV", ["CU::dwarf", "ReadLineInfo", "ReadTopLevelDIE"],
                 interceptor=False, pcs=["0x30", "0x30", "0x20"])
    assert crash_location(other).key() != a.key()
    assert not same_location(other, in_accessor)


def test_crash_function_inlined_in_one_build_only():
    """An optimizer edit flips an inlining decision: the folded binary compiles
    parse_header into read_chunk, the baseline keeps it a function."""
    base = asan("heap-buffer-overflow", FR, interceptor=False)
    folded = asan("use-after-poison", FR, interceptor=False,
                  pcs=["0x10", "0x10", "0x20", "0x30"])
    assert crash_location(folded).key(1) == ("read_chunk@a.c",)
    assert same_location(folded, base) and same_location(base, folded)


def test_a_frame_that_vanished_below_the_crash_frame_still_matches():
    """A tail call or an inlining decision removes one caller frame."""
    full = asan("heap-buffer-overflow", ["parse_header", "read_chunk", "decode_image", "load"])
    short = asan("heap-buffer-overflow", ["parse_header", "decode_image", "load"])
    assert same_location(short, full) and same_location(full, short)


def test_first_match_picks_the_matching_reference():
    refs = [asan("SEGV", ["walk_tree", "visit"]), asan("heap-buffer-overflow", FR)]
    assert first_match(asan("use-after-poison", FR), refs) is refs[1]
    assert first_match(asan("use-after-poison", ["nowhere"]), refs) is None


# --------------------------------------------------------------------------- #
# negative cases (independent audit, Dec 9)
# --------------------------------------------------------------------------- #
def lines_stack(kind, frames, bottom=True, top_alloc=None):
    """Frames as (name, file, line) top first; optional allocator on top and
    the harness entry at the bottom (a whole stack)."""
    out = [f"==1==ERROR: AddressSanitizer: {kind} on address 0x602"]
    i = 0
    if top_alloc:
        out.append(f"    #0 0x49d in {top_alloc} /src/llvm-project/compiler-rt/lib/asan/"
                   "asan_malloc_linux.cpp:85:3")
        i = 1
    for name, file, line in frames:
        out.append(f"    #{i} 0x{0x500 + i:x} in {name} /src/p/{file}:{line}:3")
        i += 1
    if bottom:
        out.append(f"    #{i} 0x{0x500 + i:x} in LLVMFuzzerTestOneInput /src/p/fuzz.c:9:3")
    return "\n".join(out) + "\n"


REF3 = lines_stack("heap-buffer-overflow",
                   [("parse", "a.c", 10), ("read_chunk", "a.c", 20), ("decode", "a.c", 30)])


def test_a_cut_short_stack_does_not_match_on_its_prefix():
    short = lines_stack("allocation-size-too-big", [("parse", "a.c", 10)], bottom=False)
    loc = crash_location(short)
    assert not loc.complete
    assert not same_location(short, REF3)
    # equally short on both sides: nothing more to compare, it matches
    assert same_location(short, short)
    # a short stack that reached the harness is whole and may match its prefix
    whole = lines_stack("SEGV", [("parse", "a.c", 10)])
    ref_whole = lines_stack("SEGV", [("parse", "a.c", 10)])
    assert crash_location(whole).complete and same_location(whole, ref_whole)


def test_a_recursion_stack_overflow_is_not_the_recursive_functions_other_bug():
    """ASan caps a stack overflow at ~250 frames of one function: it collapses
    to one frame, never reaches the harness, and matches nothing longer."""
    overflow = lines_stack("stack-overflow", [("parse", "a.c", 10 + (i % 2))
                                              for i in range(250)], bottom=False)
    loc = crash_location(overflow)
    assert loc.key() == ("parse@a.c",) and not loc.complete
    assert not same_location(overflow, REF3)
    assert not same_location(overflow, REF3, depth=2)


def test_an_unrelated_fold_helper_in_the_caller_is_not_the_replaced_function():
    ref = lines_stack("heap-buffer-overflow",
                      [("G_bug", "g.c", 5), ("F", "f.c", 11), ("E", "e.c", 20), ("D", "d.c", 30)])
    unrelated = lines_stack("heap-buffer-overflow",
                            [("fold_pool_take", "f.c", 3), ("F", "f.c", 40),
                             ("E", "e.c", 20), ("D", "d.c", 30)])
    assert not same_location(unrelated, ref) and not same_location(unrelated, ref, depth=1)
    # the helper F calls where it called G (same line, a few lines' slack): replaced
    replaced = lines_stack("use-after-poison",
                           [("fold_g_fast", "f.c", 3), ("F", "f.c", 12),
                            ("E", "e.c", 20), ("D", "d.c", 30)])
    assert same_location(replaced, ref) and same_location(ref, replaced)
    assert not same_location(replaced, ref, fold_shift=False)


def test_an_inline_chain_anchor_needs_the_same_caller():
    """h is out of line in one build and inlined into F in the other: the same
    call path only when the out-of-line h was called by F."""
    ref = ("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
           "    #0 0x10 in h /src/p/h.c:5:3\n    #1 0x10 in F /src/p/f.c:11:3\n"
           "    #2 0x20 in E /src/p/e.c:20:3\n    #3 0x30 in D /src/p/d.c:30:3\n"
           "    #4 0x40 in LLVMFuzzerTestOneInput /src/p/fuzz.c:9:3\n")
    assert crash_location(ref).frames[0].func == "F"        # physical frame, h inlined
    other_caller = lines_stack("heap-buffer-overflow",
                               [("h", "h.c", 5), ("K", "k.c", 7), ("E", "e.c", 20),
                                ("D", "d.c", 30)])
    assert not same_location(other_caller, ref)
    same_caller = lines_stack("heap-buffer-overflow",
                              [("h", "h.c", 5), ("F", "f.c", 11), ("E", "e.c", 20),
                               ("D", "d.c", 30)])
    assert same_location(same_caller, ref) and same_location(ref, same_caller)


def test_a_function_name_in_two_files_is_two_places():
    png = lines_stack("SEGV", [("read_header", "png.c", 5), ("load_png", "png.c", 9),
                               ("load", "img.c", 3)])
    gif = lines_stack("SEGV", [("read_header", "gif.c", 5), ("load_gif", "gif.c", 9),
                               ("load", "img.c", 3)])
    assert not same_location(png, gif, depth=1)


def test_conversion_and_call_operators_keep_their_names():
    assert normalize_function("BEInt<unsigned int, 4>::operator unsigned int() const") == \
        "BEInt::operator unsigned int"
    assert normalize_function("Foo::operator char const*() const") == "Foo::operator char const*"
    assert normalize_function("Foo::operator bool() const") == "Foo::operator bool"
    assert normalize_function("foo()::$_0::operator()(int) const") == "foo::$_0::operator()"
    assert normalize_function("OT::VarRegionList const& OT::operator+<OT::X const*, (void*)0>"
                              "(OT::X const* const&, OT::Y<int> const&)") == "OT::operator+"
    assert normalize_function("zend_compile_const_expr_magic_const") == \
        "zend_compile_const_expr_magic_const"                  # a trailing "const" in a name


def test_a_frameless_report_matches_nothing():
    unsym = ("==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n"
             "    #0 0x4d0  (/out/fuzzer+0x4d0)\n    #1 0x4d1  (/out/fuzzer+0x4d1)\n")
    loc = crash_location(unsym)
    assert loc.frames == () and loc.key() == ()
    assert not same_location(unsym, unsym) and not same_location(unsym, REF3, depth=1)


def test_allocation_errors_skip_the_projects_allocator_wrappers():
    """Generic: on a stack that starts in malloc/realloc/free, leading project
    frames named like allocation helpers are not the location."""
    div = lines_stack("allocation-size-too-big",
                      [("mrb_default_allocf", "state.c", 69), ("mrb_realloc_simple", "gc.c", 234),
                       ("mrb_realloc", "gc.c", 248), ("mpz_realloc", "bigint.c", 39),
                       ("mpz_div_2exp", "bigint.c", 811), ("mrb_bint_rshift", "bigint.c", 1479),
                       ("int_rshift", "numeric.c", 1557)], top_alloc="__interceptor_realloc")
    string = div.replace("mpz_realloc", "resize_capa").replace("mpz_div_2exp", "mrb_str_resize") \
        .replace("mrb_bint_rshift", "str_times").replace("int_rshift", "mrb_vm_exec")
    # the generic wrappers go; the one the real code called (mpz_realloc) stays
    assert crash_location(div).key() == ("mpz_realloc@bigint.c", "mpz_div_2exp@bigint.c",
                                         "mrb_bint_rshift@bigint.c")
    assert crash_location(string).key()[0] == "mrb_realloc@gc.c"
    assert not same_location(string, div)
    # not an allocation stack: a function named *alloc* that overflows is the location
    hbo = lines_stack("heap-buffer-overflow", [("table_alloc", "t.c", 5), ("load", "t.c", 9)])
    assert crash_location(hbo).key(1) == ("table_alloc@t.c",)


def test_allocation_error_labels_come_from_the_summary():
    rep = ("==1==ERROR: AddressSanitizer: requested allocation size 0xff exceeds maximum "
           "supported size of 0x10000000000 (thread T0)\n"
           "    #0 0x49d in __interceptor_malloc /src/llvm-project/compiler-rt/lib/asan/x.cpp:1\n"
           "    #1 0x4d0 in grow /src/p/a.c:5:3\n\n"
           "SUMMARY: AddressSanitizer: allocation-size-too-big /src/p/a.c:5:3 in grow\n")
    assert crash_location(rep).kind == "allocation-size-too-big"
    oom = rep.replace("requested allocation size 0xff exceeds maximum supported size of "
                      "0x10000000000", "allocator is out of memory trying to allocate 0xff bytes")
    oom = oom.replace("allocation-size-too-big", "out-of-memory")
    assert crash_location(oom).kind == "out-of-memory"
    df = rep.replace("requested allocation size 0xff exceeds maximum supported size of "
                     "0x10000000000", "attempting double-free on 0x602").replace(
        "allocation-size-too-big", "double-free").replace("__interceptor_malloc", "free")
    assert crash_location(df).kind == "double-free"


def test_runtime_filter_spares_project_functions():
    from lib.crash_location import _is_runtime
    for fn, path in [("internal_verify", "/src/openssl/crypto/x509/x509_vfy.c"),
                     ("internal_format", "/src/php-src/main/snprintf.c"),
                     ("StrCmp", "/src/p/util.c"), ("qsort", "/src/p/compat/qsort.c"),
                     ("my_func", "/src/p/compat/glibc_shim.c"),
                     ("fuzz_helper", "/src/p/tests/libfuzzer/helper.c")]:
        assert not _is_runtime(fn, path, ""), (fn, path)
    for fn, path, mod in [("qsort", "", "libc.so.6"), ("strtol", "", "llvmfuzz"),
                          ("memcpy", "/build/glibc-2.31/string/memcpy.c", ""),
                          ("x", "/src/llvm-project/compiler-rt/lib/asan/asan_rtl.cpp", ""),
                          ("f", "/usr/local/bin/../include/c++/v1/string", "")]:
        assert _is_runtime(fn, path, mod), (fn, path)


def test_ubsan_with_a_stack_carries_the_runtime_error_line():
    stack = ("/src/php-src/Zend/zend_ast.c:697:16: runtime error: member access within null "
             "pointer of type 'zend_ast'\n"
             "    #0 0x11 in zend_ast_evaluate_ex /src/php-src/Zend/zend_ast.c\n"
             "    #1 0x12 in zend_ast_evaluate /src/php-src/Zend/zend_ast.c:989:9\n"
             "    #2 0x13 in LLVMFuzzerTestOneInput /src/php-src/fuzz.c:9:3\n")
    stackless = ("/src/php-src/Zend/zend_ast.c:697:16: runtime error: member access within "
                 "null pointer of type 'zend_ast'\n"
                 "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior "
                 "/src/php-src/Zend/zend_ast.c:697:16 in\n")
    assert crash_location(stack).frames[0].inner == ("zend_ast.c", 697)
    assert same_location(stackless, stack) and same_location(stack, stackless)
    assert not same_location(stackless.replace(":697:", ":700:"), stack)


# --------------------------------------------------------------------------- #
# re-audit (Dec 9): diff-mapped fold shift, two-level inlining, wrappers
# --------------------------------------------------------------------------- #
from lib.crash_location import (MATCH, NO_MATCH, PRISTINE, SHIFT_UNVERIFIED,  # noqa: E402
                                LineMap, match_location)

# The agent inserted a 60-line static helper above pe_parse_version_info and
# replaced the call at pristine line 552 with a call to it.
# diff paths are relative to the project root (/src/p for lines_stack)
SHIFT_DIFF = """diff --git a/pe.c b/pe.c
--- a/pe.c
+++ b/pe.c
@@ -100,3 +100,63 @@
 static int one;
 static int two;
 static int three;
""" + "".join("+static int fold_line_%d;\n" % i for i in range(60)) + """@@ -550,5 +610,5 @@
 a
 b
-  if (wide_string_fits_in_pe(pe, s, n))
+  if (fold_wide_fits(pe, s, n))
 c
 d
"""
YARA_REF = lines_stack("heap-buffer-overflow",
                       [("wide_string_fits_in_pe", "pe.c", 126), ("pe_parse_version_info", "pe.c", 552),
                        ("pe_collect_resources", "pe.c", 660)])
YARA_FOLDED = lines_stack("use-after-poison",
                          [("fold_wide_fits", "pe.c", 70), ("pe_parse_version_info", "pe.c", 612),
                           ("pe_collect_resources", "pe.c", 720)])


def test_line_map_follows_the_diff():
    m = LineMap(SHIFT_DIFF)
    assert m("pe.c", 50) == 50                 # above every hunk
    assert m("pe.c", 102) == 102               # context
    assert m("pe.c", 130) == 103               # an inserted line: where it went in
    assert m("pe.c", 612) == 552               # the replaced call: the line it replaced
    assert m("pe.c", 720) == 660               # below: shifted by the 60 lines
    assert m("other.c", 77) == 77              # an untouched file
    assert PRISTINE("pe.c", 612) == 612


def test_fold_shift_with_a_line_shifted_file():
    lines = LineMap(SHIFT_DIFF)
    # diff known: the helper is called from the pristine line of the original call
    assert match_location(YARA_FOLDED, YARA_REF, a_lines=lines) == MATCH
    # no diff: neither a match nor a miss -- reported apart
    assert match_location(YARA_FOLDED, YARA_REF) == SHIFT_UNVERIFIED
    assert not same_location(YARA_FOLDED, YARA_REF)
    # diff known and the call is elsewhere in the caller: not the replaced function
    elsewhere = YARA_FOLDED.replace("pe.c:612", "pe.c:640")
    assert match_location(elsewhere, YARA_REF, a_lines=lines) == NO_MATCH
    # the frame's path picks the file even when the diff edits that basename
    # in two directories
    amb = SHIFT_DIFF + "--- a/x/pe.c\n+++ b/x/pe.c\n@@ -1,1 +1,1 @@\n-x\n+y\n"
    assert match_location(YARA_FOLDED, YARA_REF, a_lines=LineMap(amb)) == MATCH
    # ... but with only a basename it cannot be placed: unverified
    bare = YARA_FOLDED.replace("/src/p/pe.c", "pe.c")
    assert match_location(bare, YARA_REF, a_lines=LineMap(amb)) == SHIFT_UNVERIFIED


def test_two_level_inlining_matches_the_outlined_build():
    """Reference: h inlined into g inlined into F (one pc). Folded build: h and
    g out of line. The source-level stacks are the same."""
    ref = ("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
           "    #0 0x10 in h /src/p/h.c:5:3\n    #1 0x10 in g /src/p/g.c:8:3\n"
           "    #2 0x10 in F /src/p/f.c:11:3\n    #3 0x20 in E /src/p/e.c:20:3\n"
           "    #4 0x30 in LLVMFuzzerTestOneInput /src/p/fuzz.c:9:3\n")
    outlined = lines_stack("use-after-poison", [("h", "h.c", 5), ("g", "g.c", 8), ("F", "f.c", 11),
                                                ("E", "e.c", 20)])
    assert same_location(outlined, ref) and same_location(ref, outlined)
    # only g out of line, h still inlined into it
    half = ("==1==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n"
            "    #0 0x10 in h /src/p/h.c:5:3\n    #1 0x10 in g /src/p/g.c:8:3\n"
            "    #2 0x18 in F /src/p/f.c:11:3\n    #3 0x20 in E /src/p/e.c:20:3\n"
            "    #4 0x30 in LLVMFuzzerTestOneInput /src/p/fuzz.c:9:3\n")
    assert same_location(half, ref)
    # g out of line but called by K, not F: a different call path
    other = lines_stack("heap-buffer-overflow", [("h", "h.c", 5), ("g", "g.c", 8), ("K", "k.c", 3),
                                                 ("E", "e.c", 20)])
    assert not same_location(other, ref)


def test_double_frees_inside_free_functions_are_two_bugs():
    """A free stack keeps every frame: xmlFreeNode and xmlFreeProp are where."""
    node = lines_stack("double-free", [("xmlFreeNode", "tree.c", 3700), ("xmlFreeNodeList", "tree.c", 3600),
                                       ("xmlFreeDoc", "tree.c", 1200),
                                       ("xmlXIncludeDoProcess", "xinclude.c", 2300)],
                       top_alloc="free")
    prop = lines_stack("double-free", [("xmlFreeProp", "tree.c", 2100), ("xmlFreePropList", "tree.c", 2050),
                                       ("xmlFreeDoc", "tree.c", 1200),
                                       ("xmlXIncludeDoProcess", "xinclude.c", 2300)],
                       top_alloc="free")
    assert crash_location(node).key(1) == ("xmlFreeNode@tree.c",)
    assert crash_location(prop).key(1) == ("xmlFreeProp@tree.c",)
    assert not same_location(node, prop) and not same_location(node, prop, depth=1)


def test_allocation_errors_in_alloc_functions_with_one_caller_are_two_bugs():
    rows = lines_stack("allocation-size-too-big", [("png_alloc_rows", "pngread.c", 50),
                                                   ("png_read_image", "pngread.c", 900)],
                       top_alloc="__interceptor_malloc")
    text = lines_stack("allocation-size-too-big", [("png_alloc_text_chunk", "pngrutil.c", 70),
                                                   ("png_read_image", "pngread.c", 905)],
                       top_alloc="__interceptor_malloc")
    assert crash_location(rows).key(1) == ("png_alloc_rows@pngread.c",)
    assert not same_location(rows, text) and not same_location(rows, text, depth=1)
    # behind a generic wrapper the same holds: the wrapper the code called stays
    wrapped = lines_stack("allocation-size-too-big", [("png_malloc", "pngmem.c", 10),
                                                      ("png_alloc_rows", "pngread.c", 50),
                                                      ("png_read_image", "pngread.c", 900)],
                          top_alloc="__interceptor_malloc")
    assert crash_location(wrapped).key(1) == ("png_alloc_rows@pngread.c",)


def test_allocation_stacks_match_on_the_caller_when_the_wrappers_agree():
    """A fold that inlined mpz_realloc allocates through mrb_realloc directly:
    still the reference's bug (the wrapper it called is in the reference's
    chain). Two different allocating functions behind one generic wrapper
    (png_malloc) are not one bug."""
    def mruby(chain, real):
        return lines_stack("allocation-size-too-big",
                           [(w, "gc.c", 10 + i) for i, w in enumerate(chain)]
                           + [(real, "bigint.c", 811), ("mrb_bint_rshift", "bigint.c", 1479),
                              ("int_rshift", "numeric.c", 1557)],
                           top_alloc="__interceptor_realloc")
    ref = mruby(["mrb_default_allocf", "mrb_realloc_simple", "mrb_realloc", "mpz_realloc"],
                "mpz_div_2exp")
    folded = mruby(["mrb_default_allocf", "mrb_realloc_simple", "mrb_realloc"], "mpz_div_2exp")
    assert crash_location(folded).key(1) == ("mrb_realloc@gc.c",)      # the key keeps its last
    assert same_location(folded, ref) and same_location(ref, folded)
    sibling = mruby(["mrb_default_allocf", "mrb_realloc_simple", "mrb_realloc", "mpz_realloc"],
                    "mpz_mul_2exp")
    assert not same_location(sibling, ref)

    def png(real):
        return lines_stack("allocation-size-too-big",
                           [("png_malloc", "pngmem.c", 10), (real, "pngread.c", 50),
                            ("png_read_image", "pngread.c", 900)],
                           top_alloc="__interceptor_malloc")
    assert not same_location(png("png_alloc_rows"), png("png_alloc_text_chunk"))
    assert not same_location(png("png_alloc_rows"), png("png_alloc_text_chunk"), depth=1)
    assert same_location(png("png_alloc_rows"), png("png_alloc_rows"))


# third audit (Dec 9): physical crash function, LineMap hunks and paths, wrappers
def _st(frames, kind="heap-buffer-overflow"):
    """(pc, function, file, line) top first, under /src/p, harness at the bottom."""
    body = "".join(f"    #{i} {pc} in {fn} /src/p/{fl}:{ln}:3\n"
                   for i, (pc, fn, fl, ln) in enumerate(frames))
    n = len(frames)
    return (f"==1==ERROR: AddressSanitizer: {kind} on address 0x602 at pc 0x1\n{body}"
            f"    #{n} 0x999 in LLVMFuzzerTestOneInput /src/p/fz.c:3:3\n")


HARFBUZZ_REF = os.path.join(os.path.dirname(__file__), "..", "data", "fuzzbench_pocs",
                            "harfbuzz_hb-shape-fuzzer_17863b", "reference",
                            "poc_clusterfuzz_4523349576908800.log")
# another out-of-bounds offset read through the same inlined accessors, in
# GPOS SinglePosFormat1::apply instead of avar::map_coords
HARFBUZZ_GPOS = """==1==ERROR: AddressSanitizer: SEGV on unknown address 0x6030 (pc 0x55 bp 0 sp 0 T0)
    #0 0x55a in BEInt<unsigned int, 4>::operator unsigned int() const /src/harfbuzz/src/hb-algs.hh:164:56
    #1 0x55a in OT::IntType<unsigned int, 4u>::operator unsigned int() const /src/harfbuzz/src/hb-open-type.hh:68:109
    #2 0x55a in OT::Offset<OT::IntType<unsigned int, 4u>, true>::is_null() const /src/harfbuzz/src/hb-open-type.hh:227:51
    #3 0x55a in OT::OffsetTo<OT::Coverage, OT::IntType<unsigned int, 4u>, true>::operator()(void const*) const /src/harfbuzz/src/hb-open-type.hh:318:9
    #4 0x55a in OT::Layout::GPOS_impl::SinglePosFormat1::apply(OT::hb_ot_apply_context_t*) const /src/harfbuzz/src/OT/Layout/GPOS/SinglePosFormat1.hh:80:5
    #5 0x56b in hb_ot_layout_lookup_accelerator_t::apply(OT::hb_ot_apply_context_t*, unsigned int) const /src/harfbuzz/src/hb-ot-layout.cc:1900:3
    #6 0x57c in hb_shape_plan_execute /src/harfbuzz/src/hb-shape-plan.cc:400:3
    #7 0x58d in LLVMFuzzerTestOneInput /src/harfbuzz/test/fuzzing/hb-shape-fuzzer.cc:40:3
"""


def test_shared_inlined_accessors_do_not_make_two_bugs_one():
    """The real harfbuzz reference starts with four generic inlined accessors
    (BEInt / IntType / Offset::is_null / OffsetTo::operator()). A different
    bug reached through the same accessors is a different physical function."""
    ref = open(HARFBUZZ_REF).read()
    assert [f.func for f in crash_location(ref).flat][:2] == [
        "BEInt::operator unsigned int", "OT::IntType::operator unsigned int"]
    for depth in (1, 3):
        assert match_location(HARFBUZZ_GPOS, ref, depth) == NO_MATCH
        assert match_location(ref, HARFBUZZ_GPOS, depth) == NO_MATCH
    assert same_location(ref, ref)


def test_the_tail_tolerance_does_not_skip_the_crash_function():
    """h inlined into G (called from F) vs h called straight from F: G, the
    function the crash is compiled into, is not on the other path."""
    ref = _st([("0x500", "h", "u.h", 5), ("0x500", "G", "g.c", 40), ("0x600", "F", "f.c", 120),
               ("0x700", "E", "e.c", 30)])
    direct = _st([("0x510", "h", "u.h", 5), ("0x610", "F", "f.c", 200), ("0x700", "E", "e.c", 30)])
    assert match_location(direct, ref) == NO_MATCH
    assert match_location(ref, direct) == NO_MATCH
    assert match_location(direct, ref, depth=1) == NO_MATCH


def test_a_fold_in_the_middle_of_the_crash_chain_needs_its_call_site():
    """h inlined into a fold helper called from F, vs the reference h<-G<-F.
    The helper may have replaced G: accepted when the diff maps F's call of
    the helper to the line that called G, refused when it maps elsewhere,
    unverified without a diff. Never a plain match."""
    ref = _st([("0x500", "h", "u.h", 5), ("0x500", "G", "g.c", 40), ("0x600", "F", "f.c", 120),
               ("0x700", "E", "e.c", 30)])
    fold = _st([("0x510", "h", "u.h", 5), ("0x510", "fold_pool_take", "f.c", 20),
                ("0x610", "F", "f.c", 188), ("0x700", "E", "e.c", 30)])
    loc = crash_location(fold)
    assert not loc.fold_on_top and [f.func for f in loc.flat][:2] == ["h", "F"]
    assert match_location(fold, ref) == SHIFT_UNVERIFIED
    assert not same_location(fold, ref)
    # the helper went in 40 lines above F; F:188 called the helper from pristine line ...
    pad = "".join("+x\n" for _ in range(40))
    replaced_g = LineMap("--- a/f.c\n+++ b/f.c\n@@ -10,2 +10,42 @@\n a\n" + pad + " b\n"
                         "@@ -120,1 +160,1 @@\n-  G(x);\n+  fold_pool_take(x);\n")
    assert replaced_g("/src/p/f.c", 160) == 120
    at_g = fold.replace("f.c:188:3", "f.c:160:3")
    assert match_location(at_g, ref, a_lines=replaced_g) == MATCH          # ... 120: G's call
    assert match_location(fold, ref, a_lines=replaced_g) == NO_MATCH       # ... 148: elsewhere
    assert match_location(fold, ref, fold_shift=False) == NO_MATCH


def test_line_map_closes_each_hunk_by_its_counts():
    """A file's last hunk ends when its line counts are used up: the next
    file's '--- a/...' header is not a removed line, and added or removed
    lines that start with '++' / '--' are content."""
    diff = ("diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -10,3 +10,4 @@\n ctx\n"
            "-old\n+++counter;\n+--other;\n ctx2\n"
            "diff --git a/b.c b/b.c\n--- a/b.c\n+++ b/b.c\n@@ -5,2 +5,1 @@\n"
            "--- a comment\n keep\n"
            "diff --git a/c.c b/c.c\n--- a/c.c\n+++ b/c.c\n@@ -1,1 +1,2 @@\n x\n+y\n")
    m = LineMap(diff)
    assert sorted(m.hunks) == ["a.c", "b.c", "c.c"]
    assert m("/src/p/a.c", 11) == 11        # '++counter;': the line it replaced
    assert m("/src/p/a.c", 12) == 11        # '--other;' is an added line too
    assert m("/src/p/a.c", 13) == 12        # the closing context line
    assert m("/src/p/a.c", 14) == 13        # just below the hunk
    assert m("/src/p/a.c", 100) == 99       # below a.c's last hunk: one line longer
    assert m("/src/p/b.c", 5) == 6          # below the removed '--- a comment' line
    assert m("/src/p/b.c", 50) == 51
    assert m("/src/p/c.c", 9) == 8


def test_line_map_finds_the_file_by_path_and_refuses_unplaceable_basenames():
    diff = "--- a/src/class.c\n+++ b/src/class.c\n@@ -1,1 +1,11 @@\n x\n" + "+y\n" * 10
    m = LineMap(diff)
    assert m("/src/mruby/src/class.c", 50) == 40                    # the edited file
    assert m("/src/mruby/mrbgems/m/src/class.c", 50) == 50          # same basename, unedited
    assert m("/src/mruby/src/other.c", 50) == 50
    assert m("class.c", 50) == 40                                   # one class.c edited ...
    assert LineMap(diff, tree_duplicates={"class.c"})("class.c", 50) is None   # ... of two
    rooted = LineMap(diff, root="/src/mruby")
    assert rooted("/src/mruby/src/class.c", 50) == 40
    assert rooted("/work/elsewhere/class.c", 50) is None            # outside the project
    assert rooted("/work/elsewhere/other.c", 50) == 50              # not a name the diff edits


def test_allocation_stacks_with_wrappers_on_one_side_only_are_unverified():
    """A fold that allocates straight through malloc (or its own pool) has no
    wrapper left: cannot tell it from a different allocating function, so
    neither a match nor a miss."""
    ref = lines_stack("allocation-size-too-big",
                      [("png_malloc", "pngmem.c", 10), ("png_read_image", "pngread.c", 900),
                       ("png_read_png", "pngread.c", 950)], top_alloc="__interceptor_malloc")
    folded = lines_stack("allocation-size-too-big",
                         [("png_read_image", "pngread.c", 900), ("png_read_png", "pngread.c", 950)],
                         top_alloc="__interceptor_malloc")
    assert crash_location(ref).wrappers == ("png_malloc",) and not crash_location(folded).wrappers
    assert match_location(folded, ref) == SHIFT_UNVERIFIED
    assert match_location(ref, folded) == SHIFT_UNVERIFIED
