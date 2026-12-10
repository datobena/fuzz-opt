"""The stored FuzzBench PoC references (data/fuzzbench_pocs/*/reference/) and the
PoCs' replays under afl_triage's options (tests/fixtures/fuzzbench_poc_triage/,
recorded Dec 9 2026 on each campaign's baseline build) must agree on the bug's
location -- otherwise triage could never find the target bug.

Pinned keys: a change to lib/crash_location that moves a stored reference's
location must be deliberate (and the references re-checked).
"""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib.crash_location import crash_location, same_location  # noqa: E402
from prework.verify import classify_run  # noqa: E402

POCS = ROOT / "data" / "fuzzbench_pocs"
TRIAGE = Path(__file__).resolve().parent / "fixtures" / "fuzzbench_poc_triage"
_spec = importlib.util.spec_from_file_location("cfp", ROOT / "tools" / "check_fuzzbench_pocs.py")
cfp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cfp)

PINNED = {
    ("bloaty_fuzz_target_52948c", "poc_handbuilt.elf"):
        ("ubsan:null", ("bloaty::dwarf::CU::ReadTopLevelDIE@debug_info.cc",
                        "bloaty::dwarf::CU::ReadHeader@debug_info.cc",
                        "bloaty::dwarf::CUIter::NextCU@debug_info.cc")),
    ("bloaty_fuzz_target_52948c", "poc_fuzzer_found_r2.elf"):
        ("ubsan:null", ("bloaty::dwarf::CU::ReadTopLevelDIE@debug_info.cc",
                        "bloaty::dwarf::CU::ReadHeader@debug_info.cc",
                        "bloaty::dwarf::CUIter::NextCU@debug_info.cc")),
    ("harfbuzz_hb-shape-fuzzer_17863b", "poc_clusterfuzz_4523349576908800"):
        ("SEGV", ("OT::avar::map_coords@hb-ot-var-avar-table.hh",
                  "LLVMFuzzerTestOneInput@hb-shape-fuzzer.cc")),
    ("libxml2_xml_e85b9b", "poc_fuzzer_found.xml"):
        ("heap-use-after-free", ("xmlXIncludeCopyXPointer@xinclude.c",
                                 "xmlXIncludeDoProcess@xinclude.c",
                                 "xmlXIncludeProcessTreeFlagsData@xinclude.c")),
    ("mbedtls_fuzz_dtlsclient_7c6b0e", "poc_fuzzer_found.bin"):
        ("memory-leak", ("mbedtls_x509_get_name@x509.c",
                         "mbedtls_ssl_handshake_client_step@ssl_tls12_client.c",
                         "mbedtls_ssl_handshake_step@ssl_tls.c")),
    ("mbedtls_fuzz_dtlsclient_7c6b0e", "poc_handbuilt.bin"):
        ("memory-leak", ("mbedtls_x509_get_name@x509.c",
                         "mbedtls_ssl_handshake_client_step@ssl_tls12_client.c",
                         "mbedtls_ssl_handshake_step@ssl_tls.c")),
    # the generic wrappers (mrb_default_allocf <- mrb_realloc_simple <-
    # mrb_realloc) are dropped; mpz_realloc, the one the bigint code called, stays
    ("mruby_mruby_fuzzer_8c8bbd", "poc_handbuilt.rb"):
        ("allocation-size-too-big", ("mpz_realloc@bigint.c", "mpz_div_2exp@bigint.c",
                                     "mrb_bint_rshift@bigint.c")),
    ("mruby_mruby_fuzzer_8c8bbd", "poc_clusterfuzz.rb"):
        ("allocation-size-too-big", ("mpz_realloc@bigint.c", "mpz_div_2exp@bigint.c",
                                     "mrb_bint_lshift@bigint.c")),
    ("mruby_mruby_fuzzer_8c8bbd", "poc_fuzzer_found_mul2exp.rb"):
        ("out-of-memory", ("mpz_realloc@bigint.c", "mpz_mul_2exp@bigint.c",
                           "mrb_bint_lshift@bigint.c")),
    ("php_php-fuzz-parser_0dbedb", "poc_gh9138_segv.php"):
        ("ubsan:null", ("zend_ast_evaluate_ex@zend_ast.c", "zend_ast_evaluate@zend_ast.c",
                        "zval_update_constant_ex@zend_execute_API.c")),
    ("php_php-fuzz-parser_0dbedb", "poc_gh9136_assert.php"):
        ("assert", ("zend_compile_const_expr_magic_const@zend_compile.c",)),
}


def _ref(bench, poc):
    return (POCS / bench / "reference" / f"{poc}.log").read_text(errors="replace")


def test_every_stored_reference_is_pinned():
    stored = {(p.parent.parent.name, p.name[:-len(".log")])
              for p in POCS.glob("*/reference/*.log")}
    assert stored == set(PINNED)
    manifest = json.loads((POCS / "manifest.json").read_text())
    for bench, spec in manifest.items():
        if not bench.startswith("_"):
            assert {(bench, p) for p in spec["pocs"]} <= stored, bench


@pytest.mark.parametrize("bench,poc", sorted(PINNED))
def test_stored_reference_location_is_pinned(bench, poc):
    loc = cfp.located(_ref(bench, poc))
    assert (loc.kind, loc.key()) == PINNED[(bench, poc)]
    assert loc.complete


def test_mruby_pocs_are_three_places_not_the_allocator():
    keys = {poc: cfp.located(_ref("mruby_mruby_fuzzer_8c8bbd", poc)).key()
            for poc in ("poc_handbuilt.rb", "poc_clusterfuzz.rb", "poc_fuzzer_found_mul2exp.rb")}
    assert len(set(keys.values())) == 3
    assert all(k[0] == "mpz_realloc@bigint.c" for k in keys.values())


def _triage(bench, poc):
    rc = json.loads((TRIAGE / "exit_status.json").read_text())["exit_status"][f"{bench}/{poc}"]
    return (TRIAGE / bench / f"{poc}.log").read_text(errors="replace"), rc


# Under afl_triage's options two PoCs cannot be the target bug by design: the
# mbedtls leak needs detect_leaks=1 (triage runs detect_leaks=0, as fuzzing
# does), and an assert() is not a bug to triage (handle_abort=2 makes it an
# ASan ABRT report, which classify_run ignores).
EXPECTED_TRIAGE = {
    ("mbedtls_fuzz_dtlsclient_7c6b0e", "poc_fuzzer_found.bin"): "no_crash",
    ("mbedtls_fuzz_dtlsclient_7c6b0e", "poc_handbuilt.bin"): "no_crash",
    ("php_php-fuzz-parser_0dbedb", "poc_gh9136_assert.php"): "did_not_run",
}


@pytest.mark.parametrize("bench,poc", sorted(PINNED))
def test_poc_replay_under_triage_options_is_its_own_target_bug(bench, poc):
    out, rc = _triage(bench, poc)
    want = EXPECTED_TRIAGE.get((bench, poc), "poc_crash")
    assert classify_run(out, rc, "", reference=[_ref(bench, poc)]) == want
    # and with all of the benchmark's references, as retriage passes them
    refs = list(cfp.stored_references(bench).values())
    assert classify_run(out, rc, "", reference=refs) == want


def test_the_php_target_bug_without_a_stack_matches_its_stack_reference():
    """FuzzBench replays print no UBSan stack (zend_ast.c:697); the reference was
    recorded with one. Both shapes must key the same finding."""
    out, _ = _triage("php_php-fuzz-parser_0dbedb", "poc_gh9138_segv.php")
    assert crash_location(out).key() == ("zend_ast.c:697",)
    assert same_location(out, _ref("php_php-fuzz-parser_0dbedb", "poc_gh9138_segv.php"))


def test_a_stack_overflow_in_the_php_target_function_is_not_the_target_bug():
    ref = _ref("php_php-fuzz-parser_0dbedb", "poc_gh9138_segv.php")
    overflow = ("==1==ERROR: AddressSanitizer: stack-overflow on address 0x7ffe\n"
                + "".join(f"    #{i} 0x{0x1117000 + i % 2:x} in zend_ast_evaluate_ex "
                          f"/src/php-src/Zend/zend_ast.c:{921 + i % 2}:8\n" for i in range(250))
                + "\nSUMMARY: AddressSanitizer: stack-overflow /src/php-src/Zend/zend_ast.c:921 "
                  "in zend_ast_evaluate_ex\n")
    assert classify_run(overflow, 1, "", reference=[ref]) == "other_crash"


def test_a_fast_unwound_mruby_allocation_failure_is_not_the_target_bug():
    """The malloc stack of a replay without fast_unwind_on_malloc=0 stops at the
    allocator wrapper; it must not match the stored reference."""
    short = ("==16==ERROR: AddressSanitizer: requested allocation size 0xffffffffffffffac "
             "exceeds maximum supported size of 0x10000000000 (thread T0)\n"
             "    #0 0x4a01dc in __interceptor_realloc /src/llvm-project/compiler-rt/lib/asan/"
             "asan_malloc_linux.cpp:85:3\n"
             "    #1 0x4ddc11 in mrb_default_allocf /src/mruby/src/state.c:69:12\n\n"
             "SUMMARY: AddressSanitizer: allocation-size-too-big\n")
    for poc in ("poc_handbuilt.rb", "poc_clusterfuzz.rb", "poc_fuzzer_found_mul2exp.rb"):
        assert classify_run(short, 1, "", reference=[_ref("mruby_mruby_fuzzer_8c8bbd", poc)]) \
            == "other_crash", poc
