"""Tests for prework/verify.py — AFL build command and PoC location matching."""
from prework.verify import compile_command, signature_matches


def test_compile_command_selects_afl_and_asan():
    cmd = compile_command("bench-aflpp/libxml2-arvo-1972", "/tmp/out")
    joined = " ".join(cmd)
    assert "FUZZING_ENGINE=afl" in joined
    assert "SANITIZER=address" in joined
    assert "ARCHITECTURE=x86_64" in joined
    assert cmd[-1] == "compile", "must invoke OSS-Fuzz compile"
    # The `arvo` wrapper exports FUZZING_ENGINE=libfuzzer unconditionally, so it
    # must never be the command verb. Checked per-argument: the image tag
    # legitimately contains "arvo" (bench-aflpp/<project>-arvo-<id>).
    assert "arvo" not in cmd, "the arvo wrapper hardcodes FUZZING_ENGINE=libfuzzer"


def test_signature_matches_ignores_access_and_size_suffixes():
    """Reporting helper only (no verdict uses it): label classes, suffix aside."""
    assert signature_matches("stack-buffer-overflow", "Stack-buffer-overflow WRITE {*}")
    assert signature_matches("heap-buffer-overflow READ 8", "Heap-buffer-overflow READ 1")


def test_signature_mismatch_is_reported_as_a_different_label():
    assert not signature_matches("heap-use-after-free", "Stack-buffer-overflow WRITE {*}")


def test_signature_matches_requires_a_detection():
    """No SUMMARY line means no sanitizer report -- never treat that as a repro."""
    assert not signature_matches("", "Stack-buffer-overflow WRITE {*}")


# --- classify_run: never let broken plumbing masquerade as "bug removed" -----
#
# The benchmark's headline result is a bug-SURVIVAL rate, so a target that
# failed to execute must never be scored the same as one that ran cleanly.
# aflpp_driver prints "Execution successful." after each input it runs, which is
# the positive proof-of-execution signal.

from prework.verify import classify_run


def _report(kind, frames, summary=True):
    """An ASan report crashing in ``frames`` (top first) under label ``kind``."""
    lines = ["Reading 2889 bytes from /testcase",
             f"==10==ERROR: AddressSanitizer: {kind} on address 0x7f8f"]
    lines += [f"    #{i} 0x{0x500000 + i:x} in {f} /src/libxml2/valid.c:{1279 + i}:3"
              for i, f in enumerate(frames)]
    if summary:
        lines.append(f"SUMMARY: AddressSanitizer: {kind} /src/libxml2/valid.c:1279:3 in {frames[0]}")
    return "\n".join(lines) + "\n"


FR = ["xmlSnprintfElementContent", "xmlValidBuildContentModel", "xmlValidateElementDecl"]
REF = _report("stack-buffer-overflow", ["__interceptor_strcat"] + FR)


def test_crash_at_the_reference_location_is_reproduced():
    blob = _report("stack-buffer-overflow", FR)
    assert classify_run(blob, 1, "Stack-buffer-overflow WRITE {*}", reference=REF) == "poc_crash"


def test_relabelled_crash_at_the_reference_location_is_reproduced():
    """A fold that moved the buffer (pool / inline stack storage with a poisoned
    tail) changes the label, not the bug."""
    for kind in ("use-after-poison", "heap-buffer-overflow", "unknown-crash"):
        assert classify_run(_report(kind, FR), 1, "Stack-buffer-overflow WRITE {*}",
                            reference=REF) == "poc_crash", kind


def test_same_label_elsewhere_is_other_crash():
    blob = _report("stack-buffer-overflow", ["xmlParseCharData", "xmlParseContent", "xmlParseElement"])
    assert classify_run(blob, 1, "Stack-buffer-overflow WRITE {*}", reference=REF) == "other_crash"


def test_without_a_reference_the_label_never_makes_a_poc_crash():
    """The label cannot say which bug fired: no reference, no poc_crash."""
    blob = _report("stack-buffer-overflow", FR)
    assert classify_run(blob, 1, "Stack-buffer-overflow WRITE {*}") == "other_crash"


def test_any_of_several_references_matches():
    blob = _report("heap-buffer-overflow", FR)
    other = _report("heap-buffer-overflow", ["a", "b", "c"])
    assert classify_run(blob, 1, "", reference=[other, REF]) == "poc_crash"
    assert classify_run(blob, 1, "", reference=[other]) == "other_crash"


def test_clean_execution_without_a_crash_is_no_crash():
    """Ran to completion, did not crash -- the bug is genuinely gone."""
    blob = "Reading 2889 bytes from /testcase\nExecution successful.\n"
    assert classify_run(blob, 0, "Stack-buffer-overflow WRITE {*}") == "no_crash"


def test_loader_failure_is_did_not_run_not_no_crash():
    """The regression that produced a false 'dropped' verdict for libxml2."""
    blob = (
        "/out/libxml2_xml_read_memory_fuzzer: error while loading shared "
        "libraries: libc++.so.1: cannot open shared object file\n"
    )
    assert classify_run(blob, 127, "Stack-buffer-overflow WRITE {*}") == "did_not_run"


def test_empty_output_is_did_not_run():
    """No execution marker and no crash report proves nothing; refuse to guess."""
    assert classify_run("", 1, "Stack-buffer-overflow WRITE {*}") == "did_not_run"


def test_crash_elsewhere_is_wrong_crash():
    """A different bug is not the target bug, and is not 'no crash' either."""
    blob = (
        "Reading 10 bytes from /testcase\n"
        "==1==ERROR: AddressSanitizer: heap-use-after-free on address 0x1\n"
        "    #0 0x4d in bar /src/p/foo.c:12:5\n"
        "SUMMARY: AddressSanitizer: heap-use-after-free /src/p/foo.c:12:5 in bar\n"
    )
    assert classify_run(blob, 1, "Stack-buffer-overflow WRITE {*}", reference=REF) == "other_crash"


def test_summary_with_a_relative_path_still_reads_as_a_crash():
    """A relative path in SUMMARY must not hide the report (it is a crash,
    never did_not_run); with no stack there is no location to match."""
    blob = (
        "Reading 5 bytes from /testcase\n"
        "SUMMARY: AddressSanitizer: stack-buffer-overflow valid.c:1279 in xmlSnprintf\n"
    )
    assert classify_run(blob, 1, "Stack-buffer-overflow WRITE {*}", reference=REF) == "other_crash"


def test_verify_poc_without_reference_is_unverified(monkeypatch, tmp_path):
    """No ARVO repro.log: nothing locates the bug, so a crash is neither
    confirmed nor refused by its label -- it is marked unverified (never
    "ready" by itself), with the label comparison kept for a manual check."""
    from prework import verify

    class R:
        returncode, stderr = 1, ""
        stdout = _report("use-after-poison", FR)
    monkeypatch.setattr(verify.subprocess, "run", lambda *a, **k: R())
    poc = tmp_path / "poc"
    poc.write_bytes(b"x")
    v = verify.verify_poc("img", tmp_path, "t", poc, "Heap-buffer-overflow READ 1")
    assert v.status == "crash_unverified" and not v.reproduced
    assert "use-after-poison" in v.detected_signature
    assert "UNVERIFIED" in v.detected_signature
    assert "differs from Heap-buffer-overflow READ 1" in v.detected_signature
    # with a reference at that location it is the PoC's bug
    ref = tmp_path / "repro.log"
    ref.write_text(_report("heap-buffer-overflow", FR))
    v = verify.verify_poc("img", tmp_path, "t", poc, "Heap-buffer-overflow READ 1",
                          reference_log=ref)
    assert v.status == "poc_crash" and v.reproduced
