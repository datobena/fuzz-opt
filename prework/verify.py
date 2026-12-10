"""Build a prework image's target and check the ARVO bug still reproduces.

This is the migration's decision gate. The bugs are from 2016-2021 and are being
rebuilt on a modern toolchain: different inlining and stack layout can stop ASAN
catching a stack overflow, and a newer clang can optimize away UB the bug relied
on. Per the spec, a target whose PoC no longer reproduces is DROPPED rather than
patched around, so the benchmark only ever measures bugs that demonstrably exist
in the binary under test.
"""
from __future__ import annotations

import logging
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from lib.crash_classify import (
    SANITIZER_ERROR_RE, is_abort_report, normalize_signature, sanitizer_identity,
    ubsan_identity,
)
from lib.crash_location import (KEY_DEPTH, MATCH, SHIFT_UNVERIFIED, crash_location,
                                match_location)

logger = logging.getLogger(__name__)

RUNNER_IMAGE = "gcr.io/oss-fuzz-base/base-runner"
# Bug classes are lowercase-hyphenated single tokens ("stack-buffer-overflow").
# Deliberately EXCLUDES the space that lib/crash_classify.py's copy allows: ASAN
# SUMMARY lines are "SUMMARY: <San>: <class> <path>:<line> in <func>", so a class
# allowing spaces swallows the location whenever the path is relative, yielding
# "stack-buffer-overflow valid" and a silent signature mismatch. READ/WRITE and
# size suffixes live on the manifest side and are handled by normalize_signature.
_SUMMARY_RE = re.compile(r"SUMMARY:\s*\w*Sanitizer:\s*([a-zA-Z0-9_\-]+)")


@dataclass
class VerifyResult:
    reproduced: bool
    detected_signature: str
    log: str
    status: str = "did_not_run"


# aflpp_driver prints this after each input it runs to completion. It is the
# only POSITIVE proof that the target actually executed, which is what separates
# "ran and did not crash" from "never got off the ground".
EXECUTION_MARKER = "Execution successful."

# Loader/exec failures. Without these, a broken run scores identically to a
# clean one -- and in a benchmark whose headline result is a bug-SURVIVAL rate,
# that silently converts infrastructure breakage into "optimization removed the
# bug". This exact case bit us: a missing libc++.so.1 produced status=dropped.
_DID_NOT_RUN_MARKERS = (
    "error while loading shared libraries",
    "cannot open shared object file",
    "No such file or directory",
    "cannot execute binary file",
    "Permission denied",
)


def classify_run(blob: str, returncode: int, expected_signature: str = "",
                 reference: str | list[str] | tuple[str, ...] | None = None,
                 line_map=None) -> str:
    """Classify one PoC replay into a four-state verdict.

    Returns one of:
      "poc_crash"   a sanitizer fired AT THE REFERENCE LOCATION
      "other_crash"  a sanitizer fired somewhere else -- or there is no
                     reference to compare with
      "shift_unverified"  it fired in a fold_* helper where the reference
                     crashed in the function that helper may have replaced,
                     and the call site could not be checked against the
                     pristine sources (``line_map`` unknown): neither a find
                     nor a miss, reported on its own
      "no_crash"     the target provably ran to completion and did not crash
      "did_not_run"  no proof of execution -- treat as an error, never as a result

    ``reference`` is the target bug's own report: ARVO's repro.log, or the PoC
    replayed on the baseline build (a list: any of them). The bug is identified
    by WHERE it fires (lib/crash_location.same_location), never by the label:
    the label names the memory the pointer landed in, which the harness and an
    optimizer fold both change without changing the bug. ``expected_signature``
    (the manifest's label) is accepted for the callers' records and is never
    compared. Without a reference nothing is "poc_crash": a label cannot say
    which bug fired. ``line_map`` (lib/crash_location.LineMap) maps the
    replayed build's source lines to the pristine ones -- its cumulative diff,
    lib/live_binary.source_line_map -- for the fold shift's call-site check.

    Deliberately biased toward "did_not_run": guessing "no_crash" from silence
    is what corrupts a survival-rate measurement.
    """
    del expected_signature  # reporting only, see above
    m = _SUMMARY_RE.search(blob)
    detected = m.group(1).strip() if m else ""
    if is_abort_report(blob):
        # assert()/abort() under handle_abort=2: verdict as before that flag, when
        # it aborted without a report (see crash_classify.is_abort_report).
        detected = ""
    # A UBSan finding (FuzzBench bug builds: -fno-sanitize-recover, no stack) has
    # SUMMARY class "undefined-behavior" for every check; its location is the
    # compiled-in file:line (lib/crash_classify.ubsan_identity). An ERROR:
    # report (ASan & co.) always wins.
    ub = None if SANITIZER_ERROR_RE.search(blob or "") else ubsan_identity(blob)
    if detected or ub:
        refs = [reference] if isinstance(reference, str) else list(reference or [])
        results = {match_reference(blob, r, line_map=line_map)[0] for r in refs if r}
        if MATCH in results:
            return "poc_crash"
        return "shift_unverified" if SHIFT_UNVERIFIED in results else "other_crash"
    if any(marker in blob for marker in _DID_NOT_RUN_MARKERS):
        return "did_not_run"
    if EXECUTION_MARKER in blob:
        return "no_crash"
    return "did_not_run"


def compile_command(tag: str, out_dir: str | Path) -> list[str]:
    """Run OSS-Fuzz `compile` with the AFL engine.

    Deliberately calls `compile` and not `arvo compile`: the arvo wrapper exports
    FUZZING_ENGINE=libfuzzer unconditionally, which is exactly what we are
    migrating away from.
    """
    return [
        "docker", "run", "--rm", "--privileged",
        "-e", "FUZZING_ENGINE=afl",
        "-e", "SANITIZER=address",
        "-e", "ARCHITECTURE=x86_64",
        "-e", "FUZZING_LANGUAGE=c++",
        "-v", f"{Path(out_dir).absolute()}:/out",
        tag, "compile",
    ]


def report_identity(blob: str, depth: int = KEY_DEPTH) -> tuple[str, list[str]]:
    """(sanitizer kind, top in-project frames) from a crash report.

    The kind is the printed label ("heap-buffer-overflow", "SEGV",
    "ubsan:<check>"), for reporting. The frames are lib/crash_location's: the
    crash stack only, runtime/interceptor/libc/libc++ and fold_* frames
    dropped, function names (a UBSan finding without a stack: its "file:line").
    """
    ident = sanitizer_identity(blob or "")
    if not ident:
        return "", []
    loc = crash_location(blob)
    frames = [f.func or f.ident for f in loc.frames] if loc else []
    return (loc.kind if loc else ident["kind"]), frames[:depth]


def matches_reference(blob: str, reference: str, depth: int = KEY_DEPTH,
                      line_map=None) -> tuple[bool, str]:
    """(match_reference(...) is MATCH, note)."""
    result, note = match_reference(blob, reference, depth, line_map)
    return result == MATCH, note


def match_reference(blob: str, reference: str, depth: int = KEY_DEPTH,
                    line_map=None) -> tuple[str, str]:
    """Compare a replay against a reference report for the same bug.

    The bug class alone is the wrong test in both directions. Too loose: any
    heap-buffer-overflow anywhere in the program passes. Too strict: the SAME
    invalid access is labelled differently depending on where the harness puts
    the input. Under libFuzzer the input is a heap allocation, so an over-read
    lands in a heap redzone ("heap-buffer-overflow"); under AFL++ persistent mode
    it lives in the shared-memory buffer, whose redzone ASan reports as
    "use-after-poison". Observed on yara and c-blosc2 with frame-for-frame
    identical stacks.

    So the location is the identity: same top frames on the same input means the
    same code performed the same invalid access. The kind label describes which
    allocation the pointer landed in, which is a harness property (and, after an
    optimizer fold, a property of the fold). A differing kind is recorded as a
    deviation, not treated as a different bug. The reference is ARVO's repro.log
    or the PoC replayed on the baseline build; frames are compared by
    lib/crash_location.match_location (fold_* helpers and inlining tolerated;
    ``line_map`` for the replayed build's sources). Returns (MATCH / NO_MATCH /
    SHIFT_UNVERIFIED, note).
    """
    loc, ref = crash_location(blob), crash_location(reference)
    if not loc or not loc.frames or not ref or not ref.frames:
        return "no_match", "no reference stack to compare"
    result = match_location(loc, ref, depth, a_lines=line_map)
    if result == SHIFT_UNVERIFIED:
        return result, (f"fold shift not verified: {loc.signature(depth)} vs reference "
                        f"{ref.signature(depth)} (no source diff to place the call site)")
    if result != MATCH:
        return result, (f"different location: {loc.signature(depth)} "
                        f"vs reference {ref.signature(depth)}")
    if loc.kind != ref.kind:
        return result, (f"same location, sanitizer kind differs "
                        f"({ref.kind} -> {loc.kind})")
    return result, ""


def signature_matches(detected: str, expected: str) -> bool:
    """True iff two ASan labels name the same class, access/size suffix aside.

    normalize_signature strips the access/size suffix, so "Heap-buffer-overflow
    READ 8" and "heap-buffer-overflow READ 1" are the same bug class. For
    REPORTING (does the label still read like the manifest's?) only: no verdict
    uses it, because the label is not the bug's identity (classify_run).
    """
    if not detected:
        return False
    return normalize_signature(detected) == normalize_signature(expected)


def verify_poc(
    tag: str, out_dir: str | Path, fuzz_target: str, poc: str | Path,
    expected_signature: str, *, timeout: int = 300,
    reference_log: str | Path | None = None,
) -> VerifyResult:
    """Replay the PoC on the freshly built AFL++/ASAN binary.

    aflpp_driver's ExecuteFilesOnyByOne runs file arguments once each, so the
    libFuzzer-style `<target> <file>` invocation still works on an AFL build.

    Runs in the PREWORK image, not base-runner. The target links the pinned
    LLVM's shared libc++, which base-runner does not carry -- and using the
    pinned image end-to-end keeps a second, unpinned environment out of the
    experiment.
    """
    cmd = [
        "docker", "run", "--rm", "--privileged",
        "-v", f"{Path(out_dir).absolute()}:/out:ro",
        "-v", f"{Path(poc).absolute()}:/testcase:ro",
        "--entrypoint", "/bin/bash", tag, "-lc",
        # full malloc unwind: an allocation error is located by who asked
        f"export ASAN_OPTIONS=detect_leaks=0:fast_unwind_on_malloc=0; "
        f"/out/{fuzz_target} /testcase",
    ]
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return VerifyResult(False, "", "timeout", status="did_not_run")

    blob = (r.stdout or "") + (r.stderr or "")
    m = _SUMMARY_RE.search(blob)
    detected = m.group(1).strip() if m else ""
    ub = None if SANITIZER_ERROR_RE.search(blob) else ubsan_identity(blob)
    if ub:
        detected = ub["signature"]
    ref = ""
    if reference_log and Path(reference_log).is_file():
        ref = Path(reference_log).read_text(errors="replace")
    note = matches_reference(blob, ref)[1] if ref else ""
    status = classify_run(blob, r.returncode, expected_signature, ref or None)
    if not ref and status == "other_crash":
        # No ARVO reference stack: nothing says WHERE the bug is, so a crash
        # cannot be confirmed as it -- nor refused by its label, which the
        # AFL++ harness alone changes (heap-buffer-overflow -> use-after-poison).
        # "crash_unverified": never ready on its own; the label comparison is
        # kept in the record for whoever checks it by hand.
        status = "crash_unverified"
        same = signature_matches(detected, expected_signature)
        note = (f"UNVERIFIED: no reference stack; label {detected or '?'} "
                f"{'matches' if same else 'differs from'} {expected_signature}")
    if note:
        logger.info("verify: %s", note)
    return VerifyResult(
        reproduced=(status == "poc_crash"),
        detected_signature=detected + (f"  [{note}]" if note else ""),
        log=blob,
        status=status,
    )
