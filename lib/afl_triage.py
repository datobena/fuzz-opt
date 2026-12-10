"""Decide which of a trial's crashes is the TARGET bug.

Under libFuzzer a trial ended at its first crash, so "did it crash" and "did it
find the target bug" were nearly the same question -- the only contamination was
slow-units, timeouts, OOMs, and the empty-input boundary artifact, which
lib/crash_classify.py filters by metadata alone.

AFL keeps fuzzing past a crash. A trial now yields many DISTINCT real crashes,
and only some are the bug under study. Two ways to get this wrong:

  * counting every artifact inflates the find rate
  * taking the earliest corrupts TTB, because the first crash is usually a
    shallower, unrelated bug

So each artifact is replayed and matched against the target bug's REFERENCE
report (ARVO's repro.log, or the PoC replayed on the baseline build) by crash
location (lib/crash_location), reusing prework.verify.classify_run so the
four-state discipline is identical: an artifact that fails to EXECUTE is an
error, never "not the target bug". The manifest's crash_type label is never
compared: the harness and optimizer folds both change the label of one bug.
"""
from __future__ import annotations

import logging
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from lib.afl import collect_crashes
from lib.crash_classify import replay_sanitizer_env, sanitizer_identity
from prework.verify import classify_run

logger = logging.getLogger(__name__)

# Shared with prework/verify.py and lib/crash_classify.py: no space in the
# class, or a relative path in the SUMMARY gets absorbed into the signature.
_SUMMARY_RE = re.compile(r"SUMMARY:\s*\w*Sanitizer:\s*([a-zA-Z0-9_\-]+)")


@dataclass
class _Ctx:
    image: str
    out_dir: str
    fuzz_target: str
    expected_signature: str   # the manifest label: recorded, never compared
    timeout: int = 120
    # The target bug's own report(s): ARVO's repro.log for this PoC, or the PoC
    # replayed on the baseline build (several PoCs: a list, any matches). The
    # target bug is the one at THIS location. The sanitizer label is a property
    # of the harness and of the memory layout, not of the bug: the same invalid
    # read lands in a heap redzone under libFuzzer ("heap-buffer-overflow") and
    # in the shared-memory redzone under AFL++ persistent mode
    # ("use-after-poison") -- prework.verify.matches_reference documents this
    # on yara and c-blosc2 -- and a fold that moves a buffer to the stack or
    # into a pool relabels it again.
    reference: str | list[str] = ""
    # lib/crash_location.LineMap of out_dir's build (lib/live_binary
    # .source_line_map): its lines -> pristine lines, for the fold shift.
    line_map: object = None


def _replay(ctx: _Ctx, path: Path) -> tuple[str, str]:
    """Replay one artifact. Returns (verdict, detected_signature)."""
    run = replay_report(ctx, path)
    if run is None:
        return "did_not_run", ""
    return _verdict(run[1], run[0], ctx)


def replay_report(ctx: _Ctx, path: Path) -> tuple[int, str] | None:
    """Replay one input on ctx's binary: (returncode, output), None on failure.

    Runs in the prework image rather than base-runner: the target links the
    pinned LLVM's shared libc++, which base-runner does not carry. Also how a
    reference is made from the PoC on the baseline build (retriage_experiment).
    """
    # AFL names every artifact `id:000000,sig:06,src:...` -- and `docker -v`
    # parses host:container:mode on colons, so mounting the artifact by its own
    # path dies with "invalid spec: too many colons" and EVERY replay returned
    # did_not_run. That silently disabled this entire gold-standard tier for as
    # long as AFL has been the backend. Stage the artifact under a colon-free
    # name instead; the bytes are what matter, not the filename.
    with tempfile.TemporaryDirectory(prefix="triage-") as td:
        staged = Path(td) / "testcase"
        try:
            shutil.copyfile(path, staged)
        except OSError as e:
            logger.warning("triage: cannot stage %s: %s", path.name, e)
            return None
        # UBSAN_OPTIONS: FuzzBench's replay set plus symbolize=1 and inline
        # frames (see crash_classify.replay_sanitizer_env). Without it a
        # FuzzBench bug build's UBSan abort still fires, but this keeps the
        # report identical to what afl-fuzz saw. ASAN_OPTIONS: detect_leaks=0
        # plus the full malloc unwind.
        env = replay_sanitizer_env("detect_leaks=0")
        cmd = [
            "docker", "run", "--rm", "--privileged",
            "-e", f"UBSAN_OPTIONS={env['UBSAN_OPTIONS']}",
            "-v", f"{Path(ctx.out_dir).absolute()}:/out:ro",
            "-v", f"{staged}:/testcase:ro",
            "--entrypoint", "/bin/bash", ctx.image, "-lc",
            f"export ASAN_OPTIONS={env['ASAN_OPTIONS']}; /out/{ctx.fuzz_target} /testcase",
        ]
        try:
            r = subprocess.run(
                cmd, capture_output=True, text=True, errors="replace",
                timeout=ctx.timeout,
            )
        except subprocess.TimeoutExpired:
            return None
    return r.returncode, (r.stdout or "") + (r.stderr or "")


def _verdict(blob: str, returncode: int, ctx: _Ctx) -> tuple[str, str]:
    """(verdict, detected_signature) for one replay's output.

    The verdict is classify_run's location match against ctx.reference. The
    detected signature is the label, for the record: the SUMMARY class, or for
    a UBSan finding (whose SUMMARY says "undefined-behavior" for all 16 checks)
    "ubsan:<check>:<file>:<line>" (crash_classify.ubsan_identity). A UBSan
    finding is located by that file:line, so a reference (e.g. bloaty's null
    access, an ASan SEGV at debug_info.h:360 on an old build) can match it.
    """
    verdict = classify_run(blob, returncode, ctx.expected_signature,
                           reference=ctx.reference or None, line_map=ctx.line_map)
    ident = sanitizer_identity(blob)
    if ident and ident.get("sanitizer") == "UndefinedBehaviorSanitizer":
        return verdict, ident["signature"]
    m = _SUMMARY_RE.search(blob)
    return verdict, (m.group(1).strip() if m else "")


def triage_trial(
    crashes_dir: str | Path, *, image: str, out_dir: str, fuzz_target: str,
    expected_signature: str = "", timeout: int = 120,
    reference: str | list[str] = "", line_map="auto",
) -> list[dict]:
    """Replay every crash artifact and classify it. Earliest first.

    ``reference`` is required: the PoC's repro.log, or the PoC replayed on the
    baseline build (a list for several PoCs). The target bug is identified by
    its crash LOCATION; a sanitizer label cannot identify it. See _Ctx.
    """
    refs = [reference] if isinstance(reference, str) else list(reference or [])
    if not any(refs):
        raise ValueError(
            "triage_trial needs the target bug's reference report (the PoC's "
            "repro.log, or the PoC replayed on the baseline build); the "
            f"sanitizer label {expected_signature!r} cannot identify the bug")
    if line_map == "auto":
        from lib.live_binary import source_line_map  # noqa: PLC0415
        line_map = source_line_map(out_dir, fuzz_target)
    ctx = _Ctx(image, out_dir, fuzz_target, expected_signature, timeout, reference, line_map)
    crashes_dir = Path(crashes_dir)

    # collect_crashes also reads the crashes.<timestamp> archives AFL creates on
    # every resume, so an artifact is frequently NOT in crashes_dir itself --
    # `crashes_dir / artifact` then points at a file that does not exist and the
    # replay reports did_not_run for a perfectly good crash. Index the same
    # search set by filename and resolve against that instead.
    index: dict[str, Path] = {}
    for d in [crashes_dir] + sorted(
        p for p in crashes_dir.parent.glob(crashes_dir.name + ".*") if p.is_dir()
    ):
        if not d.is_dir():
            continue
        for f in d.iterdir():
            if f.is_file():
                index.setdefault(f.name, f)

    results: list[dict] = []
    for entry in collect_crashes(crashes_dir):
        path = index.get(entry["artifact"], crashes_dir / entry["artifact"])
        verdict, detected = _replay(ctx, path)
        if verdict == "did_not_run":
            logger.warning(
                "triage: %s did not execute -- infrastructure problem, not a "
                "statement about the bug", entry["artifact"],
            )
        results.append({
            "artifact": entry["artifact"],
            "timestamp_s": entry["timestamp_s"],
            "verdict": verdict,
            "detected_signature": detected,
        })
    return results


def target_bug_ttb(triaged: list[dict]) -> float | None:
    """Earliest crash that actually reproduced the PoC's bug, in seconds.

    Only ``poc_crash`` counts. ``other_crash`` is a real crash at a different
    location -- on yara that is pe_parse_exports, which is found earlier and more
    often than the target and would halve the measured time-to-bug if counted.
    """
    hits = [t["timestamp_s"] for t in triaged if t.get("verdict") == "poc_crash"]
    return min(hits) if hits else None


def summarize_triage(triaged: list[dict]) -> dict:
    """Counts by verdict. `errors` must stay at zero in a healthy campaign."""
    return {
        "total": len(triaged),
        "poc_crash": sum(1 for t in triaged if t.get("verdict") == "poc_crash"),
        "other_crash": sum(1 for t in triaged if t.get("verdict") == "other_crash"),
        # a fold-helper crash whose call site could not be placed against the
        # pristine sources: neither a find nor a miss
        "shift_unverified": sum(1 for t in triaged if t.get("verdict") == "shift_unverified"),
        "errors": sum(1 for t in triaged if t.get("verdict") == "did_not_run"),
    }
