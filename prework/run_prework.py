"""Drive the full prework for one target: extract -> build -> compile -> verify
-> rebuild check.

Writes prework_result.json next to the extracted artifacts. A target whose PoC
does not reproduce on the modern toolchain is reported as dropped; nothing
downstream should use it.

The compile (step 3) is the campaign's own baseline build: a scratch copy of the
extracted tree, its project dir bind-mounted over $SRC/<project>
(prework_build.rebuild_with_prework_image, what phase3_online._build_afl_baseline
runs). Step 5 builds that SAME tree a second time the way every optimized
rebuild does (prework/rebuild_check.py; a failure is retried once on one core,
as optimized rebuilds run); a target whose second build fails is reported as
rebuild-not-repeatable (exit 7) and recorded, so run_online and
run_online_pertrial.sh refuse it and bootstrap_server --check shows it.

Builds run on rebuild_check.DEFAULT_CPUS under a memory cap by default; a
compile that fails there is retried once on one core (the campaign's setup-build
rule; one core also needs far less memory), and one still killed at the cap
exits 9. The run refuses to start (exit 8) while a campaign is running, unless
--force, and (exit 10) while the rebuild-check results file is unreadable.
"""
from __future__ import annotations

import argparse
import json
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from prework import rebuild_check
from prework.build_image import build_image, image_tag, load_meta
from prework.extract import extract_arvo, extract_source_only
from prework.verify import verify_poc

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_ARVO_UNUSABLE = 2
EXIT_IMAGE_BUILD_FAILED = 3
EXIT_COMPILE_FAILED = 4
EXIT_BUG_GONE = 5
EXIT_VERIFY_INFRA_FAILURE = 6
EXIT_REBUILD_NOT_REPEATABLE = 7
EXIT_CORES_BUSY = 8
EXIT_COMPILE_OOM = 9
EXIT_RESULTS_UNREADABLE = 10
EXIT_UNVERIFIED_NO_REFERENCE = 11


def main() -> int:
    ap = argparse.ArgumentParser(description="Prework for one ARVO target")
    ap.add_argument("--target", required=True, help="prework/targets/<name>")
    ap.add_argument("--work", default="/tmp/prework", help="artifact root")
    ap.add_argument(
        "--skip-extract", action="store_true",
        help="reuse an existing extraction under --work (skips the ARVO pull)",
    )
    ap.add_argument(
        "--cpus", default=rebuild_check.DEFAULT_CPUS,
        help="cpuset for the compile and the rebuild check (default "
             f"{rebuild_check.DEFAULT_CPUS}; '' = unpinned)",
    )
    ap.add_argument(
        "--memory", default=rebuild_check.DEFAULT_MEMORY,
        help="container memory cap for both builds (default "
             f"{rebuild_check.DEFAULT_MEMORY}; 'none' = no cap)",
    )
    ap.add_argument(
        "--force", action="store_true",
        help="build even though a running campaign shares the chosen cores",
    )
    ap.add_argument(
        "--no-rebuild-check", action="store_true",
        help="skip step 5 (the second build of the same tree)",
    )
    args = ap.parse_args()
    cpus = rebuild_check._none_if_empty(args.cpus)
    memory = rebuild_check._none_if_empty(args.memory)
    # Before anything is pulled or built: builds next to a live campaign's trials
    # (same physical cores) would skew its arms.
    conflict = rebuild_check.campaign_conflict(cpus)
    if conflict and not args.force:
        logger.error("refusing to build: %s. Wait, pick other --cpus, or --force.",
                     conflict)
        return EXIT_CORES_BUSY
    if conflict:
        logger.warning("BUILDING ANYWAY (--force): %s", conflict)
    if not args.no_rebuild_check:
        # Step 5 records its verdict; find an unreadable record file now, not
        # after the builds (record_result refuses to overwrite it).
        try:
            rebuild_check.load_results()
        except rebuild_check.ResultsUnreadable as e:
            logger.error("refusing to start: %s", rebuild_check.results_unreadable_message(e))
            return EXIT_RESULTS_UNREADABLE

    target_dir = Path(args.target)
    meta = load_meta(target_dir)
    work = Path(args.work) / f"{meta['project']}-arvo-{meta['arvo_id']}"
    tag = image_tag(meta["project"], meta["arvo_id"])

    if args.skip_extract:
        source_dir = work / "src"
        poc_path = work / "poc" / "poc_input"
        if not (source_dir.is_dir() and poc_path.is_file()):
            logger.error("--skip-extract but no prior extraction under %s", work)
            return EXIT_ARVO_UNUSABLE
        logger.info("[1/5] reusing extraction at %s", work)
    else:
        logger.info("[1/5] extracting from %s", meta["arvo_image"])
        # Two ARVO image shapes: n132/arvo:<id>-vul bakes a reproducer, while a
        # plain gcr.io/oss-fuzz/<local_id> builder has neither `arvo` nor
        # /tmp/poc. The latter needs an externally supplied PoC.
        if meta.get("poc_source"):
            # Resolve relative to the target dir so a fresh clone works from any
            # cwd, and so the PoC can live beside the target under version control.
            poc_source = Path(meta["poc_source"])
            if not poc_source.is_absolute():
                poc_source = target_dir / poc_source
            extracted = extract_source_only(
                meta["arvo_image"], meta["project"], work,
                poc_source=poc_source,
            )
        else:
            extracted = extract_arvo(meta["arvo_image"], meta["project"], work)
            if not extracted.baseline_crashed:
                logger.error("ARVO image itself does not reproduce; target unusable")
                return EXIT_ARVO_UNUSABLE
        if extracted.poc_path is None:
            logger.error("no PoC extracted; cannot verify")
            return EXIT_ARVO_UNUSABLE
        source_dir, poc_path = extracted.source_dir, extracted.poc_path

    logger.info("[2/5] building %s", tag)
    ok, build_log = build_image(target_dir, source_dir, tag)
    if not ok:
        (work / "build.log").write_text(build_log)
        logger.error("image build failed; see %s", work / "build.log")
        return EXIT_IMAGE_BUILD_FAILED

    # The scratch copy (steps 3-5) is removed however this ends.
    scratch = work / "rebuild_check"
    try:
        return _compile_verify_recheck(args, meta, target_dir, work, tag, source_dir,
                                       poc_path, scratch, cpus, memory)
    finally:
        rebuild_check.remove_tree(scratch, tag)


def _compile_verify_recheck(args, meta, target_dir, work, tag, source_dir, poc_path,
                            scratch, cpus, memory) -> int:
    """Steps 3-5. The caller removes ``scratch`` afterwards, whatever happens."""
    logger.info("[3/5] compiling target with FUZZING_ENGINE=afl (the campaign's "
                "baseline build path)")
    out_dir = work / "out"
    rebuild_check.remove_tree(out_dir, tag)
    out_dir.mkdir(parents=True, exist_ok=True)
    # Never build in work/src itself: the next prework run stages it into the
    # image's build context, debris and all. The copy is what a campaign builds.
    entry = rebuild_check.entry_from_target(target_dir)
    project_src = rebuild_check.copy_tree(source_dir, scratch / "source_tree", entry)
    # The setup build's rule (rebuild_check.first_build): a multi-core failure,
    # an OOM at the memory cap included, is retried once on one core.
    attempts = rebuild_check.first_build(entry, project_src, str(out_dir), cpus=cpus,
                                         memory=memory)
    first = attempts[-1]
    (work / "compile.log").write_text("".join(
        f"===== attempt {i} (cpus {b.cpus}, exit {b.exit_code}) =====\n{b.log}\n"
        for i, b in enumerate(attempts, 1)) if len(attempts) > 1 else first.log)
    if not first.ok:
        if rebuild_check._oom_like(first) and memory:
            logger.error("compile killed at the %s memory cap (probable OOM, also on "
                         "one core); re-run with a larger --memory. See %s", memory,
                         work / "compile.log")
            return EXIT_COMPILE_OOM
        logger.error("compile failed; see %s", work / "compile.log")
        return EXIT_COMPILE_FAILED

    logger.info("[4/5] verifying the PoC still reproduces")
    # ARVO's own reproducer output for this same PoC, when the image baked one.
    # It identifies the bug by WHERE it fires, which survives the harness change
    # that renames the sanitizer check (see verify.matches_reference).
    reference_log = Path(poc_path).parent / "repro.log"
    v = verify_poc(tag, out_dir, meta["fuzz_target"], poc_path, meta["crash_type"],
                   reference_log=reference_log if reference_log.is_file() else None)
    # Four-state, because "the binary would not load" must never be recorded as
    # "the bug is gone" -- that would corrupt the bug-survival rate the study
    # reports. Only a PROVEN clean execution counts as attrition.
    status_map = {
        "poc_crash": "ready",
        "no_crash": "dropped_bug_gone",
        "other_crash": "dropped_wrong_bug",
        # crashed, but no ARVO repro.log to say where the bug is: a label
        # cannot confirm it, so the target is not ready until checked by hand
        "crash_unverified": "unverified_no_reference",
        "did_not_run": "error_did_not_run",
    }
    result = {
        "target": target_dir.name,
        "image": tag,
        "fuzz_target": meta["fuzz_target"],
        "expected_signature": meta["crash_type"],
        "detected_signature": v.detected_signature,
        "verdict": v.status,
        "poc_crash": v.reproduced,
        "status": status_map.get(v.status, "error_did_not_run"),
        "deviations": meta.get("deviations", []),
    }
    (work / "verify.log").write_text(v.log)

    # Step 5 only for a target that is otherwise ready: a dropped one is not
    # used, so a second build would be wasted. It reuses step 3's build as
    # build 1, so it costs one build (two if build 2 needs its one-core retry).
    if v.status == "poc_crash" and not args.no_rebuild_check:
        logger.info("[5/5] double-rebuild check: building the same tree again the "
                    "way the optimized arm does")
        rec = rebuild_check.check_tree(entry, project_src, str(out_dir),
                                       cpus=cpus, memory=memory,
                                       first=attempts, first_source="prework-compile",
                                       scratch_dir=scratch / "snapshot")
        rec = rebuild_check.finish(rec, entry)
        (work / "rebuild_check.json").write_text(json.dumps(rec, indent=2))
        result["rebuild_check"] = {k: rec.get(k) for k in
                                   ("status", "reason", "builds", "error_lines",
                                    "recorded", "record_error") if k in rec}
        if rec["status"] in rebuild_check.BLOCKING:
            result["status"] = rec["status"]
        elif rec["status"] != rebuild_check.PASS:
            logger.warning("double-rebuild check inconclusive: %s", rec.get("reason"))
    (work / "prework_result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps(result, indent=2))

    if result["status"] in rebuild_check.BLOCKING:
        logger.error(
            "the PoC reproduces, but a second build of the same tree fails (%s): "
            "every optimized rebuild of a campaign would. See %s",
            result["rebuild_check"]["reason"], work / "rebuild_check.json")
        return EXIT_REBUILD_NOT_REPEATABLE
    if v.status == "poc_crash":
        return EXIT_OK
    if v.status == "did_not_run":
        logger.error(
            "PoC replay never executed -- this is an INFRASTRUCTURE failure, not "
            "evidence about the bug. See %s", work / "verify.log",
        )
        return EXIT_VERIFY_INFRA_FAILURE
    if v.status == "crash_unverified":
        logger.error("the PoC crashes, but there is no ARVO repro.log to locate the bug "
                     "by; not marked ready (%s). See %s", v.detected_signature,
                     work / "verify.log")
        return EXIT_UNVERIFIED_NO_REFERENCE
    return EXIT_BUG_GONE


if __name__ == "__main__":
    raise SystemExit(main())
