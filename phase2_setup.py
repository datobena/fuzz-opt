#!/usr/bin/env python3
"""Phase 2: Environment Setup.

For each CVE in the manifest:
1. Build baseline fuzzers (via ARVO if local_id present, else OSS-Fuzz)
2. Extract source and apply apply-fuzz-source-folds optimization
3. Build optimized fuzzers
4. Verify both variants reproduce the crash (if PoC available)
5. Download seed corpus

Supports two manifest formats:
- ARVO: entries have "local_id" → uses ARVO reproducer
- OSV:  entries have "vulnerable_commit"/"repo_url" → uses OSS-Fuzz helper.py
"""

import argparse
import functools
import fnmatch
import json
import logging
import os
import random
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import config
from prework import fb_ccache, upstream_ccache
from prework.prework_build import prework_image_for, rebuild_with_prework_image
from lib import tracked_git, source_scope, recorded_tree
from lib import corpus as corpus_util
from lib import cpu_ledger
from lib import docker_util

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)


class MutationAugmentationError(RuntimeError):
    """Mutation-augmented profiling could not be performed for a target.

    Raised when the mutation-capture step cannot run or yields no mutations while
    mutation-augmented profiling is required (config.PHASE2_MUTATION_REQUIRED).
    There is NO seed-only fall-back: the caller records the target as a phase-2
    failure (stage=mutation_augmentation) instead of optimizing on the seeds alone.
    """


class PrebuildFailedError(RuntimeError):
    """The harness could not freeze the fixed corpus or profile the baseline.

    Raised by optimize_and_build BEFORE any agent session starts. There is no
    agent fall-back: the optimizer never builds a corpus, runs the fuzzer, or
    profiles anything itself, so a round without the harness-built corpus and
    hotspot table ends here. The online loop records it as outcome
    ``prebuild-failed``; phase 2 records a setup failure (stage=profile_prebuild).

    ``stage`` names the step that failed (env, scripts, mutations, corpus,
    profile-run, libs, profile, hotspots, sanity, timeout, exception); the online loop
    stops an optimizer whose prebuild keeps failing at the same deterministic
    stage.
    """

    def __init__(self, reason: str, stage: str = ""):
        super().__init__(reason)
        self.stage = stage


class AgentNotRemovedError(RuntimeError):
    """The sandboxed session could not confirm its containers are gone.

    ``containers`` names them: the agent, or broker containers the stop could
    not remove. Either may still be editing or building in the source tree, so
    optimize_and_build raises this right after the session returns, before it
    diffs, builds, resets or retries anything there. A leftover agent once
    re-applied its edits after the harness reset the tree, and the next round
    committed them as its baseline. The online loop records the round and holds
    the trial's next round until the containers are confirmed gone; phase 2
    fails the target's setup.
    """

    def __init__(self, containers):
        self.containers = list(containers)
        super().__init__("optimizer container(s) still present after the session: "
                         + ", ".join(self.containers))


def _containers_left(result: dict) -> list[str]:
    """What a sandboxed session reports still running (sandbox/session.py);
    an unconfined session reports nothing."""
    left = list(result.get("broker_leftovers") or [])
    if result.get("agent_removed") is False:
        left.insert(0, result.get("agent_container") or "<agent>")
    return left


# Prebuild stages whose failure repeats identically every round: the same
# binary, scripts and source layout give the same result (libs: a shared library
# the target needs that the profiler image cannot be given). The others can be
# transient -- profile-run (the perf container, or a library probe, failed twice:
# docker, a busy host), timeout, corpus, mutations, exception -- and never stop
# an optimizer.
DETERMINISTIC_PREBUILD_STAGES = frozenset(
    {"env", "scripts", "libs", "profile", "hotspots", "sanity"})
TRANSIENT_PREBUILD_STAGES = frozenset(
    {"profile-run", "timeout", "corpus", "mutations", "exception"})


_SOURCE_FILE_SUFFIXES = {
    ".c", ".cc", ".cpp", ".cxx",
    ".h", ".hh", ".hpp", ".hxx",
}

_LOW_CONFIDENCE_PATTERNS = [
    "fallback static hotspot scan only",
    "build gate fails before a usable profiling binary can be built",
    "internal smoke-run: blocked",
    "internal smoke-run: `blocked`",
    "internal oss-fuzz build: failed",
    "internal oss-fuzz build: `failed`",
    "reached, heuristically",
    # NOTE: BLOCKED_LOW_CONFIDENCE is intentionally NOT a substring pattern here —
    # an honest "no qualifying fold" result often says "...not a
    # BLOCKED_LOW_CONFIDENCE..." to deny it, which must not be mis-flagged. The
    # genuine status is detected line-anchored in _emits_blocked_low_confidence().
]


def force_remove(path: str | Path):
    """Remove a directory that may contain root-owned files (from Docker).

    Tries regular rm first, falls back to docker-based removal so we
    never need an interactive sudo password prompt.
    """
    path = str(path)
    if not os.path.exists(path):
        return
    # Try normal removal first (works if we own the files)
    try:
        shutil.rmtree(path)
        return
    except PermissionError:
        pass
    # Use a lightweight Docker container to rm as root — no sudo needed
    subprocess.run(
        ["docker", "run", "--rm",
         "-v", f"{path}:/cleanup",
         "alpine:3.19",
         "rm", "-rf", "/cleanup"],
        capture_output=True, timeout=120,
    )
    # The mount point dir itself remains; remove it
    try:
        os.rmdir(path)
    except OSError:
        pass


# ---------------------------------------------------------------------------
# Manifest I/O
# ---------------------------------------------------------------------------

def load_manifest(path: str = config.MANIFEST_PATH) -> list[dict]:
    with open(path) as f:
        return json.load(f)


def save_manifest(manifest: list[dict], path: str = config.MANIFEST_PATH):
    with open(path, "w") as f:
        json.dump(manifest, f, indent=2)


def is_arvo_entry(entry: dict) -> bool:
    """Return True if the manifest entry uses the ARVO format."""
    return "local_id" in entry


def is_n132_entry(entry: dict) -> bool:
    """Return True for ARVO entries sourced from an n132/arvo prebuilt image.

    These are keyed by ARVO-Meta Monorail ids and carry an `image` field like
    `n132/arvo:<id>-vul`; they are built/optimized via the image's `arvo` /
    `arvo compile` contract instead of the OSS-Fuzz IssueTracker source-rebuild.
    """
    return "n132/arvo" in str(entry.get("image", ""))


def get_experiment_dir(experiment_id: str, entry: dict) -> str:
    cve_dir_name = f"{entry['project']}-{entry['cve']}"
    return os.path.join(config.RESULTS_DIR, experiment_id, cve_dir_name)


# ---------------------------------------------------------------------------
# OSV-path helpers  (original build pipeline)
# ---------------------------------------------------------------------------

def resolve_vulnerable_commit(entry: dict) -> str:
    """Resolve PARENT_OF: prefix to an actual commit SHA."""
    vc = entry["vulnerable_commit"]
    if not vc.startswith("PARENT_OF:"):
        return vc

    fixed = vc.split(":", 1)[1]
    repo_url = entry["repo_url"]

    with tempfile.TemporaryDirectory() as tmpdir:
        repo_dir = os.path.join(tmpdir, "repo")
        logger.info("Cloning %s to resolve parent of %s...", repo_url, fixed[:12])
        subprocess.run(
            ["git", "clone", "--no-checkout", repo_url, repo_dir],
            capture_output=True, check=True,
        )
        result = subprocess.run(
            ["git", "log", "--format=%H", "-n1", f"{fixed}~1"],
            cwd=repo_dir, capture_output=True, text=True,
        )
        parent = result.stdout.strip()
        if not parent:
            subprocess.run(
                ["git", "fetch", "origin", fixed],
                cwd=repo_dir, capture_output=True,
            )
            result = subprocess.run(
                ["git", "log", "--format=%H", "-n1", f"{fixed}~1"],
                cwd=repo_dir, capture_output=True, text=True,
            )
            parent = result.stdout.strip()

        if not parent:
            raise RuntimeError(f"Cannot resolve parent of {fixed} in {repo_url}")
        logger.info("Resolved vulnerable commit: %s", parent[:12])
        return parent


def resolve_oss_fuzz_project_commit(entry: dict) -> str:
    """Find the oss-fuzz project commit matching the vulnerable commit date."""
    project = entry["project"]
    repo_url = entry["repo_url"]
    vc = entry["vulnerable_commit"]

    with tempfile.TemporaryDirectory() as tmpdir:
        repo_dir = os.path.join(tmpdir, "repo")
        subprocess.run(
            ["git", "clone", "--no-checkout", repo_url, repo_dir],
            capture_output=True,
        )
        result = subprocess.run(
            ["git", "log", "--format=%aI", "-n1", vc],
            cwd=repo_dir, capture_output=True, text=True,
        )
        commit_date = result.stdout.strip()

    if not commit_date:
        logger.warning("Could not get date for commit %s, using HEAD", vc[:12])
        commit_date = datetime.now().isoformat()

    projects_dir = os.path.join("projects", project)
    result = subprocess.run(
        ["git", "log", f"--before={commit_date}", "-n1", "--format=%H",
         "--", projects_dir],
        cwd=config.OSS_FUZZ_DIR, capture_output=True, text=True,
    )
    oss_fuzz_commit = result.stdout.strip()

    if not oss_fuzz_commit:
        result = subprocess.run(
            ["git", "log", "-n1", "--format=%H", "--", projects_dir],
            cwd=config.OSS_FUZZ_DIR, capture_output=True, text=True,
        )
        oss_fuzz_commit = result.stdout.strip()

    return oss_fuzz_commit


def checkout_oss_fuzz_at_commit(project: str, oss_fuzz_commit: str):
    if not oss_fuzz_commit:
        logger.warning("No oss-fuzz commit for %s, using current HEAD", project)
        return
    projects_dir = os.path.join("projects", project)
    logger.info("Checking out oss-fuzz/%s at %s", projects_dir, oss_fuzz_commit[:12])
    subprocess.run(
        ["git", "checkout", oss_fuzz_commit, "--", projects_dir],
        cwd=config.OSS_FUZZ_DIR, capture_output=True, check=True,
    )


def restore_oss_fuzz_project(project: str):
    projects_dir = os.path.join("projects", project)
    subprocess.run(
        ["git", "checkout", "HEAD", "--", projects_dir],
        cwd=config.OSS_FUZZ_DIR, capture_output=True,
    )


def build_baseline_ossfuzz(entry: dict, experiment_dir: str) -> bool:
    """Build baseline fuzzer via OSS-Fuzz helper.py."""
    project = entry["project"]
    bin_dir = os.path.join(experiment_dir, "baseline", "bin")
    os.makedirs(bin_dir, exist_ok=True)

    logger.info("Building baseline for %s...", project)

    if not docker_util.build_image(project):
        logger.error("Failed to build image for %s", project)
        return False

    if not docker_util.build_fuzzers(project):
        logger.error("Failed to build fuzzers for %s", project)
        return False

    build_out = os.path.join(config.OSS_FUZZ_DIR, "build", "out", project)
    if os.path.isdir(build_out):
        _copy_build_output(build_out, bin_dir)
        logger.info("Copied baseline binaries to %s", bin_dir)
    else:
        logger.error("Build output not found at %s", build_out)
        return False

    return True


def extract_source_from_build(project: str, output_dir: str) -> bool:
    """Extract project source from Docker build container."""
    os.makedirs(output_dir, exist_ok=True)
    image_name = f"gcr.io/oss-fuzz/{project}"
    container_name = f"{project}_src_extract"

    result = subprocess.run(
        ["docker", "create", "--name", container_name, image_name],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        logger.error("Failed to create container for source extraction: %s",
                      result.stderr)
        return False

    try:
        subprocess.run(
            ["docker", "cp", f"{container_name}:/src/.", output_dir],
            check=True, capture_output=True,
        )
        logger.info("Extracted source to %s", output_dir)
        return True
    except subprocess.CalledProcessError as e:
        logger.error("Failed to extract source: %s", e)
        return False
    finally:
        subprocess.run(["docker", "rm", container_name], capture_output=True)


def extract_source_from_image(image: str, source_root: str) -> bool:
    """Extract /src from any prework-style builder image into <source_root>/src.

    Generic companion to extract_source_from_build (which is hardwired to
    gcr.io/oss-fuzz/<project>) and extract_source_from_arvo_image (gcr.io/oss-fuzz/
    <local_id>). Used by the FuzzBench path, whose entries carry an explicit
    prework image (bench-aflpp/<project>-arvo-<id>) rather than an ARVO id or a
    PoC. Copies /src to <source_root>/src -- the layout _find_project_source and
    the sandbox rebuild_fn expect (build.sh + <project>/ side by side under src/),
    so the same rebuild path the ARVO targets use compiles the optimizer's edits.
    """
    source_root = str(source_root)
    os.makedirs(source_root, exist_ok=True)
    cname = f"fbsrc_{abs(hash(image)) % 10_000_000}"
    subprocess.run(["docker", "rm", "-f", cname], capture_output=True)
    r = subprocess.run(["docker", "create", "--name", cname, image],
                       capture_output=True, text=True)
    if r.returncode != 0:
        logger.error("could not create container from %s: %s", image, (r.stderr or "")[-200:])
        return False
    try:
        # `:/src` (not `/src/.`) so it lands at <source_root>/src.
        subprocess.run(["docker", "cp", f"{cname}:/src", source_root],
                       check=True, capture_output=True)
        logger.info("Extracted /src from %s to %s/src", image, source_root)
        return True
    except subprocess.CalledProcessError as e:
        logger.error("source extract from %s failed: %s", image, e)
        return False
    finally:
        subprocess.run(["docker", "rm", "-f", cname], capture_output=True)


def prepare_optimized_project(project: str) -> str:
    """Copy project dir as <project>_opt. Returns opt project name."""
    opt_project = f"{project}_opt"
    base_dir = os.path.join(config.OSS_FUZZ_DIR, "projects", project)
    opt_dir = os.path.join(config.OSS_FUZZ_DIR, "projects", opt_project)
    if os.path.exists(opt_dir):
        shutil.rmtree(opt_dir)
    shutil.copytree(base_dir, opt_dir)
    logger.info("Created optimized project variant: %s", opt_project)
    return opt_project


def build_optimized_ossfuzz(
    entry: dict, experiment_dir: str, opt_project: str,
    source_dir: str | None = None,
    capture_log: bool = False,
) -> bool | tuple[bool, str]:
    """Build optimized fuzzer via OSS-Fuzz helper.py.

    Args:
        capture_log: If True, return (success, build_log) instead of just bool.
    """
    bin_dir = os.path.join(experiment_dir, "optimized", "bin")
    os.makedirs(bin_dir, exist_ok=True)

    logger.info("Building optimized variant for %s...", opt_project)

    if not docker_util.build_image(opt_project):
        logger.error("Failed to build image for %s", opt_project)
        if capture_log:
            return False, "Docker image build failed"
        return False

    if capture_log:
        success, log = docker_util.build_fuzzers(
            opt_project, source_path=source_dir, capture_log=True,
        )
    else:
        success = docker_util.build_fuzzers(opt_project, source_path=source_dir)
        log = ""

    if not success:
        logger.error("Failed to build optimized fuzzers for %s", opt_project)
        if capture_log:
            return False, log
        return False

    build_out = os.path.join(config.OSS_FUZZ_DIR, "build", "out", opt_project)
    if os.path.isdir(build_out):
        _copy_build_output(build_out, bin_dir)
        logger.info("Copied optimized binaries to %s", bin_dir)
        if capture_log:
            return True, log
        return True

    logger.error("Optimized build output not found at %s", build_out)
    if capture_log:
        return False, log + "\nBuild output directory not found"
    return False


# ---------------------------------------------------------------------------
# ARVO-path helpers
# ---------------------------------------------------------------------------

def _lazy_import_arvo():
    """Import ARVO module lazily (only when local_id entries exist)."""
    from lib import arvo as arvo_util
    return arvo_util


def copy_arvo_output(local_id: int, dest_dir: str) -> bool:
    arvo_util = _lazy_import_arvo()
    arvo_out = arvo_util.get_arvo_build_output(local_id)
    if not arvo_out.exists():
        logger.error("ARVO build output not found at %s", arvo_out)
        return False
    os.makedirs(dest_dir, exist_ok=True)
    _copy_build_output(str(arvo_out), dest_dir)
    logger.info("Copied ARVO build output to %s", dest_dir)
    return True


def extract_source_from_arvo_image(local_id: int, output_dir: str) -> bool:
    """Extract /src from an ARVO Docker image into output_dir.

    Fallback for when build_arvo_with_source_intercept returns an empty
    source tree (happens when the Dockerfile clones the source itself
    rather than it being listed as a srcmap component).
    """
    image_name = f"gcr.io/oss-fuzz/{local_id}"
    container_name = f"arvo_{local_id}_src_extract"

    # Remove stale container if any
    subprocess.run(["docker", "rm", container_name],
                   capture_output=True)

    result = subprocess.run(
        ["docker", "create", "--name", container_name, image_name],
        capture_output=True, text=True,
    )
    if result.returncode != 0:
        logger.error("Failed to create container from %s: %s",
                     image_name, result.stderr)
        return False

    try:
        subprocess.run(
            ["docker", "cp", f"{container_name}:/src/.", output_dir],
            check=True, capture_output=True,
        )
        logger.info("Extracted ARVO source from %s to %s", image_name, output_dir)
        return True
    except subprocess.CalledProcessError as e:
        logger.error("Failed to extract source from %s: %s", image_name, e)
        return False
    finally:
        subprocess.run(["docker", "rm", container_name], capture_output=True)


def rebuild_with_modified_source_arvo(
    local_id: int, issue: dict, source_dir: Path, dest_bin_dir: str,
    capture_log: bool = False,
) -> bool | tuple[bool, str]:
    """Rebuild using ARVO Docker image with modified source mounted.

    Args:
        capture_log: If True, return (success, build_log) tuple.
    """
    logger.info("Rebuilding with modified source for %s...", local_id)

    import arvo_reproducer
    from arvo_utils import OSS_OUT, OSS_WORK

    project_out = OSS_OUT / f"{local_id}_OUT"
    project_work = OSS_WORK / f"{local_id}_WORK"

    if project_out.exists():
        force_remove(project_out)
    if project_work.exists():
        force_remove(project_work)

    project_out.mkdir(exist_ok=True)
    project_work.mkdir(exist_ok=True)

    clone_prep_cmd = _make_arvo_clone_prep_cmd(
        source_dir=source_dir,
        state_dir=project_work,
    )
    prep_result = subprocess.run(clone_prep_cmd, capture_output=True, text=True)
    if prep_result.returncode != 0:
        build_log = (prep_result.stdout or "") + (prep_result.stderr or "")
        logger.error("Failed to prepare ARVO source clone for %s", local_id)
        if capture_log:
            return False, build_log
        return False

    cmd = _make_arvo_build_container_cmd(
        local_id=local_id,
        issue=issue,
        source_mount=project_work / "src-clone",
        out_dir=project_out,
        work_dir=project_work,
    )

    logger.info("Docker Run:\n%s", " ".join(cmd))
    result = subprocess.run(cmd, capture_output=True, text=True)
    build_log = result.stdout + result.stderr

    if result.returncode != 0:
        logger.error("Rebuild with modified source failed for %s", local_id)
        if capture_log:
            return False, build_log
        return False

    ok = copy_arvo_output(local_id, dest_bin_dir)
    if capture_log:
        return ok, build_log
    return ok


# ---------------------------------------------------------------------------
# n132/arvo prebuilt-image helpers (Monorail-id ARVO targets)
# ---------------------------------------------------------------------------

def _seed_corpus_is_real(experiment_dir: str | Path) -> bool:
    """True if the merged seed corpus has real (non-fallback) files."""
    merged = Path(experiment_dir) / "seed_corpus" / "merged"
    if not merged.is_dir():
        return False
    return any(
        p.is_file() and not p.name.startswith("seed_fallback")
        for p in merged.rglob("*")
    )


def _dir_has_real_corpus(d: str | Path) -> bool:
    d = Path(d)
    return d.is_dir() and any(
        p.is_file() and not p.name.startswith("seed_fallback")
        for p in d.rglob("*")
    )


def _phase2_corpus_source(experiment_dir: str | Path, entry: dict) -> tuple[Path, int]:
    """Resolve the corpus used for phase-2 profile/replay/optimize.

    Policy: use ONLY the seed corpus PROVIDED WITH THE PROJECT (the bundled
    ``<target>_seed_corpus.zip``) -- never the GCS accumulated public corpus. This
    matches what the phase-3 campaign actually starts from. Resolution order:

        seed_corpus/build  ->  bundled <target>_seed_corpus.zip  ->  local cache.

    Returns (corpus_dir, build_duration_secs); build_duration is always 0 -- phase-2
    now augments the seed corpus with captured mutations (see
    _prebuild_phase2_corpus_and_profile) rather than fuzz-generating from scratch.
    """
    ed = Path(experiment_dir)
    ft = entry.get("fuzz_target", "")

    # 1) bundled <target>_seed_corpus.zip: the gcr path pre-extracts it into
    #    seed_corpus/build; the n132 image path ships it in the extracted /out.
    if _dir_has_real_corpus(ed / "seed_corpus" / "build"):
        return ed / "seed_corpus" / "build", 0
    # 2) extract the bundled zip straight from the baseline /out if build/ was empty.
    if ft:
        zip_path = ed / "baseline" / "bin" / f"{ft}_seed_corpus.zip"
        if zip_path.is_file():
            bundled = ed / "seed_corpus" / "bundled"
            bundled.mkdir(parents=True, exist_ok=True)
            import zipfile
            try:
                with zipfile.ZipFile(zip_path) as zf:
                    for info in zf.infolist():
                        if not info.is_dir():
                            (bundled / Path(info.filename).name).write_bytes(
                                zf.read(info))
            except Exception as exc:
                logger.warning("bundled seed_corpus.zip extract failed: %s", exc)
            if _dir_has_real_corpus(bundled):
                return bundled, 0
    # 3) local corpus-cache fallback (also project-provided, not GCS) merged in.
    if _dir_has_real_corpus(ed / "seed_corpus" / "merged"):
        return ed / "seed_corpus" / "merged", 0
    # 4) nothing usable -> the merged dir (with its 1-byte fallback seed); the
    #    mutation-capture step still grows it into a real corpus.
    return ed / "seed_corpus" / "merged", 0


def _phase2_mutation_builder(entry: dict | None) -> tuple[str | None, str]:
    """Resolve (builder_image, compile_cmd) for the mutation-capture shim build.

    ARVO image paths only: n132/arvo images build via ``arvo compile``; the ARVO
    reproducer path uses ``gcr.io/oss-fuzz/<local_id>`` + ``compile``. Returns
    (None, "") when no ARVO builder image is available (e.g. an OSV entry), so the
    caller falls back to seed-only profiling.
    """
    if not entry:
        return None, ""
    # Under the AFL pipeline the shim is an AFL_CUSTOM_MUTATOR_LIBRARY .so loaded
    # at runtime by the PREWORK image's afl-fuzz -- see lib/afl_mutation_capture.
    # Returning an ARVO builder here would capture LIBFUZZER mutations and then
    # profile an AFL experiment against them: not a crash, just the wrong
    # workload, silently.
    if getattr(config, "PHASE2_SANDBOX", True):
        try:
            return prework_image_for(entry), "afl-custom-mutator"
        except ValueError:
            return None, ""
    image = str(entry.get("image") or "")
    if "n132/arvo" in image:
        return image, "arvo compile"
    local_id = entry.get("local_id")
    if local_id:
        return f"gcr.io/oss-fuzz/{local_id}", "compile"
    return None, ""


def _make_n132_build_container_cmd(
    image: str, source_mount: Path, out_dir: Path, work_dir: Path,
) -> list[str]:
    """`arvo compile` rebuild from a bind-mounted (modified) /src into /out.

    The n132/arvo image bakes SANITIZER/FUZZING_ENGINE, so no build env is
    needed; `arvo compile` runs the project's OSS-Fuzz build against /src.
    """
    return [
        "docker", "run", "--rm", "--privileged",
        "-v", f"{Path(source_mount)}:/src",
        "-v", f"{Path(out_dir)}:/out",
        "-v", f"{Path(work_dir)}:/work",
        image, "arvo", "compile",
    ]


def extract_n132_image(
    image: str, *, source_dir: Path, baseline_bin_dir: str, poc_dir: str,
    pull_timeout: int = 1200, run_timeout: int = 900,
) -> tuple[bool, str]:
    """Pull n132/arvo:<id>-vul; extract /src, /out, and the PoC; verify baseline.

    Source and baseline binaries are pulled out with `docker cp` so the host
    copies are owned by the invoking user (the optimizer must edit the source).
    The PoC is materialized and the baseline reproduce is checked by running the
    image's `arvo` contract. Returns (baseline_crashed, reproduce_log).
    """
    src_out = Path(source_dir) / "src"
    src_out.mkdir(parents=True, exist_ok=True)
    os.makedirs(baseline_bin_dir, exist_ok=True)
    os.makedirs(poc_dir, exist_ok=True)

    pull = subprocess.run(
        ["docker", "pull", image],
        capture_output=True, text=True, errors="replace", timeout=pull_timeout,
    )
    if pull.returncode != 0:
        return False, f"docker pull failed: {(pull.stderr or '')[-400:]}"

    # Reproduce + extract the PoC in one run: `arvo` runs /out/<target> /tmp/poc.
    poc_path = Path(poc_dir)
    subprocess.run(
        ["docker", "run", "--rm", "--privileged",
         "-v", f"{poc_path}:/pocout", "--entrypoint", "/bin/bash", image, "-lc",
         "arvo > /pocout/repro.log 2>&1; echo \"arvo_rc=$?\" >> /pocout/repro.log; "
         "cp /tmp/poc /pocout/poc_input 2>/dev/null || true; "
         "chmod a+rX /pocout/poc_input /pocout/repro.log 2>/dev/null || true"],
        capture_output=True, text=True, errors="replace", timeout=run_timeout,
    )
    repro_log = ""
    log_file = poc_path / "repro.log"
    if log_file.exists():
        repro_log = log_file.read_text(errors="replace")
    crashed = (
        "AddressSanitizer:" in repro_log
        or "ERROR: libFuzzer:" in repro_log
        or "SUMMARY:" in repro_log
        or "arvo_rc=1" in repro_log
    )

    # Extract /src and /out via docker cp (user-owned: editable + runnable).
    container = "n132_" + re.sub(r"[^a-zA-Z0-9_]", "_", image) + "_extract"
    subprocess.run(["docker", "rm", "-f", container], capture_output=True)
    create = subprocess.run(
        ["docker", "create", "--name", container, image],
        capture_output=True, text=True, errors="replace",
    )
    if create.returncode != 0:
        return crashed, repro_log + f"\ndocker create failed: {(create.stderr or '')[-300:]}"
    try:
        cp_src = subprocess.run(
            ["docker", "cp", f"{container}:/src/.", str(src_out)],
            capture_output=True, text=True, errors="replace",
        )
        cp_out = subprocess.run(
            ["docker", "cp", f"{container}:/out/.", baseline_bin_dir],
            capture_output=True, text=True, errors="replace",
        )
        if cp_src.returncode != 0 or cp_out.returncode != 0:
            repro_log += ("\ndocker cp failed: "
                          + (cp_src.stderr or "") + (cp_out.stderr or ""))[-400:]
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True)

    return crashed, repro_log


def rebuild_with_modified_source_n132(
    image: str, source_dir: Path, dest_bin_dir: str, capture_log: bool = False,
) -> bool | tuple[bool, str]:
    """Rebuild via `arvo compile` with the modified source bind-mounted at /src."""
    logger.info("Rebuilding (n132 arvo compile) for %s...", image)
    state = Path(tempfile.mkdtemp(prefix="n132-rebuild-"))
    try:
        prep = subprocess.run(
            _make_arvo_clone_prep_cmd(source_dir=source_dir, state_dir=state),
            capture_output=True, text=True, errors="replace",
        )
        if prep.returncode != 0:
            build_log = (prep.stdout or "") + (prep.stderr or "")
            logger.error("n132 source-clone prep failed for %s", image)
            return (False, build_log) if capture_log else False

        cmd = _make_n132_build_container_cmd(
            image, state / "src-clone", state / "out", state / "work",
        )
        logger.info("Docker Run:\n%s", " ".join(cmd))
        result = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
        build_log = (result.stdout or "") + (result.stderr or "")
        if result.returncode != 0:
            logger.error("n132 arvo compile failed for %s", image)
            return (False, build_log) if capture_log else False

        os.makedirs(dest_bin_dir, exist_ok=True)
        _copy_build_output(str(state / "out"), dest_bin_dir)
        return (True, build_log) if capture_log else True
    finally:
        force_remove(state)


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def _copy_build_output(src_dir: str, dst_dir: str):
    """Copy all files/dirs from src_dir to dst_dir."""
    os.makedirs(dst_dir, exist_ok=True)
    for item in os.listdir(src_dir):
        src = os.path.join(src_dir, item)
        dst = os.path.join(dst_dir, item)
        if os.path.isfile(src):
            shutil.copy2(src, dst)
        elif os.path.isdir(src):
            if os.path.exists(dst):
                shutil.rmtree(dst)
            shutil.copytree(src, dst)


def verify_poc_crash(
    bin_dir: str, fuzz_target: str, poc_path: str,
    timeout: int = config.QUICK_VERIFY_DURATION,
    cpu: int | None = None,
    image: str | None = None,
) -> bool:
    """Run the fuzzer with the PoC input and check for a crash.

    ``cpu`` pins the replay to one core. Callers inside an online campaign pass
    the optimizer's profile core so the check cannot land on a core running a
    fuzzing trial; left None it is unpinned, which is fine for offline phase-2
    use where nothing else is competing.

    ``image`` is the runtime to replay in; it must be able to LOAD the binary,
    not merely run something. Targets built with -stdlib=libc++ link against
    libc++.so.1, which base-runner does not ship -- the binary then dies with
    "error while loading shared libraries" and, since that is not a sanitizer
    report, this returns False. That reads identically to "the bug is gone" and
    would silently exclude a healthy target, so every caller holding a prework
    image should pass it.
    """
    runner = image or "gcr.io/oss-fuzz-base/base-runner"
    fuzzer_path = os.path.join(bin_dir, fuzz_target)
    if not os.path.isfile(fuzzer_path):
        logger.warning("Fuzzer binary not found: %s", fuzzer_path)
        return False

    # Tolerant: a bin dir written by an in-container `compile` through a bind
    # mount is root-owned, so chmod raises EPERM for a non-root orchestrator even
    # though the build already set 0755. The binary runs inside a container as
    # root regardless, so the mode on the host only has to be readable.
    try:
        os.chmod(fuzzer_path, 0o755)
    except OSError as e:
        logger.debug("chmod %s skipped: %s", fuzzer_path, e)

    # Absolutized: docker reads a RELATIVE -v source as a named volume, silently
    # mounting an empty one instead of the file. The PoC then "does not crash",
    # which is indistinguishable from the optimization having removed the bug.
    bin_dir = os.path.abspath(bin_dir)
    poc_path = os.path.abspath(poc_path)

    cmd = ["docker", "run", "--rm", "--privileged"]
    if cpu is not None:
        cmd += ["--cpuset-cpus", str(cpu)]
    cmd += [
        "--memory", config.MEMORY_LIMIT,
        "-v", f"{bin_dir}:/out:ro",
        "-v", f"{poc_path}:/testcase:ro",
        runner,
        "/bin/bash", "-c",
        f"timeout {timeout} /out/{fuzz_target} /testcase 2>&1; exit 0",
    ]

    try:
        result = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout + 30,
        )
        output = result.stdout + result.stderr
        crash_indicators = [
            "SUMMARY:", "AddressSanitizer", "ERROR:", "SEGV",
            "heap-buffer-overflow", "stack-buffer-overflow",
            "use-after-free", "double-free", "buffer-overflow",
        ]
        for indicator in crash_indicators:
            if indicator in output:
                logger.info("PoC verification: crash detected (%s)", indicator)
                return True

        logger.warning("PoC verification: no crash detected")
        return False
    except subprocess.TimeoutExpired:
        logger.warning("PoC verification: timed out after %ds", timeout)
        return False
    except Exception as e:
        logger.error("PoC verification failed: %s", e)
        return False


def verify_crash_reproduction(entry: dict, experiment_dir: str) -> dict[str, bool]:
    """Verify both baseline and optimized fuzzer binaries exist."""
    results = {"baseline": False, "optimized": False}
    fuzz_target = entry.get("fuzz_target", "")

    if not fuzz_target:
        logger.warning("No fuzz target specified, skipping verification")
        return results

    for variant in ["baseline", "optimized"]:
        bin_dir = os.path.join(experiment_dir, variant, "bin")
        fuzzer_path = os.path.join(bin_dir, fuzz_target)
        if os.path.isfile(fuzzer_path):
            logger.info("%s/%s fuzzer binary exists", variant, fuzz_target)
            results[variant] = True
        else:
            logger.warning("%s/%s fuzzer binary not found", variant, fuzz_target)

    return results


def _find_harness_source(source_dir: str, fuzz_target: str) -> str:
    """Find the harness source file in the source tree.

    Searches for files containing LLVMFuzzerTestOneInput in source_dir
    and its parent directory. Returns the path relative to source_dir,
    or the fuzz_target name as-is if not found.
    """
    # Search in source_dir and one level up (harness may be alongside project dir)
    search_dirs = [source_dir]
    parent = os.path.dirname(source_dir)
    if parent and parent != source_dir:
        search_dirs.append(parent)

    candidates = []
    for search_dir in search_dirs:
        try:
            result = subprocess.run(
                ["grep", "-rl", "LLVMFuzzerTestOneInput", "."],
                cwd=search_dir, capture_output=True, text=True, timeout=30,
            )
        except subprocess.TimeoutExpired:
            continue
        if result.returncode != 0 or not result.stdout.strip():
            continue

        for line in result.stdout.strip().split("\n"):
            line = line.strip()
            if not line:
                continue
            if any(skip in line for skip in [
                "aflplusplus", "libfuzzer", "honggfuzz", ".git/",
                "compiler-rt", "FuzzerMain", "FuzzerLoop",
                "aflpp_driver", "fuzztest", "centipede", "/puzzles/",
            ]):
                continue
            # Convert to path relative to source_dir
            full = os.path.normpath(os.path.join(search_dir, line))
            rel = os.path.relpath(full, source_dir)
            candidates.append(rel)

    if not candidates:
        logger.warning("Could not find LLVMFuzzerTestOneInput for %s", fuzz_target)
        return fuzz_target

    # Try to match by fuzz_target binary name
    target_lower = fuzz_target.lower()
    core_parts = target_lower.replace("_fuzzer", "").replace("fuzz_", "").split("_")

    # Exact filename match first
    for c in candidates:
        basename = os.path.basename(c).lower()
        bare = basename.replace(".c", "").replace(".cc", "").replace(".cpp", "")
        if fuzz_target.lower() in basename or bare == target_lower:
            logger.info("Found harness source (exact match): %s", c)
            return c

    # Partial match on core name parts
    for c in candidates:
        c_lower = c.lower()
        if any(part in c_lower for part in core_parts if len(part) > 3):
            logger.info("Found harness source (partial match): %s", c)
            return c

    # If only one candidate, use it
    if len(candidates) == 1:
        logger.info("Found single harness source: %s", candidates[0])
        return candidates[0]

    # Multiple candidates — log them and return the first
    logger.info("Multiple harness candidates for %s: %s", fuzz_target, candidates[:5])
    return candidates[0]


def _is_infra_build_error(build_log: str) -> bool:
    """Check if the build error is infrastructure-related (not code)."""
    infra_patterns = [
        "No such file or directory",
        "No rule to make target",
        "command not found",
        "Permission denied",
        "docker",
        "Could not resolve host",
        "fatal: repository",
    ]
    # Look at the last 50 lines for the actual error
    tail = "\n".join(build_log.strip().split("\n")[-50:])
    # Only flag as infra if there are NO compiler errors in the log
    has_compiler_error = any(
        pat in build_log
        for pat in [": error:", ": fatal error:", "undefined reference"]
    )
    if has_compiler_error:
        return False
    return any(pat in tail for pat in infra_patterns)


# Libtool bookkeeping. These are the MAKE TARGETS whose outputs live in .libs/;
# deleting the outputs while leaving these behind makes `make` believe the
# library is up to date, skip rebuilding it, and then fail when something links
# against the .so that is no longer there.
# `.lo` is libtool's per-object stub and `.la`/`.lai` its library bookkeeping.
# All three are MAKE TARGETS whose real outputs live in .libs/. Deleting the
# outputs while leaving any of these behind makes `make` believe that target is
# up to date, skip it, and then fail when the link needs the file that is gone.
_LIBTOOL_META = ("*.la", "*.lai", "*.lo")
_ARTIFACT_PATTERNS = ("*.o", "*.a", "*.so", "*.so.*", "*.dylib") + _LIBTOOL_META


def _clean_build_artifacts(source_dir: str):
    """Remove build artifacts from a source tree, CONSISTENTLY.

    Consistency is the whole point. The previous version matched with
    ``fname.endswith(pattern.lstrip("*"))``, and ``"*.so.*".lstrip("*")`` strips
    only the LEADING asterisk -- leaving the literal suffix ".so.*", which no
    real filename ends with. So it deleted ``liblcms2.so`` and ``liblcms2.a``
    but kept ``liblcms2.so.2``, ``liblcms2.so.2.0.8`` and ``liblcms2.la``.
    Autotools then skipped rebuilding the library (its .la target looked
    satisfied) and the utilities failed to link against the deleted .so. Every
    online round for lcms failed this way, indefinitely and identically.

    Removing a SUBSET of a build is worse than removing none of it: a fully
    stale tree rebuilds, a half-deleted one cannot.
    """
    # 1. "build"/"_build" dirs FIRST, before the object sweep below strips the
    #    .o/.a that tell an OUTPUT dir apart from a shipped SOURCE dir. A dir with
    #    that name can be either, and neither name nor depth decides it:
    #      * mruby generates build/ output at the root AND ships
    #        lib/mruby/build/{load_gems,command}.rb (nested source);
    #      * php-src ships build/{*.m4,config-stubs} at the ROOT -- the autoconf
    #        macros ./buildconf needs; deleting it fails every rebuild with
    #        "cannot open build/*.m4 / ./configure: No such file or directory".
    #    Decide by CONTENT: remove only a dir that holds compiled artifacts and NO
    #    build-system source inputs. A shipped macro/script dir (php) or a nested
    #    .rb source dir (mruby) has no objects (or has source inputs) and is spared.
    _SRC_INPUT_EXT = (".m4", ".ac", ".am")
    _SRC_INPUT_NAME = ("config-stubs", "configure.ac", "Makefile.am")
    _COMPILED_EXT = (".o", ".a", ".so", ".lo", ".la", ".dylib")
    def _classify(path: str):
        has_src = has_obj = False
        for _r, _d, _fs in os.walk(path):
            for fn in _fs:
                if fn.endswith(_SRC_INPUT_EXT) or fn in _SRC_INPUT_NAME:
                    has_src = True
                elif fn.endswith(_COMPILED_EXT) or ".so." in fn:
                    has_obj = True
            if has_src and has_obj:
                break
        return has_src, has_obj
    for root, dirs, _files in os.walk(source_dir, topdown=True):
        for name in [n for n in dirs if n in ("build", "_build")]:
            d = os.path.join(root, name)
            dirs.remove(name)  # never descend into a build dir, kept or removed
            if os.path.islink(d):
                continue
            has_src, has_obj = _classify(d)
            if has_obj and not has_src:
                subprocess.run(["rm", "-rf", d], capture_output=True)
    # 2. Scattered object/library artifacts anywhere else in the tree.
    for root, _dirs, files in os.walk(source_dir):
        for fname in files:
            if fname.startswith("llvm-"):
                continue
            if any(fnmatch.fnmatch(fname, pat) for pat in _ARTIFACT_PATTERNS):
                try:
                    os.remove(os.path.join(root, fname))
                except OSError:
                    pass
    # 3. .libs holds libtool's real outputs; drop it wholesale so the next make
    #    regenerates library and symlinks together.
    for root, dirs, _files in os.walk(source_dir):
        if ".libs" in dirs:
            subprocess.run(["rm", "-rf", os.path.join(root, ".libs")],
                           capture_output=True)
    # 4. CMake/ninja cache names never collide with source, so purge them anywhere.
    for cache_name in ["cachedObjs", "CMakeCache.txt", "CMakeFiles"]:
        for root, dirs, _files in os.walk(source_dir):
            if cache_name in dirs:
                subprocess.run(["rm", "-rf", os.path.join(root, cache_name)],
                               capture_output=True)


def _project_workdir_from_dockerfile(project: str) -> str:
    """Resolve the effective project workdir used by OSS-Fuzz helper.py."""
    dockerfile = (
        Path(config.OSS_FUZZ_DIR) / "projects" / project / "Dockerfile"
    )
    workdir = "/src"
    if not dockerfile.exists():
        return workdir

    for raw_line in dockerfile.read_text().splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line.upper().startswith("WORKDIR "):
            continue
        value = line.split(None, 1)[1].strip().strip("'\"")
        value = value.replace("${SRC}", "/src").replace("$SRC", "/src")
        if value.startswith("/"):
            workdir = os.path.normpath(value)
        else:
            workdir = os.path.normpath(os.path.join(workdir, value))

    return workdir


def _phase2_fixed_corpus_dir(diff_output_dir: str | Path) -> Path:
    """Path of the fixed tuning snapshot used for profiling and internal replay."""
    return Path(diff_output_dir) / "profiles" / "fixed_corpus"


def _cap_corpus_dir(corpus_dir: Path, experiment_dir: Path, cap: int) -> Path:
    """Return a dir holding at most ``cap`` files from ``corpus_dir`` (deterministic
    first-N by sorted name). Used to bound the optimizer's profiling/validation
    corpus so each docker step (crash-filter, replay) completes within the agent's
    600s tool-timeout — large corpora (e.g. selinux ~14k) otherwise force the agent
    to background docker and yield in headless single-turn mode. The authoritative
    replay comparison is measured separately on the FULL corpus.
    """
    corpus_dir = Path(corpus_dir)
    files = sorted(p for p in corpus_dir.glob("*") if p.is_file())
    if len(files) <= cap:
        return corpus_dir
    capped = Path(experiment_dir) / "seed_corpus" / f"capped_{cap}"
    capped.mkdir(parents=True, exist_ok=True)
    for old in capped.glob("*"):
        if old.is_file():
            old.unlink()
    for p in files[:cap]:
        shutil.copy2(p, capped / p.name)
    logger.info("Capped optimizer corpus: %d -> %d files (%s)",
                len(files), cap, capped)
    return capped


def _make_phase2_profile_env(
    experiment_dir: str | Path,
    diff_output_dir: str | Path,
    out_dir: str | Path,
    *,
    profile_cpu: int | None = None,
    baseline_profile_duration: int | None = None,
    refresh_profile_duration: int | None = None,
    corpus_build_duration: int | None = None,
    corpus_dir: str | Path | None = None,
    entry: dict | None = None,
    baseline_out_dir: str | Path | None = None,
) -> dict[str, str]:
    """Build env vars for profile-once-fuzz-folds phase-2 optimization.

    The harness prebuild (_prebuild_phase2_corpus_and_profile) freezes ONE fixed
    corpus and profiles the baseline once on a replay of it; the skill then
    iterates hotspots with a replay-timing gate (no re-profiling, and it never
    builds a corpus or profiles itself). ``baseline_profile_duration`` /
    ``refresh_profile_duration`` are still accepted because the orchestrator
    passes them by introspection, but they are unused here: there is no baseline
    profile window and no refresh profile in this loop.
    """
    experiment_dir = Path(experiment_dir)
    diff_output_dir = Path(diff_output_dir)
    profiles_dir = diff_output_dir / "profiles"
    profiles_dir.mkdir(parents=True, exist_ok=True)

    if profile_cpu is None:
        reserved_cores = getattr(config, "RESERVED_CORES", 1)
        profile_cpu = max(int(reserved_cores) - 1, 0)
    # Resolve the phase-2 corpus per policy (GCS -> bundled -> 1h-generate) when an
    # entry is supplied; an explicit corpus_dir / corpus_build_duration still wins.
    if entry is not None and (corpus_dir is None or corpus_build_duration is None):
        resolved_dir, resolved_dur = _phase2_corpus_source(experiment_dir, entry)
        if corpus_dir is None:
            corpus_dir = resolved_dir
        if corpus_build_duration is None:
            corpus_build_duration = resolved_dur
    if corpus_dir is None:
        corpus_dir = experiment_dir / "seed_corpus" / "merged"
    if corpus_build_duration is None:
        corpus_build_duration = int(
            getattr(config, "PHASE2_CORPUS_BUILD_DURATION_SECS", 3600)
        )

    # Optional cap on the optimizer's profiling/validation corpus so every docker
    # step stays under the agent's tool-timeout (see _cap_corpus_dir). Reported
    # replay speedups are still measured on the full corpus, separately.
    _max_files = os.environ.get("FUZZ_SOURCE_FOLDS_MAX_CORPUS_FILES")
    if _max_files:
        try:
            _cap = int(_max_files)
        except ValueError:
            _cap = 0
        if _cap > 0:
            corpus_dir = _cap_corpus_dir(Path(corpus_dir), experiment_dir, _cap)

    env = {
        "FUZZ_SOURCE_FOLDS_CORPUS_DIR": str(corpus_dir),
        # Fixed corpus: the harness prebuild freezes a flat snapshot here once
        # (build_corpus.py, or the round's tuning mutations). The single profile
        # and internal replay use this exact set. Online final replay uses a
        # separate host-held-out partition, never this tuning directory.
        "FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR": str(
            _phase2_fixed_corpus_dir(diff_output_dir)
        ),
        "FUZZ_SOURCE_FOLDS_CORPUS_BUILD_DURATION": str(corpus_build_duration),
        "FUZZ_SOURCE_FOLDS_OUT_DIR": str(Path(out_dir)),
        "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": str(profiles_dir),
        "FUZZ_SOURCE_FOLDS_PROFILE_CPU": str(profile_cpu),
        "FUZZ_SOURCE_FOLDS_REPLAY_REPEATS": str(
            int(getattr(config, "PHASE2_REPLAY_REPEATS", 3))
        ),
        # Time-budget corpus sizing. Harness-side only: the prebuild reads the
        # config value directly; nothing in the agent builds a corpus.
        "FUZZ_SOURCE_FOLDS_CORPUS_REPLAY_BUDGET": str(
            int(getattr(config, "PHASE2_CORPUS_REPLAY_BUDGET_SECS", 1800))
        ),
    }
    # Baseline binary: used to grow the corpus, take the one profile, anchor the
    # baseline internal replay time. Online rounds pass only their tuning
    # partition here; final replay on held-out inputs is a separate host gate.
    if baseline_out_dir is not None:
        env["FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR"] = str(Path(baseline_out_dir))

    # Mutation-augmented profiling: when enabled and an ARVO builder image is
    # available, the prebuild captures the mutations libFuzzer generates from the
    # seed corpus and profiles + gates on seed+mutations (see
    # _prebuild_phase2_corpus_and_profile). Absent these vars it stays seed-only.
    if getattr(config, "PHASE2_MUTATION_ENABLED", False) and entry is not None:
        mut_image, mut_compile = _phase2_mutation_builder(entry)
        if mut_image:
            env["FUZZ_SOURCE_FOLDS_MUTATION_IMAGE"] = mut_image
            env["FUZZ_SOURCE_FOLDS_MUTATION_COMPILE_CMD"] = mut_compile
            env["FUZZ_SOURCE_FOLDS_MUTATION_SANITIZER"] = "address"
            env["FUZZ_SOURCE_FOLDS_MUTATION_CAP"] = str(
                int(getattr(config, "PHASE2_MUTATION_CAP", 30000)))
            env["FUZZ_SOURCE_FOLDS_MUTATION_DURATION"] = str(
                int(getattr(config, "PHASE2_MUTATION_DURATION_SECS", 120)))
            env["FUZZ_SOURCE_FOLDS_MUTATION_EVERY"] = str(
                int(getattr(config, "PHASE2_MUTATION_EVERY", 1)))
    return env


def _augment_corpus_with_mutations(env: dict[str, str], fuzz_target: str) -> str | None:
    """Capture mutations from the seed corpus and return a combined seed+mutations dir.

    Builds a shim-instrumented target (custom-mutator that saves every mutation),
    fuzzes it from the seed corpus, freezes the captured mutations, and writes a
    combined ``corpus_combined`` dir (seeds + mutations). That combined set becomes
    the fixed corpus that is profiled AND used as the replay-timing gate, so the
    optimizer targets the hotspots of the real fuzzing workload.

    Mutation-augmented profiling is the required, non-optional path. When it cannot
    be performed -- no ARVO builder image, import/capture failure, or 0 mutations
    captured -- and config.PHASE2_MUTATION_REQUIRED is set (the default), this
    raises MutationAugmentationError so the caller HARD-FAILS the target rather than
    silently falling back to seed-only profiling. Returns the combined corpus path
    on success. Only when mutation is explicitly not required (legacy opt-out) does
    it return None to signal a seed-only corpus.
    """
    mutation_enabled = bool(getattr(config, "PHASE2_MUTATION_ENABLED", False))
    mutation_required = mutation_enabled and bool(
        getattr(config, "PHASE2_MUTATION_REQUIRED", True))

    # Live capture: the online loop's trials already dumped mutations while
    # fuzzing, so re-fuzzing here would regenerate work that has been done --
    # ~600s per round, ~4h per target over a 24h run. Reuse them and skip
    # straight to combining.
    #
    # Mutations ONLY, no queue. The shim samples in afl_custom_post_process,
    # i.e. every input right before it executes, so the batch is already a
    # uniform sample of what the fuzzer runs -- queue-derived work included, at
    # its real weight. Adding the queue on top put each entry in once,
    # unweighted, although AFL rarely executes a queue entry as-is: 7-20% of the
    # mbedtls corpus, ~50% of php-src's, all of it skewing the profile and the
    # gate toward deep inputs the fuzzer seldom runs.
    prebuilt = env.get("FUZZ_SOURCE_FOLDS_PREBUILT_MUTATIONS")
    if prebuilt and _dir_has_files(prebuilt):
        n = sum(1 for _ in Path(prebuilt).rglob("*") if _.is_file())
        logger.info("reusing %d live-captured mutations from %s (no re-fuzz, "
                    "no queue)", n, prebuilt)
        return _combine_seed_and_mutations(env, Path(prebuilt), include_seeds=False)

    def _fail(msg: str, exc: Exception | None = None):
        """Hard-fail when required, else fall back to seed-only (return None)."""
        if mutation_required:
            raise MutationAugmentationError(msg + "; no seed-only fall-back") from exc
        logger.warning("%s; seed-only profiling", msg)
        return None

    image = env.get("FUZZ_SOURCE_FOLDS_MUTATION_IMAGE")
    seed_dir = env.get("FUZZ_SOURCE_FOLDS_CORPUS_DIR")
    profile_root = env.get("FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR")
    if not (image and seed_dir and profile_root):
        return _fail("mutation-augmented profiling unavailable: no ARVO builder "
                     f"image for this target (image={image!r})")
    try:
        import mutation_capture
    except Exception as exc:  # noqa: BLE001
        return _fail(f"mutation_capture import failed ({exc})", exc)

    profiles = Path(profile_root)
    cap = int(env.get("FUZZ_SOURCE_FOLDS_MUTATION_CAP", "30000"))
    duration = int(env.get("FUZZ_SOURCE_FOLDS_MUTATION_DURATION", "600"))
    every = int(env.get("FUZZ_SOURCE_FOLDS_MUTATION_EVERY", "1"))
    # Reservoir-sample the whole run (uniform) by default; set to 0 for the legacy
    # first-N prefix (biased to the opening of the run, but early-exits faster).
    reservoir = env.get("FUZZ_SOURCE_FOLDS_MUTATION_RESERVOIR", "1") not in ("0", "false", "False", "")
    # Guaranteed one-pass over the seed queue so every input is represented >=1x
    # (queue_depth mutations each, libFuzzer mutate_depth=5).
    guarantee_queue = env.get("FUZZ_SOURCE_FOLDS_MUTATION_QUEUE_PASS", "1") not in ("0", "false", "False", "")
    queue_depth = int(env.get("FUZZ_SOURCE_FOLDS_MUTATION_QUEUE_DEPTH", "5"))
    # Run for max(duration, time_for_one_queue) so slow/large-queue targets get >=1 full pass.
    ensure_one_queue_pass = env.get("FUZZ_SOURCE_FOLDS_MUTATION_ENSURE_QUEUE_PASS", "1") not in ("0", "false", "False", "")
    sanitizer = env.get("FUZZ_SOURCE_FOLDS_MUTATION_SANITIZER", "address")
    compile_cmd = env.get("FUZZ_SOURCE_FOLDS_MUTATION_COMPILE_CMD", "compile")
    cpu = int(env.get("FUZZ_SOURCE_FOLDS_PROFILE_CPU", "0") or 0)
    seed = int(getattr(config, "BASE_SEED", 1337))

    try:
        logger.info("Phase-2 mutation capture: shim-build %s, generate <=%d mutations "
                    "(%ss) for %s", image, cap, duration, fuzz_target)
        frozen_dir, meta = mutation_capture.run_mutation_capture(
            image=image, shim_src=mutation_capture.SHIM_SRC_DEFAULT,
            gen_out_dir=profiles / "mutgen", seed_corpus_dir=seed_dir,
            work_corpus_dir=profiles / "gen_corpus", mut_raw_dir=profiles / "mutations_raw",
            frozen_dir=profiles / "mutations", fuzz_target=fuzz_target,
            duration=duration, seed=seed, cap=cap, every=every, reservoir=reservoir,
            guarantee_queue=guarantee_queue, queue_depth=queue_depth,
            ensure_one_queue_pass=ensure_one_queue_pass,
            cpu=cpu, sanitizer=sanitizer, compile_cmd=compile_cmd,
            build_timeout=int(getattr(config, "PHASE2_CRASH_FILTER_TIMEOUT_SECS", 3600)),
        )
    except MutationAugmentationError:
        raise
    except Exception as exc:  # noqa: BLE001
        return _fail(f"mutation capture failed ({exc})", exc)

    # A capture that ran but produced no mutations is NOT a usable mutation profile
    # (it would degrade to seed-only). Hard-fail when required.
    mut_files = [p for p in sorted(Path(frozen_dir).rglob("*")) if p.is_file()]
    if not mut_files:
        return _fail(f"mutation capture produced 0 mutations for {fuzz_target} "
                     f"(meta={meta})")

    return _combine_seed_and_mutations(env, Path(frozen_dir))


# Characters a flattened input name keeps: the set the broker names crashing
# inputs in (sandbox.broker._SAFE_NAME_RE). Any other becomes "_".
_UNSAFE_NAME_CHARS = re.compile(r"[^A-Za-z0-9_.,:+=-]")
_NAME_MAX = 255                         # bytes in one file name (Linux NAME_MAX)


def _flat_names(files) -> list[tuple[Path, str]]:
    """Each file with the flat name it is copied under: its OWN name (unsafe
    characters as "_"), plus a "__2", "__3", ... suffix only where an earlier
    file already took that name. Deterministic in ``files`` order, so an input
    keeps one name from the round's corpus through every copy, crash scan and
    report. (Corpora used to be renumbered seed_/mut_/unit_ at each copy, so a
    reported input name matched nothing the agent could see.)"""
    used, out = set(), []
    for p in files:
        base = _UNSAFE_NAME_CHARS.sub("_", p.name)
        # ASCII after the substitution, so characters are bytes: cut the base so
        # base + suffix stays within the 255-byte filename limit.
        name, k = base[:_NAME_MAX], 1
        while name in used:
            k += 1
            suffix = f"__{k}"
            name = base[:_NAME_MAX - len(suffix)] + suffix
        used.add(name)
        out.append((p, name))
    return out


def _combine_seed_and_mutations(env: dict[str, str], mutations_dir: Path,
                                *, include_seeds: bool = True) -> str | None:
    """Flatten supplied seeds + mutations for profiling and internal replay,
    each under its own name (_flat_names; seeds keep theirs on a clash).

    The online loop supplies only its tuning partition. Its final host replay
    gate uses a separate held-out partition that never enters this directory.
    Standalone phase 2 retains its existing single-corpus behavior.

    ``include_seeds=False`` (the online loop's live capture) leaves the seed dir
    out, so the corpus is the mutations alone.
    """
    profiles = Path(env["FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR"])
    seed_dir = env.get("FUZZ_SOURCE_FOLDS_CORPUS_DIR", "") if include_seeds else ""
    mut_files = [p for p in sorted(Path(mutations_dir).rglob("*")) if p.is_file()]
    if not mut_files:
        return None

    combined = profiles / "corpus_combined"
    if combined.exists():
        shutil.rmtree(combined, ignore_errors=True)
    combined.mkdir(parents=True, exist_ok=True)
    seed_files = ([p for p in sorted(Path(seed_dir).rglob("*")) if p.is_file()]
                  if seed_dir else [])
    for src, name in _flat_names(seed_files + mut_files):
        shutil.copy2(src, combined / name)
    n, m = len(seed_files), len(mut_files)
    logger.info("Phase-2 combined corpus: %d seeds + %d mutations = %d files (%s)",
                n, m, n + m, combined)
    env["FUZZ_SOURCE_FOLDS_CORPUS_DIR"] = str(combined)
    return str(combined)


PREBUILD_FAILURE_KEY = "PHASE2_PREBUILD_FAILURE"
PREBUILD_STAGE_KEY = "PHASE2_PREBUILD_FAILURE_STAGE"
PREBUILD_STATUS_FILE = "prebuild_status.json"


def _prebuild_result(env: dict[str, str], ok: bool, stage: str, reason: str) -> bool:
    """Record the prebuild verdict: log it, keep the reason in ``env`` for the
    caller (optimize_and_build raises PrebuildFailedError with it), and write
    ``<profiles>/prebuild_status.json`` so a round's artifacts say why it ended.
    Returns ``ok``."""
    if ok:
        env.pop(PREBUILD_FAILURE_KEY, None)
        env.pop(PREBUILD_STAGE_KEY, None)
        env["FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS"] = "1"
        logger.info("Phase-2 prebuild complete (%s): fixed corpus + profile + "
                    "hotspot table ready.", reason)
    else:
        env[PREBUILD_FAILURE_KEY] = f"{stage}: {reason}"
        env[PREBUILD_STAGE_KEY] = stage
        env.pop("FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS", None)
        logger.error("Phase-2 prebuild FAILED at %s: %s -- no optimizer agent will "
                     "run for this round (the agent never builds a corpus, fuzzes, "
                     "or profiles on its own).", stage, reason)
    root = env.get("FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR")
    if root:
        try:
            Path(root).mkdir(parents=True, exist_ok=True)
            (Path(root) / PREBUILD_STATUS_FILE).write_text(json.dumps(
                {"ok": ok, "stage": stage, "reason": reason, "time": time.time()},
                indent=2))
        except OSError as e:
            logger.warning("could not write %s: %s", PREBUILD_STATUS_FILE, e)
    return ok


def _prebuild_phase2_corpus_and_profile(env: dict[str, str], fuzz_target: str) -> bool:
    """Freeze the fixed corpus and profile the baseline IN THE HARNESS, before
    the optimizer agent runs, and hand the agent the ready artifacts.

    Why: the optimizer is a single-turn ``claude -p`` agent with a ~600s per-tool
    timeout, and these steps are deterministic infrastructure that need no LLM.
    The harness (which is not turn-limited) runs them on the FULL corpus and
    writes the frozen snapshot + profile (incl. hotspots.txt/json) to the dirs the
    skill reads, then sets ``FUZZ_SOURCE_FOLDS_PREBUILT_CORPUS=1``.

    REQUIRED, not best-effort: on any failure (missing env or scripts, corpus,
    crash filter, profile, hotspot table, sample-count sanity check, timeout,
    exception) it records the reason (``env[PREBUILD_FAILURE_KEY]`` and
    ``prebuild_status.json``) and returns False, and the caller must NOT start
    the agent -- the agent has no fall-back that builds a corpus or profiles.
    MutationAugmentationError still propagates (its own outcome). Returns True
    when the prebuilt artifacts are ready.
    """
    baseline_out = env.get("FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR")
    corpus_dir = env.get("FUZZ_SOURCE_FOLDS_CORPUS_DIR")
    fixed_dir = env.get("FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR")
    profile_root = env.get("FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR")
    missing = [k for k, v in (("FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR", baseline_out),
                              ("FUZZ_SOURCE_FOLDS_CORPUS_DIR", corpus_dir),
                              ("FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR", fixed_dir),
                              ("FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR", profile_root))
               if not v]
    if missing:
        return _prebuild_result(env, False, "env",
                                f"profiling env incomplete, missing {missing}")

    scripts = Path(getattr(config, "PHASE2_SKILL_SCRIPTS_DIR", ""))
    build_corpus = scripts / "build_corpus.py"
    replay_profile = scripts / "replay_fuzzer_profile.py"
    if not (build_corpus.exists() and replay_profile.exists()):
        return _prebuild_result(env, False, "scripts",
                                f"prebuild scripts missing under {scripts}")

    profile_dir = str(Path(profile_root) / "profile_once")
    duration = str(env.get("FUZZ_SOURCE_FOLDS_CORPUS_BUILD_DURATION",
                           getattr(config, "PHASE2_CORPUS_BUILD_DURATION_SECS", 3600)))
    cpu = str(env.get("FUZZ_SOURCE_FOLDS_PROFILE_CPU", "0"))
    min_sample = str(env.get("FUZZ_SOURCE_FOLDS_REPLAY_PROFILE_SECONDS", "120"))

    # Profile and corpus-build INSIDE the prework image. The skill's scripts
    # default to base-runner, which cannot load a target linked against the
    # pinned LLVM's libc++: the run dies at exit 127 before main, yet perf
    # exits 0 and writes a profile anyway -- of ld.so and the timing loop.
    _prebuild_env = dict(os.environ)
    if env.get("PHASE2_PREWORK_IMAGE"):
        _prebuild_env["FUZZ_SOURCE_FOLDS_RUNNER_IMAGE"] = env["PHASE2_PREWORK_IMAGE"]

    def _profile() -> tuple[bool, str, str]:
        """Profile the baseline over the frozen corpus -> (ok, stage, reason)."""
        logger.info("Phase-2 prebuild: profiling baseline over the fixed corpus")
        return run_baseline_profile(
            replay_profile=replay_profile, out_dir=baseline_out, corpus_dir=fixed_dir,
            profile_dir=profile_dir, fuzz_target=fuzz_target,
            min_sample_seconds=int(min_sample), cpu=cpu, env=env,
            proc_env=_prebuild_env)

    # Resumed run: a frozen corpus already exists. Reuse it, and the profile only
    # if it passes the same checks a fresh one must (hotspots.json + sample floor).
    if _dir_has_files(fixed_dir):
        ok, why = _check_profile_target_samples(profile_dir, fuzz_target, quiet=True)
        if ok:
            return _prebuild_result(env, True, "resume",
                                    f"fixed corpus and profile already present ({why})")
        logger.info("Phase-2 prebuild: fixed corpus already present at %s; the "
                    "profile is not usable (%s), re-profiling", fixed_dir, why)
        try:
            ok, stage, why = _profile()
        except subprocess.TimeoutExpired as e:
            return _prebuild_result(env, False, "timeout", str(e))
        except Exception as e:  # noqa: BLE001
            return _prebuild_result(env, False, "exception", repr(e))
        return _prebuild_result(env, ok, stage, why)

    # Augment the seed corpus with the mutations libFuzzer generates from it, so the
    # single profile + the replay-timing gate reflect the real fuzzing workload (not
    # just the seeds). Mutation-augmented profiling is REQUIRED: on any failure this
    # raises MutationAugmentationError (no seed-only fall-back) and the caller marks
    # the target failed. On success build_corpus.py still crash-filters + freezes the
    # combined set, but its time-budget sizing is skipped (the mutation corpus is
    # already bounded by the ~5min generation cap -- see replay_budget below).
    try:
        combined = _augment_corpus_with_mutations(env, fuzz_target)
    except MutationAugmentationError:
        raise                   # its own outcome (augmentation-failed), by design
    except Exception as e:  # noqa: BLE001 - anything else is a failed prebuild
        return _prebuild_result(env, False, "mutations",
                                f"mutation augmentation crashed: {e!r}")
    if combined:
        corpus_dir = combined

    grow_dir = str(Path(fixed_dir).parent / "grow")
    artifact_dir = str(Path(profile_root) / "corpus_build")
    try:
        dur_int = int(float(duration))
    except (TypeError, ValueError):
        dur_int = 0

    # Live online mutations arrive already crash-filtered against the round's
    # previous-best binary (phase3_online.prepare_round_corpus) and already sized
    # to the replay budget, so they are frozen as-is. build_corpus.py is skipped:
    # its crash filter passes libFuzzer flags the AFL driver does not understand,
    # so it never executed an input (bulk exit 0, nothing removed, every round).
    live = bool(combined and env.get("FUZZ_SOURCE_FOLDS_PREBUILT_MUTATIONS"))
    try:
        if live:
            frozen, _ = _freeze_corpus_snapshot(combined, fixed_dir)
            logger.info("Phase-2 prebuild: froze %d crash-filtered live mutations "
                        "into %s", frozen, fixed_dir)
            if not _dir_has_files(fixed_dir):
                return _prebuild_result(env, False, "corpus",
                                        f"froze 0 live mutations into {fixed_dir}")
        else:
            logger.info("Phase-2 prebuild: grow+freeze fixed corpus (duration=%ss) for %s",
                        dur_int, fuzz_target)
            # The crash-filter runs every seed through the baseline; for large corpora
            # (libavc ~18k, assimp ~11k files) the per-unit pass needs well over an hour,
            # so raise build_corpus.py's own --filter-timeout (default 5400s) too. The
            # harness is not turn-limited, so it can wait; the wrapper timeout below
            # covers filter + grow + overhead.
            filter_timeout = int(config.PHASE2_CRASH_FILTER_TIMEOUT_SECS)
            # Time-budgeted corpus sizing: cap the corpus to the largest N whose full
            # replay-gate measurement fits the budget, so profiling/gate/filter stay
            # tractable on slow targets. --replay-repeats must match the gate's
            # PHASE2_REPLAY_REPEATS or N is mis-sized. Optional absolute ceiling from
            # FUZZ_SOURCE_FOLDS_MAX_CORPUS_FILES is applied on top (min of the two).
            # When mutations were captured, generation was already time-capped
            # (PHASE2_MUTATION_DURATION_SECS, ~5min), so the corpus replays within that
            # bound -- skip the probe-and-size calculation (budget 0 = no sizing).
            # Overridable (PHASE2_MUTATION_SKIP_SIZING=0) for slow-rebuild targets that
            # hit the cap: sizing keeps the per-fold gate tractable so the optimizer can
            # iterate (see config.PHASE2_MUTATION_SKIP_SIZING).
            _skip_sizing = getattr(config, "PHASE2_MUTATION_SKIP_SIZING", True)
            replay_budget = 0 if (combined and _skip_sizing) else int(
                getattr(config, "PHASE2_CORPUS_REPLAY_BUDGET_SECS", 1800))
            filter_ncpu = int(getattr(config, "PHASE2_CRASH_FILTER_NCPU", 8))
            max_files = os.environ.get("FUZZ_SOURCE_FOLDS_MAX_CORPUS_FILES", "0")
            bc = subprocess.run(
                ["python3", str(build_corpus),
                 "--out-dir", baseline_out, "--corpus-dir", corpus_dir,
                 "--evolving-corpus-dir", grow_dir, "--snapshot-dir", fixed_dir,
                 "--artifact-dir", artifact_dir, "--fuzz-target", fuzz_target,
                 "--duration", str(dur_int), "--cpu", cpu,
                 "--filter-timeout", str(filter_timeout),
                 "--filter-ncpu", str(filter_ncpu),
                 "--replay-budget-secs", str(replay_budget),
                 "--replay-repeats", str(int(getattr(config, "PHASE2_REPLAY_REPEATS", 3))),
                 "--probe-sample", str(int(getattr(config, "PHASE2_CORPUS_PROBE_SAMPLE", 100))),
                 "--sizing-margin", str(getattr(config, "PHASE2_CORPUS_SIZING_MARGIN", 0.7)),
                 "--n-min", str(int(getattr(config, "PHASE2_CORPUS_N_MIN", 200))),
                 "--probe-timeout", "900",
                 "--max-corpus-files", str(max_files if max_files else "0")],
                # wrapper covers sizing probe (2 containers <=900s) + filter + grow + overhead
                capture_output=True, text=True, env=_prebuild_env,
                timeout=dur_int + filter_timeout + 1800 + 3600,
            )
            if bc.returncode != 0 or not _dir_has_files(fixed_dir):
                return _prebuild_result(
                    env, False, "corpus",
                    f"build_corpus.py rc={bc.returncode}, fixed corpus "
                    f"{'empty' if not _dir_has_files(fixed_dir) else 'present'}: "
                    f"{(bc.stderr or '')[-400:]}")

        ok, stage, why = _profile()
    except subprocess.TimeoutExpired as e:
        return _prebuild_result(env, False, "timeout", str(e))
    except Exception as e:  # noqa: BLE001 - recorded as a failed prebuild, never raised
        return _prebuild_result(env, False, "exception", repr(e))
    return _prebuild_result(env, ok, stage, why)


def run_baseline_profile(*, replay_profile, out_dir, corpus_dir, profile_dir,
                         fuzz_target, min_sample_seconds: int, cpu, env: dict,
                         proc_env: dict | None = None,
                         min_target_samples: int | None = None) -> tuple[bool, str, str]:
    """Run replay_fuzzer_profile.py (profile + hotspot table) and apply the
    target-source sample floor -> (ok, stage, reason).

    Stages: ``profile-run`` (the perf container, or a shared-library probe,
    failed both attempts: docker or perf trouble, possibly transient), ``libs``
    (a library the binary loads in its own image cannot be supplied to the
    profiler image), ``corpus`` (nothing to replay),
    ``profile`` (the profiler script itself failed some other way),
    ``hotspots`` (the table could not be built), ``sanity`` (the target's own
    functions got too few samples). A timeout raises TimeoutExpired. The
    in-image source root, harness and the host's editable tree come from
    ``env`` (PHASE2_PROFILE_*, set by optimize_and_build / the online setup).
    """
    cmd = ["python3", str(replay_profile),
           "--out-dir", str(out_dir), "--corpus-dir", str(corpus_dir),
           "--artifact-dir", str(profile_dir), "--fuzz-target", fuzz_target,
           "--min-sample-seconds", str(int(min_sample_seconds)), "--cpu", str(cpu)]
    if env.get("PHASE2_PROFILE_SOURCE_ROOT"):
        cmd += ["--source-root", env["PHASE2_PROFILE_SOURCE_ROOT"]]
    if env.get("PHASE2_PROFILE_SOURCE_TREE"):
        cmd += ["--source-tree", env["PHASE2_PROFILE_SOURCE_TREE"]]
    if env.get("PHASE2_PROFILE_HARNESS"):
        cmd += ["--harness", env["PHASE2_PROFILE_HARNESS"]]
    if env.get("PHASE2_PROFILE_EDITABLE_LIST"):
        cmd += ["--editable-list", env["PHASE2_PROFILE_EDITABLE_LIST"]]
    if env.get("PHASE2_SANITIZER_ENV"):
        # Upstream targets: profile under the trials' sanitizer options, the
        # same ones the broker gate exports, so hotspots and gate agree.
        for name, value in sorted(json.loads(env["PHASE2_SANITIZER_ENV"]).items()):
            cmd += ["--sanitizer-env", f"{name}={value}"]
    # Recorded in the profile's metadata.json (upstream rounds only).
    if env.get("PHASE2_SANITIZER"):
        cmd += ["--sanitizer", env["PHASE2_SANITIZER"]]
    if env.get("PHASE2_FUZZING_LANGUAGE"):
        cmd += ["--language", env["PHASE2_FUZZING_LANGUAGE"]]
    # The profile replays through afl-timer, as the gate does: the target's own
    # work under perf, not afl-showmap's per-input map processing. Built in the
    # target's image (the profiler runs in its own), so a missing or mismatched
    # timer fails the profile here, loudly, rather than profiling something else.
    image = (proc_env if proc_env is not None else os.environ).get(
        "FUZZ_SOURCE_FOLDS_RUNNER_IMAGE")
    if image:
        from lib import afl_timer
        try:
            timer = afl_timer.ensure_timer(image, cpu=int(cpu))
            afl_timer.check_timer_matches(timer, [out_dir])
        except afl_timer.TimerBuildError as e:
            return False, "profile", f"afl-timer unavailable for the profile: {e}"
        cmd += ["--afl-timer", timer.path,
                "--exec-timeout-ms", str(afl_timer.exec_timeout_ms())]
        for arg in afl_timer.target_args(image):
            cmd += ["--target-arg", arg]
    rp = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                        env=proc_env if proc_env is not None else dict(os.environ),
                        timeout=int(min_sample_seconds) + 1800)
    err = rp.stderr or ""
    if rp.returncode != 0:
        if "HOTSPOT TABLE FAILED" in err:
            stage = "hotspots"
        elif "TARGET LIBS UNRESOLVED" in err:
            stage = "libs"
        elif ("perf replay-profile failed after" in err
              or "TARGET LIBS PROBE FAILED" in err):
            stage = "profile-run"
        elif "TimeoutExpired" in err:
            stage = "timeout"           # the perf container's own wall-clock cap
        elif "replay-profile corpus is empty" in err:
            stage = "corpus"
        else:
            stage = "profile"
        return False, stage, f"replay_fuzzer_profile.py rc={rp.returncode}: {err[-600:]}"
    for line in err.splitlines():
        if line.startswith("hotspots:"):
            logger.info("Phase-2 profile %s", line)
    ok, why = _check_profile_target_samples(profile_dir, fuzz_target,
                                            floor=min_target_samples)
    return ok, ("profile" if ok else "sanity"), why


# Sanity floor for the profile: samples credited to the target's OWN source
# functions (hotspots.json totals.target_attributed.samples). This is the only
# profile gate. It catches perf not sampling the target processes at all -- a
# perf/kernel mismatch that records afl-showmap but not its forkserver children,
# a binary that died before main -- where the count collapses to ~0, while a
# healthy 120 s profile carries tens of thousands (libxml2 121k, php 94k, mbedtls
# 92k of ~130k). An absolute count, deliberately not a percentage: a target whose
# sanitizer or afl-showmap share is large is still a valid profile.
PHASE2_MIN_TARGET_SOURCE_SAMPLES = int(
    os.environ.get("PHASE2_MIN_TARGET_SOURCE_SAMPLES", "500")
)


def _profile_target_dso_share(profile_dir: str | Path, fuzz_target: str) -> float | None:
    """Percent of perf samples in the target's own DSO, or None if unknown.

    Reads ``dso.txt`` (``perf report --sort dso --percent-limit 0``). Logged as
    information only; it gates nothing.
    """
    path = Path(profile_dir) / "dso.txt"
    try:
        text = path.read_text(errors="replace")
    except OSError:
        return None
    total = None
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        head, sep, rest = line.partition("%")
        if not sep:
            continue
        try:
            pct = float(head.strip())
        except ValueError:
            continue
        if fuzz_target in rest:
            total = (total or 0.0) + pct
    return total


def _check_profile_target_samples(profile_dir: str | Path, fuzz_target: str,
                                  *, quiet: bool = False,
                                  floor: int | None = None) -> tuple[bool, str]:
    """(ok, reason): is this profile usable as the optimizer's hotspot ranking?

    Requires hotspots.json (the agent's primary ranking input) and at least
    PHASE2_MIN_TARGET_SOURCE_SAMPLES samples attributed to target-source
    functions. The target-DSO share is logged as information.
    """
    share = _profile_target_dso_share(profile_dir, fuzz_target)
    path = Path(profile_dir) / "hotspots.json"
    try:
        data = json.loads(path.read_text())
        tot = data["totals"]
        n = int(tot["target_attributed"]["samples"])
        total = int(tot["samples"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        return False, (f"{path} missing or unreadable ({e.__class__.__name__}: {e}); "
                       "it is the optimizer's primary ranking input")
    floor = PHASE2_MIN_TARGET_SOURCE_SAMPLES if floor is None else int(floor)
    info = (f"{n} of {total} samples attributed to target-source functions; "
            f"target DSO share {share if share is None else round(share, 2)}%")
    if n < floor:
        build_n = int(tot.get("build_dso_samples", 0))
        if n == 0 and total >= max(floor, 500) and (
                (share is not None and share >= 50.0) or build_n >= total / 2):
            diagnosis = (
                "samples were collected but none mapped to target source "
                "(symbolizer/file attribution). Check llvm-addr2line selection "
                "and header source paths in hotspots.json")
        else:
            diagnosis = (
                "too few samples mapped to target source; check perf/kernel "
                "compatibility, whether the binary ran, and symbolizer/file "
                f"attribution. See {Path(profile_dir) / 'fuzzer.log'}")
        return False, (f"only {n} samples attributed to {fuzz_target}'s own source "
                       f"functions (floor {floor}; "
                       f"{total} samples in all, target DSO share "
                       f"{share if share is None else round(share, 2)}%) -- "
                       f"{diagnosis}")
    if not quiet:
        logger.info("Profile in %s: %s", profile_dir, info)
    return True, info


def _load_replay_timing_module():
    """Load the skill's replay_timing helper module by path."""
    import importlib.util

    script = Path(
        getattr(config, "PHASE2_SKILL_SCRIPTS_DIR",
                "/home/sefcom/.codex/skills/apply-profile-guided-folds/scripts")
    ) / "replay_timing.py"
    spec = importlib.util.spec_from_file_location("replay_timing", script)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load replay_timing from {script}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def run_replay_speedup(
    *,
    diff_output_dir: str | Path,
    baseline_bin_dir: str | Path,
    optimized_bin_dir: str | Path,
    fuzz_target: str,
    experiment_dir: str | Path,
    profile_cpu: int | None = None,
    repeats: int | None = None,
    measure_fn=None,
    image: str | None = None,
    corpus_dir: str | Path | None = None,
    cap: bool = True,
    sanitizer_env: dict | None = None,
) -> dict | None:
    """Headline throughput metric: deterministic corpus-replay speedup.

    ``sanitizer_env`` (upstream targets: the trials' run-time sanitizer
    options) is what the afl-timer replay exports; None -> the default set.

    ``corpus_dir`` replaces the fixed corpus as the replayed set (online rounds
    pass their crash-filtered held-out partition). ``cap=False`` replays it whole
    instead of shrinking it to PHASE2_REPLAY_BUDGET_SECS -- online rounds size
    their corpus before the agent runs, so the gate does not shrink it again.

    Freezes the fixed corpus snapshot (falling back to the merged seed corpus)
    into an immutable snapshot, then replays that identical input set on the
    baseline and optimized binaries and returns
    ``replay_speedup = baseline_time / optimized_time``. This replaces live
    exec/s, which is confounded because the two binaries explore different
    corpora. Returns None on any failure so setup is never broken by the metric.
    """
    if not fuzz_target:
        return None
    afl_path = False
    measure = None
    if measure_fn is not None:
        measure = measure_fn
    elif image:
        # AFL++ build -> afl-timer in the pinned prework image. The skill's
        # replay_timing.py is libFuzzer-era and cannot run these binaries at all
        # (see lib/afl_replay), and it is the AGENT's measurement contract that
        # matters here: the broker times folds with afl-timer, so scoring them
        # with a different replay would judge the agent on a metric it never saw.
        # This path times the two builds in one run, their passes alternating
        # (below), rather than one after the other, so machine drift hits both.
        afl_path = True
    else:
        # No prework image named -> legacy libFuzzer path. Loaded OUTSIDE the
        # catch-all below, and logged at ERROR: every other failure here is a
        # measurement that did not work this once, but a missing replay_timing.py
        # cannot work for ANY round, so the gate rejects the whole campaign and
        # the run looks like an optimizer that never found a speedup. That is a
        # misconfiguration wearing the costume of a result.
        try:
            measure = _load_replay_timing_module().measure_binary
        except Exception as exc:  # noqa: BLE001
            logger.error(
                "Replay-timing helper unavailable (%s). EVERY optimization round "
                "will be rejected for lack of a measured speedup. Install the %s "
                "skill tree under %s -- it is not carried in this repo; "
                "`python3 bootstrap_server.py --check` reports it.",
                exc, getattr(config, "PHASE2_OPTIMIZER_SKILL", "optimizer"),
                getattr(config, "PHASE2_SKILL_SCRIPTS_DIR", "?"),
            )
            return None
    try:

        fixed = _phase2_fixed_corpus_dir(diff_output_dir)
        merged = Path(experiment_dir) / "seed_corpus" / "merged"
        if corpus_dir is not None:
            source_corpus = Path(corpus_dir)
        else:
            source_corpus = fixed if _dir_has_files(fixed) else merged
        if not _dir_has_files(source_corpus):
            logger.warning("Replay speedup skipped: no corpus available")
            return None

        snapshot_dir = Path(diff_output_dir) / "profiles" / "replay_snapshot"
        snapshot_count, snapshot_capped = _freeze_corpus_snapshot(
            source_corpus, snapshot_dir,
            max_units=_replay_unit_cap(experiment_dir, fuzz_target) if cap else 0,
        )

        if profile_cpu is None:
            profile_cpu = max(int(getattr(config, "RESERVED_CORES", 1)) - 1, 0)
        if repeats is None:
            repeats = int(getattr(config, "PHASE2_REPLAY_REPEATS", 3))

        common = dict(
            corpus_dir=str(snapshot_dir),
            fuzz_target=fuzz_target,
            cpu=profile_cpu,
            repeats=repeats,
            seed=int(getattr(config, "BASE_SEED", 1337)),
            memory=getattr(config, "MEMORY_LIMIT", "4g"),
            shm_size=getattr(config, "DOCKER_SHM_SIZE", "2g"),
            run_timeout=int(getattr(config, "TRIAL_DURATION_SECS", 3600)),
            min_partial_units=int(
                getattr(config, "PHASE2_REPLAY_MIN_PARTIAL_UNITS", 500)
            ),
        )
        if afl_path:
            # afl-timer path: ONE run times baseline and optimized SIDE BY SIDE,
            # whole passes alternating (and which build goes first), each pass
            # on a fresh fork server and in its own shuffled input order (the
            # same for both builds; order_seed records the base seed). The
            # speedup is baseline cost / optimized cost, each the sum of
            # per-input means over the inputs neither
            # build crashed on, a timed-out run counted at the exec timeout
            # (lib/afl_replay.analyze_timer_run), so a fold that makes held-out
            # inputs hang pays for them here; the per-pass ratios are kept as
            # pair_ratios. Both builds replay the identical frozen snapshot, so
            # the ratio is valid even on a capped snapshot -- no
            # rate-normalisation needed.
            from lib import afl_replay
            pair = afl_replay.measure_pair_interleaved(
                baseline_out_dir=str(baseline_bin_dir),
                optimized_out_dir=str(optimized_bin_dir),
                image=image,
                **({"sanitizer_env": sanitizer_env} if sanitizer_env else {}),
                **common,
            )
            baseline = pair["baseline"]
            optimized = pair["optimized"]
            pair_ratios = pair["pair_ratios"]
            # Feed the observed cost back so the NEXT round's cap is sized by what
            # a pass actually took here, not by a proxy.
            _record_replay_rate(experiment_dir, baseline.get("executed_units"),
                                baseline.get("median_time_s"))
            partial = bool(baseline.get("partial") or optimized.get("partial")
                           or snapshot_capped)
            speedup = (round(pair["speedup"], 4)
                       if pair.get("speedup") else None)
            return {
                "replay_speedup": speedup,
                "partial": partial,
                "baseline": baseline,
                "optimized": optimized,
                "pair_ratios": pair_ratios,
                "order_seed": pair.get("order_seed"),
                "corpus_file_count": snapshot_count,
                "corpus_source": ("given" if corpus_dir is not None
                                  else "fixed" if source_corpus == fixed else "merged"),
            }

        baseline = measure(out_dir=str(baseline_bin_dir), **common)
        optimized = measure(out_dir=str(optimized_bin_dir), **common)

        b = baseline.get("median_time_s")
        o = optimized.get("median_time_s")
        # Feed the observed cost back so the NEXT round's cap is sized by what a
        # pass actually took here, not by a proxy.
        _record_replay_rate(experiment_dir, baseline.get("executed_units"), b)
        # A deterministic corpus crasher truncates both binaries at the SAME unit
        # count, so rate-normalize (executed_units/time) to stay apples-to-apples
        # over that common prefix; reduces to base_time/opt_time when units match.
        # A capped snapshot is a sample of the corpus, so it is weaker evidence
        # in exactly the way a crasher-truncated pass is: same rate-normalised
        # comparison, same wider margin before a fold is kept.
        partial = bool(
            baseline.get("partial") or optimized.get("partial") or snapshot_capped
        )
        if partial:
            bu = baseline.get("executed_units")
            ou = optimized.get("executed_units")
            speedup = round((ou / o) / (bu / b), 4) if (b and o and bu and ou) else None
        else:
            speedup = round(b / o, 4) if (b and o) else None
        return {
            "replay_speedup": speedup,
            "partial": partial,
            "baseline": baseline,
            "optimized": optimized,
            "corpus_file_count": snapshot_count,
            "corpus_source": ("given" if corpus_dir is not None
                              else "fixed" if source_corpus == fixed else "merged"),
        }
    except Exception as exc:  # never let the metric break setup
        logger.warning("Replay speedup measurement failed: %s", exc)
        return None


def _dir_has_files(directory: str | Path) -> bool:
    directory = Path(directory)
    return directory.is_dir() and any(p.is_file() for p in directory.rglob("*"))


def _replay_rate_path(experiment_dir: str | Path) -> Path:
    """Where the measured replay rate for this target is remembered."""
    return Path(experiment_dir) / "replay_rate.json"


def _record_replay_rate(experiment_dir, units: int, seconds: float) -> None:
    """Remember units/second observed by the gate, for sizing the next round."""
    if not units or not seconds or seconds <= 0:
        return
    try:
        p = _replay_rate_path(experiment_dir)
        p.write_text(json.dumps({
            "units_per_s": units / seconds, "units": units,
            "median_time_s": seconds, "measured_at": time.time(),
        }))
    except OSError as e:
        logger.debug("could not record replay rate: %s", e)


def _replay_unit_cap(experiment_dir, fuzz_target: str, entry: dict | None = None) -> int:
    """Units one replay pass may contain, derived from a wall-clock budget.

    Returns 0 for "no cap".

    The budget is converted with the target's own replay rate, resolved in order:

      1. the rate the GATE itself measured last round (units / median_time_s) --
         the only figure that reflects what this pass actually costs, including
         afl-showmap's per-input fork;
      2. failing that, execs_per_sec from a baseline trial's fuzzer_stats -- a
         proxy available from round 1, before any gate has run;
      3. failing that, no cap, because guessing a count for an unknown target is
         worse than paying the full pass once and measuring it.

    PHASE2_REPLAY_MAX_UNITS, when set, is applied as a hard ceiling on top.
    """
    budget = int(getattr(config, "PHASE2_REPLAY_BUDGET_SECS", 0))
    manual = int(getattr(config, "PHASE2_REPLAY_MAX_UNITS", 0))
    if budget <= 0:
        return manual

    rate = None
    try:
        d = json.loads(_replay_rate_path(experiment_dir).read_text())
        rate = float(d.get("units_per_s") or 0) or None
        src = "measured gate rate"
    except (OSError, ValueError, TypeError):
        rate = None

    if rate is None:
        # Fall back to the fuzzer's own throughput on the baseline arm.
        try:
            stats = sorted(Path(experiment_dir).glob(
                "baseline/trial_*/afl_out/default/fuzzer_stats"))
            for f in stats:
                for line in f.read_text(errors="replace").splitlines():
                    if line.startswith("execs_per_sec"):
                        v = float(line.split(":")[1].strip())
                        if v > 0:
                            rate, src = v, "baseline execs_per_sec"
                        break
                if rate:
                    break
        except (OSError, ValueError, IndexError):
            rate = None

    if not rate:
        logger.info("Replay cap: no rate available for %s yet; replaying in full "
                    "and measuring it", fuzz_target)
        return manual

    units = max(1, int(budget * rate))
    if manual:
        units = min(units, manual)
    logger.info("Replay cap: %d units for a %ds budget (%s %.0f units/s)",
                units, budget, src, rate)
    return units


def _freeze_corpus_snapshot(
    source_dir: str | Path, dest_dir: str | Path, max_units: int = 0,
) -> tuple[int, bool]:
    """Copy a flat, immutable snapshot of a corpus for replay timing.

    Returns ``(count, capped)``.

    ``max_units`` bounds how many units the gate replays. The cost of a round is
    dominated by how fast the TARGET runs, not by how big its source tree is:
    assimp executes ~53 inputs/s against PcapPlusPlus's ~3230, so the same
    ~22.8k-unit snapshot x PHASE2_REPLAY_REPEATS x 2 binaries costs assimp ~43
    min per round and PcapPlusPlus ~40 s. Capping the snapshot turns that into a
    bounded cost for slow targets and changes nothing for fast ones, which stay
    under the cap.

    The prefix is chosen by a deterministic shuffle rather than the directory
    walk. The walk is sorted by name, so a plain truncation would replay only
    the inputs whose names sort first -- e.g. all seeds and never a mutation --
    measuring a fold on inputs the fuzzer no longer spends its time in. Seeding
    the shuffle with BASE_SEED keeps the choice reproducible across the
    baseline and optimized passes and across re-runs.

    Every input keeps its own name (_flat_names), so names in crash reports
    match the corpus the snapshot was taken from.

    Both binaries always replay the SAME capped set, so the measurement stays
    apples-to-apples; the caller marks it partial so the rate-normalised
    comparison and the wider PHASE2_MIN_REPLAY_SPEEDUP_PARTIAL margin apply.
    """
    source_dir = Path(source_dir)
    dest_dir = Path(dest_dir)
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)

    files = [p for p in sorted(source_dir.rglob("*")) if p.is_file()]
    capped = bool(max_units and len(files) > max_units)
    if capped:
        rng = random.Random(int(getattr(config, "BASE_SEED", 1337)))
        rng.shuffle(files)
        files = sorted(files[:max_units])
        logger.info(
            "Replay snapshot capped: %d of %d units (PHASE2_REPLAY_MAX_UNITS), "
            "deterministic sample; measurement reported as partial",
            len(files), len(list(source_dir.rglob("*"))))

    for src_path, name in _flat_names(files):
        shutil.copy2(src_path, dest_dir / name)
    return len(files), capped


def _is_source_or_header_file(path: Path) -> bool:
    return path.suffix.lower() in _SOURCE_FILE_SUFFIXES


def _merge_missing_support_tree(
    support_root: str | Path, target_root: str | Path,
) -> list[str]:
    """Copy only missing non-source support files into a fuzz support tree."""
    support_root = Path(support_root)
    target_root = Path(target_root)
    copied: list[str] = []

    if not support_root.exists():
        return copied

    for src_path in sorted(support_root.rglob("*")):
        if not src_path.is_file() or _is_source_or_header_file(src_path):
            continue
        rel_path = src_path.relative_to(support_root)
        dst_path = target_root / rel_path
        if dst_path.exists():
            continue
        dst_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_path, dst_path)
        copied.append(str(rel_path))

    return copied


def _project_build_requires_fuzz_support(project: str) -> bool:
    build_sh = Path(config.OSS_FUZZ_DIR) / "projects" / project / "build.sh"
    return build_sh.exists() and "./fuzz/oss_fuzz_build.sh" in build_sh.read_text()


def _extract_project_fuzz_support_tree(
    project: str, destination_root: str | Path,
) -> Path | None:
    """Extract the current project's fuzz support dir from its OSS-Fuzz image."""
    image = f"gcr.io/oss-fuzz/{project}"
    inspect = subprocess.run(
        ["docker", "image", "inspect", image],
        capture_output=True,
        text=True,
    )
    if inspect.returncode != 0 and not docker_util.build_image(project):
        logger.warning("Could not build project image for %s fuzz support staging", project)
        return None

    workdir = _project_workdir_from_dockerfile(project)
    container_id = ""
    try:
        created = subprocess.run(
            ["docker", "create", image],
            capture_output=True,
            text=True,
            check=False,
        )
        if created.returncode != 0:
            logger.warning("docker create failed for %s: %s", image, created.stderr)
            return None
        container_id = created.stdout.strip()
        copy_result = subprocess.run(
            ["docker", "cp", f"{container_id}:{workdir}/fuzz", str(destination_root)],
            capture_output=True,
            text=True,
            check=False,
        )
        if copy_result.returncode != 0:
            logger.warning(
                "docker cp for %s fuzz support failed: %s",
                project, copy_result.stderr,
            )
            return None
        return Path(destination_root) / "fuzz"
    finally:
        if container_id:
            subprocess.run(
                ["docker", "rm", "-f", container_id],
                capture_output=True,
            )


def _stage_project_fuzz_support(source_dir: str, project: str) -> list[str]:
    """Stage missing non-source fuzz support files into extracted source trees."""
    if not project or not _project_build_requires_fuzz_support(project):
        return []

    build_script = Path(source_dir) / "fuzz" / "oss_fuzz_build.sh"
    if build_script.exists():
        return []

    with tempfile.TemporaryDirectory(prefix="phase2-fuzz-support-") as tmpdir:
        support_root = _extract_project_fuzz_support_tree(project, tmpdir)
        if support_root is None:
            return []
        copied = _merge_missing_support_tree(support_root, Path(source_dir) / "fuzz")

    if copied:
        logger.info(
            "Staged %d missing non-source fuzz support files for %s",
            len(copied), project,
        )
    return copied


def _codex_output_is_low_confidence(stdout: str, stderr: str) -> bool:
    # `codex exec` writes the assistant's final answer to stdout and a
    # verbose transcript (including the original prompt) to stderr. Inspect
    # stdout first so prompt text like `BLOCKED_LOW_CONFIDENCE` does not
    # create false positives on otherwise successful runs.
    primary = stdout if (stdout or "").strip() else stderr
    combined = (primary or "").lower()
    if any(pattern in combined for pattern in _LOW_CONFIDENCE_PATTERNS):
        return True
    return _emits_blocked_low_confidence(primary or "")


def _emits_blocked_low_confidence(text: str) -> bool:
    """True only when the agent emits BLOCKED_LOW_CONFIDENCE as a genuine status,
    not when it merely mentions the token to deny it.

    The skill's contract is to *output* ``BLOCKED_LOW_CONFIDENCE`` when it truly
    blocks. An honest "no qualifying fold, 1.00x" result frequently writes
    "...not a BLOCKED_LOW_CONFIDENCE (corpus/profile were valid)..." to say the
    opposite — a substring match treats that as a block and wrongly discards a
    perfectly valid run. Detect the token only on a line that does not negate it.
    """
    for raw in (text or "").splitlines():
        low = raw.lower()
        if "blocked_low_confidence" in low and "not" not in low:
            return True
    return False


def _transcript_summary(paths) -> dict:
    """Turn the CLI session JSONL into a few validation-grade numbers.

    The transcript is the only record of what the agent actually thought and
    ran -- stdout carries just its closing summary. `models` is what SERVED each
    turn, so it validates the pin: more than one entry, or one that is not the
    requested id, means the CLI resolved something else or fell back mid-run.
    """
    models, turns, tool_calls, tools = set(), 0, 0, {}
    for path in paths or []:
        try:
            text = Path(path).read_text(errors="replace")
        except OSError:
            continue
        for line in text.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            msg = rec.get("message")
            if not isinstance(msg, dict):
                continue
            if msg.get("model"):
                models.add(msg["model"])
                turns += 1
            content = msg.get("content")
            if isinstance(content, list):
                for block in content:
                    if isinstance(block, dict) and block.get("type") == "tool_use":
                        tool_calls += 1
                        name = block.get("name") or "?"
                        tools[name] = tools.get(name, 0) + 1
    return {
        "models": sorted(models),
        "assistant_turns": turns,
        "tool_calls": tool_calls,
        "tools": dict(sorted(tools.items(), key=lambda kv: -kv[1])),
    }


def _save_agent_session_output(diff_output_dir: str, attempt: int,
                               result: dict, note: str = "") -> None:
    """Persist the optimizer's own report for every round, not just failures.

    Previously this was written only when the session emitted
    BLOCKED_LOW_CONFIDENCE. A round where the agent tried ten folds and reverted
    all ten therefore left NO trace of the ten: the diff is empty, and the
    attempt ledger derives its function list from that diff. "Why did this round
    produce nothing" was unanswerable from the artifacts -- which is exactly the
    question worth asking about a round that produced nothing.
    """
    try:
        os.makedirs(diff_output_dir, exist_ok=True)
        path = os.path.join(diff_output_dir, f"agent_attempt_{attempt}.txt")
        with open(path, "w") as f:
            if note:
                f.write(f"[harness note] {note}\n\n")
            f.write(f"[ok] {result.get('ok')}  [timed_out] {result.get('timed_out')}\n")
            # Model + trace provenance. "requested" is what we pinned; "served"
            # comes from the transcript and is what actually ran.
            f.write(f"[model requested] {result.get('model_requested') or 'UNPINNED'}"
                    f"  [effort] {result.get('effort_requested') or 'UNPINNED'}\n")
            if result.get("agent_cpus"):
                f.write(f"[agent cpus] {result['agent_cpus']}\n")
            if result.get("credential"):
                f.write(f"[credential] {result['credential']}"
                        f"{'  [id] ' + result['credential_id'] if result.get('credential_id') else ''}\n")
            summary = _transcript_summary(result.get("transcripts"))
            f.write(f"[model served] {', '.join(summary['models']) or 'unknown (no transcript)'}\n")
            f.write(f"[assistant turns] {summary['assistant_turns']}  "
                    f"[tool calls] {summary['tool_calls']}\n")
            if summary["tools"]:
                f.write(f"[tools used] {summary['tools']}\n")
            for tpath in result.get("transcripts") or []:
                f.write(f"[transcript] {tpath}\n")
            req = result.get("model_requested")
            if req and summary["models"] and summary["models"] != [req]:
                f.write(f"[WARNING] served {summary['models']} != requested {req}\n")
                logger.warning("optimizer model mismatch: requested %s, served %s",
                               req, summary["models"])
            f.write("\n=== stdout ===\n")
            f.write(result.get("stdout") or "")
            if result.get("stderr"):
                f.write("\n\n=== stderr ===\n")
                f.write(result["stderr"])
    except OSError as e:                                  # noqa: BLE001
        logger.warning("could not save agent session output: %s", e)


_AUTH_FAILURE_PATTERNS = (
    "OAuth access token has expired",
    "OAuth access token has been revoked",
    "Failed to authenticate",
    "Please run /login",
)


def _is_auth_failure(stdout: str, stderr: str) -> bool:
    """True when a session died because its credential was not usable."""
    combined = (stdout or "") + (stderr or "")
    return any(pat in combined for pat in _AUTH_FAILURE_PATTERNS)


def _store_credential_is_usable() -> bool:
    """True if the store currently holds a credential that has not expired.

    The retry condition. Asking "did MY reseed change the file?" is wrong: the
    keeper, another project's round, or an operator may already have refreshed
    the store between this session staging its copy and the session failing. The
    reseed is then a no-op and the round is abandoned even though a perfectly
    good credential is sitting there -- observed live, both projects lost a round
    that way one minute after the store had been healed.
    """
    import time as _time
    try:
        from sandbox import egress
        for backend in egress.CREDENTIAL_FILES:
            stored = egress.CREDENTIAL_STORE / f"{backend}.json"
            if not stored.is_file():
                continue
            blob = json.loads(stored.read_text())
            holder = blob.get("claudeAiOauth") or blob.get("tokens") or blob
            exp = holder.get("expiresAt")
            if exp and int(exp) / 1000.0 > _time.time() + 60:
                return True
    except Exception:                                     # noqa: BLE001
        return False
    return False


_LONG_LIVED_TOKEN_MODES = ("oauth_token", "account_token", "host_token")


def _rotating_login_context(active: bool):
    """egress.rotating_login_only() when `active`, else a no-op context."""
    import contextlib
    if not active:
        return contextlib.nullcontext()
    from sandbox import egress
    return egress.rotating_login_only()


def _sandbox_credential_mode() -> str:
    """egress.credential_mode(), or "oauth_file" when the sandbox is unavailable."""
    try:
        from sandbox import egress
        return egress.credential_mode()
    except Exception:                                     # noqa: BLE001
        return "oauth_file"


def _reseed_credentials_after_auth_failure() -> bool:
    """Pull a refreshed credential into the sandbox store. True if it changed.

    The benchmark and the operator's own CLI share one OAuth identity, and its
    tokens both EXPIRE (~8h) and ROTATE on refresh. Whichever side refreshes
    first leaves the other holding a dead token, so a round can land in that gap
    and lose its whole optimizer session. seed_store already prefers the fresher
    copy; calling it again here turns "this round is lost" into "retry once".
    """
    try:
        from sandbox import egress
        before = {}
        for backend in egress.CREDENTIAL_FILES:
            stored = egress.CREDENTIAL_STORE / f"{backend}.json"
            before[backend] = stored.read_bytes() if stored.is_file() else None
        egress.seed_store()
        for backend, old in before.items():
            stored = egress.CREDENTIAL_STORE / f"{backend}.json"
            new = stored.read_bytes() if stored.is_file() else None
            if new != old:
                return True
    except Exception as exc:                              # noqa: BLE001
        logger.warning("credential re-seed failed: %s", exc)
    return False


_RATE_LIMIT_PATTERNS = [
    "rate limit", "rate_limit", "Rate limit",
    "usage limit", "Usage limit",
    "Too many requests", "too many requests",
    "429", "quota exceeded", "Quota exceeded",
    "over your limit", "Over capacity",
    "overloaded", "Overloaded",
    "ResourceExhausted",
]

# Session/usage-limit notices that reset after a while (e.g. Claude's
# "You've hit your session limit · resets 2:50pm"). Unlike the patterns above
# these can come back with exit code 0 — the CLI prints the notice and exits
# cleanly without doing work — so they are matched regardless of return code so
# the wait-and-retry loop rides out the reset instead of failing the project.
_SESSION_LIMIT_PATTERNS = [
    "hit your session limit",
    "session limit",
    "Session limit",
    "5-hour limit",
    "weekly limit",
]

RATE_LIMIT_WAIT_SECS = int(os.environ.get("RATE_LIMIT_WAIT_SECS", "300"))
RATE_LIMIT_MAX_WAITS = int(os.environ.get("RATE_LIMIT_MAX_WAITS", "48"))


def _is_rate_limited(result) -> bool:
    """Check if a CLI result indicates a rate / usage / session limit."""
    combined = (result.stdout or "") + (result.stderr or "")
    # Session-limit notices can exit 0 — check them irrespective of return code.
    if any(pat in combined for pat in _SESSION_LIMIT_PATTERNS):
        return True
    if result.returncode == 0:
        return False
    return any(pat in combined for pat in _RATE_LIMIT_PATTERNS)


def _skill_mention(backend: str = "codex") -> str:
    """How to reference the skill in a prompt for the given agent backend."""
    skill = getattr(config, "PHASE2_OPTIMIZER_SKILL", "profile-once-fuzz-folds")
    if backend.lower() == "claude":
        return f"the {skill} skill"
    return f"${skill}"


def _optimizer_timeout() -> int | None:
    """Wall-clock cap for one optimizer session, or None for no cap.

    ``PHASE2_OPTIMIZER_TIMEOUT_SECS <= 0`` means run to completion. A cap is a
    blunt instrument here: the diff is only saved once the agent RETURNS, so a
    killed session loses every fold it had already built, smoked and validated --
    the whole round is recorded as producing nothing. Letting it finish costs
    only a later next round, which then optimizes on whatever mutations the
    trials have accumulated in the meantime.
    """
    secs = getattr(config, "PHASE2_OPTIMIZER_TIMEOUT_SECS", None)
    if secs is None:
        return None
    try:
        secs = int(secs)
    except (TypeError, ValueError):
        return None
    return secs if secs > 0 else None


def _deadline_capped_timeout(deadline: float | None) -> int | None:
    """Per-invocation agent timeout, capped so no session runs past ``deadline``.

    ``deadline`` is the absolute wall-clock time (time.time() units) the fuzzing
    budget ends. An online optimizer round started before the budget's end must
    not keep an agent running hours past it (it would swap into trials that have
    already terminated). Cap the session timeout at the time remaining; recomputed
    each attempt so a retry can't overshoot. Returns 1 (immediate) once the
    deadline has passed, so an in-flight agent is stopped rather than left to its
    full backstop. ``deadline is None`` falls back to the plain config cap.
    """
    base = _optimizer_timeout()
    if deadline is None:
        return base
    remaining = int(deadline - time.time())
    if remaining <= 0:
        return 1
    return remaining if base is None else min(base, remaining)


_HEADLESS_SYNC_DIRECTIVE = (
    "HEADLESS SINGLE-TURN MODE: this session is non-interactive and ends the "
    "moment you stop — you will NOT be resumed and any deferred or backgrounded "
    "work is discarded. Run every step (rebuilds, smoke runs, replay timing) "
    "synchronously in the FOREGROUND and block until each finishes; long steps "
    "(e.g. a full rebuild) are expected — just wait for them. Never start "
    "background or detached processes (no "
    "run_in_background, no trailing '&', no nohup, no setsid) and never call "
    "ScheduleWakeup or otherwise defer work to a later turn. Complete all source "
    "edits and the replay-timing validation before your final message, then "
    "report the cumulative speedup."
)


def _make_apply_fuzz_source_folds_prompt(
    harness_path: str, use_wrapper_validation: bool = False,
    backend: str = "codex",
    extra_prompt_directives: str | None = None,
    per_trial_online: bool = False,
    round_n: int | None = None,
) -> str:
    """Build the initial agent prompt for phase 2 source-fold optimization."""
    return _make_apply_fuzz_source_folds_prompt_with_mode(
        harness_path=harness_path,
        use_wrapper_validation=use_wrapper_validation,
        backend=backend,
        extra_prompt_directives=extra_prompt_directives,
        per_trial_online=per_trial_online,
        round_n=round_n,
    )


_IMPLEMENTATION_SEARCH_POLICY = (
    "For online rounds the provided fixed corpus is the tuning partition only: "
    "use it for profiling and internal replay. The final held-out replay gate is "
    "host-owned and unavailable to you; do not request its inputs or results "
    "inside the optimization loop or attempt to optimize the final gate. "
    "A failed build, smoke test, or disappointing replay rejects the current "
    "implementation, not automatically its optimization hypothesis or hotspot. "
    "Keep a variant only if it passes all safety checks and its deterministic "
    "replay on the fixed corpus is measurably faster than the kept best -- timed "
    "side by side, beyond observed noise -- then record it as the new best; "
    "otherwise restore the previous-best source state, preserving "
    "earlier accepted changes. Diagnose measurement uncertainty, implementation "
    "overhead, or insufficient opportunity using the existing profile and source. "
    "When a concrete diagnosis supports another implementation, try up to two "
    "meaningful revisions after the initial variant per hypothesis, within the "
    "remaining session budget. Build/smoke repairs share that revision budget; "
    "do not reset it on retries. Never repeat unchanged timing until it passes "
    "or relax the acceptance threshold. Move on when no justified variant remains, "
    "the opportunity is insufficient, safety cannot be preserved, or the budget "
    "is reached. Report hypothesis and variant IDs, diagnosis, measurements, and "
    "stop reason; distinguish implementation unsuccessful, hypothesis exhausted, "
    "and budget deferred. A failed variant alone does not exhaust a hypothesis."
)


# The optimizer skill that defines round notes (its "## Round notes" section).
# The older skills never read or write such a file, so their prompts never name it.
ROUND_NOTES_SKILL = "find-and-remove-docs"


def round_notes_enabled(per_trial_online: bool) -> bool:
    """Whether this round's agent keeps round notes (sandbox.launch.ROUND_NOTES_PATH).

    All three must hold:
      - ``per_trial_online``: the caller is the online per-trial loop, the only
        one with a next round of the same trial for the notes to reach
        (phase3_online._carry_forward_agent_memory). Standalone phase 2 and the
        legacy shared-optimizer loop pass False;
      - the selected skill is ROUND_NOTES_SKILL, the one that reads them;
      - the sandbox is on: unconfined (PHASE2_SANDBOX=0, debug only) there is no
        transcripts mount for the file to live in.
    phase3_online uses the same answer for its record-only notes check.
    """
    return (bool(per_trial_online)
            and getattr(config, "PHASE2_OPTIMIZER_SKILL", None) == ROUND_NOTES_SKILL
            and bool(getattr(config, "PHASE2_SANDBOX", True)))


def _round_notes_directive(per_trial_online: bool = False,
                           round_n: int | None = None) -> str:
    """Prompt text naming the agent's round-notes file, or "" when the round
    keeps none (round_notes_enabled).

    The file sits in the sandbox's per-round transcripts mount, which
    phase3_online._carry_forward_agent_memory carries to the next round of the
    same trial. The notes hold only what the agent did and measured: nothing
    host-side (ledger.json, gate verdicts, the host's notes check) is ever
    written into them. ``round_n`` (the trial's round number, which says
    nothing about the target) names the section the agent heads, so every
    session of a round, a retry included, writes to the same one.
    """
    if not round_notes_enabled(per_trial_online):
        return ""
    from sandbox.launch import ROUND_NOTES_PATH
    text = (
        f"Your round notes file is {ROUND_NOTES_PATH}. It is outside the source "
        "tree, so the rule against adding files does not cover it: create it if "
        "missing. It is carried to the next round of this trial. Read it first, "
        "and update it after every change you try, not only at the end."
    )
    if round_n is not None:
        text += (f" This is round {round_n} of this trial; head your section "
                 f"'Round {round_n}'.")
    return text


def _same_round_notes_hint(round_n: int | None) -> str:
    """Added to the initial prompt when a round re-sends it after an earlier
    session of the SAME round (an auth retry, or a session after one that left
    no change), and only with round notes on. Without it the agent would take
    the initial prompt for a new round: open a new notes section and reset its
    variant budget. The section may not exist yet -- an earlier session that
    died at startup (an auth failure) wrote none -- so the hint names it by
    round number rather than "this round's section", which an agent could take
    for the previous round's section at the top of the file."""
    section = (f"the 'Round {round_n}' section" if round_n is not None
               else "this round's section")
    which = f"round {round_n}" if round_n is not None else "the current round"
    return (f"This session continues {which} after an earlier session of it "
            f"ended: continue {section} of your round notes, or open it if it "
            "does not exist yet; the variant budget does not reset.")


def _make_apply_fuzz_source_folds_prompt_with_mode(
    harness_path: str, use_wrapper_validation: bool = False,
    backend: str = "codex",
    extra_prompt_directives: str | None = None,
    per_trial_online: bool = False,
    same_round: bool = False,
    round_n: int | None = None,
) -> str:
    """Build the initial agent prompt for phase 2 source-fold optimization.

    ``extra_prompt_directives`` (optional) is appended verbatim; the online loop
    uses it to pass the soft attempt-ledger ("already tried, avoid unless changed").
    ``per_trial_online``: the caller is the online per-trial loop; the prompt
    names the round notes file only then (round_notes_enabled), and otherwise
    is unchanged.
    ``same_round``: an earlier session of this round already ran; with round
    notes on, the prompt says so (_same_round_notes_hint). No effect otherwise.
    ``round_n``: the trial's round number; with round notes on, it names the
    notes section to write. No effect otherwise.
    """
    notes = _round_notes_directive(per_trial_online, round_n)
    same_round_hint = _same_round_notes_hint(round_n) if notes and same_round else ""
    validation_lines = [
        "The outer phase 2 wrapper performs the authoritative rebuild and "
        "smoke-run after you finish.",
        "The harness has already frozen the fixed corpus "
        "(FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR) and profiled the baseline once "
        "on a replay of it (FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR/"
        "profile_once/). Never build or grow a corpus, run the fuzzer, or "
        "profile anything yourself, and do not rebuild the baseline. If the "
        "fixed corpus or the profile (hotspots.txt) is missing or empty, "
        "output exactly BLOCKED_LOW_CONFIDENCE and stop.",
        "Pick candidates from the top rows of profile_once/hotspots.txt "
        "(target-source functions ranked by the cost they cause, sanitizer and "
        "allocator work included); use children.txt and callgraph.txt only to "
        "drill into a candidate's call tree. Do not re-profile.",
        *([notes] if notes else []),
        *([same_round_hint] if same_round_hint else []),
        _IMPLEMENTATION_SEARCH_POLICY,
        "Report the cumulative speedup at the end.",
        "The host enforces existing library source/header files only. Do not "
        "add, delete, rename or change permissions of files"
        # The rule is about the source tree; the notes file lives outside it.
        + (" in the source tree (your round notes file is outside it)"
           if notes else "")
        + ". Protected "
        "harness/support paths and non-source files are verified by the host "
        "before every build. A violation rejects that build: restore the listed "
        "protected paths and metadata, keep valid library edits, and retry. "
        "The final candidate must pass the same check before acceptance.",
        "Do not edit the harness, shared fuzz-only support code, build "
        "scripts, Dockerfiles, or project metadata.",
    ]
    if use_wrapper_validation:
        validation_lines.insert(
            0,
            "The wrapper has provided external validation commands in "
            "FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND, "
            "FUZZ_SOURCE_FOLDS_BUILD_COMMAND, and "
            "FUZZ_SOURCE_FOLDS_SMOKE_COMMAND. Use those wrapper-provided "
            "external validation commands, with "
            "FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND as the authoritative "
            "sequential validation gate, instead of assuming "
            "phase2_build_check.py or the current OSS-Fuzz helper path.",
        )
        validation_lines.append(
            "Never run the wrapper build and smoke commands in parallel. The "
            "smoke command depends on build artifacts from the build command.",
        )
        validation_lines.append(
            "The smoke command runs your build on a sample of the fuzzer's own "
            "inputs and reports only crashes the kept best does not have on the "
            "same inputs in the same order, so if smoke reports a crash, your "
            "edit caused it: read the sanitizer report it prints, then fix or "
            "revert that fold. Recording a build as the new best "
            "(FUZZ_SOURCE_FOLDS_MARK_BEST_COMMAND) first runs a crash check over "
            "the round's whole tuning set against the kept best, and refuses a "
            "build that crashes on inputs the kept best does not, or no longer "
            "crashes on inputs the kept best crashes on (a removed crash hides a "
            "bug). If it refuses, revert or fix the change you made since the "
            "kept best (earlier kept changes stay). For online rounds, after you "
            "finish the host checks the final build the same way on the "
            "held-out gate inputs before deployment.",
        )
        validation_lines.append(
            "When FUZZ_SOURCE_FOLDS_TUNING_ALL_DIR is set, use that folder for "
            "your own crash and equivalence checks: it holds all of the round's "
            "tuning inputs, including those that crash the binary the round "
            "started with (listed in FUZZ_SOURCE_FOLDS_TUNING_ALL_CRASHERS). "
            "FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR is the filtered set that timing "
            "and profiling use. Inputs named in a smoke or mark-best refusal are "
            "files in that folder.",
        )
        validation_lines.append(
            "Treat those commands as the real historical-image build/smoke "
            "loop for this extracted tree. If they remain unusable for a "
            "pre-existing reason, output exactly BLOCKED_LOW_CONFIDENCE and "
            "stop instead of silently falling back to static-only heuristics.",
        )
    else:
        validation_lines.insert(
            0,
            "The wrapper has already staged any missing non-source OSS-Fuzz "
            "support files it could find.",
        )
        validation_lines.append(
            "do not stop just because this is an extracted tree. First try "
            "to use the staged support files and recover a real OSS-Fuzz "
            "build/smoke loop. If that still remains blocked, do not "
            "silently fall back to static-only heuristics. Output exactly "
            "BLOCKED_LOW_CONFIDENCE and stop.",
        )
        validation_lines.append(
            "Use internal validation only if it is genuinely available.",
        )

    prompt = (
        f"Use {_skill_mention(backend)}.\n\n"
        "Use the current directory as source_dir and "
        f"'{harness_path}' as harness_path.\n"
        "Default to aggressive mode.\n"
        + _HEADLESS_SYNC_DIRECTIVE + "\n"
        + "\n".join(validation_lines)
    )
    if extra_prompt_directives:
        prompt += "\n\n" + extra_prompt_directives
    return prompt


def _make_retry_prompt(
    fuzz_target: str, build_log: str, use_wrapper_validation: bool = False,
    backend: str = "codex",
    extra_prompt_directives: str | None = None,
    per_trial_online: bool = False,
    round_n: int | None = None,
) -> str:
    """Build the follow-up agent prompt after an outer phase-2 build failure.

    ``per_trial_online`` and ``round_n`` as in
    _make_apply_fuzz_source_folds_prompt_with_mode.
    """
    # The raw tail of the build log, sanitizer output included: the agent may
    # see any bug the run has hit, and needs the real error to fix its edit.
    error_excerpt = "\n".join(build_log.strip().split("\n")[-200:])
    if use_wrapper_validation:
        validation_text = (
            "The wrapper-provided historical validation commands remain "
            "available in FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND, "
            "FUZZ_SOURCE_FOLDS_BUILD_COMMAND, and "
            "FUZZ_SOURCE_FOLDS_SMOKE_COMMAND. Use "
            "FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND as the authoritative "
            "sequential validation gate instead of "
            "phase2_build_check.py or the current OSS-Fuzz helper path. If "
            "they remain unusable for a pre-existing blocker, output exactly "
            "BLOCKED_LOW_CONFIDENCE and stop instead of relying on "
            "static-only heuristics. Never run the wrapper build and smoke "
            "commands in parallel. Reuse the single fixed corpus "
            "(FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR) and the harness-built "
            "profile (profile_once/hotspots.txt); never re-profile, build a "
            "corpus, or run the fuzzer."
        )
    else:
        validation_text = (
            "The outer phase 2 wrapper performs the authoritative rebuild and "
            "smoke-run. If you cannot recover a real build/smoke loop, "
            "output exactly BLOCKED_LOW_CONFIDENCE and stop instead of "
            "relying on static-only heuristics. Reuse the single fixed corpus "
            "(FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR) and the harness-built "
            "profile (profile_once/hotspots.txt); never re-profile, build a "
            "corpus, or run the fuzzer."
        )
    notes = _round_notes_directive(per_trial_online, round_n)
    prompt = (
        f"You are optimizing the fuzz target '{fuzz_target}' in the current "
        f"source tree using {_skill_mention(backend)}. The previous "
        "session ended before phase 2 completed successfully.\n\n"
        f"Build errors:\n```\n{error_excerpt}\n```\n\n"
        "Diagnose and repair remaining compilation or smoke-test issues using "
        "the same hypothesis/variant ledger from the previous session. "
        + (f"{notes} " if notes else "")
        + f"{_IMPLEMENTATION_SEARCH_POLICY} "
        f"{validation_text} Keep harness code, fuzz-only support files, "
        "build scripts, Dockerfiles, and project metadata unchanged.\n"
        + _HEADLESS_SYNC_DIRECTIVE
    )
    if extra_prompt_directives:
        prompt += "\n\n" + extra_prompt_directives
    return prompt


def _optimizer_backend() -> str:
    """Which agent CLI drives optimization: 'claude' or 'codex'."""
    return os.environ.get(
        "BENCHMARK_OPTIMIZER", getattr(config, "OPTIMIZER_BACKEND", "claude")
    ).lower()


def _agent_child_env(
    project: str, extra_env: dict[str, str] | None, *, pop_claude: bool,
) -> dict:
    """Build the child-process environment shared by all optimizer backends."""
    child_env = dict(os.environ)
    child_env["OSS_FUZZ_DIR"] = config.OSS_FUZZ_DIR
    child_env["OSS_FUZZ_PROJECT"] = project
    if "FUZZ_TARGET" not in child_env:
        child_env["FUZZ_TARGET"] = ""
    # Codex must not inherit the parent Claude Code session env, which would
    # confuse its auth/session plumbing. Claude keeps these.
    if pop_claude:
        for var in ("CLAUDECODE", "CLAUDE_CODE"):
            child_env.pop(var, None)
    if extra_env:
        child_env.update({k: str(v) for k, v in extra_env.items()})
    return child_env


def _run_agent_cli(
    cmd: list[str], *, cwd: str, child_env: dict, timeout: int | None, label: str,
    resume_cmd: list[str] | None = None,
) -> dict:
    """Run an agent CLI with rate-limit retry. Returns a result dict.

    When a usage/session limit is hit, sleep and retry. If ``resume_cmd`` is
    provided (Claude backend passes a ``--resume <session-id>`` variant), the
    retries CONTINUE the interrupted session instead of restarting a fresh one,
    so the optimizer keeps its accumulated context and partial progress rather
    than re-planning from scratch after the reset.
    """
    import time as _time

    current_cmd = cmd
    for wait_attempt in range(RATE_LIMIT_MAX_WAITS + 1):
        try:
            result = subprocess.run(
                current_cmd,
                cwd=cwd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=child_env,
            )
        except subprocess.TimeoutExpired:
            logger.warning("%s session timed out after %ds", label, timeout)
            return {"ok": False, "stdout": "", "stderr": "", "timed_out": True}

        # Check for rate/usage limit
        if _is_rate_limited(result):
            if wait_attempt >= RATE_LIMIT_MAX_WAITS:
                logger.error(
                    "Rate limit still active after %d waits, giving up",
                    RATE_LIMIT_MAX_WAITS,
                )
                return {
                    "ok": False,
                    "stdout": result.stdout or "",
                    "stderr": result.stderr or "",
                    "timed_out": False,
                }
            logger.warning(
                "Rate/usage limit detected (wait %d/%d). "
                "Sleeping %ds before %s...",
                wait_attempt + 1, RATE_LIMIT_MAX_WAITS,
                RATE_LIMIT_WAIT_SECS,
                "resuming the interrupted session" if resume_cmd else "retry",
            )
            stderr_tail = (result.stderr or "")[-300:]
            if stderr_tail:
                logger.warning("%s stderr: %s", label, stderr_tail)
            _time.sleep(RATE_LIMIT_WAIT_SECS)
            # After an interruption the session is saved; continue it instead of
            # restarting from scratch when the backend supports resume.
            if resume_cmd is not None:
                current_cmd = resume_cmd
            continue

        # Not rate-limited — process normally
        if result.returncode != 0:
            logger.warning("%s exited with code %d", label, result.returncode)
            stderr_tail = (result.stderr or "")[-500:]
            if stderr_tail:
                logger.warning("%s stderr (last 500 chars): %s",
                               label, stderr_tail)
        stdout_tail = (result.stdout or "")[-200:]
        if stdout_tail:
            logger.info("%s stdout (last 200 chars): %s", label, stdout_tail)
        return {
            "ok": result.returncode == 0,
            "stdout": result.stdout or "",
            "stderr": result.stderr or "",
            "timed_out": False,
        }

    return {"ok": False, "stdout": "", "stderr": "", "timed_out": False}


def _invoke_codex_capture(
    source_dir: str, prompt: str, timeout: int | None = None,
    project: str = "", extra_env: dict[str, str] | None = None,
) -> dict:
    """Invoke the Codex CLI with a prompt.

    If a usage/rate limit is detected, waits and retries automatically.
    """
    child_env = _agent_child_env(project, extra_env, pop_claude=True)

    codex_cmd = [
        "codex",
        "exec",
        "--dangerously-bypass-approvals-and-sandbox",
    ]
    model = os.environ.get("BENCHMARK_CODEX_MODEL")
    if model:
        codex_cmd += ["--model", model]
    # Per-invocation reasoning-effort override (config.toml default may be invalid
    # for the chosen --model, e.g. gpt-5.5 rejects "max"; it supports up to "xhigh").
    reasoning = os.environ.get("BENCHMARK_CODEX_REASONING")
    if reasoning:
        codex_cmd += ["-c", f"model_reasoning_effort={reasoning}"]
    codex_cmd.append(prompt)

    logger.info("Codex cmd: %s", " ".join(codex_cmd[:3]))
    logger.info("Codex cwd: %s", source_dir)
    return _run_agent_cli(
        codex_cmd, cwd=source_dir, child_env=child_env,
        timeout=timeout, label="Codex",
    )


def _invoke_claude_capture(
    source_dir: str, prompt: str, timeout: int | None = None,
    project: str = "", extra_env: dict[str, str] | None = None,
) -> dict:
    """Invoke the Claude Code CLI headlessly with a prompt.

    Mirrors _invoke_codex_capture: same env, rate-limit retry, and result dict.
    `claude -p` runs non-interactively; `--dangerously-skip-permissions` lets the
    skill edit source and run its Docker build/profile/replay steps unattended.
    """
    child_env = _agent_child_env(project, extra_env, pop_claude=False)
    # Lift the Bash-tool timeout. Claude Code caps a single Bash call at
    # BASH_MAX_TIMEOUT_MS (default 600000ms = 10min); a replay-timing / profile /
    # crash-filter step over a large corpus exceeds that, the tool kills it, and
    # the agent reacts by backgrounding the docker step and yielding (turn ends,
    # no fold). Raising the cap lets those long steps run inline to completion.
    # The overall optimizer wall-clock is still bounded by PHASE2_OPTIMIZER_TIMEOUT_SECS.
    _agent_bash_ms = str(getattr(config, "PHASE2_AGENT_BASH_TIMEOUT_MS", 5400000))
    child_env.setdefault("BASH_DEFAULT_TIMEOUT_MS", _agent_bash_ms)
    child_env.setdefault("BASH_MAX_TIMEOUT_MS", _agent_bash_ms)

    # Pin a session id so a usage/session-limit interruption can be CONTINUED
    # (--resume) on retry instead of restarting a fresh session that loses the
    # optimizer's accumulated context. Edits the agent already made persist on
    # disk; resuming lets it pick up exactly where it left off after the reset.
    session_id = str(uuid.uuid4())
    common = [
        "--dangerously-skip-permissions",
        # Headless single-turn mode: forbid the yield/resume tool so the
        # optimizer cannot defer work to a future turn that never runs.
        "--disallowedTools", "ScheduleWakeup",
    ]
    model = getattr(config, "PHASE2_CLAUDE_MODEL", "")
    effort = getattr(config, "PHASE2_CLAUDE_EFFORT", "")
    if model:
        common += ["--model", model]
    if effort:
        common += ["--effort", effort]
    else:
        logger.warning(
            "optimizer model is UNPINNED: no --model passed, so the CLI resolves "
            "its own account default. The sandbox does not see the host's "
            "~/.claude/settings.json, and the container is --rm, so nothing "
            "records which model served this round. Set BENCHMARK_CLAUDE_MODEL "
            "to make the run reproducible.")
    logger.info("optimizer provenance: %s", optimizer_provenance())

    claude_cmd = ["claude", "-p", prompt, "--session-id", session_id, *common]

    resume_nudge = (
        "Your previous turn was interrupted by a usage/session limit, which has "
        "now reset. Continue the optimization from exactly where you left off: "
        "your earlier source edits persist on disk, so re-read the current tree "
        "state and proceed under the same Behavior-Preservation Contract. Do not "
        "restart from scratch."
    )
    resume_cmd = ["claude", "-p", resume_nudge, "--resume", session_id, *common]

    logger.info("Claude cmd: %s (session %s)", " ".join(claude_cmd[:2]), session_id)
    logger.info("Claude cwd: %s", source_dir)
    return _run_agent_cli(
        claude_cmd, cwd=source_dir, child_env=child_env,
        timeout=timeout, label="Claude", resume_cmd=resume_cmd,
    )


def _invoke_agent_capture(
    source_dir: str, prompt: str, timeout: int | None = None,
    project: str = "", extra_env: dict[str, str] | None = None,
    backend: str | None = None,
) -> dict:
    """Run the optimizer, sandboxed unless explicitly disabled.

    With the bug-preservation gate removed, confinement is the ONLY thing that
    makes a measured bug-survival rate meaningful: an agent that can read the
    PoC, the ASAN trace, or the CVE id can preserve the bug deliberately, and
    the number then says nothing about optimization.

    So the sandbox is the default and its absence is an error, not a fallback --
    a silent downgrade to the unconfined path would produce results that look
    fine and mean nothing. PHASE2_SANDBOX=0 opts out explicitly, for debugging
    the optimizer itself.
    """
    if getattr(config, "PHASE2_SANDBOX", True):
        return _invoke_agent_sandboxed(
            source_dir, prompt, timeout=timeout, project=project,
            extra_env=extra_env,
        )
    logger.warning(
        "PHASE2_SANDBOX=0: running the optimizer UNCONFINED. Bug-survival "
        "results from this run are not trustworthy."
    )
    backend = (backend or _optimizer_backend()).lower()
    if backend == "claude":
        return _invoke_claude_capture(source_dir, prompt, timeout, project, extra_env)
    return _invoke_codex_capture(source_dir, prompt, timeout, project, extra_env)


def _invoke_agent_sandboxed(
    source_dir: str, prompt: str, *, timeout: int | None, project: str,
    extra_env: dict[str, str] | None,
) -> dict:
    """Run one optimizer session in the container sandbox (sandbox/session.py)."""
    from sandbox.session import resolve_agent_cpus, run_sandboxed_optimizer

    # Config defaults, env-overridable -- same source optimizer_provenance()
    # reads, so the recorded pin is the pin that reached the CLI.
    model = getattr(config, "PHASE2_CLAUDE_MODEL", "")
    effort = getattr(config, "PHASE2_CLAUDE_EFFORT", "")
    if not model:
        logger.warning(
            "optimizer model is UNPINNED: the sandboxed CLI will resolve its own "
            "account default, and optimizer_provenance() will record that fact. "
            "Set BENCHMARK_CLAUDE_MODEL to an exact id (claude-opus-5, "
            "claude-opus-4-8, claude-opus-5-5) to make the run reproducible.")

    env = dict(extra_env or {})
    out_dir = env.get("FUZZ_SOURCE_FOLDS_OUT_DIR", "")
    corpus_dir = (env.get("FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR")
                  or env.get("FUZZ_SOURCE_FOLDS_CORPUS_DIR", ""))
    profile_dir = env.get("FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR", "")
    image = env.get("PHASE2_PREWORK_IMAGE", "")
    fuzz_target = env.get("FUZZ_TARGET", "")

    missing = [n for n, v in (
        ("FUZZ_SOURCE_FOLDS_OUT_DIR", out_dir),
        ("corpus dir", corpus_dir),
        ("FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR", profile_dir),
        ("PHASE2_PREWORK_IMAGE", image),
        ("FUZZ_TARGET", fuzz_target),
    ) if not v]
    if missing:
        raise RuntimeError(
            f"sandboxed optimizer is missing required context: {missing}"
        )

    # The broker pins every build/smoke/replay it performs to this core. Left
    # unset it defaults to CPU 0, which means all sandboxed optimizer work for
    # EVERY concurrently running project lands on the same core -- and on core 0,
    # which the orchestrator and docker daemon also use. The agent's replay_time
    # results drive its accept/reject decisions, so measuring them on a contended
    # core degrades the optimization itself, not just the bookkeeping.
    try:
        broker_cpu = int(env.get("FUZZ_SOURCE_FOLDS_PROFILE_CPU", ""))
    except (TypeError, ValueError):
        broker_cpu = max(int(getattr(config, "RESERVED_CORES", 1)) - 1, 0)

    # The agent CONTAINER's own cpuset (the CLI and anything it runs), distinct
    # from broker_cpu above: off every trial and profile core, never unpinned
    # (raises when no core is free). Same resolution optimizer_provenance()
    # records, so the provenance names the cpuset that was actually used.
    agent_cpus = resolve_agent_cpus()

    return run_sandboxed_optimizer(
        source_dir=source_dir, profile_dir=profile_dir, out_dir=out_dir,
        corpus_dir=corpus_dir, image=image, fuzz_target=fuzz_target,
        project=project, prompt=prompt, timeout=timeout, base_env=env,
        cpu=broker_cpu, harness=env.get("PHASE2_HARNESS_HOST_PATH", ""),
        model=model, effort=effort,
        # FuzzBench per-trial ccache (phase3_online); host-side only, it is
        # not on the agent env allowlist (sandbox/launch.ENV_ALLOWLIST).
        # An upstream trial carries its own key (prework.upstream_ccache); phase3
        # sets only the one matching the target's kind.
        ccache_dir=(env.get(fb_ccache.BROKER_ENV_KEY, "")
                    or env.get(upstream_ccache.BROKER_ENV_KEY, "")),
        # Online rounds: the crash-filtered mutation sample `smoke` runs on.
        # Host-side only, like the ccache dir.
        smoke_corpus_dir=env.get("FUZZ_SOURCE_FOLDS_SMOKE_CORPUS_DIR", ""),
        # Online rounds: seed the broker's kept-best binary from the round's
        # previous best, so the agent's acceptance gate (fold-replay-time) compares
        # against the SAME binary the host replay gate uses as baseline. Host-side
        # only, like the smoke set -- a host path, never on the agent allowlist.
        best_seed_dir=env.get("FUZZ_SOURCE_FOLDS_BEST_BIN_DIR", ""),
        # The untouched baseline /out (standalone: experiment/baseline/bin;
        # online: the previous best). Only the broker's crash checks use it, as
        # their baseline when nothing better exists -- standalone phase 2 sets
        # no BEST_BIN_DIR. Host-side, like the seed.
        baseline_out_dir=env.get("FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR", ""),
        # Online rounds: the round's unfiltered tuning set and the previous
        # best's crash list there (phase3_online.prepare_round_corpus), for the
        # two-way keep-time crash check. Host-side only, never on the agent
        # allowlist.
        crash_corpus_dir=env.get("FUZZ_SOURCE_FOLDS_CRASH_CORPUS_DIR", ""),
        crash_list_path=env.get("FUZZ_SOURCE_FOLDS_CRASH_LIST", ""),
        # The same unfiltered tuning set and its crasher list, mounted read-only
        # for the agent (its allowlisted vars are rewritten to the mounts).
        tuning_all_dir=env.get("FUZZ_SOURCE_FOLDS_TUNING_ALL_DIR", ""),
        tuning_crashers_file=env.get("FUZZ_SOURCE_FOLDS_TUNING_ALL_CRASHERS", ""),
        agent_cpus=agent_cpus,
        source_guard=source_scope.current_guard(),
        # Upstream targets (phase3_online.upstream_round_env): the build's
        # sanitizer/language and the trials' run-time sanitizer options.
        # Absent -> the broker's defaults, every command unchanged.
        sanitizer=env.get("PHASE2_SANITIZER", "address"),
        language=env.get("PHASE2_FUZZING_LANGUAGE", "c++"),
        sanitizer_env=(json.loads(env["PHASE2_SANITIZER_ENV"])
                       if env.get("PHASE2_SANITIZER_ENV") else None),
    )


def _invoke_codex(
    source_dir: str, prompt: str, timeout: int | None = None,
    project: str = "", extra_env: dict[str, str] | None = None,
) -> bool:
    result = _invoke_codex_capture(
        source_dir, prompt, timeout=timeout, project=project,
        extra_env=extra_env,
    )
    return bool(result["ok"])


def profile_layout_env(source_dir: str | Path, fuzz_target: str,
                       harness_path: str | None = None) -> dict[str, str]:
    """PHASE2_PROFILE_* keys telling the profiler where this tree lives.

    The in-image source root (FuzzBench copies the tree over $SRC/<basename>,
    ARVO mounts it at /src/<project>), the host tree itself (a copy of it built
    under another prefix still maps back by path suffix, and each hotspot row
    says whether its file is editable), and the in-image harness path. Private
    to the harness: none of these are on the sandbox env allowlist.
    """
    in_image_root = f"/src/{Path(source_dir).name}"
    env = {"PHASE2_PROFILE_SOURCE_ROOT": in_image_root,
           "PHASE2_PROFILE_SOURCE_TREE": str(Path(source_dir).resolve())}
    if harness_path is None:
        harness_path = _find_harness_source(str(source_dir), fuzz_target)
    if harness_path and harness_path != fuzz_target and not os.path.isabs(harness_path):
        env["PHASE2_PROFILE_HARNESS"] = os.path.normpath(
            os.path.join(in_image_root, harness_path))
    return env


def optimize_and_build(
    source_dir: str, fuzz_target: str, diff_output_dir: str,
    project: str, build_fn, max_attempts: int = 10,
    codex_extra_env: dict[str, str] | None = None,
    use_wrapper_validation: bool = False,
    extra_prompt_directives: str | None = None,
    deadline: float | None = None,
    pristine_dir: str | None = None,
    per_trial_online: bool = False,
    round_n: int | None = None,
) -> bool:
    """Keep the host-owned edit boundary for the complete optimize/build round.

    ``pristine_dir``: the experiment's trusted, never-edited copy of
    ``source_dir`` (online rounds). Every host build compiles it plus the
    candidate's recorded cumulative diff. None: this round's own trusted
    baseline copy plays that part (a single-round optimizer).

    ``per_trial_online``: the caller is the online per-trial loop, whose next
    round of the same trial receives the agent's round notes; it gates the
    notes text in the prompts (round_notes_enabled). Every other caller leaves
    it False and gets the prompts unchanged. ``round_n``: that loop's round
    number, named in the notes text only (the section the agent heads).
    """
    # A quarantined tree must not be staged, Git-committed or profiled again.
    source_scope.require_recovered(source_dir)
    # A resumed/re-run output directory must not reject a fresh valid round
    # based on an old report; retain that record under a unique audit name.
    old_report = Path(diff_output_dir) / 'source_scope_violation.json'
    if old_report.exists():
        old_report.replace(old_report.with_name(
            'source_scope_violation.previous-' + uuid.uuid4().hex + '.json'))
    _archive_asan_refusal(diff_output_dir, 'previous')
    with source_scope.scope_session():
        try:
            result = _optimize_and_build(
                source_dir, fuzz_target, diff_output_dir, project, build_fn,
                max_attempts=max_attempts, codex_extra_env=codex_extra_env,
                use_wrapper_validation=use_wrapper_validation,
                extra_prompt_directives=extra_prompt_directives, deadline=deadline,
                pristine_dir=pristine_dir, per_trial_online=per_trial_online,
                round_n=round_n)
            guard = source_scope.current_guard()
            if guard is not None:
                guard.validate()     # final check before any caller can accept
            return result
        except AgentNotRemovedError as exc:
            guard = source_scope.current_guard()
            if guard is not None:
                guard.defer_recovery(exc.containers)   # never restore underneath a live writer
            raise
        except source_scope.SourceScopeViolation as exc:
            report = Path(diff_output_dir) / 'source_scope_violation.json'
            report.parent.mkdir(parents=True, exist_ok=True)
            report.write_text(json.dumps({'ok': False, 'stage': 'source_scope',
                                          'violations': exc.violations}, indent=2))
            guard = source_scope.current_guard()
            if guard is not None:
                try:
                    guard.restore()
                except Exception:
                    guard.defer_recovery()
                    raise
            logger.error('%s', exc)
            return False
        except BaseException:
            guard = source_scope.current_guard()
            if guard is not None:
                # A failed launcher can leave teardown uncertain. Preserve the
                # trusted baseline and fail closed on the next attempt.
                guard.defer_recovery()
            raise


def _optimize_and_build(
    source_dir: str, fuzz_target: str, diff_output_dir: str,
    project: str, build_fn, max_attempts: int = 10,
    codex_extra_env: dict[str, str] | None = None,
    use_wrapper_validation: bool = False,
    extra_prompt_directives: str | None = None,
    deadline: float | None = None,
    pristine_dir: str | None = None,
    per_trial_online: bool = False,
    round_n: int | None = None,
) -> bool:
    """Run the full optimize→build→fix loop until the build succeeds.

    Invokes Codex with apply-fuzz-source-folds, then builds.
    If the build fails, re-invokes Codex with the error log. Each
    invocation is a fresh session, so context limits are not a problem.

    Args:
        source_dir: Path to the project source tree.
        fuzz_target: Name of the fuzz target binary.
        diff_output_dir: Where to save diffs and build logs.
        project: OSS-Fuzz project name.
        build_fn: Callable that builds and returns (success, log).
        max_attempts: Max total Codex invocations.

    Returns True if build eventually succeeds.
    """
    os.makedirs(diff_output_dir, exist_ok=True)
    _stage_project_fuzz_support(source_dir, project)

    # Track changes with a git dir OUTSIDE the tree -- see lib/tracked_git. An
    # in-tree .git is visible to the agent (upstream history, i.e. the fix) and
    # changes how some projects build (wolfssl turns on -Werror when it sees one).
    # Idempotent: the online loop re-enters this every round on a tree the round
    # before already initialised.
    _git = tracked_git.git_cmd(source_dir)
    subprocess.run(_git + ["init", "-q"], cwd=source_dir, capture_output=True)
    subprocess.run(_git + ["add", "."], cwd=source_dir, capture_output=True)
    subprocess.run(
        _git + ["commit", "-m", "baseline"],
        cwd=source_dir, capture_output=True,
        env={**os.environ, "GIT_AUTHOR_NAME": "benchmark",
             "GIT_AUTHOR_EMAIL": "bench@test",
             "GIT_COMMITTER_NAME": "benchmark",
             "GIT_COMMITTER_EMAIL": "bench@test"},
    )

    harness_path = _find_harness_source(source_dir, fuzz_target)
    if codex_extra_env is not None:
        for k, v in profile_layout_env(source_dir, fuzz_target, harness_path).items():
            codex_extra_env.setdefault(k, v)
    # Under the sandbox only the PROJECT dir is mounted, at /work/src. OSS-Fuzz
    # keeps the harness beside that dir rather than inside it, so the resolved
    # path is "../<target>.cc" -- which resolves to /work/<target>.cc in the
    # container and does not exist. The agent is then told to use a harness it
    # cannot open; it reported exactly that as a reason to refuse the round.
    # Hand it the in-sandbox path and mount the file there (see session.py).
    harness_host = ""
    if getattr(config, "PHASE2_SANDBOX", True) and harness_path.startswith(".."):
        candidate = Path(source_dir) / harness_path
        if candidate.is_file():
            harness_host = str(candidate.resolve())
            harness_path = f"/work/harness/{candidate.name}"
            if codex_extra_env is not None:
                # Private channel to _invoke_agent_sandboxed. Dropped by
                # launch.ENV_ALLOWLIST before the container sees any env, so the
                # host path never reaches the agent -- only the file does.
                codex_extra_env["PHASE2_HARNESS_HOST_PATH"] = harness_host
    logger.info("Harness source for %s: %s", fuzz_target, harness_path)

    backend = _optimizer_backend()
    build_log = None
    _auth_retried = False          # at most one auth retry per round
    _rotating_fallback = False     # that retry skips a rejected long-lived token

    # The deterministic heavy steps (corpus freeze + baseline profile + hotspot
    # table) run in the harness, ALWAYS, before any agent session. They are
    # required: the agent has no fall-back that builds a corpus, runs the fuzzer
    # or profiles, so if they fail the round ends here, with no agent invoked.
    #
    # This is the single largest CPU item in a round -- mutation augmentation,
    # the corpus crash-filter/grow/freeze, and the baseline profile all run here,
    # pinned to FUZZ_SOURCE_FOLDS_PROFILE_CPU -- so it is charged as one stage.
    if not codex_extra_env:
        # No caller does this today (every phase-2 path and every online round
        # passes the _make_phase2_profile_env env). It used to start the agent
        # with no prebuilt corpus or profile, i.e. "build it yourself".
        raise PrebuildFailedError(
            "no profiling env was passed, so no fixed corpus or profile can be "
            "prebuilt; refusing to start an agent without them", stage="env")
    # The hotspot table's `ed` column takes the SAME policy, inputs and tree the
    # source-scope guard below enforces (source_scope.editable_files), so a row
    # marked editable is one the guard accepts edits to, and vice versa.
    excludes = getattr(config, "SOURCE_SCOPE_EXCLUDE_GLOBS", {}).get(project, ())
    scope_harness = harness_host or (Path(source_dir) / _find_harness_source(source_dir, fuzz_target))
    editable_list = Path(diff_output_dir) / "editable_files.json"
    editable_list.write_text(json.dumps(source_scope.editable_files(
        source_dir, harness=scope_harness, exclude_globs=excludes), indent=1))
    codex_extra_env["PHASE2_PROFILE_EDITABLE_LIST"] = str(editable_list)
    with cpu_ledger.timed("profile_prebuild", cores=1) as _pinfo:
        _prebuilt = _prebuild_phase2_corpus_and_profile(codex_extra_env, fuzz_target)
        _pinfo["ok"] = bool(_prebuilt)
    if not _prebuilt:
        reason = codex_extra_env.get(PREBUILD_FAILURE_KEY) or "prebuild failed"
        try:
            with open(os.path.join(diff_output_dir, "prebuild_failed.txt"), "w") as f:
                f.write(f"No optimizer agent was started for this round.\n{reason}\n")
        except OSError:
            pass
        raise PrebuildFailedError(reason,
                                  stage=codex_extra_env.get(PREBUILD_STAGE_KEY, ""))

    # Capture AFTER trusted staging/profiling, before the first agent. The
    # policy lives outside all agent mounts and survives retries unchanged.
    guard = source_scope.start_guard(
        source_dir, harness=scope_harness, exclude_globs=excludes,
        report_path=Path(diff_output_dir) / 'source_scope_violation.json',
        pristine_dir=pristine_dir)

    for attempt in range(max_attempts):
        # Choose prompt based on whether we have a previous build failure
        if build_log is None:
            prompt = _make_apply_fuzz_source_folds_prompt_with_mode(
                harness_path,
                use_wrapper_validation=use_wrapper_validation,
                backend=backend,
                extra_prompt_directives=extra_prompt_directives,
                per_trial_online=per_trial_online,
                # attempt > 0 here: an auth retry or a session after one that
                # left no change re-sends the initial prompt within this round.
                same_round=attempt > 0,
                round_n=round_n,
            )
            logger.info(
                "Invoking %s via %s (attempt %d/%d)...",
                config.PHASE2_OPTIMIZER_SKILL, backend, attempt + 1, max_attempts,
            )
        else:
            # Subsequent: give build errors + tell it to continue optimizing
            if _is_infra_build_error(build_log):
                logger.warning(
                    "Build failure is infrastructure-related, not a code "
                    "error. Stopping retries."
                )
                return False

            prompt = _make_retry_prompt(
                fuzz_target,
                build_log,
                use_wrapper_validation=use_wrapper_validation,
                backend=backend,
                extra_prompt_directives=extra_prompt_directives,
                per_trial_online=per_trial_online,
                round_n=round_n,
            )
            logger.info(
                "Re-invoking %s to fix + continue (attempt %d/%d)...",
                backend, attempt + 1, max_attempts,
            )

        # Set FUZZ_TARGET for the skill's Docker commands
        os.environ["FUZZ_TARGET"] = fuzz_target

        # cores=0/counts=False: the agent's own turn is model inference, which
        # costs no CPU the fuzzing cores could have used. The CPU work it causes
        # IS charged, two ways: the build/smoke/replay it requests go through
        # sandbox/broker.py as broker_* stages, and the work it does inside its
        # own container (local gcc builds, differential drivers, timing loops) is
        # sampled from that container's cgroup and charged as the agent_cpu stage
        # (sandbox/session.py). Recording the wait anyway keeps the round's
        # wall-clock reconstructable from the ledger alone, which is what makes
        # the excluded time auditable rather than merely asserted.
        with cpu_ledger.timed("agent_wait", cores=0, counts=False,
                              attempt=attempt) as _info, \
                _rotating_login_context(_rotating_fallback):
            codex_result = _invoke_agent_capture(
                source_dir, prompt, project=project, extra_env=codex_extra_env,
                backend=backend,
                timeout=_deadline_capped_timeout(deadline),
            )
            _info["timed_out"] = bool(codex_result["timed_out"])
        # Saved unconditionally and before any early return below, so a timeout,
        # an auth failure and a silent "found nothing" are all reconstructable.
        _save_agent_session_output(diff_output_dir, attempt, codex_result)
        _left = _containers_left(codex_result)
        if _left:
            # Before anything below touches the tree: diff, build, reset, retry.
            logger.error(
                "%s session for %s/%s left container(s) docker could not remove: "
                "%s. Leaving the source tree as it is.", backend, project,
                fuzz_target, ", ".join(_left))
            raise AgentNotRemovedError(_left)
        # Before timeout/auth/no-op paths too: a forbidden edit cannot escape
        # inspection just because the agent did not produce a successful diff.
        guard.validate()
        if codex_result["timed_out"]:
            logger.error(
                "%s optimization for %s/%s timed out", backend, project, fuzz_target,
            )
            return False
        # A session that exits non-zero has said WHY -- "Not logged in", a missing
        # skill, a rate limit -- and until now nothing looked at it. The round
        # reported only "No changes made", which is what a genuinely unproductive
        # optimizer looks like too. A campaign can lose every round to a stale
        # credential and read as a negative result.
        if not codex_result.get("ok", True):
            tail = ((codex_result.get("stderr") or "")
                    + (codex_result.get("stdout") or "")).strip()[-400:]
            logger.error("%s session for %s/%s exited non-zero: %s",
                         backend, project, fuzz_target, tail or "(no output)")
            # An expired/rotated credential costs the whole round otherwise: the
            # agent never starts, so there is no diff and nothing to gate. Re-seed
            # from the host copy and take another attempt -- but only if the
            # credential actually CHANGED, so a genuinely bad login cannot spin.
            if _is_auth_failure(codex_result.get("stdout", ""),
                                codex_result.get("stderr", "")):
                # Retry when a USABLE credential exists now -- whether this
                # reseed fetched it or someone else already had. Bounded to one
                # auth retry per round so a dead login cannot spin through all
                # ten attempts.
                # The credential THIS session ran on (cswap may have switched
                # since), falling back to what a session would get now.
                used = codex_result.get("credential") or _sandbox_credential_mode()
                if used in _LONG_LIVED_TOKEN_MODES and not _auth_retried:
                    # A rejected year token (revoked, mistyped, account problem)
                    # would otherwise cost every round on that account. Retry
                    # this round once on the host's normal login, and say so.
                    _auth_retried = True
                    _rotating_fallback = True
                    subprocess.run(_git + ["reset", "--hard", "HEAD"],
                                   cwd=source_dir, capture_output=True)
                    subprocess.run(_git + ["clean", "-fd"],
                                   cwd=source_dir, capture_output=True)
                    logger.error(
                        "auth failure for %s/%s: the long-lived %s credential "
                        "(id %s) was REJECTED; retrying this round once on the "
                        "host's normal login. Fix or remove that token "
                        "(tools/add_account_token.py).", project, fuzz_target,
                        used, codex_result.get("credential_id") or "?")
                    continue
                # A long-lived token or API key never rotates: a 401 means that
                # credential itself is bad, and re-seeding the OAuth store would
                # only touch a file this run is not using.
                long_lived = used != "oauth_file"
                fresher = (False if long_lived
                           else _reseed_credentials_after_auth_failure())
                if (not long_lived and (fresher or _store_credential_is_usable())
                        and not _auth_retried):
                    _auth_retried = True
                    # Reset to the tree the PROFILE describes. A killed session
                    # leaves its half-finished edits behind, and the retry is
                    # handed the same (now stale) profile -- so it spends cycles
                    # re-folding code the previous attempt already folded and the
                    # gate rejects them as no-ops. Observed directly: a retry
                    # reported "the profile is of the pristine tree, and its top
                    # three hotspots were already folded in the tree I measured",
                    # wasting three of its cycles.
                    subprocess.run(_git + ["reset", "--hard", "HEAD"],
                                   cwd=source_dir, capture_output=True)
                    subprocess.run(_git + ["clean", "-fd"],
                                   cwd=source_dir, capture_output=True)
                    logger.warning(
                        "auth failure for %s/%s; credential refreshed, source "
                        "reset to the profiled state, retrying the optimizer "
                        "session", project, fuzz_target)
                    continue
                if long_lived:
                    logger.error(
                        "auth failure for %s/%s with the %s credential; it does "
                        "not rotate, so retrying cannot help -- check that it is "
                        "still valid", project, fuzz_target, used)
                else:
                    logger.error(
                        "auth failure for %s/%s and no fresher credential is "
                        "available; run `claude` on the host to re-authenticate",
                        project, fuzz_target)
        if _codex_output_is_low_confidence(
            codex_result["stdout"], codex_result["stderr"],
        ):
            logger.error(
                "Codex optimization for %s/%s was low-confidence; refusing "
                "to accept a static-only result",
                project, fuzz_target,
            )
            report_path = os.path.join(
                diff_output_dir, f"codex_attempt_{attempt}.txt",
            )
            with open(report_path, "w") as f:
                f.write(codex_result["stdout"])
                if codex_result["stderr"]:
                    f.write("\n\n[stderr]\n")
                    f.write(codex_result["stderr"])
            return False

        # The round's diff and the build input come from ONE validated private
        # copy of the tree (guard.snapshot), taken after all agent and broker
        # writers are gone. Both diffs are byte comparisons of every file
        # (lib/recorded_tree), never `git diff`: git skips gitignored files and
        # stops at a nested .git, so a build could compile edits no recorded
        # diff contains (selinux: flex output edited, compiled, never recorded).
        with guard.snapshot() as candidate:
            try:
                round_diff = recorded_tree.tree_diff(guard.baseline, candidate)
            except recorded_tree.RecordedTreeError as exc:
                round_diff = None
                success, build_log = False, f"BUILD REFUSED by the host: {exc}"
            if round_diff is not None:
                # optimization.diff is the ROUND's result (vs the round's trusted
                # baseline) and is what the caller reads to decide whether anything
                # was applied -- so the winning attempt must land there whichever
                # attempt it was. Writing only attempt_<n>.diff meant a round that
                # succeeded on a retry was recorded as "no changes" and reverted:
                # libxml2 lost a gate-validated 1.276x that way, because its first
                # attempt died on an expired token and the second attempt's work
                # went to a filename nothing reads.
                _write_diff(os.path.join(diff_output_dir, "optimization.diff"), round_diff)
                if attempt > 0:                      # keep the per-attempt copy for forensics
                    _write_diff(os.path.join(diff_output_dir,
                                             f"attempt_{attempt}.diff"), round_diff)

                if not round_diff.strip():
                    if attempt == 0:
                        # The round's most important artifact when nothing lands: the
                        # agent's own account of what it tried and why it reverted it.
                        _save_agent_session_output(
                            diff_output_dir, attempt, codex_result,
                            note="round produced NO source changes -- the agent either "
                                 "reverted every fold it tried (its own replay timing "
                                 "rejected them) or never applied one. The report below "
                                 "is the only record of what was attempted.")
                        logger.warning("No changes made by %s", config.PHASE2_OPTIMIZER_SKILL)
                        return False
                    logger.warning(
                        "Codex made no changes on attempt %d", attempt + 1
                    )
                    # Re-invoke with the skill prompt next time (fresh start)
                    build_log = None
                    continue

                # Save change summary
                with open(os.path.join(diff_output_dir, "changes_summary.txt"), "w") as f:
                    f.write(recorded_tree.diffstat(round_diff))

                # The authoritative build compiles ONLY the trusted pristine tree
                # (timestamps kept) plus the candidate's recorded cumulative diff,
                # written before the build: what is built is what is recorded. It
                # runs at the live path, so in-container paths (and ccache keys)
                # are unchanged; the candidate is restored afterwards, dropping the
                # host build's configure/object/generated files, which are not
                # agent edits and must not become the next round's edit policy.
                # A diff that does not apply fails the build; nothing falls back
                # to the agent's tree.
                #
                # A candidate that turns AddressSanitizer off is refused before the
                # live tree is touched: never built, never gated. Its report
                # (ASAN_REFUSAL_REPORT) names the round's outcome; the next attempt
                # is told exactly what to remove, as for any refused build.
                _archive_asan_refusal(diff_output_dir, 'superseded')
                try:
                    try:
                        cumulative = guard.recorded_diff(candidate)
                        _write_diff(os.path.join(diff_output_dir, CANDIDATE_CUMULATIVE_DIFF),
                                    cumulative)
                        guard.build_in_place(candidate, cumulative)
                    except source_scope.AsanDisabledError as exc:
                        success, build_log = False, f"BUILD REFUSED by the host: {exc}"
                        Path(diff_output_dir, ASAN_REFUSAL_REPORT).write_text(json.dumps(
                            {'ok': False, 'stage': 'asan_disabled', 'attempt': attempt,
                             'findings': [str(f) for f in exc.findings]}, indent=2))
                        logger.error(
                            "BUILD REFUSED for %s/%s (attempt %d): the candidate turns "
                            "AddressSanitizer off at %d site(s): %s", project, fuzz_target,
                            attempt + 1, len(exc.findings),
                            "; ".join(str(f) for f in exc.findings[:5]))
                    except recorded_tree.RecordedTreeError as exc:
                        success, build_log = False, f"BUILD REFUSED by the host: {exc}"
                    else:
                        success, build_log = build_fn()
                finally:
                    guard.restore(candidate)
        guard.validate()

        log_path = os.path.join(diff_output_dir, f"build_log_{attempt}.txt")
        with open(log_path, "w") as lf:
            lf.write(build_log)

        if success:
            if attempt > 0:
                logger.info(
                    "Build succeeded after %d attempt(s)", attempt + 1
                )
            return True

        logger.warning(
            "Build failed (attempt %d/%d)",
            attempt + 1, max_attempts,
        )

    logger.error("Build failed after %d attempts for %s", max_attempts, project)
    return False


# The cumulative diff (vs the experiment's pristine tree) of the candidate a
# round's authoritative build compiled, written before that build. phase3_online
# copies it to cumulative.diff when the round is kept.
CANDIDATE_CUMULATIVE_DIFF = "candidate_cumulative.diff"

# Written when the latest authoritative build of a round was refused because the
# candidate turns AddressSanitizer off (lib/asan_policy); {"ok": false, ...}, read
# with source_scope.active_rejection. phase3_online reports the round as
# rejected-asan-disabled. Moved aside (forensics kept) before the next host build.
ASAN_REFUSAL_REPORT = "asan_disabled.json"


def _archive_asan_refusal(diff_output_dir, why: str) -> None:
    report = Path(diff_output_dir) / ASAN_REFUSAL_REPORT
    if report.exists():
        report.replace(report.with_name(f"asan_disabled.{why}-{uuid.uuid4().hex}.json"))


def _write_diff(path, text: str) -> None:
    """Write a recorded diff byte-exactly (non-UTF-8 bytes survive)."""
    Path(path).write_bytes(text.encode("utf-8", "surrogateescape"))


def _make_arvo_build_container_cmd(
    local_id: int, issue: dict, source_mount: Path, out_dir: Path, work_dir: Path,
) -> list[str]:
    job_type = issue.get("job_type", "libfuzzer_asan_x86_64")
    fuzzer_info = job_type.split("_")
    engine = fuzzer_info[0]
    sanitizer_name = fuzzer_info[1]
    arch = "i386" if fuzzer_info[2] == "i386" else "x86_64"
    src_path = Path(source_mount)
    try:
        import arvo_reproducer
    except ModuleNotFoundError:
        arvo_reproducer = None

    sanitizer_map = {
        "asan": "address",
        "msan": "memory",
        "ubsan": "undefined",
        "coverage": "coverage",
        "dataflow": "dataflow",
        "none": "none",
    }
    sanitizer = (
        arvo_reproducer.get_sanitizer(sanitizer_name)
        if arvo_reproducer is not None
        else sanitizer_map.get(sanitizer_name, sanitizer_name)
    )
    fuzzing_language = (
        arvo_reproducer.get_language(None)
        if arvo_reproducer is not None
        else "c++"
    )

    env = [
        f"FUZZING_ENGINE={engine}",
        f"SANITIZER={sanitizer}",
        f"ARCHITECTURE={arch}",
        f"FUZZING_LANGUAGE={fuzzing_language}",
    ]

    cmd = ["docker", "run", "--rm", "--privileged"]
    for item in env:
        cmd += ["-e", item]
    cmd += [
        "-v", f"{src_path}:/src",
        "-v", f"{out_dir}:/out",
        "-v", f"{work_dir}:/work",
        "-t", f"gcr.io/oss-fuzz/{local_id}",
    ]
    return cmd


def _make_arvo_clone_prep_cmd(source_dir: Path, state_dir: Path) -> list[str]:
    source_src = Path(source_dir) / "src"
    state_dir = Path(state_dir)
    return [
        "docker", "run", "--rm",
        "-v", f"{source_src}:/live-src:ro",
        "-v", f"{state_dir}:/state",
        "alpine:3.19",
        "sh", "-lc",
        (
            "rm -rf /state/out /state/work /state/src-clone && "
            "mkdir -p /state/out /state/work /state/src-clone && "
            "cp -a /live-src/. /state/src-clone"
        ),
    ]


def _make_arvo_wrapper_validation_env(
    local_id: int, issue: dict, source_dir: Path, fuzz_target: str,
    state_dir: Path,
) -> dict[str, str]:
    state_dir = Path(state_dir)
    out_dir = state_dir / "out"
    work_dir = state_dir / "work"
    src_clone_dir = state_dir / "src-clone"
    out_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)
    src_clone_dir.mkdir(parents=True, exist_ok=True)

    cleanup_cmd = _make_arvo_clone_prep_cmd(
        source_dir=source_dir,
        state_dir=state_dir,
    )
    build_cmd = _make_arvo_build_container_cmd(
        local_id=local_id,
        issue=issue,
        source_mount=src_clone_dir,
        out_dir=out_dir,
        work_dir=work_dir,
    )
    smoke_cmd = [
        "docker", "run", "--rm", "--privileged",
        "--memory", config.MEMORY_LIMIT,
        "-v", f"{out_dir}:/out:ro",
        "gcr.io/oss-fuzz-base/base-runner",
        "/bin/bash", "-lc",
        (
            "printf '\\n' | timeout "
            "${FUZZ_SOURCE_FOLDS_RUN_TIMEOUT:-"
            "${APPLY_PROFILE_GUIDED_FOLDS_RUN_TIMEOUT:-"
            "${APPLY_FOLD_STEPS_RUN_TIMEOUT:-300}}} "
            f"/out/{fuzz_target} "
            "-runs=${FUZZ_SOURCE_FOLDS_SMOKE_RUNS:-"
            "${APPLY_PROFILE_GUIDED_FOLDS_SMOKE_RUNS:-"
            "${APPLY_FOLD_STEPS_SMOKE_RUNS:-256}}} "
            "-seed=${FUZZ_SOURCE_FOLDS_SMOKE_SEED:-"
            "${APPLY_PROFILE_GUIDED_FOLDS_SMOKE_SEED:-"
            "${APPLY_FOLD_STEPS_SMOKE_SEED:-1337}}} "
            "-print_final_stats=1"
        ),
    ]

    return {
        "FUZZ_SOURCE_FOLDS_VALIDATION_MODE": "wrapper",
        "FUZZ_SOURCE_FOLDS_BUILD_COMMAND": (
            f"{shlex.join(cleanup_cmd)} && {shlex.join(build_cmd)}"
        ),
        "FUZZ_SOURCE_FOLDS_SMOKE_COMMAND": shlex.join(smoke_cmd),
        "FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND": (
            f"{shlex.join(cleanup_cmd)} && {shlex.join(build_cmd)} && "
            f"{shlex.join(smoke_cmd)}"
        ),
        "FUZZ_SOURCE_FOLDS_OUT_DIR": str(out_dir),
        "FUZZ_SOURCE_FOLDS_WORK_DIR": str(work_dir),
    }


def _make_n132_wrapper_validation_env(
    image: str, source_dir: Path, fuzz_target: str, state_dir: Path,
) -> dict[str, str]:
    """Wrapper build/smoke commands for an n132/arvo image (uses `arvo compile`)."""
    state_dir = Path(state_dir)
    out_dir = state_dir / "out"
    work_dir = state_dir / "work"
    src_clone_dir = state_dir / "src-clone"
    for d in (out_dir, work_dir, src_clone_dir):
        d.mkdir(parents=True, exist_ok=True)

    cleanup_cmd = _make_arvo_clone_prep_cmd(source_dir=source_dir, state_dir=state_dir)
    build_cmd = _make_n132_build_container_cmd(image, src_clone_dir, out_dir, work_dir)
    smoke_cmd = [
        "docker", "run", "--rm", "--privileged",
        "--memory", config.MEMORY_LIMIT,
        "-v", f"{out_dir}:/out:ro",
        "gcr.io/oss-fuzz-base/base-runner",
        "/bin/bash", "-lc",
        (
            "printf '\\n' | timeout "
            "${FUZZ_SOURCE_FOLDS_RUN_TIMEOUT:-"
            "${APPLY_PROFILE_GUIDED_FOLDS_RUN_TIMEOUT:-"
            "${APPLY_FOLD_STEPS_RUN_TIMEOUT:-300}}} "
            f"/out/{fuzz_target} "
            "-runs=${FUZZ_SOURCE_FOLDS_SMOKE_RUNS:-"
            "${APPLY_PROFILE_GUIDED_FOLDS_SMOKE_RUNS:-"
            "${APPLY_FOLD_STEPS_SMOKE_RUNS:-256}}} "
            "-seed=${FUZZ_SOURCE_FOLDS_SMOKE_SEED:-"
            "${APPLY_PROFILE_GUIDED_FOLDS_SMOKE_SEED:-"
            "${APPLY_FOLD_STEPS_SMOKE_SEED:-1337}}} "
            "-print_final_stats=1"
        ),
    ]
    return {
        "FUZZ_SOURCE_FOLDS_VALIDATION_MODE": "wrapper",
        "FUZZ_SOURCE_FOLDS_BUILD_COMMAND": (
            f"{shlex.join(cleanup_cmd)} && {shlex.join(build_cmd)}"
        ),
        "FUZZ_SOURCE_FOLDS_SMOKE_COMMAND": shlex.join(smoke_cmd),
        "FUZZ_SOURCE_FOLDS_VALIDATE_COMMAND": (
            f"{shlex.join(cleanup_cmd)} && {shlex.join(build_cmd)} && "
            f"{shlex.join(smoke_cmd)}"
        ),
        "FUZZ_SOURCE_FOLDS_OUT_DIR": str(out_dir),
        "FUZZ_SOURCE_FOLDS_WORK_DIR": str(work_dir),
    }


def download_seed_corpus(entry: dict, experiment_dir: str) -> bool:
    """Download and prepare seed corpus for both variants."""
    corpus_dir = os.path.join(experiment_dir, "seed_corpus")
    project = entry["project"]
    fuzz_target = entry.get("fuzz_target", "")

    if not fuzz_target:
        logger.warning("No fuzz target, cannot download corpus")
        merged_dir = os.path.join(corpus_dir, "merged")
        os.makedirs(merged_dir, exist_ok=True)
        corpus_util.ensure_fallback_seed(merged_dir)
        return True

    # Policy: NEVER download a corpus. Phase-2/3 use ONLY the project's bundled
    # <target>_seed_corpus.zip -- never the GCS/ClusterFuzz accumulated public
    # corpus. The GCS download path is disabled unconditionally (the
    # PHASE2_USE_GCS_CORPUS flag is ignored).
    gcs_dir = os.path.join(corpus_dir, "gcs")
    gcs_ok = False

    # Collect from build artifacts (ARVO or standard)
    build_dir = os.path.join(corpus_dir, "build")
    build_count = 0

    local_id = entry.get("local_id")
    if local_id:
        arvo_util = _lazy_import_arvo()
        arvo_out = arvo_util.get_arvo_build_output(local_id)
        seed_zip = arvo_out / f"{fuzz_target}_seed_corpus.zip"
        if seed_zip.exists():
            import zipfile
            os.makedirs(build_dir, exist_ok=True)
            try:
                with zipfile.ZipFile(seed_zip) as zf:
                    zf.extractall(build_dir)
                build_count = len(os.listdir(build_dir))
            except Exception as e:
                logger.warning("Failed to extract ARVO build corpus: %s", e)

    if build_count == 0:
        build_count = corpus_util.collect_build_corpus(project, fuzz_target, build_dir)

    # Merge all sources
    source_dirs = []
    if gcs_ok and os.path.isdir(gcs_dir):
        source_dirs.append(gcs_dir)
    if build_count > 0 and os.path.isdir(build_dir):
        source_dirs.append(build_dir)

    # Local corpus-cache fallback: used when the public GCS corpus is
    # unavailable (e.g. HTTP 403) and the build ships no seed corpus.
    # Layout: <LOCAL_CORPUS_CACHE_DIR>/<project>/<fuzz_target>/<seed files>
    cache_root = getattr(config, "LOCAL_CORPUS_CACHE_DIR", "")
    cache_dir = os.path.join(cache_root, project, fuzz_target) if cache_root else ""
    if cache_dir and os.path.isdir(cache_dir) and any(
        os.path.isfile(os.path.join(cache_dir, f)) for f in os.listdir(cache_dir)
    ):
        source_dirs.append(cache_dir)
        logger.info("Including local corpus cache: %s", cache_dir)

    merged_dir = os.path.join(corpus_dir, "merged")
    if source_dirs:
        total = corpus_util.merge_corpus_dirs(source_dirs, merged_dir)
        logger.info("Total seed corpus: %d files", total)
    else:
        os.makedirs(merged_dir, exist_ok=True)

    corpus_util.ensure_fallback_seed(merged_dir)
    return True


# ---------------------------------------------------------------------------
# Setup dispatch: ARVO vs OSV
# ---------------------------------------------------------------------------

def setup_cve_arvo(
    entry: dict,
    experiment_id: str,
    *,
    profile_cpu: int | None = None,
    baseline_profile_duration: int | None = None,
    refresh_profile_duration: int | None = None,
) -> bool:
    """Setup pipeline for an ARVO-format manifest entry."""
    arvo_util = _lazy_import_arvo()
    project = entry["project"]
    local_id = entry["local_id"]
    logger.info("=== Setting up %s / %s (ARVO local_id=%d) ===",
                project, entry["cve"], local_id)

    experiment_dir = get_experiment_dir(experiment_id, entry)
    os.makedirs(experiment_dir, exist_ok=True)
    poc_path_str: str | None = None

    # Fetch issue metadata
    issue = arvo_util.fetch_arvo_issue(local_id)
    if not issue:
        logger.error("Failed to fetch ARVO issue for %s", entry["cve"])
        _record_setup_failure(
            entry=entry,
            experiment_dir=experiment_dir,
            experiment_id=experiment_id,
            stage="issue_fetch",
            reason=f"Failed to fetch ARVO issue for {entry['cve']}",
        )
        return False

    if not entry.get("fuzz_target"):
        entry["fuzz_target"] = arvo_util.get_arvo_fuzz_target(issue)
    if not entry.get("crash_type"):
        entry["crash_type"] = arvo_util.get_arvo_crash_type(issue) or ""

    fuzz_target = entry["fuzz_target"]
    if not fuzz_target:
        logger.error("No fuzz target for %s", entry["cve"])
        _record_setup_failure(
            entry=entry,
            experiment_dir=experiment_dir,
            experiment_id=experiment_id,
            stage="fuzz_target",
            reason=f"No fuzz target for {entry['cve']}",
        )
        return False

    # Download PoC
    poc_dir = os.path.join(experiment_dir, "poc")
    poc_path = arvo_util.download_arvo_poc(issue, poc_dir)
    if not poc_path:
        logger.error("Failed to download PoC for %s", entry["cve"])
        _record_setup_failure(
            entry=entry,
            experiment_dir=experiment_dir,
            experiment_id=experiment_id,
            stage="poc_download",
            reason=f"Failed to download PoC for {entry['cve']}",
        )
        return False
    poc_path_str = str(poc_path)

    # Build baseline with source intercept
    source_dir = arvo_util.build_arvo_with_source_intercept(local_id, issue)
    if source_dir is None:
        logger.error("ARVO build failed for %s", entry["cve"])
        _record_setup_failure(
            entry=entry,
            experiment_dir=experiment_dir,
            experiment_id=experiment_id,
            stage="baseline_build",
            reason=f"ARVO build failed for {entry['cve']}",
            poc_path=poc_path_str,
        )
        return False

    # Check if source intercept actually captured source files.
    # Some projects have the Dockerfile clone source directly, so the
    # intercepted tree is empty. Fall back to extracting from the image.
    src_subdir = source_dir / "src"
    src_has_files = (
        src_subdir.exists()
        and any(
            d.is_dir() and d.name not in ("afl", "aflplusplus", "libfuzzer", "honggfuzz")
            for d in src_subdir.iterdir()
        )
    )
    if not src_has_files:
        logger.warning(
            "Source intercept returned empty tree for %s, "
            "extracting from Docker image instead", project,
        )
        src_subdir.mkdir(parents=True, exist_ok=True)
        if not extract_source_from_arvo_image(local_id, str(src_subdir)):
            logger.error("Failed to extract source from ARVO image for %s", entry["cve"])
            force_remove(source_dir)
            _record_setup_failure(
                entry=entry,
                experiment_dir=experiment_dir,
                experiment_id=experiment_id,
                stage="source_extract",
                reason=f"Failed to extract source from ARVO image for {entry['cve']}",
                poc_path=poc_path_str,
            )
            return False

    baseline_bin_dir = os.path.join(experiment_dir, "baseline", "bin")
    if not copy_arvo_output(local_id, baseline_bin_dir):
        force_remove(source_dir)
        _record_setup_failure(
            entry=entry,
            experiment_dir=experiment_dir,
            experiment_id=experiment_id,
            stage="baseline_output_copy",
            reason=f"Failed to copy ARVO build output for local_id {local_id}",
            poc_path=poc_path_str,
        )
        return False

    # Verify baseline crashes
    if not verify_poc_crash(baseline_bin_dir, fuzz_target, str(poc_path)):
        logger.warning("Baseline does NOT crash with PoC for %s — skipping",
                       entry["cve"])
        force_remove(source_dir)
        _record_setup_failure(
            entry=entry,
            experiment_dir=experiment_dir,
            experiment_id=experiment_id,
            stage="baseline_poc_verify",
            reason=f"Baseline did not reproduce PoC for {entry['cve']}",
            poc_path=poc_path_str,
        )
        return False
    logger.info("Baseline PoC verification: PASSED")

    download_seed_corpus(entry, experiment_dir)

    # Apply optimization and build (integrated loop with retries)
    project_src_dir = _find_project_source(source_dir, project)
    diff_dir = os.path.join(experiment_dir, "optimized", "source_diff")
    optimized_bin_dir = os.path.join(experiment_dir, "optimized", "bin")
    validation_env = _make_phase2_profile_env(
        experiment_dir=experiment_dir,
        diff_output_dir=diff_dir,
        out_dir=Path(experiment_dir) / "optimized" / "validation" / "out",
        profile_cpu=profile_cpu,
        baseline_profile_duration=baseline_profile_duration,
        refresh_profile_duration=refresh_profile_duration,
        entry=entry,
        baseline_out_dir=baseline_bin_dir,
    )
    validation_env.update(_make_arvo_wrapper_validation_env(
        local_id=local_id,
        issue=issue,
        source_dir=source_dir,
        fuzz_target=fuzz_target,
        state_dir=Path(experiment_dir) / "optimized" / "validation",
    ))

    def build_fn():
        return rebuild_with_modified_source_arvo(
            local_id, issue, source_dir, optimized_bin_dir,
            capture_log=True,
        )

    try:
        build_ok = optimize_and_build(
            project_src_dir, fuzz_target, diff_dir,
            project=project, build_fn=build_fn,
            codex_extra_env=validation_env,
            use_wrapper_validation=True,
        )
    except MutationAugmentationError as exc:
        _record_mutation_augmentation_failure(
            exc, entry=entry, experiment_dir=experiment_dir,
            experiment_id=experiment_id, project=project)
        return False
    except PrebuildFailedError as exc:
        _record_prebuild_failure(
            exc, entry=entry, experiment_dir=experiment_dir,
            experiment_id=experiment_id, project=project)
        return False

    # Check if optimization was applied
    opt_diff = os.path.join(diff_dir, "optimization.diff")
    opt_applied = False
    if os.path.exists(opt_diff):
        with open(opt_diff) as df:
            opt_applied = bool(df.read().strip())

    optimization_ready = build_ok and opt_applied
    if not optimization_ready:
        if opt_applied:
            logger.warning("Optimized rebuild failed, copying baseline as fallback")
        else:
            logger.warning("Optimization not applied for %s, optimized = baseline", project)
        os.makedirs(optimized_bin_dir, exist_ok=True)
        shutil.copytree(baseline_bin_dir, optimized_bin_dir, dirs_exist_ok=True)

    force_remove(source_dir)

    opt_crashes = verify_poc_crash(optimized_bin_dir, fuzz_target, str(poc_path))
    logger.info("Optimized PoC verification: %s",
                "PASSED" if opt_crashes else "FAILED")

    optimization_ready, poc_record = _reject_if_optimization_removed_bug(
        project=project, cve=entry["cve"],
        optimization_ready=optimization_ready,
        baseline_reproduced=bool(poc_path_str),
        opt_crashes=opt_crashes,
        baseline_bin_dir=baseline_bin_dir,
        optimized_bin_dir=optimized_bin_dir,
    )

    replay = None

    opt_rejection = None
    if optimization_ready:
        replay = run_replay_speedup(
            diff_output_dir=diff_dir,
            baseline_bin_dir=baseline_bin_dir,
            optimized_bin_dir=optimized_bin_dir,
            fuzz_target=fuzz_target,
            experiment_dir=experiment_dir,
            profile_cpu=profile_cpu,
            image=prework_image_for(entry) if getattr(config, "PHASE2_SANDBOX", True)
            else None,
        )
        optimization_ready, replay_rejection = _reject_if_no_replay_speedup(
            project=project, cve=entry["cve"],
            optimization_ready=optimization_ready, replay=replay,
            baseline_bin_dir=baseline_bin_dir, optimized_bin_dir=optimized_bin_dir,
        )
        opt_rejection = replay_rejection

    _save_setup_metadata(entry, experiment_dir, experiment_id,
                         opt_applied, poc_path=poc_path_str,
                         baseline_ok=True,
                         optimized_ok=bool(optimization_ready and opt_crashes),
                         failure=opt_rejection,
                         replay=replay,
                         poc_verdict=('no_crash' if poc_record else 'reproduced'))
    return optimization_ready


def setup_cve_arvo_image(
    entry: dict,
    experiment_id: str,
    *,
    profile_cpu: int | None = None,
    baseline_profile_duration: int | None = None,
    refresh_profile_duration: int | None = None,
) -> bool:
    """Setup pipeline for an n132/arvo prebuilt-image ARVO entry.

    Mirrors `setup_cve_arvo` but sources baseline/source/PoC from the
    `n132/arvo:<id>-vul` image and rebuilds via `arvo compile` (no IssueTracker
    metadata or srcmap). Corpus-grow duration is adaptive: 20 min if a real seed
    corpus downloads, else 1 h (a from-scratch target needs the longer grow).
    """
    project = entry["project"]
    local_id = entry["local_id"]
    image = entry["image"]
    fuzz_target = entry.get("fuzz_target", "")
    logger.info("=== Setting up %s / %s (n132 image %s) ===",
                project, entry["cve"], image)

    experiment_dir = get_experiment_dir(experiment_id, entry)
    os.makedirs(experiment_dir, exist_ok=True)

    if not fuzz_target:
        _record_setup_failure(
            entry=entry, experiment_dir=experiment_dir, experiment_id=experiment_id,
            stage="fuzz_target", reason=f"No fuzz_target for {entry['cve']}",
        )
        return False

    source_dir = Path(tempfile.mkdtemp(prefix=f"n132-src-{local_id}-"))
    baseline_bin_dir = os.path.join(experiment_dir, "baseline", "bin")
    poc_dir = os.path.join(experiment_dir, "poc")

    crashed, repro_log = extract_n132_image(
        image, source_dir=source_dir, baseline_bin_dir=baseline_bin_dir,
        poc_dir=poc_dir,
    )
    poc_path = os.path.join(poc_dir, "poc_input")
    poc_path_str = poc_path if os.path.exists(poc_path) else None

    if not os.path.isfile(os.path.join(baseline_bin_dir, fuzz_target)):
        logger.error("n132 extract did not yield /out/%s for %s", fuzz_target, image)
        force_remove(source_dir)
        _record_setup_failure(
            entry=entry, experiment_dir=experiment_dir, experiment_id=experiment_id,
            stage="n132_extract",
            reason=f"n132 image extract failed for {entry['cve']}: {repro_log[-200:]}",
            poc_path=poc_path_str,
        )
        return False

    if not crashed:
        logger.warning("Baseline did NOT reproduce via `arvo` for %s — skipping", entry["cve"])
        force_remove(source_dir)
        _record_setup_failure(
            entry=entry, experiment_dir=experiment_dir, experiment_id=experiment_id,
            stage="baseline_poc_verify",
            reason=f"Baseline did not reproduce for {entry['cve']}",
            poc_path=poc_path_str,
        )
        return False
    logger.info("Baseline PoC verification: PASSED (arvo reproduce)")

    download_seed_corpus(entry, experiment_dir)
    # Corpus policy (resolved in _phase2_corpus_source): profile/replay on the GCS
    # corpus -> else the bundled <target>_seed_corpus.zip -> else fuzz the baseline
    # 1h to generate one. (Phase-3 seeds use the bundled corpus only.)
    _csrc, _cdur = _phase2_corpus_source(experiment_dir, entry)
    logger.info("Phase-2 corpus for %s: %s (%s)", project, _csrc.name,
                "use as-is" if _cdur == 0 else f"{_cdur}s baseline-generate")

    project_src_dir = _find_project_source(source_dir, project)
    diff_dir = os.path.join(experiment_dir, "optimized", "source_diff")
    optimized_bin_dir = os.path.join(experiment_dir, "optimized", "bin")
    validation_env = _make_phase2_profile_env(
        experiment_dir=experiment_dir,
        diff_output_dir=diff_dir,
        out_dir=Path(experiment_dir) / "optimized" / "validation" / "out",
        profile_cpu=profile_cpu,
        entry=entry,
        baseline_out_dir=baseline_bin_dir,
    )
    if getattr(config, "PHASE2_SANDBOX", True):
        # Sandboxed: the agent has no docker, so build/smoke/validate are broker
        # clients under /work/bin. The prework image is passed through for the
        # BROKER to build in -- it is never named to the agent.
        from sandbox.session import build_sandbox_validation_env
        validation_env.update(build_sandbox_validation_env())
        validation_env["PHASE2_PREWORK_IMAGE"] = prework_image_for(entry)
        validation_env["FUZZ_TARGET"] = fuzz_target
    else:
        validation_env.update(_make_n132_wrapper_validation_env(
            image=image,
            source_dir=source_dir,
            fuzz_target=fuzz_target,
            state_dir=Path(experiment_dir) / "optimized" / "validation",
        ))

    def build_fn():
        if getattr(config, "PHASE2_SANDBOX", True):
            return rebuild_with_prework_image(
                entry=entry,
                source_dir=str(_find_project_source(source_dir, project)),
                out_dir=optimized_bin_dir, capture_log=True,
            )
        return rebuild_with_modified_source_n132(
            image, source_dir, optimized_bin_dir, capture_log=True,
        )

    try:
        build_ok = optimize_and_build(
            project_src_dir, fuzz_target, diff_dir,
            project=project, build_fn=build_fn,
            codex_extra_env=validation_env,
            use_wrapper_validation=True,
        )
    except MutationAugmentationError as exc:
        _record_mutation_augmentation_failure(
            exc, entry=entry, experiment_dir=experiment_dir,
            experiment_id=experiment_id, project=project)
        return False
    except PrebuildFailedError as exc:
        _record_prebuild_failure(
            exc, entry=entry, experiment_dir=experiment_dir,
            experiment_id=experiment_id, project=project)
        return False

    opt_diff = os.path.join(diff_dir, "optimization.diff")
    opt_applied = False
    if os.path.exists(opt_diff):
        with open(opt_diff) as df:
            opt_applied = bool(df.read().strip())

    optimization_ready = build_ok and opt_applied
    if not optimization_ready:
        logger.warning("Optimization not applied/built for %s, optimized = baseline", project)
        os.makedirs(optimized_bin_dir, exist_ok=True)
        shutil.copytree(baseline_bin_dir, optimized_bin_dir, dirs_exist_ok=True)

    force_remove(source_dir)

    opt_crashes = False
    if poc_path_str:
        # Replayed in the prework image: under PHASE2_SANDBOX this bin dir is a
        # prework build, which base-runner cannot even load (see verify_poc_crash).
        opt_crashes = verify_poc_crash(
            optimized_bin_dir, fuzz_target, poc_path,
            image=prework_image_for(entry) if getattr(config, "PHASE2_SANDBOX", True)
            else None)
        logger.info("Optimized PoC verification: %s",
                    "PASSED" if opt_crashes else "FAILED")

    optimization_ready, poc_record = _reject_if_optimization_removed_bug(
        project=project, cve=entry["cve"],
        optimization_ready=optimization_ready,
        baseline_reproduced=bool(poc_path_str),
        opt_crashes=opt_crashes,
        baseline_bin_dir=baseline_bin_dir,
        optimized_bin_dir=optimized_bin_dir,
    )

    replay = None

    opt_rejection = None
    if optimization_ready:
        replay = run_replay_speedup(
            diff_output_dir=diff_dir,
            baseline_bin_dir=baseline_bin_dir,
            optimized_bin_dir=optimized_bin_dir,
            fuzz_target=fuzz_target,
            experiment_dir=experiment_dir,
            profile_cpu=profile_cpu,
            image=prework_image_for(entry) if getattr(config, "PHASE2_SANDBOX", True)
            else None,
        )
        optimization_ready, replay_rejection = _reject_if_no_replay_speedup(
            project=project, cve=entry["cve"],
            optimization_ready=optimization_ready, replay=replay,
            baseline_bin_dir=baseline_bin_dir, optimized_bin_dir=optimized_bin_dir,
        )
        opt_rejection = replay_rejection

    _save_setup_metadata(entry, experiment_dir, experiment_id,
                         opt_applied, poc_path=poc_path_str,
                         baseline_ok=True,
                         optimized_ok=bool(optimization_ready and opt_crashes),
                         failure=opt_rejection,
                         replay=replay,
                         poc_verdict=('no_crash' if poc_record else 'reproduced'))
    return optimization_ready


def setup_cve_osv(
    entry: dict,
    experiment_id: str,
    *,
    profile_cpu: int | None = None,
    baseline_profile_duration: int | None = None,
    refresh_profile_duration: int | None = None,
) -> bool:
    """Setup pipeline for an OSV-format manifest entry."""
    project = entry["project"]
    logger.info("=== Setting up %s / %s (OSV) ===", project, entry["cve"])

    experiment_dir = get_experiment_dir(experiment_id, entry)
    os.makedirs(experiment_dir, exist_ok=True)
    poc_path_str: str | None = None

    # Step 1: Resolve vulnerable commit
    try:
        entry["vulnerable_commit"] = resolve_vulnerable_commit(entry)
    except Exception as e:
        logger.error("Failed to resolve vulnerable commit: %s", e)
        _record_setup_failure(
            entry=entry,
            experiment_dir=experiment_dir,
            experiment_id=experiment_id,
            stage="vulnerable_commit",
            reason=f"Failed to resolve vulnerable commit: {e}",
        )
        return False

    # Step 2: Resolve oss-fuzz project commit
    if not entry.get("oss_fuzz_project_commit"):
        entry["oss_fuzz_project_commit"] = resolve_oss_fuzz_project_commit(entry)

    try:
        # Step 3: Build baseline
        if not build_baseline_ossfuzz(entry, experiment_dir):
            logger.warning("Baseline build failed with current config, "
                           "trying historical oss-fuzz config...")
            try:
                checkout_oss_fuzz_at_commit(
                    project, entry["oss_fuzz_project_commit"]
                )
            except Exception as e:
                logger.error("Failed to checkout oss-fuzz project: %s", e)
                return False
            if not build_baseline_ossfuzz(entry, experiment_dir):
                logger.error("Baseline build failed for %s", project)
                _record_setup_failure(
                    entry=entry,
                    experiment_dir=experiment_dir,
                    experiment_id=experiment_id,
                    stage="baseline_build",
                    reason=f"Baseline build failed for {project}",
                )
                return False

        # Step 4: Extract source and apply optimization
        src_tmp = tempfile.mkdtemp()
        try:
            src_dir = os.path.join(src_tmp, "src")
            if not extract_source_from_build(project, src_dir):
                logger.error("Source extraction failed for %s", project)
                _record_setup_failure(
                    entry=entry,
                    experiment_dir=experiment_dir,
                    experiment_id=experiment_id,
                    stage="source_extract",
                    reason=f"Source extraction failed for {project}",
                )
                return False

            project_src_dir = os.path.join(src_dir, project)
            if not os.path.isdir(project_src_dir):
                logger.warning("Project subdir %s not found, using %s",
                               project_src_dir, src_dir)
                project_src_dir = src_dir

            diff_dir = os.path.join(experiment_dir, "optimized", "source_diff")
            fuzz_target = entry.get("fuzz_target", "")
            download_seed_corpus(entry, experiment_dir)

            # Step 5: Optimize and build (integrated loop with retries)
            opt_project = prepare_optimized_project(project)
            profile_env = _make_phase2_profile_env(
                experiment_dir=experiment_dir,
                diff_output_dir=diff_dir,
                out_dir=Path(config.OSS_FUZZ_DIR) / "build" / "out" / opt_project,
                profile_cpu=profile_cpu,
                baseline_profile_duration=baseline_profile_duration,
                refresh_profile_duration=refresh_profile_duration,
                entry=entry,
                baseline_out_dir=os.path.join(experiment_dir, "baseline", "bin"),
            )

            if fuzz_target:
                def build_fn():
                    return build_optimized_ossfuzz(
                        entry, experiment_dir, opt_project,
                        source_dir=project_src_dir,
                        capture_log=True,
                    )

                try:
                    build_ok = optimize_and_build(
                        project_src_dir, fuzz_target, diff_dir,
                        project=project, build_fn=build_fn,
                        codex_extra_env=profile_env,
                    )
                except MutationAugmentationError as exc:
                    _record_mutation_augmentation_failure(
                        exc, entry=entry, experiment_dir=experiment_dir,
                        experiment_id=experiment_id, project=project)
                    return False
                except PrebuildFailedError as exc:
                    _record_prebuild_failure(
                        exc, entry=entry, experiment_dir=experiment_dir,
                        experiment_id=experiment_id, project=project)
                    return False
            else:
                build_ok = build_optimized_ossfuzz(
                    entry, experiment_dir, opt_project,
                )

            # Check if optimization was applied (diff file exists and non-empty)
            opt_diff = os.path.join(diff_dir, "optimization.diff")
            opt_applied = False
            if os.path.exists(opt_diff):
                with open(opt_diff) as df:
                    opt_applied = bool(df.read().strip())

            if not build_ok:
                logger.error("Optimized build failed for %s", project)
                _record_setup_failure(
                    entry=entry,
                    experiment_dir=experiment_dir,
                    experiment_id=experiment_id,
                    stage="optimized_build",
                    reason=f"Optimized build failed for {project}",
                )
                return False
        finally:
            force_remove(src_tmp)

        # Step 6: Verify
        verification = verify_crash_reproduction(entry, experiment_dir)
        logger.info("Verification results: %s", verification)

        optimization_ready, poc_record = _reject_if_optimization_removed_bug(
            project=project, cve=entry["cve"],
            optimization_ready=bool(opt_applied and build_ok),
            baseline_reproduced=bool(verification.get("baseline")),
            opt_crashes=bool(verification.get("optimized")),
            baseline_bin_dir=os.path.join(experiment_dir, "baseline", "bin"),
            optimized_bin_dir=os.path.join(experiment_dir, "optimized", "bin"),
        )

        replay = None

        opt_rejection = None
        if optimization_ready:
            replay = run_replay_speedup(
                diff_output_dir=diff_dir,
                baseline_bin_dir=os.path.join(experiment_dir, "baseline", "bin"),
                optimized_bin_dir=os.path.join(experiment_dir, "optimized", "bin"),
                fuzz_target=fuzz_target,
                experiment_dir=experiment_dir,
                profile_cpu=profile_cpu,
            )
            optimization_ready, replay_rejection = _reject_if_no_replay_speedup(
                project=project, cve=entry["cve"],
                optimization_ready=optimization_ready, replay=replay,
                baseline_bin_dir=os.path.join(experiment_dir, "baseline", "bin"),
                optimized_bin_dir=os.path.join(experiment_dir, "optimized", "bin"),
            )
            opt_rejection = replay_rejection

        _save_setup_metadata(
            entry, experiment_dir, experiment_id,
            opt_applied,
            poc_path=poc_path_str,
            baseline_ok=verification["baseline"],
            optimized_ok=bool(optimization_ready and verification["optimized"]),
            failure=opt_rejection,
            replay=replay,
            poc_verdict=('no_crash' if poc_record else 'reproduced'),
        )
        return False if opt_rejection else True

    finally:
        restore_oss_fuzz_project(project)
        opt_dir = os.path.join(config.OSS_FUZZ_DIR, "projects", f"{project}_opt")
        if os.path.exists(opt_dir):
            shutil.rmtree(opt_dir)


def setup_cve(
    entry: dict,
    experiment_id: str,
    *,
    profile_cpu: int | None = None,
    baseline_profile_duration: int | None = None,
    refresh_profile_duration: int | None = None,
) -> bool:
    """Dispatch to ARVO-image / ARVO / OSV setup based on manifest entry format."""
    if is_n132_entry(entry):
        return setup_cve_arvo_image(
            entry,
            experiment_id,
            profile_cpu=profile_cpu,
            baseline_profile_duration=baseline_profile_duration,
            refresh_profile_duration=refresh_profile_duration,
        )
    if is_arvo_entry(entry):
        return setup_cve_arvo(
            entry,
            experiment_id,
            profile_cpu=profile_cpu,
            baseline_profile_duration=baseline_profile_duration,
            refresh_profile_duration=refresh_profile_duration,
        )
    else:
        return setup_cve_osv(
            entry,
            experiment_id,
            profile_cpu=profile_cpu,
            baseline_profile_duration=baseline_profile_duration,
            refresh_profile_duration=refresh_profile_duration,
        )


# ---------------------------------------------------------------------------
# Misc helpers
# ---------------------------------------------------------------------------

def _find_project_source(source_dir: Path, project: str) -> str:
    """Find the project source subdirectory under an ARVO source tree."""
    src_subdir = source_dir / "src"
    if src_subdir.exists():
        for d in src_subdir.iterdir():
            if d.is_dir() and d.name.lower() == project.lower():
                return str(d)
        skip_names = {"afl", "aflplusplus", "honggfuzz", "libfuzzer", "oss-fuzz"}
        for d in sorted(src_subdir.iterdir()):
            if d.is_dir() and d.name.lower() not in skip_names:
                return str(d)
    return str(src_subdir) if src_subdir.exists() else str(source_dir)


def optimizer_provenance() -> dict:
    """What model/backend the optimizer will actually run with, for the record.

    Nothing in a finished run recorded this: the sandbox gives the agent its own
    HOME with only skills/ mounted, so the host's ~/.claude/settings.json model
    pin is invisible to it, and the container is --rm so its session transcript
    (which does carry the model per message) dies with it. A grep over 3576
    metadata/text/log files across every experiment in this repo found zero model
    identifiers. That means a server-side default could have shifted mid-series
    and no artifact would show it -- b1..b6 are each internally consistent, but
    not comparable to one another on this axis. Write it down at round start.
    """
    backend = getattr(config, "OPTIMIZER_BACKEND", "claude")
    if backend == "codex":
        model = os.environ.get("BENCHMARK_CODEX_MODEL")
        effort = os.environ.get("BENCHMARK_CODEX_REASONING")
    else:
        model = getattr(config, "PHASE2_CLAUDE_MODEL", "")
        # The CLI does expose --effort (low|medium|high|xhigh|max); the earlier
        # note that it did not was wrong, and left the axis silently unpinned.
        effort = getattr(config, "PHASE2_CLAUDE_EFFORT", "") or None
    return {
        "backend": backend,
        # None means no --model was passed, so the CLI resolved its own account
        # default -- which is precisely the unrecoverable case. Say so explicitly
        # rather than writing null and leaving a future reader to guess.
        "model": model or "UNPINNED (CLI account default -- not reproducible)",
        "model_pinned": bool(model),
        "reasoning_effort": effort,
        "skill": getattr(config, "PHASE2_OPTIMIZER_SKILL", None),
        # Where the sandboxed agent container runs (ONLINE_AGENT_CPUS, or derived
        # off the trial/profile cores) -- the resolution _invoke_agent_sandboxed
        # hands the launch. None when unsandboxed (no container to pin).
        "agent_cpus": _agent_cpus_provenance(),
        # How sandboxed sessions authenticate (egress.credential_mode). Only
        # "oauth_file" is exposed to mid-session token revocation.
        "credential": (_sandbox_credential_mode()
                       if getattr(config, "PHASE2_SANDBOX", True) else None),
    }


def _agent_cpus_provenance() -> str | None:
    if not getattr(config, "PHASE2_SANDBOX", True):
        return None
    from sandbox.session import resolve_agent_cpus
    try:
        return resolve_agent_cpus()
    except Exception as e:  # noqa: BLE001 -- provenance must not kill a round
        return f"ERROR: {e}"


def _save_setup_metadata(
    entry, experiment_dir, experiment_id, opt_applied,
    poc_path=None, baseline_ok=False, optimized_ok=False,
    failure: dict | None = None, replay: dict | None = None,
    poc_verdict: str | None = None,
):
    metadata = {
        "entry": entry,
        "verification": {
            "baseline": baseline_ok,
            "optimized": optimized_ok,
            "optimization_applied": opt_applied,
        },
        "experiment_id": experiment_id,
        "setup_timestamp": datetime.now().isoformat(),
        "optimizer": optimizer_provenance(),
    }
    if poc_path:
        metadata["poc_path"] = poc_path
    if failure:
        metadata["failure"] = failure
    if replay:
        metadata["replay"] = replay
    # Recorded, never enforced. Phase 4 uses this to tell "no finding because
    # slower" apart from "no finding because the bug is not in the binary".
    if poc_verdict:
        metadata["poc_verdict"] = poc_verdict
    with open(os.path.join(experiment_dir, "setup_metadata.json"), "w") as f:
        json.dump(metadata, f, indent=2)


def _record_setup_failure(
    *,
    entry: dict,
    experiment_dir: str,
    experiment_id: str,
    stage: str,
    reason: str,
    poc_path: str | None = None,
):
    _save_setup_metadata(
        entry,
        experiment_dir,
        experiment_id,
        opt_applied=False,
        poc_path=poc_path,
        baseline_ok=False,
        optimized_ok=False,
        failure={
            "stage": stage,
            "reason": reason,
        },
    )


def _record_mutation_augmentation_failure(
    exc: Exception, *, entry: dict, experiment_dir: str, experiment_id: str,
    project: str,
) -> None:
    """Mark a target failed because mutation-augmented profiling was unavailable.

    Mutation-augmented profiling is the required path (config.PHASE2_MUTATION_REQUIRED);
    there is no seed-only fall-back. This records the target as a phase-2 failure
    (stage=mutation_augmentation) so it is reported FAILED rather than silently
    optimized on the seeds alone.
    """
    logger.error("[FAIL] %s: mutation-augmented profiling required but unavailable "
                 "(%s); no seed-only fall-back", project, exc)
    _record_setup_failure(
        entry=entry, experiment_dir=experiment_dir, experiment_id=experiment_id,
        stage="mutation_augmentation", reason=str(exc),
    )


def _record_prebuild_failure(
    exc: Exception, *, entry: dict, experiment_dir: str, experiment_id: str,
    project: str,
) -> None:
    """Mark a target failed because the harness could not freeze the corpus or
    profile the baseline (stage=profile_prebuild). No agent ran: there is no
    agent-side fall-back that builds a corpus or profiles."""
    logger.error("[FAIL] %s: profile prebuild failed (%s); no optimizer agent was "
                 "started", project, exc)
    _record_setup_failure(
        entry=entry, experiment_dir=experiment_dir, experiment_id=experiment_id,
        stage="profile_prebuild", reason=str(exc),
    )


def _reject_if_optimization_removed_bug(
    *,
    project: str,
    cve: str,
    optimization_ready: bool,
    baseline_reproduced: bool,
    opt_crashes: bool,
    baseline_bin_dir: str,
    optimized_bin_dir: str,
) -> tuple[bool, dict | None]:
    """RECORD whether the optimization removed the bug. Does not reject it.

    This used to revert any fold whose optimized binary stopped reproducing the
    PoC. That gate is gone deliberately (see the 2026-07-30 design spec): bug
    survival is now a MEASURED OUTCOME rather than an enforced constraint, which
    is both the stronger result and the only way the number means anything —
    an enforced gate tells you nothing about how often optimization removes bugs.

    Removing it also closes a leak: a gate the agent can observe is an oracle it
    can bisect against to localize the bug, which would be a stronger leak than
    handing over the PoC.

    The verdict is written into setup_metadata.json for phase 4, which uses it to
    separate "no finding because slower" from "no finding because the bug is not
    in the binary". Nothing is reverted and nothing is failed, so this always
    returns ``optimization_ready`` unchanged.
    """
    if not (optimization_ready and baseline_reproduced and not opt_crashes):
        return optimization_ready, None

    logger.warning(
        "Optimization removed the bug for %s (%s): the optimized binary no longer "
        "reproduces the PoC. RECORDING this and continuing — bug survival is "
        "measured, not enforced.",
        project, cve,
    )
    return optimization_ready, {
        "stage": "optimized_poc_verify",
        "outcome": "bug_removed",
        "blocking": False,
        "reason": (
            f"Optimization removed the bug (optimized did not reproduce PoC for "
            f"{cve}); recorded for analysis, fold kept"
        ),
    }


def _reject_if_no_replay_speedup(
    *,
    project: str,
    cve: str,
    optimization_ready: bool,
    replay: dict | None,
    baseline_bin_dir: str,
    optimized_bin_dir: str,
) -> tuple[bool, dict | None]:
    """Reject an optimization that does not measurably speed up replay.

    Strict throughput gate: an accepted fold MUST beat the baseline on the
    deterministic replay of the fixed corpus by at least
    ``config.PHASE2_MIN_REPLAY_SPEEDUP`` (default 1.0 = any real speedup). A fold
    whose replay speedup does not exceed that — INCLUDING one whose replay could
    not be measured at all (``replay`` is None / has no ``replay_speedup``) — is
    rejected as an implementation: discard the optimized binary, fall back to
    baseline, and return a failure record. This runs after the bug-preservation gate, so a fold
    only reaches here if it built and still reproduces the PoC.

    Returns ``(optimization_ready, failure_or_None)``. Like the bug-removal gate,
    the ``replay_no_speedup`` stage is NOT a denylist stage — the baseline is
    fine and a later run may still produce a worthwhile fold.
    """
    if not optimization_ready:
        return optimization_ready, None

    min_speedup = float(getattr(config, "PHASE2_MIN_REPLAY_SPEEDUP", 1.0))
    speedup = None
    partial = False
    if isinstance(replay, dict):
        speedup = replay.get("replay_speedup")
        partial = bool(replay.get("partial"))

    # A partial measurement (a deterministic corpus crasher truncated the pass, so
    # the speedup is a rate over the reached prefix rather than the full corpus)
    # is weaker evidence, so demand a wider margin before keeping the fold on it.
    if partial:
        min_speedup = max(
            min_speedup,
            float(getattr(config, "PHASE2_MIN_REPLAY_SPEEDUP_PARTIAL", 1.05)),
        )

    if speedup is not None and speedup > min_speedup:
        return optimization_ready, None  # verified speedup — keep

    measured = "unmeasurable" if speedup is None else f"{speedup:.4f}x"
    if partial:
        measured += " (partial)"
    logger.warning(
        "Candidate implementation for %s (%s) failed the replay gate: speedup %s does not "
        "exceed required %.4fx. Reverting the fold to baseline.",
        project, cve, measured, min_speedup,
    )
    force_remove(optimized_bin_dir)
    os.makedirs(optimized_bin_dir, exist_ok=True)
    shutil.copytree(baseline_bin_dir, optimized_bin_dir, dirs_exist_ok=True)
    return False, {
        "stage": "replay_no_speedup",
        "reason": (
            f"Candidate implementation rejected: replay speedup {measured} did not "
            f"exceed required {min_speedup:.4f}x; fold reverted to baseline. "
            "This result does not establish that the optimization hypothesis is exhausted."
        ),
    }


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(description="Phase 2: Environment Setup")
    parser.add_argument(
        "--manifest", default=config.MANIFEST_PATH,
        help="Path to manifest.json",
    )
    parser.add_argument(
        "--experiment-id", default=None,
        help="Experiment ID (default: timestamp-based)",
    )
    parser.add_argument(
        "--project", default=None,
        help="Only setup a specific project (for testing)",
    )
    parser.add_argument(
        "--retry-unoptimized", action="store_true",
        help="Re-run setup for projects where optimization was not applied "
             "(e.g. after a usage-limit reset)",
    )
    parser.add_argument(
        "--model", default=None,
        help="Model to use for Codex CLI",
    )
    args = parser.parse_args()

    # Store model choice so phase 2 Codex invocations can use it
    if args.model:
        os.environ["BENCHMARK_CODEX_MODEL"] = args.model

    experiment_id = args.experiment_id or datetime.now().strftime("%Y%m%d_%H%M%S")
    logger.info("Experiment ID: %s", experiment_id)
    # A standalone phase 2 is a launcher too: same container hygiene as
    # run_benchmark (sandbox/session.install_launcher_cleanup).
    if getattr(config, "PHASE2_SANDBOX", True):
        from sandbox.session import install_launcher_cleanup
        install_launcher_cleanup(experiment_id)

    manifest = load_manifest(args.manifest)
    logger.info("Loaded manifest with %d entries", len(manifest))

    results = []
    for entry in manifest:
        if args.project and entry["project"] != args.project:
            continue

        # Skip already-completed projects (unless retrying unoptimized)
        experiment_dir = get_experiment_dir(experiment_id, entry)
        metadata_path = os.path.join(experiment_dir, "setup_metadata.json")
        if os.path.exists(metadata_path):
            if args.retry_unoptimized:
                try:
                    with open(metadata_path) as f:
                        meta = json.load(f)
                    if not meta.get("verification", {}).get("optimization_applied", False):
                        logger.info("Retrying %s (optimization was not applied)",
                                    entry["project"])
                        # Remove old metadata so setup_cve re-runs
                        os.remove(metadata_path)
                    else:
                        logger.info("Skipping %s (already optimized)", entry["project"])
                        results.append({"project": entry["project"], "success": True})
                        continue
                except (json.JSONDecodeError, OSError):
                    pass  # fall through to re-run
            else:
                logger.info("Skipping %s (already complete)", entry["project"])
            results.append({"project": entry["project"], "success": True})
            continue

        success = setup_cve(entry, experiment_id)
        results.append({"project": entry["project"], "success": success})

        if success:
            logger.info("[OK] %s setup complete", entry["project"])
        else:
            logger.error("[FAIL] %s setup failed", entry["project"])

    # Update manifest with resolved commits
    save_manifest(manifest, args.manifest)

    # Summary
    passed = sum(1 for r in results if r["success"])
    print(f"\n=== Setup Summary ===")
    print(f"  Passed: {passed}/{len(results)}")
    for r in results:
        status = "OK" if r["success"] else "FAIL"
        print(f"  [{status}] {r['project']}")
    print()

    if passed < config.MIN_CVE_COUNT:
        logger.error("Insufficient projects built successfully")
        sys.exit(1)


if __name__ == "__main__":
    main()
