"""Build a modified source tree inside the pinned prework image.

Phase 2 previously rebuilt through `arvo compile` in the ARVO image
(phase2_setup.rebuild_with_modified_source_n132). That path is retired for three
reasons:

  * `arvo` exports FUZZING_ENGINE=libfuzzer unconditionally, which is exactly the
    engine the benchmark is migrating away from;
  * the ARVO toolchain is historical (clang 9-15) and cannot build AFL++ v5.02c,
    so the engine version would differ per target;
  * the ARVO image bakes /tmp/poc and the `arvo` reproducer, both of which are
    direct answers to "where is the bug" for any agent that can reach docker.

The prework image has none of those problems: one pinned AFL++ v5.02c on LLVM 18
across every target, and no reproducer baked in.
"""
from __future__ import annotations

import logging
import os
import re
import shlex
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import config
from lib.core_lock import cpuset_lock
from lib.target_kind import is_upstream, is_upstream_image, language_of, sanitizer_of
from prework.upstream_ccache import CONTAINER_CACHE_DIR, ccache_docker_args

# The cached upstream build's stats log: under the cache mount so the host reads it.
UPSTREAM_CCACHE_STATSLOG = f"{CONTAINER_CACHE_DIR}/statslog"
from prework.build_image import image_tag
from prework.fuzzbench_image import (
    fuzzbench_build_command, fuzzbench_image_tag, is_fuzzbench_image,
)
from prework.upstream_image import upstream_image_tag

logger = logging.getLogger(__name__)

BUILD_TIMEOUT_SECS = 5400


def ownership_command(image: str, paths: list[str]) -> list[str] | None:
    """The `docker run ... chown -R` restore_ownership runs, or None when the
    benchmark runs as root and there is nothing to hand back. Separate so the
    sandbox broker can run the same command named, labelled and timed."""
    if os.geteuid() == 0:
        return None
    mounts: list[str] = []
    for i, p in enumerate(paths):
        mounts += ["-v", f"{Path(p).absolute()}:/fix{i}"]
    return ["docker", "run", "--rm", *mounts, "--entrypoint", "chown", image,
            "-R", f"{os.getuid()}:{os.getgid()}",
            *[f"/fix{i}" for i in range(len(paths))]]


def restore_ownership(image: str, paths: list[str]) -> None:
    """Give bind-mounted build output back to the user running the benchmark.

    OSS-Fuzz `compile` runs as root, so everything it writes through a bind mount
    -- both $OUT and the in-tree artifacts of an autotools/CMake build -- comes
    back root-owned. For a non-root orchestrator that breaks the steps either side
    of the build, all of them silently:

      * `git clean -fd` in _revert_source_tree cannot remove root-owned artifacts,
        so a REJECTED round leaves its objects behind and the next round links
        against them;
      * `os.chmod` on the fuzzer binary raises EPERM before a trial can start;
      * rmtree of a previous experiment's source tree half-fails.

    A no-op when the benchmark IS run as root, which is why none of this shows up
    on a machine that runs it that way.
    """
    cmd = ownership_command(image, paths)
    if cmd is None:
        return
    r = subprocess.run(cmd, capture_output=True, text=True, errors="replace")
    if r.returncode != 0:
        logger.warning("could not restore ownership of %s: %s",
                       paths, (r.stderr or "")[-200:])


def prework_image_for(entry: dict) -> str:
    """Resolve a manifest entry to its pinned prework image.

    kind == "fuzzbench" entries build in the FuzzBench-parity image
    fb-aflpp/<fuzzbench_dir> (prework/fuzzbench_image.py); kind == "upstream"
    entries in bench-upstream/<ossfuzz_project> (prework/upstream_image.py);
    everything else (ARVO) keeps bench-aflpp/<project>-arvo-<local_id>.
    """
    if is_upstream(entry):
        oss_project = entry.get("ossfuzz_project")
        if not oss_project:
            raise ValueError(
                f"upstream entry for {entry.get('project')!r} has no ossfuzz_project; "
                "the bench-upstream image tag is derived from it"
            )
        return upstream_image_tag(oss_project)
    if entry.get("kind") == "fuzzbench":
        fb_dir = entry.get("fuzzbench_dir")
        if not fb_dir:
            raise ValueError(
                f"fuzzbench entry for {entry.get('project')!r} has no fuzzbench_dir; "
                "the fb-aflpp image tag is derived from it"
            )
        return fuzzbench_image_tag(fb_dir)
    local_id = entry.get("local_id")
    if not local_id:
        raise ValueError(
            f"entry for {entry.get('project')!r} has no local_id; the prework "
            "image tag is derived from it"
        )
    return image_tag(entry["project"], int(local_id))


_OPT_ENV_CACHE: dict[str, dict[str, str]] = {}
_OPT_RE = re.compile(r"(?<![\w-])-O[0-3sz]\b")


def arvo_opt_level(level: str | None = None) -> str:
    """The -O override for ARVO builds, normalised ("O3" -> "-O3"); "" for none.

    THE single place the override is resolved. Every ARVO build -- the campaign's
    reference/baseline build, the per-round harness rebuild, the noise-floor and
    setup rebuilds (all through build_prework_rebuild_command), and the agent's own
    builds through the broker (sandbox/broker._build_command) -- reaches it via
    arvo_compile_args, so the binary the agent TIMES while editing and the binary
    the gate measures and deploys can never be compiled at different levels. They
    did diverge once: the launcher defaulted to O3, the harness applied it, the
    broker never did, so the agent optimised -O1 builds while -O3 builds were gated
    and hot-swapped.

    "" (the default) is the benchmark's own build: the image's CFLAGS and build.sh
    exactly as ARVO / OSS-Fuzz compiled the target. FuzzBench images never consult
    this (their level is fixed per benchmark type by fuzzers/utils.py).
    """
    level = (level if level is not None
             else str(getattr(config, "BUILD_OPT_LEVEL", "") or "")).strip()
    if level and not level.startswith("-"):
        level = "-" + level
    return level


_IMAGE_ENV_CACHE: dict[str, dict[str, str]] = {}


def _image_env(image: str) -> dict[str, str]:
    """The image's ENV as a dict (`docker image inspect`), cached per image."""
    if image in _IMAGE_ENV_CACHE:
        return dict(_IMAGE_ENV_CACHE[image])
    r = subprocess.run(
        ["docker", "image", "inspect", "-f",
         "{{range .Config.Env}}{{println .}}{{end}}", image],
        capture_output=True, text=True,
    )
    if r.returncode != 0:
        raise RuntimeError(f"cannot read env from image {image}: {(r.stderr or '')[-200:]}")
    env = {}
    for line in (r.stdout or "").splitlines():
        if "=" in line:
            k, _, v = line.partition("=")
            env[k] = v
    _IMAGE_ENV_CACHE[image] = dict(env)
    return env


def opt_level_env(image: str, level: str | None = None) -> dict[str, str]:
    """CFLAGS/CXXFLAGS overrides that rebuild the target at a different -O level.

    Returns {} when no level is configured (arvo_opt_level), which leaves the
    image's own OSS-Fuzz defaults (-O1 for a sanitizer build) untouched.

    The flags are read back OUT of the image rather than written here. Hardcoding
    them would silently drift the moment base-builder changes its defaults, and
    the failure mode is invisible: the build still succeeds, it just no longer
    carries the warning suppressions and -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION
    the rest of the pipeline assumes. Substituting inside the real string keeps
    everything else byte-identical, so -O level is the only variable that moved.
    """
    level = arvo_opt_level(level)
    if not level:
        return {}
    key = f"{image}|{level}"
    if key in _OPT_ENV_CACHE:
        return dict(_OPT_ENV_CACHE[key])

    env = _image_env(image)
    out: dict[str, str] = {}
    for var in ("CFLAGS", "CXXFLAGS"):
        base = env.get(var, "")
        if not base:
            raise RuntimeError(f"image {image} exposes no {var}; cannot retarget -O level")
        new, n = _OPT_RE.subn(level, base)
        if n == 0:
            # No -O in the defaults: append rather than silently doing nothing.
            new = f"{base} {level}"
        out[var] = new
    _OPT_ENV_CACHE[key] = dict(out)
    logger.info("build opt level %s -> CFLAGS=%s", level, out["CFLAGS"][:90])
    return out


def arvo_build_opt_record(image: str, *, apply_override: bool = True) -> dict:
    """The -O level an ARVO build of ``image`` actually compiles at, for provenance.

    Recording the raw BUILD_OPT_LEVEL string is not enough now that its default is
    "": "" says "no override", not which level ran. With no override the level is
    the one in the image's own CFLAGS (the last -O wins, as in clang); with one, it
    is the override, and ``cflags`` is the exact string every build was given.
    ``source`` says which. A build.sh that hardcodes its own -O on top of CFLAGS
    is the benchmark's own build too, and is not visible here.

    ``apply_override=False`` (upstream images, which never take the override)
    always reports the image's own CFLAGS level.
    """
    override = arvo_opt_level() if apply_override else ""
    if override:
        cflags = opt_level_env(image).get("CFLAGS", "")
        return {"level": override, "source": "BUILD_OPT_LEVEL",
                "override": override, "cflags": cflags}
    cflags = _image_env(image).get("CFLAGS", "")
    found = _OPT_RE.findall(cflags)
    return {"level": found[-1] if found else "", "source": "arvo-image-cflags",
            "override": "", "cflags": cflags}


def build_opt_provenance(entry: dict) -> dict:
    """campaign_provenance.json's -O fields for ``entry``: the level that RAN.

    FuzzBench: the per-type level fuzzers/utils.py sets (-O1 bug, -O3 coverage);
    BUILD_OPT_LEVEL never applies (unchanged from before). ARVO: arvo_build_opt_record
    -- the image's own CFLAGS level, or the override -- with the full record under
    "build_opt". Upstream: the image's own CFLAGS level (source "image-cflags");
    BUILD_OPT_LEVEL never applies. Provenance must not kill a campaign, so an
    unreadable image is recorded as an error rather than raised.
    """
    from lib import afl_launch
    if afl_launch.is_fuzzbench(entry):
        return {"build_opt_level": afl_launch.fuzzbench_opt_level(entry),
                "build_opt_level_source": "fuzzbench:" + str(entry.get("type")
                                                             or "coverage")}
    upstream = is_upstream(entry)
    try:
        rec = arvo_build_opt_record(prework_image_for(entry),
                                    apply_override=not upstream)
        if upstream:
            rec["source"] = "image-cflags"
    except Exception as e:  # noqa: BLE001 -- provenance must not kill a campaign
        rec = {"level": None, "source": "unknown",
               "override": "" if upstream else arvo_opt_level(),
               "error": f"{type(e).__name__}: {e}"}
    return {"build_opt_level": rec.get("level"),
            "build_opt_level_source": rec.get("source"),
            "build_opt": rec}


def arvo_compile_args(*, image: str, source_dir: str, out_dir: str,
                      project: str) -> list[str]:
    """Everything of an ARVO `docker run ... compile` after the resource flags.

    Shared VERBATIM by the harness rebuild (build_prework_rebuild_command) and the
    agent's broker build (sandbox/broker._build_command): the -O override, the
    OSS-Fuzz compile env, the fold denylist and the mounts. The callers add only
    `docker run`, the cpuset and (broker) the core-dump ulimit, none of which
    changes what is compiled. With no override this is byte-identical to the argv
    both paths built by hand before.
    """
    args: list[str] = []
    # -O level override, when configured (arvo_opt_level). Applied identically to
    # BOTH arms and to the agent's builds, because they all come through here.
    for _k, _v in opt_level_env(image).items():
        args += ["-e", f"{_k}={_v}"]
    args += [
        "-e", "FUZZING_ENGINE=afl",
        # FuzzBench benchmark build.sh scripts reference $FUZZER_LIB (the engine
        # driver lib), which OSS-Fuzz's compile exposes as $LIB_FUZZING_ENGINE
        # (=/usr/lib/libFuzzingEngine.a for afl). Providing it lets those targets
        # link; ARVO build.sh scripts don't read it, so it's a harmless no-op there.
        "-e", "FUZZER_LIB=/usr/lib/libFuzzingEngine.a",
        "-e", "FUZZER=afl",
        # Exclude the optimizer's INSERTED helpers from coverage instrumentation.
        # A coverage-guided fuzzer biases mutation toward inputs that reach new
        # edges, so helpers the skill adds shift the gradient away from the code
        # under test -- the skill records a ~5x time-to-bug swing from exactly
        # this. Its prescribed `no_sanitize("coverage")` is libFuzzer's mechanism
        # and does NOT work here: AFL++ 5.02c runs LLVM-PCGUARD, its own fork of
        # the sancov pass, and instruments a marked helper identically to an
        # unmarked one (verified by counting __afl_area_ptr relocations). The
        # denylist is the mechanism that does work, which is why the skill
        # requires every inserted function to be named fold_*.
        "-e", "AFL_LLVM_DENYLIST=/src/aflpp_fold_denylist.txt",
        "-e", "SANITIZER=address",
        "-e", "ARCHITECTURE=x86_64",
        "-e", "FUZZING_LANGUAGE=c++",
        "-v", f"{Path(__file__).resolve().parent / 'aflpp_fold_denylist.txt'}"
              f":/src/aflpp_fold_denylist.txt:ro",
        "-v", f"{Path(source_dir).absolute()}:/src/{project}",
        "-v", f"{Path(out_dir).absolute()}:/out",
        image, "compile",
    ]
    return args


# Ancestors that hold a target's extracted tree: <root>/src/<project> is the
# source, <root>/vcs/<project> the repositories set aside from it
# (phase3_online._extract_online_target). Per-trial trees are copies of
# source_tree named source_root.
_SOURCE_TREE_NAMES = ("source_tree", "source_root")


def vcs_dir_for(source_dir: str | Path) -> Path | None:
    """The VCS dirs set aside from ``source_dir``'s tree, or None if there are none."""
    for parent in Path(source_dir).absolute().parents:
        if parent.name in _SOURCE_TREE_NAMES:
            vcs = parent / "vcs"
            return vcs if vcs.is_dir() else None
    return None


def _vcs_git_dirs(vcs_dir: str | Path, project: str) -> list[tuple[Path, str]]:
    """Every .git preserved for ``project``: (host path, path relative to the project root)."""
    base = Path(vcs_dir) / project
    if not base.is_dir():
        return []
    found: list[tuple[Path, str]] = []
    for git in sorted(base.rglob(".git")):
        rel = git.relative_to(base)
        if not git.is_dir() or git.is_symlink() or ".git" in rel.parts[:-1]:
            continue
        found.append((git.absolute(), rel.as_posix()))
    return found


# Where an upstream compile sees its inputs, read-only: the tree at
# STAGING/<project>, the preserved .git dirs at VCS_STAGING/<project>/<rel>.
# The .git dirs cannot be mounted inside the read-only tree mount: runc has to
# create each mountpoint there and fails with EROFS (the stripped tree has none).
_STAGING = "/staging"
_VCS_STAGING = "/staging-vcs"


def _vcs_mount_args(vcs_dir: str | Path, project: str) -> list[str]:
    """Read-only mounts of every .git preserved for ``project``, plus safe.directory."""
    args: list[str] = []
    for git, rel in _vcs_git_dirs(vcs_dir, project):
        args += ["-v", f"{git}:{_VCS_STAGING}/{project}/{rel}:ro"]
    if args:
        # `cp -a` keeps the host owner on the copies, the compile runs as root.
        args += ["-e", "GIT_CONFIG_COUNT=1", "-e", "GIT_CONFIG_KEY_0=safe.directory",
                 "-e", "GIT_CONFIG_VALUE_0=*"]
    return args


def _staged_compile_command(project: str, git_rels: list[str] | tuple[str, ...] = (), *,
                            src_root: str = "/src", staging: str = _STAGING,
                            vcs_staging: str = _VCS_STAGING,
                            ccache_statslog: str | None = None,
                            cpu_stat: bool = False) -> str:
    """The bash command of a staged upstream compile: a fresh copy of the
    read-only tree (and of each preserved .git, ``git_rels`` relative to the
    project root) at $SRC/<project>, then OSS-Fuzz's `compile`.

    OSS-Fuzz build scripts assume a fresh tree (openvpn's build.sh `sed -i`s its
    sources, samba's configure writes .git/hooks), so each compile gets one and
    the host tree is never written. The image's WORKDIR may be $SRC/<project>
    itself, which `rm -rf` deletes and `cp -a` recreates: hence `cd "$wd"`.
    Each .git destination is removed first: a tree that already holds a (maybe
    empty) .git there would otherwise get the copy nested as .git/.git.
    The three roots are parameters for tests only.

    ``ccache_statslog`` (cached builds only): the container path of the
    CCACHE_STATSLOG file. The compile is then preceded by a stats reset (the
    log is deleted and `ccache -z`) and followed by `ccache --show-stats`, so
    stats are per build and land in the build log; the compile's exit status
    is the command's (`exec compile` cannot have a tail). Without it the
    command ends in `exec compile`, as before.

    ``cpu_stat`` (the multi-core setup builds, lib/cgroup_cpu.py): the whole
    command is wrapped so the container reports its own cgroup CPU usage after
    the build, for actual-core-second accounting. ``exec compile`` becomes a
    plain ``compile`` so the read runs after it, the compile's exit status is
    preserved, and nothing is written to /out -- the binary is byte-identical.
    """
    q = shlex.quote
    src = f"{q(src_root)}/{q(project)}"
    parts = ["wd=$(pwd)", f"rm -rf {src}", f"cp -a {q(staging)}/{q(project)} {src}"]
    for rel in git_rels:
        parent = Path(rel).parent.as_posix()
        if parent != ".":
            parts.append(f"mkdir -p {src}/{q(parent)}")
        dst = f"{src}/{q(rel)}"
        parts += [f"rm -rf {dst}", f"cp -a {q(vcs_staging)}/{q(project)}/{q(rel)} {dst}"]
    parts.append('cd "$wd"')
    if ccache_statslog is None:
        # exec hands compile's exit status straight back; drop it when a CPU-stat
        # read has to run after the compile (cpu_stat_build_wrapper keeps the rc).
        parts.append("compile" if cpu_stat else "exec compile")
    else:
        parts += [f"{{ rm -f {q(ccache_statslog)}; ccache -z || true; }}",
                  "compile", "{ ccache --show-stats || true; }"]
    command = " && ".join(parts)
    if cpu_stat:
        from lib import cgroup_cpu
        command = cgroup_cpu.cpu_stat_build_wrapper(command)
    return command


def upstream_compile_args(*, image: str, source_dir: str | None, out_dir: str,
                          project: str, sanitizer: str, language: str,
                          vcs_dir: str | Path | None = None,
                          ccache_dir: str | None = None,
                          cpu_stat: bool = False) -> list[str]:
    """Everything of an upstream `docker run ... compile` after the resource flags.

    OSS-Fuzz's own compile env for the afl engine, nothing more: no FUZZER_LIB /
    FUZZER (OSS-Fuzz's compile sets LIB_FUZZING_ENGINE itself) and no -O
    override (the image's CFLAGS are the build). --network none: the image is
    the artifact of record, so a build may not fetch anything. The fold
    denylist is the same mechanism and file as ARVO's (see arvo_compile_args).
    ``source_dir=None`` compiles the image's own $SRC/<project> (onboarding):
    the bare `compile`, nothing staged.

    With a ``source_dir`` the tree is mounted read-only at /staging/<project>
    and copied over $SRC/<project> inside the container (_staged_compile_command),
    as FuzzBench builds are (fb_build.sh): nothing under $SRC/<project> is a
    mount, so a build never writes the host tree and every build starts from
    the same one. ``vcs_dir`` (see vcs_dir_for): the project's own repositories,
    stripped from the tree, mounted read-only at /staging-vcs/<project> and
    copied back where they were; OSS-Fuzz's build sees its clone's .git too
    (tpm2-tss's bootstrap runs `git describe`). /out is the only writable mount.

    A staged build (``source_dir`` set) always carries ccache args: with
    ``ccache_dir=None`` CCACHE_DISABLE=1; with a host ``ccache_dir`` the cache
    (the second writable mount), the backend-clang wrappers and the stats log
    at CONTAINER_CACHE_DIR/statslog (on the cache mount, so the host can read
    it), and the command resets stats before `compile`. The onboarding form
    (``source_dir=None``) is unaffected by either.
    """
    args = [
        "--network", "none",
        "-e", "FUZZING_ENGINE=afl",
        "-e", f"SANITIZER={sanitizer}",
        "-e", "ARCHITECTURE=x86_64",
        "-e", f"FUZZING_LANGUAGE={language}",
        "-e", "AFL_LLVM_DENYLIST=/src/aflpp_fold_denylist.txt",
        "-v", f"{Path(__file__).resolve().parent / 'aflpp_fold_denylist.txt'}"
              f":/src/aflpp_fold_denylist.txt:ro",
    ]
    if source_dir is None:
        return args + ["-v", f"{Path(out_dir).absolute()}:/out", image, "compile"]
    args += ["-v", f"{Path(source_dir).absolute()}:{_STAGING}/{project}:ro",
             "-v", f"{Path(out_dir).absolute()}:/out"]
    statslog = None if ccache_dir is None else UPSTREAM_CCACHE_STATSLOG
    args += ccache_docker_args(
        cache_dir=None if ccache_dir is None else str(Path(ccache_dir).absolute()),
        statslog=statslog)
    git_rels: list[str] = []
    if vcs_dir is not None:
        args += _vcs_mount_args(vcs_dir, project)
        git_rels = [rel for _, rel in _vcs_git_dirs(vcs_dir, project)]
    args += [image, "bash", "-c", _staged_compile_command(
        project, git_rels, ccache_statslog=statslog, cpu_stat=cpu_stat)]
    return args


def memory_cap_args(memory: str | None) -> list[str]:
    """``--memory M --memory-swap M`` for a hard cap (no swap on top), or [] for
    None/"" -- the uncapped form every campaign build uses."""
    if not memory:
        return []
    return ["--memory", str(memory), "--memory-swap", str(memory)]


def build_prework_rebuild_command(
    *, image: str, source_dir: str, out_dir: str, project: str,
    cpu: int | str | None = None, ccache_dir: str | None = None,
    sanitizer: str = "address", language: str = "c++",
    cpu_accounting: bool = False, memory: str | None = None,
    labels: dict | None = None,
) -> list[str]:
    """`docker run <prework image> compile` of the modified source.

    ARVO: the source is bind-mounted over $SRC/<project> so the image's own
    build.sh (curated per target during prework) compiles the optimizer's edits
    rather than the copy baked into the image.

    FuzzBench-parity images (fb-aflpp/...) take a different command entirely:
    copy-in of the tree and FuzzBench's own fuzzer.build() via /fold/fb_build.sh,
    and no -O override (FuzzBench fixes -O1 for bug, -O3 for coverage).
    ``ccache_dir`` applies to those images only (main + cmplog build cache, see
    prework/fb_ccache.py) and to upstream images (see upstream_compile_args);
    ARVO commands never take one.

    Upstream images (bench-upstream/...) compile with upstream_compile_args: the
    source is mounted read-only and copied over $SRC/<project> inside the
    container, so the host tree is never written; ``sanitizer`` and
    ``language`` apply to those only.

    ``cpu_accounting`` (the multi-core setup builds): the FuzzBench and upstream
    commands append an in-container read of the cgroup's CPU usage so the ledger
    charges actual core-seconds, not cores x wall (lib/cgroup_cpu.py). ARVO's
    bare-``compile`` entrypoint has no shell to carry the read, so it is left as
    is and the caller falls back to the cores-x-wall estimate.

    ``memory`` (the prework double-rebuild check only, prework/rebuild_check.py):
    a hard container memory cap (``--memory`` and ``--memory-swap``, same value).
    It changes no compile input. None (every campaign build) -> the command is
    exactly as before. ``labels`` (the same check only): docker labels on the
    build container, so a launcher can see the check is running; None -> as
    before.
    """
    # sandbox.launch.label_args: [] for None/{} (every campaign build).
    from sandbox.launch import label_args
    mem_args = memory_cap_args(memory) + label_args(labels)
    if is_fuzzbench_image(image):
        return fuzzbench_build_command(
            image=image, source_dir=source_dir, out_dir=out_dir, cpu=cpu,
            ccache_dir=ccache_dir, cpu_stat=cpu_accounting,
            **({"extra_docker_args": mem_args} if mem_args else {}))
    if ccache_dir and not is_upstream_image(image):
        raise ValueError(
            "ccache_dir is only supported for FuzzBench-parity and upstream images")
    cmd = ["docker", "run", "--rm", "--privileged"]
    if cpu is not None:
        cmd += ["--cpuset-cpus", str(cpu)]
    cmd += mem_args
    if is_upstream_image(image):
        cmd += upstream_compile_args(image=image, source_dir=source_dir,
                                     out_dir=out_dir, project=project,
                                     sanitizer=sanitizer, language=language,
                                     vcs_dir=vcs_dir_for(source_dir),
                                     ccache_dir=ccache_dir,
                                     cpu_stat=cpu_accounting)
        return cmd
    # Env (incl. the -O override), denylist and mounts are arvo_compile_args, the
    # SAME list the broker builds the agent's candidates with.
    cmd += arvo_compile_args(image=image, source_dir=source_dir, out_dir=out_dir,
                             project=project)
    return cmd


def rebuild_with_prework_image(
    *, entry: dict, source_dir: str, out_dir: str, cpu: int | str | None = None,
    capture_log: bool = False, timeout: int = BUILD_TIMEOUT_SECS,
    ccache_dir: str | None = None, cpu_accounting: bool = False,
    memory: str | None = None, labels: dict | None = None,
) -> bool | tuple[bool, str]:
    """Rebuild the target from a modified tree. Mirrors the old n132 signature.

    ``ccache_dir``: FuzzBench targets (a per-trial cache for the main and cmplog
    builds, prework/fb_ccache.py) and upstream targets (see upstream_compile_args).
    Never pass one for a baseline/reference build. ARVO rejects it.

    ``cpu_accounting`` makes the build report its own cgroup CPU usage (FuzzBench
    and upstream only), so the caller can charge actual core-seconds instead of
    cores x wall; the marker lands in the returned log (lib/cgroup_cpu.py).

    ``memory`` / ``labels``: container memory cap and docker labels, for the
    prework double-rebuild check only (build_prework_rebuild_command); None
    leaves every campaign build unchanged.
    """
    image = prework_image_for(entry)
    project = entry["project"]
    Path(out_dir).mkdir(parents=True, exist_ok=True)
    if is_fuzzbench_image(image):
        return _rebuild_fuzzbench(image=image, project=project, source_dir=source_dir,
                                  out_dir=out_dir, cpu=cpu, capture_log=capture_log,
                                  timeout=timeout, ccache_dir=ccache_dir,
                                  cpu_accounting=cpu_accounting,
                                  **({"memory": memory} if memory else {}),
                                  **({"labels": labels} if labels else {}))
    if ccache_dir and not is_upstream_image(image):
        raise ValueError("ccache_dir is only supported for FuzzBench and upstream targets")
    if ccache_dir:
        Path(ccache_dir).mkdir(parents=True, exist_ok=True)
    # Clear stale build output from the source tree before compiling. The online
    # flow runs the SAME build.sh on the SAME tree repeatedly (extract -> baseline
    # -> noise-floor x2 -> every optimizer round); a script that does an
    # out-of-source `mkdir build` (mbedtls's cmake step) aborts on the 2nd run
    # with "mkdir: cannot create directory 'build': File exists" unless the prior
    # output is gone. Builds here are from-scratch regardless, so this only
    # removes debris. Lazy import: phase2_setup imports THIS module, so a
    # top-level import would be circular.
    try:
        from phase2_setup import _clean_build_artifacts
        _clean_build_artifacts(source_dir)
    except Exception:  # noqa: BLE001 -- cleaning must never block a build
        pass
    cmd = build_prework_rebuild_command(
        image=image, source_dir=source_dir, out_dir=out_dir,
        project=project, cpu=cpu,
        sanitizer=sanitizer_of(entry), language=language_of(entry),
        ccache_dir=ccache_dir, cpu_accounting=cpu_accounting, memory=memory,
        labels=labels,
    )
    logger.info("Rebuilding %s in %s", project, image)
    # An upstream ccache dir is written by root-in-container too (cache + statslog).
    owned = [source_dir, out_dir] + ([ccache_dir] if ccache_dir else [])
    try:
        # Serialize against any replay/smoke timing on the same optimizer core (the
        # agent's broker runs those in another process); a build overlapping a
        # measurement inflates the measured wall clock and skews the gate.
        with cpuset_lock(cpu):
            r = subprocess.run(
                cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
            )
    except subprocess.TimeoutExpired:
        log = f"build timed out after {timeout}s"
        logger.error("%s for %s", log, project)
        # A build killed mid-flight leaves the MOST root-owned debris, so this
        # path needs the restore more than the success path does.
        restore_ownership(image, owned)
        return (False, log) if capture_log else False
    log = (r.stdout or "") + (r.stderr or "")
    if r.returncode != 0:
        logger.error("prework rebuild failed for %s (exit %d)", project, r.returncode)
    ok = r.returncode == 0
    restore_ownership(image, owned)
    return (ok, log) if capture_log else ok


def _rebuild_fuzzbench(
    *, image: str, project: str, source_dir: str, out_dir: str, cpu: int | str | None,
    capture_log: bool, timeout: int, ccache_dir: str | None = None,
    cpu_accounting: bool = False, memory: str | None = None,
    labels: dict | None = None,
) -> bool | tuple[bool, str]:
    """FuzzBench-parity rebuild. The source is mounted read-only and copied inside
    the container, so the host tree is never written: no artifact cleaning before,
    no ownership repair of the tree after. /out is wiped by fb_build.sh itself.
    A cache dir, when given, is created up front (docker would create it root-owned)
    and handed back to the user afterwards like /out."""
    if ccache_dir:
        Path(ccache_dir).mkdir(parents=True, exist_ok=True)
    cmd = build_prework_rebuild_command(
        image=image, source_dir=source_dir, out_dir=out_dir, project=project, cpu=cpu,
        ccache_dir=ccache_dir, cpu_accounting=cpu_accounting, memory=memory,
        labels=labels,
    )
    owned = [out_dir] + ([ccache_dir] if ccache_dir else [])
    logger.info("Rebuilding %s in %s (FuzzBench aflplusplus build%s)", project, image,
                ", ccache " + str(ccache_dir) if ccache_dir else "")
    try:
        with cpuset_lock(cpu):
            r = subprocess.run(
                cmd, capture_output=True, text=True, errors="replace", timeout=timeout,
            )
    except subprocess.TimeoutExpired:
        log = f"build timed out after {timeout}s"
        logger.error("%s for %s", log, project)
        restore_ownership(image, owned)
        return (False, log) if capture_log else False
    log = (r.stdout or "") + (r.stderr or "")
    ok = r.returncode == 0
    if not ok:
        logger.error("fuzzbench rebuild failed for %s (exit %d)", project, r.returncode)
    if ccache_dir:
        from prework import fb_ccache
        logger.info("ccache for %s: %s", project,
                    fb_ccache.slim_stats(fb_ccache.parse_stats(log)))
    restore_ownership(image, owned)
    return (ok, log) if capture_log else ok
