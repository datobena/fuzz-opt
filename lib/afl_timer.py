"""afl-timer (tools/afl_timer): build it per target image, cache it, locate it.

afl-timer times a target's own work per input from the fork-server snapshot,
with no coverage bookkeeping (tools/afl_timer/afl-timer.c has the why). It
links AFL++'s fork-server library, and the protocol that library speaks
changes between releases (4.21a in the FuzzBench images, 5.02c in ARVO, 4.34a
in upstream), so it is compiled INSIDE each target image against that image's
own AFL++ source (tools/afl_timer/build.sh) and cached on the host by image
ID. Callers mount the cached binary read-only into their replay container at
IN_CONTAINER.

Also here: the trials' exec timeout and harness argument, which every timer
caller (gate, broker, noise floor, profiler) passes the same way.
"""
from __future__ import annotations

import fcntl
import hashlib
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import config
from prework.fuzzbench_image import is_fuzzbench_image

logger = logging.getLogger(__name__)

SRC_DIR = Path(config.BENCHMARK_DIR) / "tools" / "afl_timer"
# Where replay containers see the timer binary.
IN_CONTAINER = "/afl-timer"
BUILD_TIMEOUT_SECS = 600
# build.sh's exit code when the image has no AFL++ tree.
NO_SOURCE_RC = 3


class TimerBuildError(RuntimeError):
    """afl-timer could not be built for an image (no AFL++ source in it, or the
    compile failed). Never retried silently: the caller reports it."""


@dataclass(frozen=True)
class TimerBinary:
    path: str          # host path of the cached binary
    version: str       # AFL++ version it was built against, e.g. "4.21a"
    image_id: str


def exec_timeout_ms() -> int:
    """The trials' afl-fuzz -t (config.AFL_TIMEOUT_FLAG, "1000"), in ms. A
    trailing '+' (the old auto-pick spelling) is dropped: the timer needs a
    fixed value and the number is its upper bound."""
    return int(str(config.AFL_TIMEOUT_FLAG).rstrip("+"))


def target_args(image: str) -> list[str]:
    """The arguments the trials pass the target after ``--``: FuzzBench's
    persistent-loop count for a FuzzBench image (lib/afl_launch), nothing for
    ARVO and upstream ones."""
    return [config.FUZZBENCH_PERSISTENT_ARG] if is_fuzzbench_image(image) else []


def _cache_root() -> Path:
    return Path(getattr(config, "AFL_TIMER_CACHE_DIR",
                        os.path.join(config.BENCHMARK_DIR, ".cache", "afl_timer")))


def _source_digest() -> str:
    """Hash of the timer's source and build script, part of the cache key, so
    an edit to either rebuilds every image's timer instead of reusing a stale
    binary."""
    h = hashlib.sha256()
    for name in ("afl-timer.c", "build.sh"):
        h.update(name.encode() + b"\0" + (SRC_DIR / name).read_bytes() + b"\0")
    return h.hexdigest()


def _image_id(image: str) -> str:
    try:
        r = subprocess.run(["docker", "image", "inspect", "--format", "{{.Id}}", image],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as e:
        raise TimerBuildError(f"docker image inspect {image} failed: {e}") from e
    image_id = (r.stdout or "").strip()
    if r.returncode != 0 or not image_id:
        raise TimerBuildError(f"docker image inspect {image} failed: "
                              f"{(r.stderr or '').strip()[-300:]}")
    return image_id


def _read_cached(d: Path, image_id: str) -> TimerBinary | None:
    binary, version = d / "afl-timer", d / "afl-timer.version"
    if not (binary.is_file() and version.is_file()):
        return None
    words = version.read_text().split()
    return TimerBinary(path=str(binary), version=words[0] if words else "",
                       image_id=image_id)


def ensure_timer(image: str, *, cpu: int | None = None) -> TimerBinary:
    """The timer binary for ``image``, built on first use.

    Keyed by the image's ID (a re-tagged image gets its own build) and by the
    timer source's hash. A per-key file lock lets concurrent trials share one
    build; the binary is moved into place only once complete. Raises
    TimerBuildError.
    """
    image_id = _image_id(image)
    key = f"{image_id.split(':')[-1][:16]}-{_source_digest()[:12]}"
    d = _cache_root() / key
    hit = _read_cached(d, image_id)
    if hit:
        return hit
    d.mkdir(parents=True, exist_ok=True)
    with open(d / ".lock", "w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        hit = _read_cached(d, image_id)
        if hit:
            return hit
        tmp = Path(tempfile.mkdtemp(prefix=".build-", dir=d))
        name = f"afl-timer-build-{os.getpid()}-{time.time_ns()}"
        cmd = ["docker", "run", "--rm", "--name", name, "--network", "none",
               # As the host user, so the cached files are the host user's.
               "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp"]
        if cpu is not None:
            cmd += ["--cpuset-cpus", str(cpu)]
        cmd += ["-v", f"{SRC_DIR}:/timer-src:ro", "-v", f"{tmp}:/timer-out",
                "--entrypoint", "/bin/bash", image, "/timer-src/build.sh", "/timer-out"]
        try:
            try:
                r = subprocess.run(cmd, capture_output=True, text=True, errors="replace",
                                   timeout=BUILD_TIMEOUT_SECS)
            except subprocess.TimeoutExpired:
                subprocess.run(["docker", "rm", "-f", name], capture_output=True,
                               timeout=120)
                raise TimerBuildError(f"afl-timer build in {image} timed out after "
                                      f"{BUILD_TIMEOUT_SECS}s") from None
            log = (r.stdout or "") + (r.stderr or "")
            if r.returncode == NO_SOURCE_RC:
                raise TimerBuildError(f"{image} carries no AFL++ source tree to build "
                                      f"afl-timer against: {log.strip()[-400:]}")
            if r.returncode != 0 or not (tmp / "afl-timer").is_file():
                raise TimerBuildError(f"afl-timer build in {image} failed "
                                      f"(exit {r.returncode}): {log.strip()[-800:]}")
            (d / "build.log").write_text(f"image {image} ({image_id})\n{log}")
            # The binary first: _read_cached needs both files.
            os.replace(tmp / "afl-timer", d / "afl-timer")
            os.replace(tmp / "afl-timer.version", d / "afl-timer.version")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        built = _read_cached(d, image_id)
        logger.info("afl-timer built for %s against AFL++ %s", image, built.version)
        return built


_AFLPP_VERSION_RE = re.compile(rb"\+\+(\d+\.\d+[a-z])")


def aflpp_version_in(bin_dir: str | Path) -> str | None:
    """The AFL++ version of a build's own afl-fuzz (its VERSION string,
    "++4.21a"), or None when the build dir has no afl-fuzz."""
    try:
        data = (Path(bin_dir) / "afl-fuzz").read_bytes()
    except OSError:
        return None
    m = _AFLPP_VERSION_RE.search(data)
    return m.group(1).decode() if m else None


def check_timer_matches(timer: TimerBinary, bin_dirs) -> None:
    """Refuse to time a build whose afl-fuzz is a different AFL++ release than
    the timer was built against. A FuzzBench image carries two AFL++ trees
    (build.sh picks /afl, the one that built the target); this catches an
    image where that choice is wrong, instead of timing over a mismatched
    fork-server protocol. A build dir without afl-fuzz is not checked."""
    for d in bin_dirs:
        v = aflpp_version_in(d)
        if v and timer.version and v != timer.version:
            raise TimerBuildError(f"{d} was built with AFL++ {v} but afl-timer for "
                                  f"its image with {timer.version}")
