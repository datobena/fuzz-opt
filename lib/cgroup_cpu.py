"""Read a container's actual CPU consumption from its cgroup, in core-seconds.

The CPU ledger (lib/cpu_ledger.py) used to charge ``cores x wall`` for every
build: a 38-core setup build was billed 38 core-seconds for each wall-second it
ran, whatever it was actually doing. That over-charges any build whose parallel
make tails off -- php's ccache template had every compile but one done by 376s,
then a single cmplog compile ran alone for another ~1100s on one core while 37
cores sat idle and were billed anyway (4.3 real core-hours against 15.7 billed).

The honest number is the cgroup's own ``cpu.stat usage_usec`` (cgroup v2): the
total CPU time, summed across cores, that the container's processes actually
burned. This module exposes that two ways, because the two containers it serves
have different lifecycles:

  * A BUILD container runs one command to completion under our ``subprocess.run``,
    so it reports its OWN usage as the last thing it does. ``cpu_stat_build_wrapper``
    appends a read of ``/sys/fs/cgroup/cpu.stat`` (cgroup v2 maps the leaf inside
    the container) after the build, on stderr, preserving the build's exit status
    and writing nothing to /out -- so the produced binary stays byte-identical.
    ``parse_build_cpu_s`` recovers it from the captured log.

  * The AGENT container is an autonomous ``claude -p`` session with no command of
    ours to append to, and on a timeout it is force-killed with no tail running
    at all. ``docker run --rm`` then removes its cgroup before we could read it.
    So ``CgroupCpuSampler`` watches the scope from the HOST
    (``/sys/fs/cgroup/system.slice/docker-<id>.scope/cpu.stat``) while it runs and
    keeps the last reading taken before teardown.

Both paths return core-seconds (float) or None, and ``None`` always means "could
not measure" -- the caller falls back to a conservative estimate rather than
fabricating a number. cgroup v2 is assumed (this machine; ``docker info`` Cgroup
Version 2, systemd driver); a v1 host reads nothing and every caller falls back.
"""
from __future__ import annotations

import re
import subprocess
import threading
from pathlib import Path

# Emitted on the build container's stderr by cpu_stat_build_wrapper, parsed back
# by parse_build_cpu_s. Same double-underscore-sentinel style as afl_replay's
# __REPLAY_NS__, and distinct enough not to collide with build-log text.
BUILD_CPU_MARKER = "__BUILD_CPU_USEC__"

# cgroup v2 exposes the whole leaf at this fixed path inside the container; the
# `|| true` keeps a v1 image (no such file) from turning a good build into a
# failed one -- the marker is simply absent and the caller falls back.
_CPU_STAT_READ = (
    f"awk '/^usage_usec/{{print \"{BUILD_CPU_MARKER} \" $2}}' "
    "/sys/fs/cgroup/cpu.stat 1>&2 || true"
)

_MARKER_RE = re.compile(rf"{re.escape(BUILD_CPU_MARKER)}\s+(\d+)")


def cpu_stat_build_wrapper(inner: str) -> str:
    """Wrap a build command so the container reports its own cgroup CPU usage.

    The read runs AFTER ``inner`` whether the build succeeded or failed (a failed
    build still burned CPU), the build's exit status is preserved, and nothing is
    written to /out -- so the produced binary is byte-identical to the unwrapped
    build. ``inner`` must not ``exec`` (that would replace the shell before the
    read); callers that normally ``exec compile`` drop the ``exec`` for this path.
    """
    return f"{inner}; __fold_rc=$?; {_CPU_STAT_READ}; exit $__fold_rc"


def parse_build_cpu_s(blob: str) -> float | None:
    """Core-seconds the build container consumed, from the last marker line.

    None when the marker is absent -- an older/un-wrapped build path, a cgroup-v1
    image, or a build killed before the read. The LAST match wins: a retry logs
    its own marker after the first, and the returned log is the final attempt's.
    """
    if not blob:
        return None
    matches = _MARKER_RE.findall(blob)
    if not matches:
        return None
    return int(matches[-1]) / 1e6


def container_cpu_usage_s(container: str) -> float | None:
    """One host-side read of ``container``'s cgroup CPU usage, in core-seconds.

    ``container`` is a name or id. Returns None when the container cannot be
    resolved, its cgroup scope is not found, or the stat cannot be read -- for a
    ``--rm`` container this happens as soon as it exits, which is why a live
    session samples with CgroupCpuSampler rather than reading once at the end.
    """
    cid = _container_id(container)
    if not cid:
        return None
    path = _scope_cpu_stat_path(cid)
    if path is None:
        return None
    return _read_usage_s(path)


def _container_id(container: str) -> str | None:
    try:
        r = subprocess.run(
            ["docker", "inspect", "--format", "{{.Id}}", container],
            capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    cid = (r.stdout or "").strip()
    return cid or None


def _scope_cpu_stat_path(full_id: str) -> Path | None:
    """The host path of a container's cgroup-v2 cpu.stat, or None.

    systemd driver (this machine): ``system.slice/docker-<id>.scope``. The globs
    cover a non-default slice and the cgroupfs driver (``docker/<id>``); each is a
    fallback, tried only when the direct path is absent.
    """
    direct = Path(f"/sys/fs/cgroup/system.slice/docker-{full_id}.scope/cpu.stat")
    if direct.exists():
        return direct
    root = Path("/sys/fs/cgroup")
    for pattern in (f"**/docker-{full_id}.scope/cpu.stat", f"**/docker/{full_id}/cpu.stat"):
        for hit in root.glob(pattern):
            return hit
    return None


def _read_usage_s(path: str | Path) -> float | None:
    try:
        for line in Path(path).read_text().splitlines():
            if line.startswith("usage_usec"):
                return int(line.split()[1]) / 1e6
    except (OSError, ValueError, IndexError):
        return None
    return None


class CgroupCpuSampler:
    """Polls a container's cgroup CPU usage from the host, keeping the last value.

    For a container we cannot read at the end (an autonomous session; a ``--rm``
    container whose cgroup vanishes the instant it exits). ``start()`` launches a
    daemon thread that resolves the scope once the container is up and then reads
    ``usage_usec`` every ``interval`` seconds; ``stop()`` ends it and returns the
    last successful reading in core-seconds, or None if none was taken. The value
    is cumulative, so the final poll -- at most ``interval`` before teardown -- is
    the whole session's CPU bar that last sliver, negligible against a session
    that runs for minutes to hours.
    """

    def __init__(self, container: str, *, interval: float = 1.0):
        self.container = container
        self.interval = interval
        self._stop = threading.Event()
        self._last: float | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> "CgroupCpuSampler":
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return self

    def _run(self) -> None:
        path: Path | None = None
        while not self._stop.is_set():
            if path is None:
                cid = _container_id(self.container)
                if cid:
                    path = _scope_cpu_stat_path(cid)
            if path is not None:
                v = _read_usage_s(path)
                if v is not None:
                    self._last = v
            self._stop.wait(self.interval)

    def stop(self) -> float | None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)
        return self._last

    @property
    def result(self) -> float | None:
        return self._last
