"""Reading a container's actual CPU from its cgroup (the cores x wall fix)."""
from __future__ import annotations

import subprocess

import pytest

from lib import cgroup_cpu as cg


def test_build_wrapper_runs_the_build_then_reads_cpu_stat_keeping_exit_code():
    w = cg.cpu_stat_build_wrapper("compile")
    # The build runs first, its exit status is captured and re-raised at the end,
    assert w.startswith("compile; __fold_rc=$?;")
    assert w.endswith("exit $__fold_rc")
    # and the marker is read from the cgroup-v2 leaf, on stderr, non-fatally.
    assert cg.BUILD_CPU_MARKER in w
    assert "/sys/fs/cgroup/cpu.stat" in w
    assert "1>&2" in w and "|| true" in w
    # It must NOT exec -- that would replace the shell before the read runs.
    assert "exec " not in w


def test_parse_recovers_core_seconds_from_usec_marker():
    log = ("...build output...\n"
           f"{cg.BUILD_CPU_MARKER} 4300000000\n")   # 4300 s = ~1.19 core-hours
    assert cg.parse_build_cpu_s(log) == 4300.0


def test_parse_missing_marker_is_none_not_zero():
    """None means 'could not measure' so the caller falls back; 0.0 would be a
    lie that erases the build's cost."""
    assert cg.parse_build_cpu_s("ordinary build log, no marker") is None
    assert cg.parse_build_cpu_s("") is None


def test_parse_takes_the_last_marker_a_retry_leaves_two():
    log = f"{cg.BUILD_CPU_MARKER} 1000000\n...retry...\n{cg.BUILD_CPU_MARKER} 2000000\n"
    assert cg.parse_build_cpu_s(log) == 2.0


def test_container_cpu_usage_reads_usage_usec_from_the_scope(tmp_path, monkeypatch):
    scope = tmp_path / "docker-abc123.scope"
    scope.mkdir()
    (scope / "cpu.stat").write_text(
        "usage_usec 1500000\nuser_usec 1200000\nsystem_usec 300000\n")
    monkeypatch.setattr(cg, "_container_id", lambda c: "abc123")
    monkeypatch.setattr(cg, "_scope_cpu_stat_path", lambda cid: scope / "cpu.stat")
    assert cg.container_cpu_usage_s("agent-x") == 1.5


def test_container_cpu_usage_none_when_container_unresolved(monkeypatch):
    monkeypatch.setattr(cg, "_container_id", lambda c: None)
    assert cg.container_cpu_usage_s("gone") is None


def test_sampler_keeps_the_last_reading_before_teardown(tmp_path, monkeypatch):
    """The cumulative usage rises while the container runs; stop() returns the
    last value sampled before the --rm removed the cgroup."""
    stat = tmp_path / "cpu.stat"
    stat.write_text("usage_usec 500000\n")
    monkeypatch.setattr(cg, "_container_id", lambda c: "cid")
    monkeypatch.setattr(cg, "_scope_cpu_stat_path", lambda cid: stat)

    s = cg.CgroupCpuSampler("agent-x", interval=0.01).start()
    # Let it take at least one reading, then advance the counter as a live
    # container would, and let it sample again.
    import time
    time.sleep(0.05)
    stat.write_text("usage_usec 900000\n")
    time.sleep(0.05)
    last = s.stop()
    assert last == 0.9


def test_sampler_returns_none_when_it_never_resolves_the_container(monkeypatch):
    monkeypatch.setattr(cg, "_container_id", lambda c: None)
    s = cg.CgroupCpuSampler("never-starts", interval=0.01).start()
    import time
    time.sleep(0.05)
    assert s.stop() is None


def test_container_id_handles_docker_failure(monkeypatch):
    def boom(*a, **k):
        raise OSError("docker not found")
    monkeypatch.setattr(subprocess, "run", boom)
    assert cg._container_id("x") is None
