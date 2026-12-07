"""The replay-timing command (sandbox/broker._timer_command) must run afl-timer
over the corpus, pinned, with both builds and the corpus mounted read-only, and
with the trials' exec timeout and harness argument."""
from __future__ import annotations

import config
from sandbox.broker import BrokerContext, _timer_command


def _ctx(**kw):
    base = dict(image="bench-aflpp/x-arvo-1", source_dir="/s", out_dir="/o",
                corpus_dir="/c", fuzz_target="t", project="p", cpu=3)
    base.update(kw)
    return BrokerContext(**base)


def _cmd(ctx=None, dirs=("/best", "/cand"), passes=3):
    return _timer_command(ctx or _ctx(), list(dirs), passes, "/cache/afl-timer")


def test_replay_runs_the_timer_over_the_corpus_with_both_builds():
    script = _cmd()[-1]
    assert "exec /afl-timer -i /corpus" in script
    assert "-b /b/0/t -b /b/1/t" in script
    assert "-k 3" in script
    assert "afl-showmap" not in script


def test_replay_is_pinned_to_one_cpu():
    """Timing is the whole point; an unpinned replay is noise."""
    cmd = _cmd(_ctx(cpu=7))
    assert cmd[cmd.index("--cpuset-cpus") + 1] == "7"


def test_replay_mounts_builds_corpus_and_timer_read_only():
    cmd = " ".join(_cmd())
    assert "/best:/b/0:ro" in cmd and "/cand:/b/1:ro" in cmd
    assert "/c:/corpus:ro" in cmd         # a replay must never mutate the set
    assert "/cache/afl-timer:/afl-timer:ro" in cmd
    # Equal-length mount points: neither build's argv shifts its stack.
    assert len("/b/0/t") == len("/b/1/t")


def test_one_build_mounts_only_b0():
    cmd = " ".join(_cmd(dirs=("/only",)))
    assert "/only:/b/0:ro" in cmd and "/b/1" not in cmd


def test_replay_uses_the_trials_timeout_and_no_map_size_export():
    script = _cmd()[-1]
    assert f"-t {int(config.AFL_TIMEOUT_FLAG.rstrip('+'))} " in script
    # afl-timer sizes each build's map itself, as afl-fuzz does.
    assert "AFL_MAP_SIZE" not in script


def test_fuzzbench_images_get_the_trials_harness_argument():
    fb = _cmd(_ctx(image="fb-aflpp/openssl_x509", fuzz_target="x509"))[-1]
    assert fb.endswith(f"-- {config.FUZZBENCH_PERSISTENT_ARG}")
    arvo = _cmd()[-1]
    assert arvo.endswith("--")             # ARVO / upstream trials pass none


def test_replay_exports_the_fuzzers_sanitizer_set():
    script = _cmd()[-1]
    assert f"ASAN_OPTIONS={config.REPLAY_ASAN_OPTIONS}" in script
    assert f"UBSAN_OPTIONS={config.REPLAY_UBSAN_OPTIONS}" in script


def test_replay_container_is_removed_and_dumps_no_core():
    cmd = _cmd()
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert "core=0" in cmd
