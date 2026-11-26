"""Tests for sandbox/broker.py — the only channel from the agent to docker."""
import json
from pathlib import Path

import pytest

from sandbox.broker import BrokerContext, handle_request


def _ctx(tmp_path):
    # These tests isolate broker lifecycle/ownership; scope enforcement has its
    # own real-tree adversarial tests in test_source_scope.py.
    from contextlib import nullcontext
    from types import SimpleNamespace
    return BrokerContext(
        image="bench-aflpp/x-arvo-1", source_dir=str(tmp_path), out_dir=str(tmp_path),
        corpus_dir=str(tmp_path), fuzz_target="t", project="x", cpu=3,
        source_guard=SimpleNamespace(snapshot=lambda: nullcontext(tmp_path)),
    )


def test_unknown_op_is_rejected(tmp_path):
    r = handle_request({"op": "rm -rf /"}, _ctx(tmp_path))
    assert r["ok"] is False and "unknown op" in r["error"]


def test_missing_op_is_rejected(tmp_path):
    assert handle_request({}, _ctx(tmp_path))["ok"] is False


def test_op_must_be_a_string_not_a_structure(tmp_path):
    """Guards against a request smuggling a list that reaches subprocess."""
    assert handle_request({"op": ["build"]}, _ctx(tmp_path))["ok"] is False


def test_build_log_reaches_the_agent_unscrubbed(tmp_path, monkeypatch):
    """The agent may see any bug the run has hit, and needs the real error."""
    import sandbox.broker as b
    monkeypatch.setattr(
        b, "_run_build",
        lambda ctx: (False, "==1==ERROR: AddressSanitizer: heap-use-after-free"),
    )
    r = handle_request({"op": "build"}, _ctx(tmp_path))
    assert r["ok"] is False
    assert "AddressSanitizer: heap-use-after-free" in r["log"]


def test_smoke_log_reaches_the_agent_unscrubbed(tmp_path, monkeypatch):
    import sandbox.broker as b
    monkeypatch.setattr(
        b, "_run_smoke",
        lambda ctx: (False, "SUMMARY: AddressSanitizer: stack-buffer-overflow /s/valid.c"),
    )
    r = handle_request({"op": "smoke"}, _ctx(tmp_path))
    assert "valid.c" in r["log"]


def test_a_huge_log_is_cut_to_its_tail(tmp_path, monkeypatch):
    """A multi-megabyte compile log must not flood the agent's context; the
    error is at the end, so the tail is what survives."""
    import sandbox.broker as b
    blob = "noise\n" * 100000 + "error: the real one"
    monkeypatch.setattr(b, "_run_build", lambda ctx: (False, blob))
    log = handle_request({"op": "build"}, _ctx(tmp_path))["log"]
    assert len(log) < b.LOG_TAIL_CHARS + 200
    assert log.endswith("error: the real one") and "omitted" in log


def _sample(tmp_path, n=4):
    d = tmp_path / "smoke"
    d.mkdir()
    for i in range(n):
        (d / f"unit_{i:08d}").write_bytes(b"x")
    return d


def test_crash_scan_names_crashers_with_cmin_crashes_only(tmp_path):
    """afl-showmap -Z + AFL_CMIN_CRASHES_ONLY leaves a non-empty map only for a
    crashing input; both AFL++ 4.03a and 5.02c behave this way."""
    import sandbox.broker as b
    cmd = " ".join(b._crash_scan_command(_ctx(tmp_path), "/o", "/c"))
    assert "afl-showmap -q -Z -i /corpus -o /maps" in cmd
    assert "AFL_CMIN_CRASHES_ONLY=1" in cmd
    assert "/o:/out:ro" in cmd and "/c:/corpus:ro" in cmd
    assert "--memory" in cmd and "--tmpfs /maps" in cmd
    assert "-t 5000+" in cmd            # same per-input timeout as the replay gate


def test_scan_parses_crashers_and_requires_full_coverage(tmp_path, monkeypatch):
    import sandbox.broker as b
    d = _sample(tmp_path)
    monkeypatch.setattr(b, "_run", lambda cmd, t, ctx=None: (
        0, "CRASHER unit_00000002\nSCANNED 4\nSCAN_RC=0\n"))
    r = b.scan_for_crashers(_ctx(tmp_path), str(tmp_path), str(d))
    assert r["ok"] and r["crashers"] == ["unit_00000002"] and r["expected"] == 4


@pytest.mark.parametrize("blob", [
    "SCANNED 0\nSCAN_RC=0\n",        # ran nothing -- the old filter's failure mode
    "SCANNED 3\nSCAN_RC=0\n",        # stopped early
    "",                                 # container never started
])
def test_scan_that_did_not_cover_every_input_is_not_ok(tmp_path, monkeypatch, blob):
    import sandbox.broker as b
    d = _sample(tmp_path)
    monkeypatch.setattr(b, "_run", lambda cmd, t, ctx=None: (0, blob))
    assert b.scan_for_crashers(_ctx(tmp_path), str(tmp_path), str(d))["ok"] is False


def test_smoke_on_sample_reports_crashers_with_their_sanitizer_report(tmp_path, monkeypatch):
    import sandbox.broker as b
    d = _sample(tmp_path)
    ctx = _ctx(tmp_path)
    ctx.smoke_corpus_dir = str(d)
    monkeypatch.setattr(b, "scan_for_crashers", lambda c, o, cd: {
        "ok": True, "crashers": ["unit_00000001"], "scanned": 4, "expected": 4,
        "seconds": 0.1, "log": ""})
    monkeypatch.setattr(b, "crash_report", lambda c, o, cd, names:
                        "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/p/fold.c:9")
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is False
    assert "unit_00000001" in r["log"] and "fold.c:9" in r["log"]
    assert "this round's edits" in r["log"]


def test_clean_smoke_on_sample_passes(tmp_path, monkeypatch):
    import sandbox.broker as b
    d = _sample(tmp_path)
    ctx = _ctx(tmp_path)
    ctx.smoke_corpus_dir = str(d)
    monkeypatch.setattr(b, "scan_for_crashers", lambda c, o, cd: {
        "ok": True, "crashers": [], "scanned": 4, "expected": 4,
        "seconds": 0.1, "log": ""})
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is True and "4 fuzzer inputs" in r["log"]


def test_crash_report_ignores_unsafe_names(tmp_path, monkeypatch):
    import sandbox.broker as b
    seen = {}
    monkeypatch.setattr(b, "_run",
                        lambda cmd, t, ctx=None: seen.setdefault("cmd", cmd) and (0, "r"))
    b.crash_report(_ctx(tmp_path), "/o", "/c", ["unit_1; rm -rf /", "unit_2"])
    script = seen["cmd"][-1]
    assert "unit_2" in script and "rm -rf" not in script


def test_replay_time_reports_speedup_vs_best(tmp_path, monkeypatch):
    import sandbox.broker as b
    # _run_replay returns the kept-best comparison; the agent-facing reply carries
    # speedup_vs_best, the candidate's and the best's seconds, and repeats.
    monkeypatch.setattr(b, "_run_replay",
                        lambda ctx, repeats: {"speedup_vs_best": 1.2,
                                              "seconds": 12.5, "best_seconds": 15.0})
    r = handle_request({"op": "replay_time", "repeats": 3}, _ctx(tmp_path))
    assert r == {"ok": True, "speedup_vs_best": 1.2, "seconds": 12.5,
                 "best_seconds": 15.0, "repeats": 3}


def test_replay_repeats_is_clamped(tmp_path, monkeypatch):
    """An agent asking for 10_000 repeats must not wedge the host."""
    import sandbox.broker as b
    seen = {}
    def fake(ctx, repeats):
        seen["n"] = repeats
        return {"speedup_vs_best": 1.0, "seconds": 1.0, "best_seconds": 1.0}
    monkeypatch.setattr(b, "_run_replay", fake)
    handle_request({"op": "replay_time", "repeats": 10000}, _ctx(tmp_path))
    assert seen["n"] <= b.MAX_REPLAY_REPEATS


def test_replay_repeats_rejects_non_integer(tmp_path):
    r = handle_request({"op": "replay_time", "repeats": "; rm -rf /"}, _ctx(tmp_path))
    assert r["ok"] is False


def test_handler_never_raises_on_malformed_input(tmp_path):
    """A crash in the broker would take down the round; always answer."""
    for bad in (None, [], "build", {"op": None}, {"op": ""}):
        r = handle_request(bad, _ctx(tmp_path))
        assert r["ok"] is False and "error" in r


def test_replies_are_json_serializable(tmp_path):
    r = handle_request({"op": "nope"}, _ctx(tmp_path))
    json.dumps(r)  # must not raise


def test_socket_round_trip(tmp_path, monkeypatch):
    """serve() must actually speak the protocol the agent_tools clients use."""
    import socket as _s
    import threading

    import sandbox.broker as b

    monkeypatch.setattr(b, "_run_replay",
                        lambda ctx, repeats: {"speedup_vs_best": 1.5, "seconds": 4.25,
                                              "best_seconds": 6.375})
    sock_path = str(tmp_path / "broker.sock")
    ctx = _ctx(tmp_path)

    t = threading.Thread(target=b.serve, args=(sock_path, ctx), daemon=True)
    t.start()
    for _ in range(50):                      # wait for bind
        if (tmp_path / "broker.sock").exists():
            break
        __import__("time").sleep(0.02)

    c = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
    c.connect(sock_path)
    c.sendall(json.dumps({"op": "replay_time", "repeats": 3}).encode() + b"\n")
    reply = json.loads(c.recv(65536).decode())
    c.close()

    assert reply == {"ok": True, "speedup_vs_best": 1.5, "seconds": 4.25,
                     "best_seconds": 6.375, "repeats": 3}


def test_socket_survives_garbage(tmp_path):
    """Malformed bytes must get an error reply, not kill the broker."""
    import socket as _s
    import threading

    import sandbox.broker as b

    sock_path = str(tmp_path / "b2.sock")
    t = threading.Thread(target=b.serve, args=(sock_path, _ctx(tmp_path)), daemon=True)
    t.start()
    for _ in range(50):
        if (tmp_path / "b2.sock").exists():
            break
        __import__("time").sleep(0.02)

    c = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
    c.connect(sock_path)
    c.sendall(b"not json at all\n")
    reply = json.loads(c.recv(65536).decode())
    c.close()
    assert reply["ok"] is False


def test_an_op_that_raises_gets_a_json_error_and_the_broker_keeps_serving(
        tmp_path, monkeypatch):
    """A handler bug must not reach the agent as an empty reply, nor leak.

    serve() used to let a non-OSError from handle_request escape the accept
    loop: the client read b'' ("malformed broker reply"), and the listener
    closed and unlinked the socket, so every later build/smoke/replay of the
    session failed with ENOENT.
    """
    import socket as _s
    import threading

    import sandbox.broker as b

    calls = []

    def flaky(ctx, repeats):
        calls.append(repeats)
        if len(calls) == 1:
            raise TypeError(
                "boom /home/x/results/exp1/libxml2-arvo-1972/optimized/smoke")
        return {"speedup_vs_best": 1.0, "seconds": 2.0, "best_seconds": 2.0}

    monkeypatch.setattr(b, "_run_replay", flaky)
    sock_path = str(tmp_path / "b3.sock")
    ctx = _ctx(tmp_path)
    t = threading.Thread(target=b.serve, args=(sock_path, ctx), daemon=True)
    t.start()
    for _ in range(50):
        if (tmp_path / "b3.sock").exists():
            break
        __import__("time").sleep(0.02)

    def ask():
        c = _s.socket(_s.AF_UNIX, _s.SOCK_STREAM)
        c.settimeout(5)
        c.connect(sock_path)
        c.sendall(json.dumps({"op": "replay_time", "repeats": 2}).encode() + b"\n")
        raw = c.recv(65536)
        c.close()
        return json.loads(raw.decode())

    try:
        first = ask()
        assert first["ok"] is False
        # Type name only: the message carries a host path that names the bug.
        assert first["error"] == "broker error: TypeError; see the host log"
        assert "boom" not in json.dumps(first)
        assert "arvo" not in json.dumps(first)
        assert t.is_alive(), "one failing op ended the broker"
        assert ask() == {"ok": True, "speedup_vs_best": 1.0, "seconds": 2.0,
                         "best_seconds": 2.0, "repeats": 2}
    finally:
        ctx.stop.set()
        t.join(timeout=5)


def test_timed_out_container_is_killed(monkeypatch):
    """A timeout must kill the container, not just the `docker run` client."""
    import subprocess
    import sandbox.broker as b
    calls = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        if cmd[:2] == ["docker", "run"]:
            raise subprocess.TimeoutExpired(cmd, kw.get("timeout"))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(b.subprocess, "run", fake_run)
    rc, blob = b._run(["docker", "run", "--rm", "img", "true"], 5)
    assert (rc, blob) == (124, "timeout")
    name = calls[0][calls[0].index("--name") + 1]
    assert calls[1] == ["docker", "rm", "-f", name]


# --- the session's end stops the broker ---------------------------------------
#
# serve() used to block in accept() forever on a daemon thread, so a session that
# timed out left its broker building and replaying for the orphaned agent.

def test_broker_containers_carry_launcher_and_session_labels(tmp_path, monkeypatch):
    import subprocess
    import sandbox.broker as b
    from sandbox import launch
    calls = []
    monkeypatch.setattr(b.subprocess, "run",
                        lambda cmd, **kw: calls.append(cmd) or
                        subprocess.CompletedProcess(cmd, 0, "", ""))
    ctx = _ctx(tmp_path)
    ctx.labels = {launch.LABEL_SESSION: "s1", launch.LABEL_TRIAL: 4}
    b._run(["docker", "run", "--rm", "img", "true"], 5, ctx)
    cmd = calls[0]
    labels = {cmd[i + 1] for i, a in enumerate(cmd) if a == "--label"}
    assert {f"{launch.LABEL_LAUNCHER}={launch.launcher_token()}",
            f"{launch.LABEL_ROLE}=broker", f"{launch.LABEL_SESSION}=s1",
            f"{launch.LABEL_TRIAL}=4"} <= labels
    assert cmd.index("--label") < cmd.index("img")
    assert not ctx.inflight, "a finished container must leave the in-flight set"


def test_serve_returns_when_the_session_stops(tmp_path):
    import threading
    import time
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    sock = tmp_path / "b3.sock"
    t = threading.Thread(target=b.serve, args=(str(sock), ctx), daemon=True)
    t.start()
    for _ in range(100):
        if sock.exists():
            break
        time.sleep(0.02)
    assert sock.exists()
    ctx.stop.set()
    t.join(timeout=b.ACCEPT_POLL_SECS * 6)
    assert not t.is_alive(), "serve() ignored the stop"
    assert not sock.exists()


def test_stop_session_kills_in_flight_containers_and_refuses_new_ones(tmp_path, monkeypatch):
    """A container still running when the session ends is force-removed, the
    call that started it reports the session's end -- not the killed container's
    output -- and nothing new starts."""
    import subprocess
    import threading
    import time
    import sandbox.broker as b
    started, killed, removed = threading.Event(), threading.Event(), []

    def fake_run(cmd, **kw):
        if cmd[:3] == ["docker", "rm", "-f"]:
            removed.append(cmd[3])
            killed.set()
            return subprocess.CompletedProcess(cmd, 0, "", "")
        started.set()
        killed.wait(5)                                # runs until removed
        return subprocess.CompletedProcess(cmd, 137, "half a build", "")

    monkeypatch.setattr(b.subprocess, "run", fake_run)
    real_sleep = time.sleep
    monkeypatch.setattr(b.time, "sleep", lambda s: real_sleep(0.01))
    ctx = _ctx(tmp_path)
    out = {}
    t = threading.Thread(target=lambda: out.update(
        r=b._run(["docker", "run", "--rm", "img", "make"], 60, ctx)))
    t.start()
    assert started.wait(5)
    name = next(iter(ctx.inflight))
    assert b.stop_session(ctx, wait_s=5) == []
    t.join(5)
    assert removed and removed[0] == name
    rc, blob = out["r"]
    assert rc == b.SESSION_ENDED_RC and b.SESSION_ENDED_MSG in blob
    # After the stop: refused without a docker call.
    n = len(removed)
    assert b._run(["docker", "run", "--rm", "img", "true"], 5, ctx) == (
        b.SESSION_ENDED_RC, b.SESSION_ENDED_MSG)
    assert len(removed) == n and not ctx.inflight


def test_a_build_cut_short_by_the_session_end_records_no_result(tmp_path, monkeypatch):
    """No kept-best binary, a failed reply, an audit entry that says why, and a
    ledger row that keeps the CPU it used but is tagged session_ended."""
    import contextlib
    import subprocess
    import sandbox.broker as b
    from lib import cpu_ledger
    ledger = tmp_path / "l.jsonl"
    monkeypatch.setenv(cpu_ledger.LEDGER_ENV, str(ledger))
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())
    monkeypatch.setattr(b, "ownership_command", lambda image, paths: None)
    ctx = _ctx(tmp_path)
    ctx.out_dir = str(tmp_path / "out")
    ctx.best_dir = str(tmp_path / "best")
    ctx.audit_log = str(tmp_path / "audit.log")

    def fake_run(cmd, **kw):
        ctx.stop.set()                    # the session ends while it builds
        return subprocess.CompletedProcess(cmd, 0, "built", "")

    monkeypatch.setattr(b.subprocess, "run", fake_run)
    r = handle_request({"op": "build"}, ctx)
    assert r["ok"] is False
    assert not ctx.best_ready and not (tmp_path / "best").exists()
    assert b.SESSION_ENDED_MSG in (tmp_path / "audit.log").read_text()
    row = json.loads(ledger.read_text().splitlines()[-1])
    assert row["stage"] == "broker_build" and row["session_ended"] is True
    assert row["ok"] is False and "wall_s" in row


def test_no_broker_container_starts_once_the_launcher_is_shutting_down(tmp_path, monkeypatch):
    import threading
    import sandbox.broker as b
    from sandbox import launch
    calls = []
    monkeypatch.setattr(b.subprocess, "run", lambda cmd, **kw: calls.append(cmd))
    monkeypatch.setattr(launch, "SHUTTING_DOWN", threading.Event())
    launch.SHUTTING_DOWN.set()
    for ctx in (None, _ctx(tmp_path)):           # harness call and session call alike
        assert b._run(["docker", "run", "--rm", "img", "true"], 5, ctx) == (
            b.SESSION_ENDED_RC, b.LAUNCHER_STOPPING_MSG)
    assert calls == []


def _chown_harness(tmp_path, monkeypatch, *, stop_during_build):
    """A build whose chown is observable: returns (ctx, docker calls)."""
    import contextlib
    import subprocess
    import sandbox.broker as b
    from sandbox import launch
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())
    monkeypatch.setattr(b, "ownership_command", lambda image, paths: [
        "docker", "run", "--rm", "--entrypoint", "chown", image, "-R", "1000:1000",
        *paths])
    ctx = _ctx(tmp_path)
    ctx.labels = {launch.LABEL_SESSION: "s9"}
    calls = []

    def fake_run(cmd, **kw):
        calls.append((cmd, kw.get("timeout")))
        if "chown" not in cmd and stop_during_build:
            ctx.stop.set()
        return subprocess.CompletedProcess(cmd, 0, "", "")
    monkeypatch.setattr(b.subprocess, "run", fake_run)
    return ctx, calls


def test_a_build_chowns_its_output_through_a_named_labelled_timed_container(tmp_path, monkeypatch):
    import sandbox.broker as b
    from sandbox import launch
    ctx, calls = _chown_harness(tmp_path, monkeypatch, stop_during_build=False)
    assert b._run_build(ctx)[0] is True
    chown, timeout = calls[-1]
    assert "chown" in chown and timeout == b.CHOWN_TIMEOUT_SECS
    assert chown[chown.index("--name") + 1].startswith("broker-")
    assert f"{launch.LABEL_SESSION}=s9" in chown
    assert ctx.ownership_pending is False


def test_a_stopped_build_leaves_its_chown_to_the_session_teardown(tmp_path, monkeypatch):
    """After the stop the broker thread starts nothing -- not even the chown --
    and finish_ownership() runs it from the session's teardown, so the harness
    can still `git clean` the tree."""
    import sandbox.broker as b
    from sandbox import launch
    ctx, calls = _chown_harness(tmp_path, monkeypatch, stop_during_build=True)
    assert b._run_build(ctx)[0] is False
    assert not any("chown" in c for c, _ in calls)
    assert ctx.ownership_pending is True
    assert b.finish_ownership(ctx) is True
    chown, timeout = calls[-1]
    assert "chown" in chown and timeout == b.CHOWN_TIMEOUT_SECS
    assert "--name" in chown and f"{launch.LABEL_SESSION}=s9" in chown
    assert ctx.ownership_pending is False and not ctx.inflight
    n = len(calls)
    assert b.finish_ownership(ctx) is True and len(calls) == n      # nothing pending


def test_chown_back_outside_a_session_is_named_labelled_and_timed(monkeypatch):
    import subprocess
    import sandbox.broker as b
    from sandbox import launch
    calls = []
    monkeypatch.setattr(b, "ownership_command", lambda image, paths: [
        "docker", "run", "--rm", "--entrypoint", "chown", image, "-R", "1:1", *paths])
    monkeypatch.setattr(b.subprocess, "run", lambda cmd, **kw: calls.append(
        (cmd, kw.get("timeout"))) or subprocess.CompletedProcess(cmd, 0, "", ""))
    assert b.chown_back("img", ["/tree"], labels={launch.LABEL_TRIAL: 3}) is True
    cmd, timeout = calls[0]
    assert timeout == b.CHOWN_TIMEOUT_SECS and cmd[cmd.index("--name") + 1].startswith("broker-")
    assert f"{launch.LABEL_TRIAL}=3" in cmd
    assert f"{launch.LABEL_LAUNCHER}={launch.launcher_token()}" in cmd
    monkeypatch.setattr(b.subprocess, "run", lambda cmd, **kw:
                        subprocess.CompletedProcess(cmd, 1, "", "chown: denied"))
    assert b.chown_back("img", ["/tree"]) is False
    monkeypatch.setattr(b, "ownership_command", lambda image, paths: None)   # as root
    assert b.chown_back("img", ["/tree"]) is True


# --- in-container replay timing (Change 1) ------------------------------------

def test_parse_replay_ns_reads_the_in_container_marker():
    import sandbox.broker as b
    assert b._parse_replay_ns(
        "coverage of 10 edges\n__REPLAY_NS__ 211844000\n") == 0.211844
    assert b._parse_replay_ns("__REPLAY_NS__ 0") == 0.0


def test_parse_replay_ns_missing_marker_is_none():
    import sandbox.broker as b
    assert b._parse_replay_ns("coverage of 10 edges, no marker here") is None
    assert b._parse_replay_ns("") is None


def test_replay_command_times_inside_the_container_and_keeps_the_exit_code(tmp_path):
    import sandbox.broker as b
    script = b._replay_command(_ctx(tmp_path))[-1]
    assert "s=$(date +%s%N);" in script
    assert "__REPLAY_NS__ $((e-s))" in script and ">&2" in script
    assert script.rstrip().endswith("exit $rc")
    # afl-showmap flags are unchanged.
    assert "afl-showmap -C -i /corpus -o /dev/null -t 5000+ -m none" in script


def test_timed_replay_uses_the_inner_marker_not_the_outer_wall(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    # Coverage reported but no timing marker -> refuse to time it (never fall back
    # to the outer wall clock).
    monkeypatch.setattr(b, "_run",
                        lambda cmd, t, ctx=None: (0, "coverage of 5 edges"))
    assert b._timed_replay(ctx, str(tmp_path)) is None
    # With the marker it returns the IN-CONTAINER seconds.
    monkeypatch.setattr(
        b, "_run",
        lambda cmd, t, ctx=None: (0, "coverage of 5 edges\n__REPLAY_NS__ 1500000000\n"))
    assert b._timed_replay(ctx, str(tmp_path)) == 1.5


# --- replay vs the kept best, in alternating pairs (Change 2) -----------------

def test_run_replay_times_best_and_candidate_in_alternating_pairs(tmp_path, monkeypatch):
    import contextlib
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    ctx.best_dir = str(tmp_path / "best")
    ctx.best_ready = True
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())
    order = []

    def fake_timed(c, out_dir):
        order.append("best" if out_dir == ctx.best_dir else "cand")
        return 2.0 if out_dir == ctx.best_dir else 1.0

    monkeypatch.setattr(b, "_timed_replay", fake_timed)
    r = b._run_replay(ctx, 2)
    # best 2.0s / candidate 1.0s -> speedup_vs_best 2.0, candidate the faster one.
    assert r == {"speedup_vs_best": 2.0, "seconds": 1.0, "best_seconds": 2.0}
    # Pair 0 times best then candidate; pair 1 flips the order.
    assert order == ["best", "cand", "cand", "best"]


def test_run_replay_without_a_kept_best_is_a_failure(tmp_path):
    import sandbox.broker as b
    ctx = _ctx(tmp_path)                       # best_ready False, no best seeded
    assert b._run_replay(ctx, 3) is None


def test_run_replay_fails_if_any_pass_fails(tmp_path, monkeypatch):
    import contextlib
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    ctx.best_dir = str(tmp_path / "best")
    ctx.best_ready = True
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())
    monkeypatch.setattr(b, "_timed_replay", lambda c, d: None)
    assert b._run_replay(ctx, 3) is None


# --- mark_best guard + seeding (Change 2) -------------------------------------

def test_mark_best_requires_build_then_smoke_then_replay(tmp_path):
    import sandbox.broker as b
    out = tmp_path / "out"
    out.mkdir()
    (out / "fuzzer").write_bytes(b"CAND")
    ctx = _ctx(tmp_path)
    ctx.out_dir = str(out)
    ctx.best_dir = str(tmp_path / "best")
    # Nothing done yet -> refused.
    ok, msg = b._run_mark_best(ctx)
    assert ok is False and "refused" in msg
    # Build + smoke but no replay -> still refused.
    ctx.built_ok = True
    ctx.smoked_ok = True
    assert b._run_mark_best(ctx)[0] is False
    # Build + smoke + replay -> marked; best now holds the candidate /out.
    ctx.replayed_ok = True
    ok, _ = b._run_mark_best(ctx)
    assert ok is True and ctx.best_ready is True
    assert (tmp_path / "best" / "fuzzer").read_bytes() == b"CAND"


def test_build_resets_the_mark_best_sequence(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    ctx.built_ok = ctx.smoked_ok = ctx.replayed_ok = True
    monkeypatch.setattr(b, "_run_build", lambda c: (True, "ok"))
    handle_request({"op": "build"}, ctx)
    # A fresh build invalidates the prior smoke/replay: mark_best must be re-earned.
    assert ctx.built_ok is True
    assert ctx.smoked_ok is False and ctx.replayed_ok is False


def test_mark_best_is_rejected_as_an_op_until_earned(tmp_path):
    """The closed enum grew by one op; an unearned mark_best is refused, not raised."""
    r = handle_request({"op": "mark_best"}, _ctx(tmp_path))
    assert r["ok"] is False and "refused" in r["error"]


def test_seed_best_dir_seeds_from_the_previous_best(tmp_path):
    import sandbox.broker as b
    seed = tmp_path / "prev"
    seed.mkdir()
    (seed / "fuzzer").write_bytes(b"PREV")
    ctx = _ctx(tmp_path)
    ctx.out_dir = str(tmp_path / "out")
    ctx.best_dir = str(tmp_path / "best")
    ctx.best_seed_dir = str(seed)
    b.seed_best_dir(ctx)
    assert ctx.best_ready is True
    assert (tmp_path / "best" / "fuzzer").read_bytes() == b"PREV"


def test_seed_best_dir_with_no_seed_leaves_best_unset(tmp_path):
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    ctx.best_dir = str(tmp_path / "best")      # no best_seed_dir
    b.seed_best_dir(ctx)
    assert ctx.best_ready is False and not (tmp_path / "best").exists()


def test_capture_best_takes_the_first_build_only_when_unseeded(tmp_path):
    import sandbox.broker as b
    out = tmp_path / "out"
    out.mkdir()
    (out / "fuzzer").write_bytes(b"FIRST")
    ctx = _ctx(tmp_path)
    ctx.out_dir = str(out)
    ctx.best_dir = str(tmp_path / "best")
    b._capture_best(ctx)
    assert ctx.best_ready is True
    assert (tmp_path / "best" / "fuzzer").read_bytes() == b"FIRST"
    # Once best is established, a later build does NOT silently replace it.
    (out / "fuzzer").write_bytes(b"SECOND")
    b._capture_best(ctx)
    assert (tmp_path / "best" / "fuzzer").read_bytes() == b"FIRST"
