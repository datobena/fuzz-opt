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
        source_guard=SimpleNamespace(snapshot=lambda: nullcontext(tmp_path),
                                     recorded_build=lambda: nullcontext((tmp_path, ''))),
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


def test_crash_scan_reads_afls_own_per_input_verdicts_in_one_pass(tmp_path):
    """Quiet modes (-Z, -C, -q) record no per-input timeout, so the scan runs
    afl-showmap non-quiet with AFL_PRINT_FILENAMES and parses its verdicts; the
    useless per-input maps are deleted while it runs."""
    import sandbox.broker as b
    cmd = " ".join(b._crash_scan_command(_ctx(tmp_path), "/o", "/c"))
    assert "AFL_PRINT_FILENAMES=1" in cmd and "AFL_CMIN_CRASHES_ONLY" not in cmd
    assert "/out/afl-showmap -i /corpus -o /maps -t 5000+ -m none" in cmd
    assert " -q " not in cmd and " -Z " not in cmd and " -C " not in cmd
    assert "find /maps -type f -delete" in cmd
    assert "/o:/out:ro" in cmd and "/c:/corpus:ro" in cmd
    assert "--memory" in cmd and "--tmpfs /maps" in cmd


_AFL_OUT = (
    "\x1b[1;92m[+] \x1b[0mScanning '/corpus'...\n"
    "Processing /corpus/mut_1\n-- Program output begins --\n"
    "\x1b[0m\x1b[0m-- Program output ends --\n"
    "\x1b[1;91m\n+++ Program killed by signal 6 +++\n"
    "\x1b[0mProcessing /corpus/mut_2\n-- Program output begins --\n"
    "\x1b[0m-- Program output ends --\n"
    "Processing /corpus/mut_3\n-- Program output begins --\n"
    "\x1b[0m-- Program output ends --\n\x1b[1;91m\n+++ Program timed off +++\n"
    "\x1b[0mProcessing /corpus/mut_4\n-- Program output begins --\n"
    "\x1b[0m-- Program output ends --\n")
_AWKS = [a for a in ("gawk", "mawk") if __import__("shutil").which(a)]


def _parse(tmp_path, out, awk):
    import subprocess
    import sandbox.broker as b
    (tmp_path / "showmap.out").write_text(out)
    prog = b._SCAN_PARSE_AWK.replace("/tmp/showmap.out", str(tmp_path / "showmap.out"))
    assert prog.startswith("awk ")
    prog = awk + prog[3:]
    return subprocess.run(["bash", "-c", prog], capture_output=True, text=True).stdout.splitlines()


@pytest.mark.parametrize("awk", _AWKS)      # ARVO images ship gawk, FuzzBench/upstream mawk
def test_crash_scan_parser_turns_afl_output_into_three_states(tmp_path, awk):
    """The in-container awk over afl-showmap's real stdout layout (colour codes
    sharing a line with the next "Processing" included)."""
    done = _AFL_OUT + "\x1b[1;92m[+] \x1b[0mProcessed 4 input files.\x1b[0m\n"
    assert _parse(tmp_path, done, awk) == ["CRASHER mut_1", "TIMEOUT mut_3", "SCANNED 4",
                                           "PROCESSED 4"]


@pytest.mark.parametrize("awk", _AWKS)
def test_crash_scan_parser_never_takes_an_unfinished_last_input_for_clean(tmp_path, awk):
    # afl-showmap died during mut_5 ("Error running target", or killed): its
    # "Processing" line is there, no "ends", no verdict, no closing count.
    died = _AFL_OUT + "Processing /corpus/mut_5\n-- Program output begins --\n"
    assert _parse(tmp_path, died, awk) == ["CRASHER mut_1", "TIMEOUT mut_3", "SCANNED 4",
                                           "PROCESSED -1"]


def test_scan_without_completion_proof_is_incomplete(tmp_path, monkeypatch):
    import sandbox.broker as b
    d = _sample(tmp_path)                                  # 4 inputs
    for blob in ("SCANNED 4\nPROCESSED -1\nSCAN_RC=0\n",   # never reached its closing line
                 "SCANNED 3\nPROCESSED 4\nSCAN_RC=0\n",    # one run never finished
                 "SCANNED 4\nSCAN_RC=0\n"):                # no closing count at all
        monkeypatch.setattr(b, "_run", lambda cmd, t, ctx=None, _b=blob: (0, _b))
        assert b.scan_for_crashers(_ctx(tmp_path), str(tmp_path), str(d))["ok"] is False


def test_stderr_tail_never_runs_into_the_first_verdict_line(tmp_path, monkeypatch):
    import sandbox.broker as b
    cmd = b._crash_scan_command(_ctx(tmp_path), "/o", "/c")[-1]
    assert "tail -c 2000 /tmp/showmap.err; echo; awk " in cmd
    # A tail without a trailing newline, as the echo now separates it:
    d = _sample(tmp_path)
    blob = ("[-] last stderr bytes, no newline" + "\n"
            + "CRASHER unit_00000001\nSCANNED 4\nPROCESSED 4\nSCAN_RC=0\n")
    monkeypatch.setattr(b, "_run", lambda c, t, ctx=None: (0, blob))
    r = b.scan_for_crashers(_ctx(tmp_path), str(tmp_path), str(d))
    assert r["ok"] and r["crashers"] == ["unit_00000001"]


def test_scan_parses_crashers_and_requires_full_coverage(tmp_path, monkeypatch):
    import sandbox.broker as b
    d = _sample(tmp_path)
    monkeypatch.setattr(b, "_run", lambda cmd, t, ctx=None: (
        0, "CRASHER unit_00000002\nTIMEOUT unit_00000003\nSCANNED 4\nPROCESSED 4\n"
           "SCAN_RC=0\n"))
    r = b.scan_for_crashers(_ctx(tmp_path), str(tmp_path), str(d))
    assert r["ok"] and r["crashers"] == ["unit_00000002"] and r["expected"] == 4
    assert r["timeouts"] == ["unit_00000003"] and r["processed"] == 4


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
    # No kept best, seed or baseline here: it must not claim a comparison.
    assert "no baseline binary to compare against" in r["log"]
    assert "kept best" not in r["log"]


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


# --- replay vs the kept best: one afl-timer run, both builds --------------------

def _timer_blob(best_ns, cand_ns, statuses=None):
    from afl_timer_fakes import timer_output
    return timer_output([best_ns, cand_ns], statuses)


def _replay_ctx(tmp_path, monkeypatch):
    import contextlib
    import sandbox.broker as b
    from lib import afl_timer
    ctx = _ctx(tmp_path)
    ctx.best_dir = str(tmp_path / "best")
    ctx.best_ready = True
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())
    monkeypatch.setattr(afl_timer, "ensure_timer", lambda image, cpu=None: afl_timer.TimerBinary(
        path=str(tmp_path / "afl-timer"), version="", image_id="sha256:x"))
    return ctx


def test_run_replay_times_best_and_candidate_in_one_timer_run(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _replay_ctx(tmp_path, monkeypatch)
    cmds, audit = [], []
    blob = _timer_blob([[200, 400]] * 2, [[100, 200]] * 2)
    monkeypatch.setattr(b, "_run", lambda cmd, t, c=None: (cmds.append((cmd, t)) or (0, blob)))
    monkeypatch.setattr(b, "_audit", lambda c, op, text: audit.append(text))
    r = b._run_replay(ctx, 2)
    # best 600 ns / candidate 300 ns -> speedup_vs_best 2.0; the agent-facing
    # keys are unchanged.
    assert r == pytest.approx({"speedup_vs_best": 2.0, "seconds": 300e-9,
                               "best_seconds": 600e-9})
    assert len(cmds) == 1
    cmd, timeout = cmds[0]
    joined = " ".join(cmd)
    # The kept best is build 0, the candidate build 1, in ONE container.
    assert f"{ctx.best_dir}:/b/0:ro" in joined and f"{ctx.out_dir}:/b/1:ro" in joined
    assert "-k 2" in joined
    assert timeout == b.REPLAY_TIMEOUT_SECS * 2 * 2
    assert audit and audit[0].startswith("best-vs-candidate pairs (best_s, cand_s): ")
    assert "speedup_vs_best=2.0" in audit[0] and "dropped=0" in audit[0]
    from afl_timer_fakes import ORDER_SEED
    assert f"order_seed={ORDER_SEED}" in audit[0]


def test_run_replay_compares_only_inputs_clean_in_both(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _replay_ctx(tmp_path, monkeypatch)
    st_best = [["O", "O"]] * 2
    st_cand = [["O", "C"]] * 2                 # input 1 crashes the candidate
    blob = _timer_blob([[200, 9999]] * 2, [[100, 1]] * 2, [st_best, st_cand])
    monkeypatch.setattr(b, "_run", lambda cmd, t, c=None: (0, blob))
    monkeypatch.setattr(b, "_audit", lambda *a: None)
    r = b._run_replay(ctx, 2)
    assert r["speedup_vs_best"] == pytest.approx(2.0)


def test_run_replay_without_a_kept_best_is_a_failure(tmp_path):
    import sandbox.broker as b
    ctx = _ctx(tmp_path)                       # best_ready False, no best seeded
    assert b._run_replay(ctx, 3) is None


@pytest.mark.parametrize("rc,blob", [
    (124, "timeout"),                                          # container timeout
    (143, "[broker stopped: the optimizer session ended]"),    # session end
    (1, "[-] PROGRAM ABORT : Fork server is misbehaving"),     # timer FATAL
    (0, "M\tbuilds\t2\nR\t0\t0\t0\tO\t5\n"),               # no end line
])
def test_run_replay_fails_if_the_timer_run_fails(tmp_path, monkeypatch, rc, blob):
    import sandbox.broker as b
    ctx = _replay_ctx(tmp_path, monkeypatch)
    monkeypatch.setattr(b, "_run", lambda cmd, t, c=None: (rc, blob))
    monkeypatch.setattr(b, "_audit", lambda *a: None)
    assert b._run_replay(ctx, 3) is None


def test_run_replay_fails_if_the_timer_cannot_be_built(tmp_path, monkeypatch):
    import sandbox.broker as b
    from lib import afl_timer
    ctx = _replay_ctx(tmp_path, monkeypatch)

    def no_timer(image, cpu=None):
        raise afl_timer.TimerBuildError("img carries no AFL++ source tree")
    monkeypatch.setattr(afl_timer, "ensure_timer", no_timer)
    monkeypatch.setattr(b, "_audit", lambda *a: None)
    assert b._run_replay(ctx, 3) is None


# --- mark_best guard + seeding (Change 2) -------------------------------------

def test_mark_best_requires_build_then_smoke_then_replay(tmp_path, monkeypatch):
    import contextlib
    import sandbox.broker as b
    # The crash check mark_best now runs: a clean scan, no docker.
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())
    monkeypatch.setattr(b, "scan_for_crashers", lambda c, o, cd: {
        "ok": True, "crashers": [], "scanned": 1, "expected": 1, "seconds": 0.1,
        "log": ""})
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
    assert ctx.best_ready is True and ctx.best_trusted is True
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
    # A timing bar, not a crash baseline: it may be the agent's edited build.
    assert ctx.best_ready is True and ctx.best_trusted is False
    assert (tmp_path / "best" / "fuzzer").read_bytes() == b"FIRST"
    # Once best is established, a later build does NOT silently replace it.
    (out / "fuzzer").write_bytes(b"SECOND")
    b._capture_best(ctx)
    assert (tmp_path / "best" / "fuzzer").read_bytes() == b"FIRST"


# --- differential crash check (smoke, mark_best, host gate) -------------------

def _scan(crashers, ok=True, n=4):
    return {"ok": ok, "crashers": list(crashers), "scanned": n if ok else n - 1,
            "expected": n, "seconds": 0.1, "log": ""}


def _fake_scans(by_dir, calls):
    """scan_fn stand-in: the crashers of each out_dir, every call recorded."""
    def scan(out_dir, corpus_dir):
        calls.append((out_dir, corpus_dir))
        return by_dir[out_dir]
    return scan


def test_differential_a_clean_candidate_never_scans_the_old_binary():
    import sandbox.broker as b
    calls = []
    r = b.differential_crash_scan("/cand", "/old", "/c",
                                  scan_fn=_fake_scans({"/cand": _scan([])}, calls))
    assert calls == [("/cand", "/c")]
    assert r["old"] is None and r["new_only"] == []
    assert r["ok"] is True and r["crashed"] is False


@pytest.mark.parametrize("cand,old", [
    (["a", "b"], ["a", "b"]),        # the same crashers: the old binary has them too
    (["a"], ["a", "z"]),             # old-only crashes are fine
])
def test_differential_accepts_when_candidate_crashers_are_a_subset(cand, old):
    import sandbox.broker as b
    calls = []
    r = b.differential_crash_scan("/cand", "/old", "/c", scan_fn=_fake_scans(
        {"/cand": _scan(cand), "/old": _scan(old)}, calls))
    assert r["new_only"] == [] and r["crashed"] is False and r["ok"] is True
    assert r["old"]["crashers"] == old


def test_differential_rejects_only_the_candidate_only_crashers():
    import sandbox.broker as b
    calls = []
    r = b.differential_crash_scan("/cand", "/old", "/c", scan_fn=_fake_scans(
        {"/cand": _scan(["x", "a", "c"]), "/old": _scan(["a", "z"])}, calls))
    assert r["new_only"] == ["c", "x"] and r["crashed"] is True and r["ok"] is True
    # Exactly two passes, the SAME input dir both times, candidate first.
    assert calls == [("/cand", "/c"), ("/old", "/c")]


def test_differential_with_no_old_binary_counts_every_crasher_as_new():
    import sandbox.broker as b
    calls = []
    r = b.differential_crash_scan("/cand", "", "/c", scan_fn=_fake_scans(
        {"/cand": _scan(["b", "a"])}, calls))
    assert calls == [("/cand", "/c")]
    assert r["new_only"] == ["a", "b"] and r["crashed"] is True and r["old"] is None


def test_differential_incomplete_old_scan_is_not_ok_and_not_a_crash_verdict():
    import sandbox.broker as b
    r = b.differential_crash_scan("/cand", "/old", "/c", scan_fn=_fake_scans(
        {"/cand": _scan(["a", "c"]), "/old": _scan(["a"], ok=False)}, []))
    assert r["new_only"] == [] and r["unresolved"] == ["c"]
    assert r["ok"] is False and r["crashed"] is False


def test_differential_default_scan_mounts_the_same_corpus_dir_for_both(tmp_path, monkeypatch):
    """Same dir, not a copy: afl-showmap's scandir+alphasort order -- and so every
    leftover byte in the driver's reused buffer -- is identical in both scans."""
    import sandbox.broker as b
    d = _sample(tmp_path)
    cmds = []

    def fake_run(cmd, timeout, ctx=None, **kw):
        cmds.append(cmd)
        crash = f"{Path('/cand').absolute()}:/out:ro" in cmd
        return 0, (("CRASHER unit_00000001\n" if crash else "")
                   + "SCANNED 4\nPROCESSED 4\nSCAN_RC=0\n")
    monkeypatch.setattr(b, "_run", fake_run)
    r = b.differential_crash_scan("/cand", "/old", str(d), ctx=_ctx(tmp_path))
    assert r["new_only"] == ["unit_00000001"] and r["crashed"] is True
    assert len(cmds) == 2
    mounts = [[c[i + 1] for i, a in enumerate(c) if a == "-v"] for c in cmds]
    assert mounts[0][0].endswith(":/out:ro") and mounts[0][0].startswith("/cand")
    assert mounts[1][0].startswith("/old")
    assert mounts[0][1] == mounts[1][1] == f"{d.absolute()}:/corpus:ro"


def test_differential_logs_candidate_only_crashers_by_name(tmp_path):
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    ctx.audit_log = str(tmp_path / "audit.log")
    b.differential_crash_scan("/cand", "/old", "/c", ctx=ctx, op="mark_best_crash_diff",
                              scan_fn=_fake_scans({"/cand": _scan(["a", "new1"]),
                                                   "/old": _scan(["a"])}, []))
    b.differential_crash_scan("/cand", "/old", "/c", ctx=ctx, op="smoke_crash_diff",
                              scan_fn=_fake_scans({"/cand": _scan([])}, []))
    log = (tmp_path / "audit.log").read_text()
    assert "mark_best_crash_diff" in log and "candidate-only crashers (1): new1" in log
    assert "old crashers (1;" in log
    # Logged every time, a clean candidate included.
    assert "smoke_crash_diff" in log and "old: not scanned (candidate clean)" in log


def test_crash_baseline_is_the_trusted_kept_best_else_the_round_start_binary(tmp_path):
    import sandbox.broker as b
    prev = tmp_path / "prev"
    prev.mkdir()
    ctx = _ctx(tmp_path)
    ctx.best_dir, ctx.best_seed_dir = str(tmp_path / "best"), str(prev)
    assert b._crash_baseline_dir(ctx) == str(prev)        # nothing kept yet
    ctx.best_ready = True                                 # a captured first build
    assert b._crash_baseline_dir(ctx) == str(prev)
    ctx.best_trusted = True                               # seeded or marked
    assert b._crash_baseline_dir(ctx) == ctx.best_dir
    # No seed (standalone phase 2) or a missing one: the untouched baseline build.
    base = tmp_path / "baseline_bin"
    base.mkdir()
    ctx.best_trusted, ctx.best_seed_dir = False, str(tmp_path / "gone")
    ctx.baseline_out_dir = str(base)
    assert b._crash_baseline_dir(ctx) == str(base)
    ctx.best_seed_dir = ""
    assert b._crash_baseline_dir(ctx) == str(base)
    # None of them: nothing to compare against.
    ctx.baseline_out_dir = str(tmp_path / "gone_too")
    assert b._crash_baseline_dir(ctx) == ""


def _smoke_ctx(tmp_path, monkeypatch, by_dir, calls, reports=None):
    import contextlib
    import sandbox.broker as b
    d = _sample(tmp_path)
    ctx = _ctx(tmp_path)
    ctx.out_dir, ctx.best_dir = "/cand", "/best"
    ctx.best_ready = ctx.best_trusted = True              # seeded
    ctx.smoke_corpus_dir, ctx.built_ok = str(d), True
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())

    def scan(c, o, cd):
        calls.append((o, cd))
        return by_dir[o]
    monkeypatch.setattr(b, "scan_for_crashers", scan)
    monkeypatch.setattr(b, "crash_report", lambda c, o, cd, names:
                        (reports.append(list(names)) if reports is not None else None)
                        or "SUMMARY: AddressSanitizer: SEGV /src/p/fold.c:9")
    return ctx, d


def test_smoke_passes_when_the_kept_best_crashes_on_the_same_inputs(tmp_path, monkeypatch):
    calls, reports = [], []
    ctx, d = _smoke_ctx(tmp_path, monkeypatch, {"/cand": _scan(["unit_00000001"]),
                                                 "/best": _scan(["unit_00000001"])},
                        calls, reports)
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is True and "kept best crashes on the same inputs" in r["log"]
    assert calls == [("/cand", str(d)), ("/best", str(d))]
    assert reports == [] and ctx.smoked_ok is True


def test_smoke_fails_only_on_crashers_the_kept_best_does_not_share(tmp_path, monkeypatch):
    calls, reports = [], []
    ctx, _ = _smoke_ctx(tmp_path, monkeypatch,
                        {"/cand": _scan(["unit_00000001", "unit_00000002"]),
                         "/best": _scan(["unit_00000001"])}, calls, reports)
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is False and "SMOKE FAILED: 1 of 4" in r["log"]
    assert "unit_00000002" in r["log"] and "fold.c:9" in r["log"]
    assert reports == [["unit_00000002"]] and ctx.smoked_ok is False


def _mark_ctx(tmp_path, monkeypatch, cand, best, reports=None, scans=None):
    """A build that earned build/smoke/replay, a kept best, a fake scan of each."""
    import contextlib
    import sandbox.broker as b
    out, bestd, corpus = tmp_path / "out", tmp_path / "best", tmp_path / "fixed"
    for d, data in ((out, b"CAND"), (bestd, b"BEST")):
        d.mkdir()
        (d / "fuzzer").write_bytes(data)
    corpus.mkdir()
    ctx = _ctx(tmp_path)
    ctx.out_dir, ctx.best_dir, ctx.corpus_dir = str(out), str(bestd), str(corpus)
    ctx.best_ready = ctx.best_trusted = True              # seeded
    ctx.built_ok = ctx.smoked_ok = ctx.replayed_ok = True
    ctx.audit_log = str(tmp_path / "audit.log")
    by_dir = {str(out): _scan(cand, n=22460), str(bestd): _scan(best, n=22460)}
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())

    def scan(c, o, cd):
        if scans is not None:
            scans.append((o, cd))
        return by_dir[o]
    monkeypatch.setattr(b, "scan_for_crashers", scan)
    monkeypatch.setattr(b, "crash_report", lambda c, o, cd, names:
                        (reports.append((o, cd, list(names))) if reports is not None
                         else None) or "==1==ERROR: AddressSanitizer: heap-buffer-overflow")
    return ctx


def test_mark_best_refuses_a_build_with_new_crashers_and_names_all_of_them(tmp_path, monkeypatch):
    reports, scans = [], []
    new = [f"unit_{i:08d}" for i in (3, 9, 12, 40, 41)]
    ctx = _mark_ctx(tmp_path, monkeypatch, cand=new + ["unit_00000001"],
                    best=["unit_00000001", "unit_00000777"], reports=reports, scans=scans)
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False
    msg = r["error"]
    assert msg.startswith("mark_best refused: 5 of 22460 tuning inputs crash this build "
                          "but not the kept best")
    assert "Revert or fix the change" in msg and "earlier kept changes stay" in msg
    assert all(n in msg for n in new)                       # every new crasher named
    assert "unit_00000001" not in msg                        # the shared one is not
    assert "heap-buffer-overflow" in msg
    # Both scans over the replay (tuning) corpus, candidate then the kept best.
    assert scans == [(ctx.out_dir, ctx.corpus_dir), (ctx.best_dir, ctx.corpus_dir)]
    # Reports on the candidate, new crashers only (crash_report caps them at 3).
    assert reports == [(ctx.out_dir, ctx.corpus_dir, new)]
    # Not kept; the build's smoke/replay no longer count toward mark_best.
    assert (Path(ctx.best_dir) / "fuzzer").read_bytes() == b"BEST"
    assert ctx.built_ok is True and ctx.smoked_ok is False and ctx.replayed_ok is False
    # Asking again is refused by the sequence check, without another scan.
    again = handle_request({"op": "mark_best"}, ctx)
    assert again["ok"] is False and "smoked=False" in again["error"] and len(scans) == 2
    log = Path(ctx.audit_log).read_text()
    assert "candidate-only crashers (5): " + " ".join(new) in log


def test_mark_best_keeps_a_build_whose_crashes_the_kept_best_shares(tmp_path, monkeypatch):
    reports, scans = [], []
    ctx = _mark_ctx(tmp_path, monkeypatch, cand=["unit_00000001"],
                    best=["unit_00000001", "unit_00000002"], reports=reports, scans=scans)
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is True and len(scans) == 2 and reports == []
    assert (Path(ctx.best_dir) / "fuzzer").read_bytes() == b"CAND"


def test_mark_best_of_a_clean_build_scans_it_once(tmp_path, monkeypatch):
    scans = []
    ctx = _mark_ctx(tmp_path, monkeypatch, cand=[], best=["unit_00000002"], scans=scans)
    assert handle_request({"op": "mark_best"}, ctx)["ok"] is True
    assert scans == [(ctx.out_dir, ctx.corpus_dir)]
    assert (Path(ctx.best_dir) / "fuzzer").read_bytes() == b"CAND"


def test_mark_best_refuses_when_its_crash_check_did_not_cover_the_corpus(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _mark_ctx(tmp_path, monkeypatch, cand=[], best=[])
    monkeypatch.setattr(b, "scan_for_crashers", lambda c, o, cd: _scan([], ok=False, n=10))
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False and "did not run the whole tuning set" in r["error"]
    assert (Path(ctx.best_dir) / "fuzzer").read_bytes() == b"BEST"
    # Not the build's fault: its smoke/replay still count, mark_best may be retried.
    assert ctx.smoked_ok is True and ctx.replayed_ok is True


def test_names_within_lists_all_names_unless_they_pass_the_cap():
    import sandbox.broker as b
    names = [f"unit_{i:08d}" for i in range(10)]
    assert b._names_within(names, 10_000) == ", ".join(names)
    cut = b._names_within(names, 40)
    assert cut.startswith("unit_00000000, unit_00000001") and "[8 more not listed]" in cut


# --- audit fixes: trusted baseline, incomplete old scans -----------------------

def test_after_a_failed_seed_the_crash_baseline_is_the_round_start_binary(tmp_path, monkeypatch):
    """The seed copy fails, so the agent's first (edited) build is captured as the
    timing bar. Crash checks must not compare a build with its own copy -- every
    crash it added would read as shared -- but with the round's starting binary."""
    import contextlib
    import sandbox.broker as b
    seed, out, corpus = tmp_path / "prev", tmp_path / "out", tmp_path / "fixed"
    for d, data in ((seed, b"PREV"), (out, b"EDITED")):
        d.mkdir()
        (d / "fuzzer").write_bytes(data)
    corpus.mkdir()
    ctx = _ctx(tmp_path)
    ctx.out_dir, ctx.corpus_dir = str(out), str(corpus)
    ctx.best_dir, ctx.best_seed_dir = str(tmp_path / "best"), str(seed)
    real_copy = b._copy_tree

    def copy_failing_for_the_seed(src, dst):
        if src == str(seed):
            raise OSError("disk full")
        real_copy(src, dst)
    monkeypatch.setattr(b, "_copy_tree", copy_failing_for_the_seed)
    b.seed_best_dir(ctx)
    assert ctx.best_ready is False
    b._capture_best(ctx)                       # the first successful build
    assert ctx.best_ready is True and ctx.best_trusted is False
    assert (Path(ctx.best_dir) / "fuzzer").read_bytes() == b"EDITED"

    # The edited build and its captured copy crash alike; the seed does not.
    by_dir = {ctx.out_dir: _scan(["unit_00000005"]), ctx.best_dir: _scan(["unit_00000005"]),
              str(seed): _scan([])}
    scans = []
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())
    monkeypatch.setattr(b, "scan_for_crashers",
                        lambda c, o, cd: scans.append(o) or by_dir[o])
    monkeypatch.setattr(b, "crash_report", lambda c, o, cd, names: "report")
    ctx.built_ok = ctx.smoked_ok = ctx.replayed_ok = True
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False and "unit_00000005" in r["error"]
    assert scans == [ctx.out_dir, str(seed)]
    assert (Path(ctx.best_dir) / "fuzzer").read_bytes() == b"EDITED"   # not re-marked

    ctx.smoke_corpus_dir = str(corpus)
    (corpus / "unit_00000005").write_bytes(b"x")
    scans.clear()
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is False and "unit_00000005" in r["log"]
    assert scans == [ctx.out_dir, str(seed)]


def test_with_no_trusted_baseline_every_crasher_counts_as_new(tmp_path, monkeypatch):
    import contextlib
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    ctx.out_dir, ctx.best_dir, ctx.best_ready = "/cand", "/best", True   # captured
    ctx.smoke_corpus_dir, ctx.built_ok = str(_sample(tmp_path)), True
    scans = []
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())
    monkeypatch.setattr(b, "scan_for_crashers",
                        lambda c, o, cd: scans.append(o) or _scan(["unit_00000001"]))
    monkeypatch.setattr(b, "crash_report", lambda c, o, cd, names: "report")
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is False and "unit_00000001" in r["log"]
    assert scans == ["/cand"]                  # fail closed: nothing to compare with
    assert ("SMOKE FAILED: 1 of 4 fuzzer inputs crash this build. There was no "
            "baseline binary to compare against, so every one of them counts as "
            "new.") in r["log"]
    assert "None of them crash the kept best" not in r["log"]


def test_mark_best_with_no_baseline_says_so_and_claims_no_comparison(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _mark_ctx(tmp_path, monkeypatch, cand=["unit_00000001"], best=[])
    ctx.best_trusted = False                   # captured, no seed, no baseline out
    scans = []
    monkeypatch.setattr(b, "scan_for_crashers",
                        lambda c, o, cd: scans.append(o) or _scan(["unit_00000001"], n=10))
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False and scans == [ctx.out_dir]
    assert r["error"].startswith(
        "mark_best refused: 1 of 10 tuning inputs crash this build, and there was no "
        "baseline binary to compare against, so every one of them counts as new. "
        "The kept best is unchanged")
    assert "both scanned" not in r["error"]


def test_mark_best_trusts_what_it_kept_and_untrusts_a_failed_copy(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _mark_ctx(tmp_path, monkeypatch, cand=[], best=[])
    ctx.best_trusted = False
    assert handle_request({"op": "mark_best"}, ctx)["ok"] is True
    assert ctx.best_trusted is True
    ctx.built_ok = ctx.smoked_ok = ctx.replayed_ok = True
    monkeypatch.setattr(b, "_copy_tree",
                        lambda src, dst: (_ for _ in ()).throw(OSError("disk full")))
    assert handle_request({"op": "mark_best"}, ctx)["ok"] is False
    assert ctx.best_trusted is False


def test_differential_incomplete_old_scan_that_reproduced_every_crasher_is_accepted():
    import sandbox.broker as b
    r = b.differential_crash_scan("/cand", "/old", "/c", scan_fn=_fake_scans(
        {"/cand": _scan(["a", "c"]), "/old": _scan(["a", "c", "z"], ok=False)}, []))
    assert r["new_only"] == [] and r["ok"] is True and r["crashed"] is False


def test_smoke_accepts_a_proven_subset_from_an_incomplete_kept_best_scan(tmp_path, monkeypatch):
    ctx, _ = _smoke_ctx(tmp_path, monkeypatch,
                        {"/cand": _scan(["unit_00000001"]),
                         "/best": _scan(["unit_00000001"], ok=False)}, [], [])
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is True and "kept best crashes on the same inputs" in r["log"]


def test_smoke_refuses_unconfirmed_crashers_with_the_right_counts(tmp_path, monkeypatch):
    ctx, _ = _smoke_ctx(tmp_path, monkeypatch,
                        {"/cand": _scan(["unit_00000001", "unit_00000002", "unit_00000003"]),
                         "/best": _scan(["unit_00000001"], ok=False)}, [], [])
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is False
    assert ("SMOKE FAILED: 2 of the 3 inputs that crash this build did not crash the "
            "kept best in its comparison run, which stopped early (3 of 4 inputs)") in r["log"]
    assert "unit_00000002, unit_00000003" in r["log"]


def test_mark_best_keeps_a_proven_subset_from_an_incomplete_kept_best_scan(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _mark_ctx(tmp_path, monkeypatch, cand=["unit_00000001"], best=[])
    by_dir = {ctx.out_dir: _scan(["unit_00000001"], n=10),
              ctx.best_dir: _scan(["unit_00000001"], ok=False, n=10)}
    monkeypatch.setattr(b, "scan_for_crashers", lambda c, o, cd: by_dir[o])
    assert handle_request({"op": "mark_best"}, ctx)["ok"] is True
    assert (Path(ctx.best_dir) / "fuzzer").read_bytes() == b"CAND"


def test_mark_best_refuses_unconfirmed_crashers_with_the_right_counts(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _mark_ctx(tmp_path, monkeypatch, cand=[], best=[])
    by_dir = {ctx.out_dir: _scan(["unit_00000001", "unit_00000004"], n=10),
              ctx.best_dir: _scan(["unit_00000001"], ok=False, n=10)}
    monkeypatch.setattr(b, "scan_for_crashers", lambda c, o, cd: by_dir[o])
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False
    assert r["error"] == ("mark_best refused: 1 of the 2 tuning inputs that crash this "
                          "build did not crash the kept best in its comparison run, which "
                          "stopped early (9 of 10 inputs), so they could not be checked "
                          "against it: unit_00000004")
    # Not a crash verdict: the build's smoke/replay still count.
    assert ctx.smoked_ok is True and ctx.replayed_ok is True


def _standalone_ctx(tmp_path, monkeypatch, by_name):
    """Standalone phase 2: no BEST_BIN_DIR seed, so the agent's first build was
    captured as the timing bar (untrusted); the untouched baseline /out exists."""
    import contextlib
    import sandbox.broker as b
    out, base, corpus = tmp_path / "out", tmp_path / "baseline_bin", tmp_path / "fixed"
    for d, data in ((out, b"CAND"), (base, b"BASE")):
        d.mkdir()
        (d / "fuzzer").write_bytes(data)
    corpus.mkdir()
    ctx = _ctx(tmp_path)
    ctx.out_dir, ctx.corpus_dir, ctx.baseline_out_dir = str(out), str(corpus), str(base)
    ctx.best_dir = str(tmp_path / "best")
    b._capture_best(ctx)
    assert ctx.best_ready is True and ctx.best_trusted is False and not ctx.best_seed_dir
    ctx.built_ok = ctx.smoked_ok = ctx.replayed_ok = True
    scans = []
    by_dir = {str(out): by_name["cand"], str(base): by_name["base"]}
    monkeypatch.setattr(b, "core_lock", lambda cpu: contextlib.nullcontext())
    monkeypatch.setattr(b, "scan_for_crashers",
                        lambda c, o, cd: scans.append((o, cd)) or by_dir[o])
    monkeypatch.setattr(b, "crash_report", lambda c, o, cd, names: "report")
    return ctx, scans


def test_standalone_mark_best_accepts_a_crasher_the_baseline_build_shares(tmp_path, monkeypatch):
    ctx, scans = _standalone_ctx(tmp_path, monkeypatch, {
        "cand": _scan(["unit_00000007"], n=10), "base": _scan(["unit_00000007"], n=10)})
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is True
    assert scans == [(ctx.out_dir, ctx.corpus_dir), (ctx.baseline_out_dir, ctx.corpus_dir)]


def test_standalone_mark_best_refuses_a_crasher_the_baseline_build_lacks(tmp_path, monkeypatch):
    ctx, scans = _standalone_ctx(tmp_path, monkeypatch, {
        "cand": _scan(["unit_00000007", "unit_00000008"], n=10),
        "base": _scan(["unit_00000007"], n=10)})
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False
    assert r["error"].startswith("mark_best refused: 1 of 10 tuning inputs crash this "
                                 "build but not the kept best")
    assert "unit_00000008" in r["error"] and "unit_00000007" not in r["error"]
    assert scans[1] == (ctx.baseline_out_dir, ctx.corpus_dir)


def test_sandboxed_optimizer_gets_the_baseline_out_dir_as_crash_baseline(monkeypatch):
    """Standalone phase 2 sets FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR (the untouched
    baseline /out) but no BEST_BIN_DIR; the broker must still get the former."""
    import inspect
    import phase2_setup
    import sandbox.session as s
    assert inspect.signature(s.run_sandboxed_optimizer).parameters[
        "baseline_out_dir"].default == ""
    seen = {}
    monkeypatch.setattr(s, "run_sandboxed_optimizer", lambda **kw: seen.update(kw) or {"ok": True})
    monkeypatch.setattr(s, "resolve_agent_cpus", lambda: "0")
    env = {"FUZZ_SOURCE_FOLDS_OUT_DIR": "/o", "FUZZ_SOURCE_FOLDS_CORPUS_DIR": "/c",
           "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": "/p",
           "PHASE2_PREWORK_IMAGE": "bench-aflpp/x-arvo-1", "FUZZ_TARGET": "t",
           "FUZZ_SOURCE_FOLDS_PROFILE_CPU": "4",
           "FUZZ_SOURCE_FOLDS_BASELINE_OUT_DIR": "/exp/baseline/bin"}
    phase2_setup._invoke_agent_sandboxed("/src", "p", timeout=None, project="x",
                                         extra_env=env)
    assert seen["baseline_out_dir"] == "/exp/baseline/bin"
    assert seen["best_seed_dir"] == ""


# --- two-way crash check (online keep time, host gate) ------------------------

def _two_way(cand, saved, old=None, *, old_dir="/old"):
    import sandbox.broker as b
    calls = []
    by_dir = {"/cand": cand}
    if old is not None:
        by_dir["/old"] = old
    r = b.differential_crash_scan("/cand", old_dir, "/all", two_way=True, saved_old=saved,
                                  scan_fn=_fake_scans(by_dir, calls))
    return r, calls


def test_two_way_equal_to_the_saved_list_is_one_scan():
    r, calls = _two_way(_scan(["a", "b"]), ["b", "a"])
    assert calls == [("/cand", "/all")]
    assert r["ok"] and not r["crashed"] and r["old"] is None
    assert r["new_only"] == r["removed"] == r["unresolved"] == [] and not r["drift"]


def test_two_way_confirms_a_new_crash_on_the_rescan():
    r, calls = _two_way(_scan(["a", "n"]), ["a"], _scan(["a"]))
    assert calls == [("/cand", "/all"), ("/old", "/all")]
    assert r["crashed"] and r["new_only"] == ["n"] and r["removed"] == []


def test_two_way_confirms_a_removed_crash_on_the_rescan():
    r, _ = _two_way(_scan([]), ["a", "b"], _scan(["a", "b"]))
    assert r["crashed"] and r["removed"] == ["a", "b"] and r["new_only"] == []


def test_two_way_decides_on_the_rescan_when_the_old_binary_drifted():
    # The candidate's extra crash is the old binary's too, this time: accepted.
    r, _ = _two_way(_scan(["a", "f"]), ["a"], _scan(["a", "f"]))
    assert r["ok"] and not r["crashed"] and r["drift"]
    # The old binary lost a saved crash and so did the candidate: accepted.
    r, _ = _two_way(_scan([]), ["a"], _scan([]))
    assert r["ok"] and not r["crashed"] and r["drift"]
    # Drift does not excuse a real difference from the rescan.
    r, _ = _two_way(_scan(["a"]), ["a", "x"], _scan(["a", "y"]))
    assert r["crashed"] and r["removed"] == ["y"] and r["drift"]


def test_two_way_incomplete_candidate_scan_is_never_accepted_and_skips_the_rescan():
    r, calls = _two_way(_scan(["a"], ok=False), ["a"])
    assert calls == [("/cand", "/all")]
    assert not r["ok"] and not r["crashed"]


def test_two_way_incomplete_rescan_confirms_removals_and_leaves_the_rest_unresolved():
    # Old rescan stopped early but crashed on b; the fully scanned candidate did not.
    r, _ = _two_way(_scan(["a"]), ["a", "b"], _scan(["b"], ok=False))
    assert r["crashed"] and r["removed"] == ["b"]
    # A new candidate crash the stopped rescan never showed: unresolved.
    r, _ = _two_way(_scan(["a", "n"]), ["a"], _scan(["a"], ok=False))
    assert not r["crashed"] and not r["ok"] and r["unresolved"] == ["n"]
    # ... and resolved when the stopped rescan did show it (it is the old one's too).
    r, _ = _two_way(_scan(["a", "n"]), ["a"], _scan(["a", "n"], ok=False))
    assert r["ok"] and not r["crashed"]
    # A saved crash the candidate lost and the stopped rescan never reached.
    r, _ = _two_way(_scan([]), ["a"], _scan([], ok=False))
    assert not r["crashed"] and not r["ok"] and r["unresolved"] == ["a"]


def test_two_way_without_an_old_binary_decides_on_the_saved_list():
    r, calls = _two_way(_scan(["n"]), ["a"], old_dir="")
    assert calls == [("/cand", "/all")]
    assert r["crashed"] and r["new_only"] == ["n"] and r["removed"] == ["a"]


def test_two_way_without_a_saved_list_always_rescans():
    r, calls = _two_way(_scan([]), None, _scan([]))
    assert len(calls) == 2 and r["ok"] and not r["crashed"]


def test_two_way_logs_new_removed_and_drift_by_name(tmp_path):
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    ctx.audit_log = str(tmp_path / "audit.log")
    b.differential_crash_scan("/cand", "/old", "/all", ctx=ctx, op="mark_best_crash_diff",
                              two_way=True, saved_old=["a", "s"],
                              scan_fn=_fake_scans({"/cand": _scan(["n"]),
                                                   "/old": _scan(["a"])}, []))
    log = (tmp_path / "audit.log").read_text()
    assert "mode=two-way" in log and "saved old crashers: (2) a s" in log
    assert "candidate-only crashers (1): n" in log and "removed crashers (1): a" in log
    assert "drift: the old rescan differs from the saved list" in log


def test_load_crash_list_reads_a_completed_scan_only(tmp_path):
    import sandbox.broker as b
    f = tmp_path / "crash_lists.json"
    f.write_text(json.dumps({"tuning_all": {"ok": True, "crashers": ["b", "a"]},
                             "gate_all": {"ok": False, "crashers": ["x"]}}))
    assert b.load_crash_list(str(f), "tuning_all") == (["a", "b"], [])
    assert b.load_crash_list(str(f), "gate_all") is None
    assert b.load_crash_list(str(tmp_path / "missing.json"), "tuning_all") is None
    assert b.load_crash_list("", "tuning_all") is None


def _online_mark_ctx(tmp_path, monkeypatch, *, cand, best, saved, reports=None, scans=None,
                     cand_timeouts=(), best_timeouts=(), saved_timeouts=()):
    """A seeded kept best and the round's unfiltered tuning set (every named
    input a file in it) + saved lists."""
    ctx = _mark_ctx(tmp_path, monkeypatch, cand=[], best=[], reports=reports, scans=scans)
    import sandbox.broker as b
    all_dir = tmp_path / "tuning_all"
    all_dir.mkdir()
    for n in {*cand, *best, *saved, *cand_timeouts, *best_timeouts, *saved_timeouts}:
        (all_dir / n).write_bytes(n.encode())
    ctx.crash_corpus_dir, ctx.saved_crashers = str(all_dir), list(saved)
    ctx.saved_timeouts = list(saved_timeouts)
    by_dir = {ctx.out_dir: dict(_scan(cand, n=10), timeouts=sorted(cand_timeouts)),
              ctx.best_dir: dict(_scan(best, n=10), timeouts=sorted(best_timeouts))}

    def scan(c, o, cd):
        if scans is not None:
            scans.append((o, cd))
        return by_dir[o]
    monkeypatch.setattr(b, "scan_for_crashers", scan)
    return ctx


def test_online_mark_best_matching_the_saved_list_is_one_scan_and_kept(tmp_path, monkeypatch):
    scans = []
    ctx = _online_mark_ctx(tmp_path, monkeypatch, cand=["mut_1"], best=["mut_1"],
                           saved=["mut_1"], scans=scans)
    assert handle_request({"op": "mark_best"}, ctx)["ok"] is True
    assert scans == [(ctx.out_dir, ctx.crash_corpus_dir)]     # unfiltered set, no rescan
    assert ctx.saved_crashers == ["mut_1"]


def test_online_mark_best_refuses_a_new_crash(tmp_path, monkeypatch):
    reports, scans = [], []
    ctx = _online_mark_ctx(tmp_path, monkeypatch, cand=["mut_1", "mut_2"], best=["mut_1"],
                           saved=["mut_1"], reports=reports, scans=scans)
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False
    msg = r["error"]
    assert msg.startswith("mark_best refused: this build changes which of the 10 tuning "
                          "inputs crash, compared with the kept best (both scanned over "
                          "the round's unfiltered tuning set: same inputs, same order).")
    # Named by their path in the agent's read-only mount of the tuning set.
    assert "- 1 inputs crash this build but not the kept best: /work/tuning-all/mut_2\n" in msg
    assert "removed crash" not in msg
    assert "Sanitizer reports of this build for the first 1 new crashers:" in msg
    assert scans == [(ctx.out_dir, ctx.crash_corpus_dir), (ctx.best_dir, ctx.crash_corpus_dir)]
    assert reports == [(ctx.out_dir, ctx.crash_corpus_dir, ["mut_2"])]
    assert (Path(ctx.best_dir) / "fuzzer").read_bytes() == b"BEST"
    assert ctx.smoked_ok is False and ctx.replayed_ok is False


def test_online_mark_best_refuses_a_removed_crash_with_the_kept_best_report(tmp_path, monkeypatch):
    reports = []
    ctx = _online_mark_ctx(tmp_path, monkeypatch, cand=[], best=["mut_3"],
                           saved=["mut_3"], reports=reports)
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False
    msg = r["error"]
    assert ("- 1 inputs crash the kept best but no longer crash this build. A removed "
            "crash hides a bug, which is never acceptable: /work/tuning-all/mut_3\n") in msg
    assert "not in your corpus" not in msg
    assert "crash this build but not the kept best" not in msg
    assert ("Sanitizer reports of the kept best for the first 1 removed crashers (the bug "
            "this build no longer shows):") in msg
    # The report is the KEPT BEST's, over the same unfiltered set.
    assert reports == [(ctx.best_dir, ctx.crash_corpus_dir, ["mut_3"])]
    assert (Path(ctx.best_dir) / "fuzzer").read_bytes() == b"BEST"


def test_online_mark_best_keeps_the_kept_bests_fresh_list_after_drift(tmp_path, monkeypatch):
    # The candidate differs from the saved list, so the kept best is rescanned;
    # refused (it crashes on mut_9 now, the candidate does not), and the saved
    # list follows the kept best's rescan.
    ctx = _online_mark_ctx(tmp_path, monkeypatch, cand=["mut_1"], best=["mut_1", "mut_9"],
                           saved=["mut_1", "mut_7"])
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False and "mut_9" in r["error"] and "mut_7" not in r["error"]
    assert ctx.saved_crashers == ["mut_1", "mut_9"]


def test_online_mark_best_accepted_on_drift_keeps_the_candidates_list(tmp_path, monkeypatch):
    ctx = _online_mark_ctx(tmp_path, monkeypatch, cand=["mut_1", "mut_5"],
                           best=["mut_1", "mut_5"], saved=["mut_1"])
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is True, r
    assert ctx.saved_crashers == ["mut_1", "mut_5"]


def test_online_mark_best_incomplete_rescan_refusal_names_the_unresolved(tmp_path, monkeypatch):
    import sandbox.broker as b
    ctx = _online_mark_ctx(tmp_path, monkeypatch, cand=[], best=[], saved=["mut_1"])
    by_dir = {ctx.out_dir: _scan(["mut_1", "mut_4"], n=10),
              ctx.best_dir: _scan(["mut_1"], ok=False, n=10)}
    monkeypatch.setattr(b, "scan_for_crashers", lambda c, o, cd: by_dir[o])
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["error"] == ("mark_best refused: 1 differences from the kept best's crash "
                          "list could not be checked, because the kept best's comparison "
                          "run stopped early (9 of 10 inputs): mut_4")
    assert ctx.smoked_ok is True and ctx.replayed_ok is True


def test_session_loads_the_saved_tuning_list_for_the_broker(tmp_path):
    import sandbox.broker as b
    f = tmp_path / "crash_lists.json"
    f.write_text(json.dumps({"tuning_all": {"ok": True, "crashers": ["mut_2"],
                                            "timeouts": ["mut_5"]}}))
    assert b.load_crash_list(str(f), "tuning_all") == (["mut_2"], ["mut_5"])


def test_sandboxed_optimizer_gets_the_crash_corpus_and_list(monkeypatch):
    import phase2_setup
    import sandbox.session as s
    seen = {}
    monkeypatch.setattr(s, "run_sandboxed_optimizer", lambda **kw: seen.update(kw) or {"ok": True})
    monkeypatch.setattr(s, "resolve_agent_cpus", lambda: "0")
    env = {"FUZZ_SOURCE_FOLDS_OUT_DIR": "/o", "FUZZ_SOURCE_FOLDS_CORPUS_DIR": "/c",
           "FUZZ_SOURCE_FOLDS_PROFILE_ARTIFACT_DIR": "/p",
           "PHASE2_PREWORK_IMAGE": "bench-aflpp/x-arvo-1", "FUZZ_TARGET": "t",
           "FUZZ_SOURCE_FOLDS_PROFILE_CPU": "4",
           "FUZZ_SOURCE_FOLDS_CRASH_CORPUS_DIR": "/r/corpus/tuning_all",
           "FUZZ_SOURCE_FOLDS_CRASH_LIST": "/r/corpus/crash_lists.json"}
    phase2_setup._invoke_agent_sandboxed("/src", "p", timeout=None, project="x",
                                         extra_env=env)
    assert seen["crash_corpus_dir"] == "/r/corpus/tuning_all"
    assert seen["crash_list_path"] == "/r/corpus/crash_lists.json"


def test_crash_corpus_and_list_never_reach_the_agent():
    from sandbox import launch
    env = launch.build_agent_env({"FUZZ_SOURCE_FOLDS_CRASH_CORPUS_DIR": "/r/tuning_all",
                                  "FUZZ_SOURCE_FOLDS_CRASH_LIST": "/r/crash_lists.json"})
    assert "FUZZ_SOURCE_FOLDS_CRASH_CORPUS_DIR" not in env
    assert "FUZZ_SOURCE_FOLDS_CRASH_LIST" not in env


def test_refusal_names_are_paths_in_the_agents_tuning_all_mount(tmp_path):
    import sandbox.broker as b
    from sandbox import launch
    ctx = _ctx(tmp_path)
    all_dir = tmp_path / "tuning_all"
    all_dir.mkdir()
    (all_dir / "mut_1").write_bytes(b"x")
    ctx.crash_corpus_dir = str(all_dir)
    assert b._agent_paths(ctx, ["mut_1"]) == [f"{launch.TUNING_ALL_MOUNT}/mut_1"]
    assert b._names_for_agent(ctx, ["mut_1"], 1000) == "/work/tuning-all/mut_1"
    # A name not in the set (never happens online) falls back to the bare name.
    assert b._agent_paths(ctx, ["mut_1", "mut_9"]) is None
    ctx.crash_corpus_dir = ""                          # standalone: no such mount
    assert b._agent_paths(ctx, ["mut_1"]) is None


def test_online_smoke_names_its_crashers_by_their_tuning_all_path(tmp_path, monkeypatch):
    calls, reports = [], []
    ctx, d = _smoke_ctx(tmp_path, monkeypatch,
                        {"/cand": _scan(["unit_00000002"]), "/best": _scan([])},
                        calls, reports)
    all_dir = tmp_path / "tuning_all"
    all_dir.mkdir()
    (all_dir / "unit_00000002").write_bytes(b"x")
    ctx.crash_corpus_dir = str(all_dir)
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is False and "Crashing inputs: /work/tuning-all/unit_00000002" in r["log"]


def test_online_mark_best_notes_a_removed_crash_the_build_times_out_on(tmp_path, monkeypatch):
    reports = []
    ctx = _online_mark_ctx(tmp_path, monkeypatch, cand=[], best=["mut_3"], saved=["mut_3"],
                           cand_timeouts=["mut_3"], reports=reports)
    r = handle_request({"op": "mark_best"}, ctx)
    assert r["ok"] is False
    assert ("never acceptable: /work/tuning-all/mut_3 (this build times out on "
            "/work/tuning-all/mut_3)") in r["error"]


def test_smoke_names_its_crashers_as_files_of_the_fixed_corpus(tmp_path, monkeypatch):
    calls, reports = [], []
    ctx, d = _smoke_ctx(tmp_path, monkeypatch,
                        {"/cand": _scan(["unit_00000002"]), "/best": _scan([])},
                        calls, reports)
    ctx.corpus_dir = str(d)               # the smoke sample's names are in the corpus
    r = handle_request({"op": "smoke"}, ctx)
    assert r["ok"] is False
    assert "unit_00000002 (files of these names are in FUZZ_SOURCE_FOLDS_FIXED_CORPUS_DIR)" \
        in r["log"]


# --- timeouts are their own result ------------------------------------------
_ST = {"ok": "", "crash": "c", "timeout": "t"}


def _states_scan(states):
    """A scan result from {input: crash/timeout/ok}."""
    return {"ok": True, "scanned": len(states), "expected": len(states), "seconds": 0.1,
            "log": "", "crashers": sorted(n for n, s in states.items() if s == "crash"),
            "timeouts": sorted(n for n, s in states.items() if s == "timeout")}


# (old state, candidate state) -> outcome, with the old binary rescanned.
_TRANSITIONS = {
    ("ok", "ok"): None, ("ok", "crash"): "new", ("ok", "timeout"): None,
    ("crash", "ok"): "removed", ("crash", "crash"): None, ("crash", "timeout"): "removed",
    ("timeout", "ok"): None, ("timeout", "crash"): None, ("timeout", "timeout"): None,
}


@pytest.mark.parametrize("old_state,cand_state", list(_TRANSITIONS))
def test_two_way_timeout_transitions(old_state, cand_state):
    import sandbox.broker as b
    # A difference on input "x" forces the rescan: saved list None.
    cand = _states_scan({"x": cand_state, "y": "ok"})
    old = _states_scan({"x": old_state, "y": "ok"})
    r = b.differential_crash_scan("/cand", "/old", "/all", two_way=True, saved_old=None,
                                  scan_fn=_fake_scans({"/cand": cand, "/old": old}, []))
    want = _TRANSITIONS[(old_state, cand_state)]
    assert r["new_only"] == (["x"] if want == "new" else [])
    assert r["removed"] == (["x"] if want == "removed" else [])
    assert r["ok"] and r["crashed"] is (want is not None)
    involved = "timeout" in (old_state, cand_state)
    assert r["timeouts"] == ([{"input": "x", "candidate": cand_state, "old": old_state}]
                             if involved else [])


@pytest.mark.parametrize("old_state,cand_state", list(_TRANSITIONS))
def test_one_way_smoke_timeout_transitions(old_state, cand_state):
    import sandbox.broker as b
    cand = _states_scan({"x": cand_state})
    old = _states_scan({"x": old_state})
    r = b.differential_crash_scan("/cand", "/old", "/s",
                                  scan_fn=_fake_scans({"/cand": cand, "/old": old}, []))
    # One-way: only a candidate crash the old binary neither crashes nor times
    # out on is new; nothing is ever "removed".
    new = cand_state == "crash" and old_state == "ok"
    assert r["new_only"] == (["x"] if new else []) and r["removed"] == []
    assert r["crashed"] is new


def test_saved_list_shortcut_counts_saved_timeouts():
    import sandbox.broker as b
    # The candidate crashes where the old binary timed out: not new, no rescan.
    calls = []
    r = b.differential_crash_scan(
        "/cand", "/old", "/all", two_way=True, saved_old=["a"], saved_timeouts=["t"],
        scan_fn=_fake_scans({"/cand": _states_scan({"a": "crash", "t": "crash"})}, calls))
    assert calls == [("/cand", "/all")] and r["ok"] and not r["crashed"]
    assert r["timeouts"] == [{"input": "t", "candidate": "crash", "old": "timeout"}]
    # Old timeout, candidate fine or timing out too: still no rescan.
    calls.clear()
    r = b.differential_crash_scan(
        "/cand", "/old", "/all", two_way=True, saved_old=["a"], saved_timeouts=["t"],
        scan_fn=_fake_scans({"/cand": _states_scan({"a": "crash", "t": "timeout"})}, calls))
    assert len(calls) == 1 and r["ok"] and not r["crashed"]


def test_saved_list_shortcut_never_excuses_an_old_crash_the_candidate_times_out_on():
    import sandbox.broker as b
    calls = []
    r = b.differential_crash_scan(
        "/cand", "/old", "/all", two_way=True, saved_old=["a"], saved_timeouts=[],
        scan_fn=_fake_scans({"/cand": _states_scan({"a": "timeout"}),
                             "/old": _states_scan({"a": "crash"})}, calls))
    assert len(calls) == 2 and r["crashed"] and r["removed"] == ["a"]
    assert r["timeouts"] == [{"input": "a", "candidate": "timeout", "old": "crash"}]


def test_drift_includes_timeout_changes():
    import sandbox.broker as b
    # Saved: old timed out on t; now it runs fine and the candidate crashes on t.
    r = b.differential_crash_scan(
        "/cand", "/old", "/all", two_way=True, saved_old=[], saved_timeouts=["t"],
        scan_fn=_fake_scans({"/cand": _states_scan({"t": "ok", "n": "crash"}),
                             "/old": _states_scan({"t": "ok", "n": "ok"})}, []))
    assert r["drift"] and r["new_only"] == ["n"]


def test_timeout_involved_inputs_are_logged_by_name_and_state(tmp_path):
    import sandbox.broker as b
    ctx = _ctx(tmp_path)
    ctx.audit_log = str(tmp_path / "audit.log")
    b.differential_crash_scan(
        "/cand", "/old", "/all", ctx=ctx, two_way=True, saved_old=None,
        scan_fn=_fake_scans({"/cand": _states_scan({"a": "timeout", "b": "crash"}),
                             "/old": _states_scan({"a": "crash", "b": "timeout"})}, []))
    log = (tmp_path / "audit.log").read_text()
    assert "timeouts (2; input candidate/old): a:timeout/crash b:crash/timeout" in log
    assert "candidate timeouts (1): a" in log and "old timeouts (1): b" in log


def test_mark_best_keeps_the_kept_bests_timeouts_with_its_crashers(tmp_path, monkeypatch):
    ctx = _online_mark_ctx(tmp_path, monkeypatch, cand=["mut_1"], best=["mut_1"],
                           saved=["mut_1"], cand_timeouts=["mut_8"], saved_timeouts=[])
    assert handle_request({"op": "mark_best"}, ctx)["ok"] is True
    assert ctx.saved_crashers == ["mut_1"] and ctx.saved_timeouts == ["mut_8"]
