"""The prework double-rebuild check (prework/rebuild_check.py).

A target whose build cannot run twice on one tree fails every optimized rebuild
of a campaign (radare2 ARVO 10222: `zip` exits 12 once the first build's
corpora/*.zip exists). The check builds the tree twice the campaign's way; these
tests cover its verdicts (incl. the single-core retry), the records it leaves,
and where they are enforced (run_online, the launcher, bootstrap_server).
"""
import json
import re
import subprocess
from pathlib import Path

import pytest

import bootstrap_server as bs
import phase3_online
from prework import prework_build as pb
from prework import rebuild_check as rc

REPO = Path(__file__).resolve().parent.parent
ARVO = {"project": "radare2", "cve": "arvo-10222", "local_id": 10222,
        "image": "n132/arvo:10222-vul", "fuzz_target": "ia_fuzz"}
ARVO_IMG = "bench-aflpp/radare2-arvo-10222"
FB = {"project": "zlib", "cve": "fuzzbench-900003", "local_id": 900003,
      "kind": "fuzzbench", "fuzzbench_dir": "zlib_zlib_uncompress_fuzzer",
      "fuzz_target": "zlib_uncompress_fuzzer", "type": "coverage"}
UP = {"project": "libssh", "cve": "upstream-970001", "local_id": 970001,
      "kind": "upstream", "ossfuzz_project": "libssh",
      "fuzz_target": "ssh_server_fuzzer"}
UP_IMG = "bench-upstream/libssh"

# The real probes, kept before the autouse fixture below stubs them.
REAL_CAMPAIGN_PROCESSES = rc._campaign_processes
REAL_RUNNING_CHECK_CONTAINERS = rc.running_check_containers


@pytest.fixture(autouse=True)
def no_host_probes(monkeypatch):
    """No test asks the real docker daemon or the host's /proc: no running
    check containers, no campaign, and no local image (image ID None). A test
    that needs one of these sets it explicitly."""
    monkeypatch.setattr(rc, "running_check_containers", lambda: [])
    monkeypatch.setattr(rc, "_campaign_processes", lambda proc_root="/proc": [])
    monkeypatch.setattr(rc, "image_id", lambda image: None)


ZIP_LOG = ("+ zip -j corpora/ia_fuzz_seed_corpus.zip corpora/ia_fuzz_seed_corpus/x\n"
           "\tzip warning: name not matched: corpora/ia_fuzz_seed_corpus.zip/*\n"
           "\nzip error: Nothing to do! (corpora/ia_fuzz_seed_corpus.zip.zip)\n"
           "clang: error: linker command failed with exit code 1\n"
           "-Wno-error=int-conversion -Werror\n"
           "+ zip -j corpora/ia_fuzz_seed_corpus.zip.zip 'corpora/ia_fuzz_seed_corpus.zip/*'\n")
OK = (True, True, "ok", 0)
FAIL12 = (False, False, ZIP_LOG, 12)


class FakeBuilds:
    """build_fn for check_tree: each call is one scripted build. It records the
    cores and the tree / /out state each build started from, then leaves its
    own marks (debris) in both, as a real build into a bind mount would."""

    def __init__(self, tree: Path, out: Path, target: str, script):
        self.tree, self.out, self.target = tree, out, target
        self.script, self.calls = list(script), []

    def __call__(self, out_dir, *, cpus, accounting):
        n = len(self.calls) + 1
        binary = Path(out_dir) / self.target
        self.calls.append({"cpus": cpus, "accounting": accounting,
                           "binary_before": binary.exists(),
                           "tree": sorted(p.name for p in self.tree.iterdir()),
                           "out": sorted(p.name for p in Path(out_dir).iterdir())})
        ok, makes_binary, log, code = self.script.pop(0)
        (self.tree / f"debris-{n}.txt").write_text("left by build %d" % n)
        (Path(out_dir) / f"out-debris-{n}").write_text("x")
        if makes_binary:
            binary.write_bytes(b"\x7fELF build %d" % n)
        return rc.BuildResult(ok=ok, log=log, secs=1.0, binary=binary.is_file(),
                              exit_code=0 if ok else code, cpus=cpus)


def _check(tmp_path, entry, script, cpus="20-39", **kw):
    tree = tmp_path / "source_tree" / "src" / entry["project"]
    tree.mkdir(parents=True)
    (tree / "main.c").write_text("int x;\n")
    out = tmp_path / "out"
    out.mkdir()
    fake = FakeBuilds(tree, out, entry["fuzz_target"], script)
    rec = rc.check_tree(entry, str(tree), str(out), cpus=cpus, build_fn=fake, **kw)
    return rec, fake


# ------------------------------------------------------------------ verdicts

def test_pass_when_both_builds_succeed_and_build_two_makes_its_own_binary(tmp_path):
    rec, fake = _check(tmp_path, ARVO, [OK, OK])
    assert rec["status"] == rc.PASS and len(fake.calls) == 2
    assert [(b["n"], b["attempt"]) for b in rec["builds"]] == [(1, 1), (2, 1)]
    # Build 2 starts without build 1's binary (same /out, binary removed) ...
    assert fake.calls[1]["binary_before"] is False
    assert "out-debris-1" in fake.calls[1]["out"]          # ... but in its /out
    assert "debris-1.txt" in fake.calls[1]["tree"]         # ... and its tree
    # Build 1 is the setup build (cpu accounting); both on the given cpuset.
    assert fake.calls[0]["accounting"] is True and fake.calls[1]["accounting"] is False
    assert {c["cpus"] for c in fake.calls} == {"20-39"}
    assert not list(tmp_path.glob(".rebuild-check-snap-*")), "snapshot removed"


def test_failing_on_many_cores_and_on_one_is_rebuild_not_repeatable(tmp_path):
    rec, fake = _check(tmp_path, ARVO, [OK, FAIL12, FAIL12])
    assert rec["status"] == rc.NOT_REPEATABLE and rec["status"] in rc.BLOCKING
    assert len(fake.calls) == 3
    retry = fake.calls[2]
    assert retry["cpus"] == "20", "the retry runs on one core, as optimized rebuilds do"
    # It starts from "tree after build 1, cleaned" and /out after build 1 --
    # not from what the failed multi-core attempt left.
    assert "debris-1.txt" in retry["tree"] and "debris-2.txt" not in retry["tree"]
    assert "out-debris-1" in retry["out"] and "out-debris-2" not in retry["out"]
    assert retry["binary_before"] is False
    assert [(b["n"], b["attempt"], b["cpus"]) for b in rec["builds"]] == [
        (1, 1, "20-39"), (2, 1, "20-39"), (2, 2, "20")]
    assert rec["builds"][2]["source"] == "check-single-core-retry"
    assert "exit 12" in rec["reason"] and "zip error: Nothing to do!" in rec["reason"]
    assert "single-core on 20" in rec["reason"]
    assert rec["multi_core_attempt"]["status"] == rc.NOT_REPEATABLE
    assert any("Nothing to do" in ln for ln in rec["error_lines"])
    assert not any("-Wno-error" in ln for ln in rec["error_lines"])
    assert not any(ln.startswith("+ ") for ln in rec["error_lines"])


def test_a_parallel_make_race_passes_on_the_single_core_retry(tmp_path):
    rec, fake = _check(tmp_path, ARVO, [OK, FAIL12, OK])
    assert rec["status"] == rc.PASS and len(fake.calls) == 3
    assert "passed on one core" in rec["reason"] and "parallel-make race" in rec["reason"]
    assert rec["multi_core_attempt"]["reason"].startswith("build 2 of the same tree failed")


def test_no_retry_when_the_check_already_runs_on_one_core(tmp_path):
    rec, fake = _check(tmp_path, ARVO, [OK, FAIL12], cpus="7")
    assert rec["status"] == rc.NOT_REPEATABLE and len(fake.calls) == 2
    assert not list(tmp_path.glob(".rebuild-check-snap-*"))


def test_second_build_ok_but_no_binary_is_missing_binary(tmp_path):
    # Build 1's binary must not let build 2 pass: it is removed before build 2.
    rec, fake = _check(tmp_path, ARVO, [OK, (True, False, "done", 0),
                                        (True, False, "done", 0)])
    assert rec["status"] == rc.MISSING_BINARY and rec["status"] in rc.BLOCKING
    assert fake.calls[1]["binary_before"] is False and len(fake.calls) == 3
    assert "/out/ia_fuzz" in rec["reason"]


def test_first_build_failure_gets_the_setup_builds_single_core_retry(tmp_path):
    bad = (False, False, "make: *** [x] Error 2", 2)
    rec, fake = _check(tmp_path, ARVO, [bad, bad])
    assert rec["status"] == rc.FIRST_BUILD_FAILED and rec["status"] not in rc.BLOCKING
    assert [c["cpus"] for c in fake.calls] == ["20-39", "20"]
    rec, fake = _check(tmp_path / "b", ARVO, [bad, OK, OK])
    assert rec["status"] == rc.PASS and [c["cpus"] for c in fake.calls] == [
        "20-39", "20", "20-39"]


def test_first_build_without_binary_is_inconclusive(tmp_path):
    rec, fake = _check(tmp_path, ARVO, [(True, False, "ok", 0)])
    assert rec["status"] == rc.FIRST_BUILD_FAILED and len(fake.calls) == 1


TIMEOUT = (False, False, "build timed out after 5400s", None)
OOM137 = (False, False, "", 137)
OOM_KILLED = (False, False, "make[2]: x.o\nclang: error: unable to execute command: "
              "Killed\nmake: Error 1", 2)


def test_a_timeout_in_build_two_is_a_check_error_and_not_retried(tmp_path):
    rec, fake = _check(tmp_path, ARVO, [OK, TIMEOUT])
    assert rec["status"] == rc.CHECK_ERROR and rec["status"] not in rc.BLOCKING
    assert len(fake.calls) == 2, "one core is slower: a timeout is not retried"


INFRA = [
    (False, False, "docker: Error response from daemon: driver failed programming", 125),
    (False, False, "Unable to find image 'bench-aflpp/x:latest' locally\n"
                   "docker: Error response from daemon: pull access denied", 125),
    (False, False, "docker: Cannot connect to the Docker daemon at unix:///var/run/"
                   "docker.sock", 125),
    (False, False, "+ make\ncc1: fatal error: x.o: No space left on device", 1),
    (False, False, "OCI runtime exec failed: exec: \"compile\": executable file "
                   "not found", 127),
    (False, False, "", 126),
    (False, False, "", 127),
]


@pytest.mark.parametrize("infra", INFRA)
def test_docker_or_host_failures_are_inconclusive_everywhere(tmp_path, infra):
    # Build 2: no verdict, and no single-core retry (one core would not help).
    rec, fake = _check(tmp_path, ARVO, [OK, infra])
    assert rec["status"] == rc.CHECK_ERROR and len(fake.calls) == 2
    assert "did not run properly" in rec["reason"]
    # Build 1: CHECK_ERROR, not first-build-failed, and not retried either.
    rec, fake = _check(tmp_path / "b", ARVO, [infra])
    assert rec["status"] == rc.CHECK_ERROR and len(fake.calls) == 1
    # The single-core retry: the multi-core verdict stands.
    rec, _ = _check(tmp_path / "c", ARVO, [OK, FAIL12, infra])
    assert rec["status"] == rc.NOT_REPEATABLE
    assert rec["inconclusive_retry"]["status"] == rc.CHECK_ERROR


@pytest.mark.parametrize("stray", [
    # The audit's repro: libxml2 xmlIO.c:357 quoted in a clang snippet.
    "  357 |     else if (errno == ENOSPC) {",
    # radare2 sftypes.h:139, in a snippet too.
    "  139 | #define ENOSPC 28 /* No space left on device */",
    "      |                  ^~~~~~ No space left on device",
    # A source line echoed by a shell trace.
    "+ grep -q 'No space left on device' log",
])
def test_infra_words_in_target_sources_do_not_downgrade_a_verdict(tmp_path, stray):
    log = ZIP_LOG + stray + "\nxmlIO.c:357:10: warning: unused [-Wunused]\n"
    fail = (False, False, log, 12)
    rec, _ = _check(tmp_path, ARVO, [OK, fail, fail])
    assert rec["status"] == rc.NOT_REPEATABLE and "exit 12" in rec["reason"]


def test_infra_errors_count_only_near_the_end_of_the_log(tmp_path):
    early = ("tar: x: Cannot write: No space left on device\n"
             + "compiling\n" * (rc.INFRA_TAIL_LINES + 5) + ZIP_LOG)
    rec, _ = _check(tmp_path, ARVO, [OK, (False, False, early, 12),
                                     (False, False, early, 12)])
    assert rec["status"] == rc.NOT_REPEATABLE
    late = ZIP_LOG + "cp: error writing '/out/x': No space left on device\n"
    rec, _ = _check(tmp_path / "b", ARVO, [OK, (False, False, late, 1)])
    assert rec["status"] == rc.CHECK_ERROR and "No space left" in rec["reason"]


def test_a_build_scripts_own_exit_127_is_still_a_verdict(tmp_path):
    """126/127 count as docker's only when the build visibly never ran: a
    build.sh whose second run cannot find a tool the first one deleted is the
    failure this check exists for."""
    gone = (False, False, "+ ./autogen.sh\nbash: ./autogen.sh: No such file or "
                          "directory\n", 127)
    rec, _ = _check(tmp_path, ARVO, [OK, gone, gone])
    assert rec["status"] == rc.NOT_REPEATABLE and "exit 127" in rec["reason"]


@pytest.mark.parametrize("oom", [OOM137, OOM_KILLED])
def test_an_oom_in_build_two_gets_the_single_core_retry(tmp_path, oom):
    # One compiler at a time needs far less memory than -jN.
    rec, fake = _check(tmp_path, ARVO, [OK, oom, OK])
    assert rec["status"] == rc.PASS and fake.calls[2]["cpus"] == "20"
    assert "more memory" in rec["reason"]
    rec, _ = _check(tmp_path / "b", ARVO, [OK, oom, FAIL12])
    assert rec["status"] == rc.NOT_REPEATABLE and "exit 12" in rec["reason"]
    rec, _ = _check(tmp_path / "c", ARVO, [OK, oom, OOM137])
    assert rec["status"] == rc.CHECK_ERROR


@pytest.mark.parametrize("retry", [TIMEOUT, OOM137, OOM_KILLED])
def test_an_inconclusive_retry_keeps_the_multi_core_blocking_verdict(tmp_path, retry):
    rec, fake = _check(tmp_path, ARVO, [OK, FAIL12, retry])
    assert rec["status"] == rc.NOT_REPEATABLE, "a block must not become a warning"
    assert len(fake.calls) == 3 and rec["builds"][2]["attempt"] == 2
    assert rec["inconclusive_retry"]["status"] == rc.CHECK_ERROR
    assert "exit 12" in rec["reason"] and "inconclusive" in rec["reason"]
    assert any("Nothing to do" in ln for ln in rec["error_lines"]), \
        "the error lines are the multi-core failure's"
    rec, _ = _check(tmp_path / "b", ARVO, [OK, (True, False, "done", 0), retry])
    assert rec["status"] == rc.MISSING_BINARY


def test_build_one_oom_gets_the_single_core_retry_too(tmp_path):
    rec, fake = _check(tmp_path, ARVO, [OOM137, OK, OK])
    assert rec["status"] == rc.PASS
    assert [c["cpus"] for c in fake.calls] == ["20-39", "20", "20-39"]
    rec, fake = _check(tmp_path / "b", ARVO, [TIMEOUT])
    assert rec["status"] == rc.CHECK_ERROR and len(fake.calls) == 1


def test_oom_evidence_only_counts_near_the_failure(tmp_path):
    # "Killed" early in a long log (a killed configure probe, say), then a
    # genuine failure: still a verdict.
    early = ("checking for x... Killed\n" + "compiling\n" * (rc.OOM_TAIL_LINES + 5)
             + "mkdir: cannot create directory 'build': File exists\n")
    rec, _ = _check(tmp_path, ARVO, [OK, (False, False, early, 1),
                                     (False, False, early, 1)])
    assert rec["status"] == rc.NOT_REPEATABLE and "File exists" in rec["reason"]
    late = "compiling\n" * 50 + "c++: fatal error: Killed signal terminated program\n"
    rec, _ = _check(tmp_path / "b", ARVO, [OK, (False, False, late, 1)])
    assert rec["status"] == rc.CHECK_ERROR


def test_a_reused_first_build_costs_one_more_build(tmp_path):
    tree = tmp_path / "t"
    tree.mkdir()
    out = tmp_path / "out"
    out.mkdir()
    (out / "ia_fuzz").write_bytes(b"build 1")
    first = rc.BuildResult(ok=True, log="ok", secs=5.0, binary=True, exit_code=0,
                           cpus="40-79")
    fake = FakeBuilds(tree, out, "ia_fuzz", [OK])
    rec = rc.check_tree(ARVO, str(tree), str(out), cpus="40-79", first=first,
                        first_source="prework-compile", build_fn=fake)
    assert rec["status"] == rc.PASS and len(fake.calls) == 1
    assert rec["builds"][0]["source"] == "prework-compile"
    assert fake.calls[0]["binary_before"] is False


def test_upstream_keeps_only_out_for_the_retry(tmp_path, monkeypatch):
    """Upstream builds copy a read-only tree in: only /out carries state."""
    copied = []
    real = rc._copy_dir
    monkeypatch.setattr(rc, "_copy_dir", lambda s, d, image: copied.append(
        (Path(s).name, Path(d).name)) or real(s, d, image))
    rec, _ = _check(tmp_path, UP, [OK, FAIL12, FAIL12])
    assert rec["status"] == rc.NOT_REPEATABLE
    assert all("tree" not in pair for pair in copied) and ("out", "out") in copied


def test_fuzzbench_is_not_applicable(tmp_path, monkeypatch):
    rec = rc.check_tree(FB, "", "", build_fn=lambda *a, **k: pytest.fail("built"))
    assert rec["status"] == rc.NOT_APPLICABLE and rec["builds"] == []
    assert rc.campaign_gate(FB) == (True, "")        # fine, no warning
    monkeypatch.setattr(rc, "extract_tree", lambda *a: pytest.fail("extracted"))
    rec = rc.check_entry(FB, work=tmp_path / "w")
    assert rec["status"] == rc.NOT_APPLICABLE and rec["recorded"] is False
    assert rc.load_results() == {}
    assert not (tmp_path / "w").exists()


# ------------------------------------------- through the real rebuild helper

def test_real_rebuild_helper_catches_a_build_that_trips_on_its_own_output(
        tmp_path, monkeypatch):
    """run_build -> rebuild_with_prework_image (the campaign's helper, with its
    real _clean_build_artifacts) against a fake `docker run` that behaves like
    radare2's build.sh: it writes corpora/<seed>.zip into the bind-mounted tree
    and exits 12 when that zip is already there. The clean leaves .zip alone,
    exactly as in the campaign, so build 2 fails -- on many cores and on one."""
    src = tmp_path / "source_tree" / "src" / "radare2"
    (src / "corpora" / "seed").mkdir(parents=True)
    (src / "corpora" / "seed" / "a").write_text("x")
    out = tmp_path / "out"
    out.mkdir()
    monkeypatch.setattr(pb, "restore_ownership", lambda image, paths: None)
    monkeypatch.setattr(pb, "opt_level_env", lambda image, level=None: {})
    calls = []

    class R:
        def __init__(self, code, out):
            self.returncode, self.stdout, self.stderr = code, out, ""

    def fake_run(cmd, **kw):
        calls.append(cmd)
        mounts = dict(cmd[i + 1].split(":")[1::-1] for i, a in enumerate(cmd)
                      if a == "-v" and cmd[i + 1].count(":") == 1)
        tree, o = Path(mounts["/src/radare2"]), Path(mounts["/out"])
        z = tree / "corpora" / "seed.zip"
        if z.exists():
            return R(12, "zip error: Nothing to do! (corpora/seed.zip.zip)\n")
        z.write_text("zip")
        (o / "ia_fuzz").write_text("bin")
        return R(0, "built\n")

    monkeypatch.setattr(pb.subprocess, "run", fake_run)
    rec = rc.check_tree(ARVO, str(src), str(out), cpus="20-21", memory="8g")
    assert rec["status"] == rc.NOT_REPEATABLE
    assert [b["exit"] for b in rec["builds"]] == [0, 12, 12]
    assert "exit 12" in rec["reason"] and "Nothing to do" in rec["reason"]
    # Every build is the campaign's ARVO argv: read-write mount over $SRC/<p>;
    # the cap and the cpuset are the only additions; the retry runs on core 20.
    assert len(calls) == 3
    assert all(f"{src}:/src/radare2" in c and c[-1] == "compile" for c in calls)
    assert [c[c.index("--cpuset-cpus") + 1] for c in calls] == ["20-21", "20-21", "20"]
    assert all(c[c.index("--memory") + 1] == "8g" for c in calls)
    # Labelled, so the launcher can see a check is running.
    assert all(c[c.index("--label") + 1] == f"{rc.CONTAINER_LABEL}={ARVO_IMG}"
               for c in calls)


def test_memory_cap_is_opt_in_and_leaves_campaign_commands_unchanged(tmp_path):
    kw = dict(source_dir=str(tmp_path / "s"), out_dir=str(tmp_path / "o"), project="p")
    for image in ("bench-aflpp/p-arvo-1", "fb-aflpp/x", "bench-upstream/p"):
        plain = pb.build_prework_rebuild_command(image=image, cpu="40-59", **kw)
        assert pb.build_prework_rebuild_command(image=image, cpu="40-59", memory=None,
                                                **kw) == plain
        capped = pb.build_prework_rebuild_command(image=image, cpu="40-59",
                                                  memory="32g", **kw)
        assert "--memory" not in plain
        i = capped.index("--memory")
        assert capped[i:i + 4] == ["--memory", "32g", "--memory-swap", "32g"]
        assert capped[:i] + capped[i + 4:] == plain


# --------------------------------------------------- records and the gate

def _rec(status, image=ARVO_IMG, target="ia_fuzz", image_id="sha256:aaa", **kw):
    return {"image": image, "fuzz_target": target, "image_id": image_id,
            "status": status, "checked_at": "2026-11-30T00:00:00",
            "reason": "build 2 of the same tree failed (exit 12): zip error", **kw}


def test_an_inconclusive_result_never_replaces_a_conclusive_one(tmp_path):
    path = tmp_path / "r.json"
    key = rc.record_key(ARVO_IMG, "ia_fuzz")
    for conclusive in (rc.NOT_REPEATABLE, rc.PASS):
        path.unlink(missing_ok=True)
        assert rc.record_result(_rec(conclusive), path) is True
        for inconclusive in (rc.CHECK_ERROR, rc.FIRST_BUILD_FAILED):
            assert rc.record_result(_rec(inconclusive, reason="OOM"), path) is False
        kept = json.loads(path.read_text())[key]
        assert kept["status"] == conclusive
        assert [a["status"] for a in kept["inconclusive_attempts"]] == [
            rc.CHECK_ERROR, rc.FIRST_BUILD_FAILED]
    # A conclusive result replaces a conclusive one (a fixed build.sh clears
    # the block) and an inconclusive one replaces an inconclusive one.
    assert rc.record_result(_rec(rc.NOT_REPEATABLE), path) is True
    assert json.loads(path.read_text())[key]["status"] == rc.NOT_REPEATABLE
    path.unlink()
    rc.record_result(_rec(rc.CHECK_ERROR), path)
    assert rc.record_result(_rec(rc.FIRST_BUILD_FAILED), path) is True


def test_records_are_per_image_and_fuzz_target_and_old_keys_migrate(tmp_path):
    path = tmp_path / "r.json"
    path.write_text(json.dumps({ARVO_IMG: _rec(rc.PASS)}))        # older key form
    rc.record_result(_rec(rc.NOT_REPEATABLE), path)
    assert list(json.loads(path.read_text())) == [rc.record_key(ARVO_IMG, "ia_fuzz")]
    rc.record_result(_rec(rc.PASS, image=UP_IMG, target="ssh_client_fuzzer"), path)
    rc.record_result(_rec(rc.MISSING_BINARY, image=UP_IMG, target="ssh_server_fuzzer"),
                     path)
    assert len(json.loads(path.read_text())) == 3
    same = lambda i: "sha256:aaa"  # noqa: E731
    # Per harness: a missing ssh_server_fuzzer does not block ssh_client_fuzzer.
    assert rc.campaign_gate({**UP, "fuzz_target": "ssh_client_fuzzer"}, path=path,
                            image_id_fn=same) == (True, "")
    assert rc.campaign_gate(UP, path=path, image_id_fn=same)[0] is False
    # Per image (bootstrap's row): the worst harness.
    assert rc.image_state(UP_IMG, path=path, image_id_fn=same)[0] == rc.MISSING_BINARY


def test_a_blocking_record_keeps_blocking_on_a_new_image_id(tmp_path, monkeypatch):
    monkeypatch.delenv(rc.OVERRIDE_ENV, raising=False)
    path = tmp_path / "r.json"
    rc.record_result(_rec(rc.NOT_REPEATABLE), path)
    st, rec, same = rc.lookup(ARVO_IMG, "ia_fuzz", path=path, image_id_fn=lambda i: "sha256:new")
    assert (st, same) == (rc.NOT_REPEATABLE, False)
    assert rc.lookup(ARVO_IMG, "ia_fuzz", path=path, image_id_fn=lambda i: None)[0] == \
        rc.NOT_REPEATABLE
    ok, msg = rc.campaign_gate(ARVO, path=path, image_id_fn=lambda i: "sha256:new")
    assert ok is False and "earlier build of this image" in msg and "exit 12" in msg
    monkeypatch.setenv(rc.OVERRIDE_ENV, "1")
    ok, msg = rc.campaign_gate(ARVO, path=path, image_id_fn=lambda i: "sha256:new")
    assert ok is True and "launching anyway" in msg


def test_gate_only_warns_without_a_blocking_record(tmp_path, monkeypatch):
    monkeypatch.delenv(rc.OVERRIDE_ENV, raising=False)
    path = tmp_path / "r.json"
    rc.record_result(_rec(rc.PASS), path)
    assert rc.campaign_gate(ARVO, path=path, image_id_fn=lambda i: "sha256:aaa") == (True, "")
    ok, msg = rc.campaign_gate(ARVO, path=path, image_id_fn=lambda i: "sha256:new")
    assert ok is True and "passed on a different build" in msg
    ok, msg = rc.campaign_gate(ARVO, path=tmp_path / "none.json", image_id_fn=lambda i: "x")
    assert ok is True and "has not been run" in msg and "--cve arvo-10222" in msg
    ok, msg = rc.campaign_gate({"project": "x", "cve": "y"}, path=path)
    assert ok is True and "not consulted" in msg      # no local_id: no image
    path.unlink()
    rc.record_result(_rec(rc.CHECK_ERROR), path)
    ok, msg = rc.campaign_gate(ARVO, path=path, image_id_fn=lambda i: "sha256:aaa")
    assert ok is True and "inconclusive" in msg


def test_run_online_refuses_before_any_setup(monkeypatch, caplog):
    monkeypatch.setattr(rc, "campaign_gate",
                        lambda entry: (False, "rebuild-not-repeatable -- zip exit 12"))

    def setup_must_not_run(*a, **k):
        raise AssertionError("setup ran for a target that failed the rebuild check")

    monkeypatch.setattr(phase3_online.phase2_setup, "get_experiment_dir",
                        setup_must_not_run)
    monkeypatch.setattr(phase3_online, "_extract_online_target", setup_must_not_run)
    assert phase3_online.run_online(ARVO, "exp", duration=60) is False
    assert "zip exit 12" in caplog.text


# ------------------------------------------------------------ the launcher

def _manifest(tmp_path, entries):
    m = tmp_path / "manifest.json"
    m.write_text(json.dumps(entries))
    return str(m)


def test_gate_cli_refuses_in_the_foreground(tmp_path, monkeypatch, capsys):
    monkeypatch.delenv(rc.OVERRIDE_ENV, raising=False)
    monkeypatch.setattr(rc, "image_id", lambda image: "sha256:aaa")
    rc.record_result(_rec(rc.NOT_REPEATABLE))
    m = _manifest(tmp_path, [ARVO, FB])
    assert rc.main(["gate", "--project", "radare2", "--manifest", m]) == 6
    assert "REFUSED" in capsys.readouterr().err
    assert rc.main(["gate", "--project", "zlib", "--manifest", m]) == 0
    assert capsys.readouterr().err == "", "FuzzBench: not applicable, no warning"
    monkeypatch.setenv(rc.OVERRIDE_ENV, "1")
    assert rc.main(["gate", "--project", "radare2", "--manifest", m]) == 0
    assert "launching anyway" in capsys.readouterr().err


def test_launcher_checks_the_gate_before_it_backgrounds_the_run():
    sh = (REPO / "run_online_pertrial.sh").read_text()
    gate = sh.index("python3 -m prework.rebuild_check gate --project")
    assert gate < sh.index('echo "launching ${PROJ}') < sh.index("nohup python3 run_benchmark.py")
    block = sh[gate:sh.index('echo "launching ${PROJ}')]
    assert '${LOCAL_ID:+--local-id "$LOCAL_ID"}' in block


@pytest.mark.parametrize("gate_rc,launcher_rc,text", [
    (6, 6, "failed the prework double-rebuild check"),
    (7, 7, "rebuild-check build is running"),
    (8, 8, "rebuild_check_results.json cannot be read"),
    (9, 9, "the manifest cannot be read"),
    (1, 10, "the rebuild-check gate itself failed"),
])
def test_launcher_relays_each_gate_refusal_in_the_foreground(tmp_path, gate_rc,
                                                              launcher_rc, text):
    """The launcher's own gate block, run by bash against a fake gate."""
    sh = (REPO / "run_online_pertrial.sh").read_text()
    start = sh.index("python3 -m prework.rebuild_check gate --project")
    block = sh[start:sh.index("esac\n", start) + 5]
    fake = tmp_path / "bin"
    fake.mkdir()
    (fake / "python3").write_text(f"#!/bin/sh\necho 'gate says no' >&2\nexit {gate_rc}\n")
    (fake / "python3").chmod(0o755)
    r = subprocess.run(["bash", "-c", f"PROJ=radare2; LOCAL_ID=; {block}\necho LAUNCHED"],
                       capture_output=True, text=True,
                       env={"PATH": f"{fake}:/usr/bin:/bin"})
    assert r.returncode == launcher_rc and "LAUNCHED" not in r.stdout
    assert text in r.stderr
    if gate_rc != 6:
        assert "failed the prework double-rebuild check" not in r.stderr
    (fake / "python3").write_text("#!/bin/sh\nexit 0\n")
    r = subprocess.run(["bash", "-c", f"PROJ=radare2; LOCAL_ID=; {block}\necho LAUNCHED"],
                       capture_output=True, text=True,
                       env={"PATH": f"{fake}:/usr/bin:/bin"})
    assert r.returncode == 0 and "LAUNCHED" in r.stdout


def test_gate_refuses_while_a_rebuild_check_container_runs(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rc, "running_check_containers", lambda: ["affectionate_x"])
    m = _manifest(tmp_path, [ARVO])
    assert rc.main(["gate", "--project", "radare2", "--manifest", m]) == 7
    assert "affectionate_x" in capsys.readouterr().err


def test_gate_reports_an_unreadable_manifest_as_such(tmp_path, capsys):
    bad = tmp_path / "m.json"
    for content in ("{not json", '{"project": "radare2"}', '["x"]'):
        bad.write_text(content)
        assert rc.main(["gate", "--project", "radare2", "--manifest", str(bad)]) == 9
        err = capsys.readouterr().err
        assert "cannot read the manifest" in err and "double-rebuild check" not in err
    assert rc.main(["gate", "--project", "radare2", "--manifest",
                    str(tmp_path / "missing.json")]) == 9


# ------------------------------------------------------------ bootstrap_server

def test_bootstrap_marks_a_blocking_record_not_repeatable():
    rec = {"reason": "build 2 of the same tree failed (exit 12): zip error"}
    blocking = lambda tag: (rc.NOT_REPEATABLE, rec, True)  # noqa: E731
    state, note = bs.with_rebuild_check("t", bs.OK, "n", lookup=blocking)
    assert state == bs.NOT_REPEATABLE and "exit 12" in note
    # Recorded on an earlier build of the image: still not ok.
    state, note = bs.with_rebuild_check(
        "t", bs.OK, "n", lookup=lambda t: (rc.NOT_REPEATABLE, rec, False))
    assert state == bs.NOT_REPEATABLE and "earlier build" in note
    # An image problem is reported first; the record does not mask it.
    assert bs.with_rebuild_check("t", bs.STALE, "stale", lookup=blocking) == (bs.STALE, "stale")
    for st in (rc.PASS, rc.UNCHECKED, rc.STALE, rc.FIRST_BUILD_FAILED):
        state, note = bs.with_rebuild_check("t", bs.OK, "n",
                                            lookup=lambda t: (st, rec, True))
        assert state == bs.OK and f"rebuild check: {st}" in note


def test_bootstrap_report_has_a_mark_for_not_repeatable(capsys):
    assert bs.report("t", [("a", bs.NOT_REPEATABLE, "x")]) is False
    assert "norep" in capsys.readouterr().out


def test_check_images_folds_the_record_into_arvo_rows(tmp_path, monkeypatch):
    from prework.build_image import definition_hash
    t = tmp_path / "radare2-arvo-10222"
    t.mkdir()
    (t / "Dockerfile").write_text("FROM x\n")
    (t / "meta.json").write_text(json.dumps({"project": "radare2", "arvo_id": 10222}))
    monkeypatch.setattr(bs, "TARGETS_DIR", tmp_path)
    monkeypatch.setattr(bs, "UPSTREAM_TARGETS_DIR", tmp_path / "none")
    monkeypatch.setattr(bs, "_image_exists", lambda img: True)
    monkeypatch.setattr(bs, "image_definition_label", lambda img: definition_hash(t))
    monkeypatch.setattr(rc, "image_id", lambda image: "sha256:other")   # rebuilt
    rc.record_result(_rec(rc.NOT_REPEATABLE))
    rows = {r[0]: r for r in bs.check_images()}
    assert rows[ARVO_IMG][1] == bs.NOT_REPEATABLE
    assert "exit 12" in rows[ARVO_IMG][2]


# ----------------------------------------------- an unreadable results file

@pytest.mark.parametrize("content", ["{not json", "[1, 2]", '"x"'])
def test_an_unreadable_results_file_is_never_treated_as_empty(tmp_path, content):
    p = tmp_path / "r.json"
    p.write_text(content)
    with pytest.raises(rc.ResultsUnreadable):
        rc.load_results(p)
    assert rc.load_results(tmp_path / "absent.json") == {}
    # record_result refuses to overwrite it, and keeps a copy aside.
    with pytest.raises(rc.ResultsUnreadable, match="refusing to overwrite"):
        rc.record_result(_rec(rc.PASS), p)
    assert p.read_text() == content
    assert (tmp_path / "r.json.bak").read_text() == content
    with pytest.raises(rc.ResultsUnreadable):
        rc.record_result(_rec(rc.PASS), p)
    assert len(list(tmp_path.glob("r.json.bak*"))) == 2, "an earlier .bak is never clobbered"


def test_the_gate_fails_closed_on_an_unreadable_results_file(tmp_path, monkeypatch, capsys):
    rc.results_path().write_text("{broken")
    monkeypatch.setenv(rc.OVERRIDE_ENV, "1")             # does not override this
    ok, msg = rc.campaign_gate(ARVO, image_id_fn=lambda i: "x")
    assert ok is False and "cannot be read" in msg
    assert rc.campaign_gate(FB) == (True, "")             # not applicable: not read
    m = _manifest(tmp_path, [ARVO, FB])
    assert rc.main(["gate", "--project", "radare2", "--manifest", m]) == 8
    assert "cannot be read" in capsys.readouterr().err
    assert rc.main(["gate", "--project", "zlib", "--manifest", m]) == 0
    # bootstrap: the file cannot vouch for the image.
    state, note = bs.with_rebuild_check(ARVO_IMG, bs.OK, "n")
    assert state == bs.FAIL and "unreadable" in note


def test_the_cli_refuses_before_building_and_reports_a_failed_record(
        tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(rc, "campaign_conflict", lambda cpus: None)
    monkeypatch.setattr(rc, "check_entry", lambda entry, **kw: pytest.fail("built"))
    rc.results_path().write_text("{broken")
    assert rc.main(["--target", "prework/targets/radare2-arvo-10222"]) == 5
    assert "cannot be read" in capsys.readouterr().err
    # The file broke during the check: the verdict is printed, not recorded.
    rc.results_path().unlink()
    monkeypatch.setattr(rc, "check_entry", lambda entry, **kw: {
        "status": rc.NOT_REPEATABLE, "recorded": False, "record_error": "broken"})
    assert rc.main(["--target", "prework/targets/radare2-arvo-10222"]) == 5


def test_finish_does_not_raise_when_the_record_cannot_be_written(tmp_path):
    p = tmp_path / "r.json"
    p.write_text("{broken")
    rec = rc.finish({"status": rc.NOT_REPEATABLE, "fuzz_target": "ia_fuzz"}, ARVO,
                    path=p, image_id_fn=lambda i: "x")
    assert rec["recorded"] is False and "refusing to overwrite" in rec["record_error"]
    assert p.read_text() == "{broken"


# ----------------------------------------------------- cores and cleanup

SIB = {**{c: frozenset({c, c + 40}) for c in range(40)},
       **{c + 40: frozenset({c, c + 40}) for c in range(40)}}


def test_during_a_campaign_every_campaign_core_and_its_sibling_is_refused():
    procs = [(101, "afl-fuzz")]
    for cpus in ("40-79", "72-79", "79", "0-3", "2-39", None):
        assert rc.campaign_conflict(cpus, procs=procs, siblings=SIB), cpus
    # Even with no afl-fuzz yet: a campaign in its setup phase counts.
    assert rc.campaign_conflict("40-79", procs=[(7, rc.ORCHESTRATOR)],
                                siblings=SIB)
    assert rc.campaign_conflict("40-79", procs=[], siblings=SIB) is None
    # A core outside the campaign's cores and their siblings would be fine.
    assert rc.campaign_conflict("80-81", procs=procs, siblings=SIB) is None
    # Unreadable topology: this host's layout (sibling = c + half) is assumed.
    assert rc.campaign_conflict("41", procs=procs, siblings={})


def _proc(root, pid, comm, argv, environ=b""):
    d = root / str(pid)
    d.mkdir()
    (d / "comm").write_text(comm + "\n")
    (d / "cmdline").write_bytes(b"\0".join(a.encode() for a in argv) + b"\0")
    (d / "environ").write_bytes(environ)


def test_campaign_processes_finds_only_what_runs_a_campaign(tmp_path):
    O = rc.ORCHESTRATOR
    _proc(tmp_path, 101, "afl-fuzz", ["/out/afl-fuzz", "-i", "in"])
    _proc(tmp_path, 102, "python3", ["python3", "run_benchmark.py", "--online",
                                     "--phase", "3"])
    _proc(tmp_path, 103, "python3", ["/usr/bin/python3", "-u", "/x/run_benchmark.py",
                                     "--phase", "3"], environ=b"A=1\0ONLINE_ENABLED=1\0")
    _proc(tmp_path, 104, "python3", ["python3", "-m", "phase3_online"])
    _proc(tmp_path, 108, "python3", ["python3", "/repo/phase3_online.py"])
    _proc(tmp_path, 114, "python3", ["python3", "-m", "run_benchmark", "--online",
                                     "--phase", "3"])
    _proc(tmp_path, 115, "python3", ["python3", "-m", "run_benchmark", "--phase", "4"])
    # Not campaigns: they only mention the orchestrator's files.
    _proc(tmp_path, 105, "vim", ["vim", "phase3_online.py"])
    _proc(tmp_path, 106, "python3", ["python3", "run_benchmark.py", "--phase", "4"])
    _proc(tmp_path, 107, "bash", ["bash", "-c", "run_benchmark.py --online"])
    _proc(tmp_path, 109, "python3", ["python3", "-m", "pytest", "tests/test_phase3_online.py",
                                     "-k", "--online"])
    _proc(tmp_path, 110, "pytest", ["/usr/bin/python3", "/usr/local/bin/pytest",
                                    "tests/test_phase3_online.py"])
    _proc(tmp_path, 111, "python3", ["python3", "-m", "py_compile", "phase3_online.py",
                                     "run_benchmark.py"])
    _proc(tmp_path, 112, "python3", ["python3", "-c", "import phase3_online", "--online"])
    _proc(tmp_path, 113, "python3", ["python3", "tools/x.py", "run_benchmark.py", "--online"])
    (tmp_path / "self").mkdir()
    found = dict(REAL_CAMPAIGN_PROCESSES(str(tmp_path)))
    assert found == {101: "afl-fuzz", 102: O, 103: O, 104: O, 108: O, 114: O}


def test_the_refusal_says_what_is_running():
    afl = rc.campaign_conflict("40-79", procs=[(11, "afl-fuzz"), (12, "afl-fuzz")],
                               siblings=SIB)
    assert "2 afl-fuzz process(es) running (pids [11, 12])" in afl
    assert "campaign running" not in afl
    orch = rc.campaign_conflict("40-79", procs=[(7, rc.ORCHESTRATOR)], siblings=SIB)
    assert "a campaign running (campaign orchestrator, pids [7])" in orch
    assert "afl-fuzz" not in orch
    both = rc.campaign_conflict(None, procs=[(11, "afl-fuzz"), (7, rc.ORCHESTRATOR)],
                                siblings=SIB)
    assert "afl-fuzz process(es) running" in both and "campaign running" in both


def test_running_check_containers_asks_docker_for_the_label(monkeypatch):
    seen = []

    class R:
        returncode, stdout = 0, "a\nb\n"

    monkeypatch.setattr(rc.subprocess, "run", lambda cmd, **k: seen.append(cmd) or R())
    assert REAL_RUNNING_CHECK_CONTAINERS() == ["a", "b"]
    assert f"label={rc.CONTAINER_LABEL}" in seen[0]
    R.returncode = 1
    assert REAL_RUNNING_CHECK_CONTAINERS() == []


def test_remove_tree_hands_root_owned_leftovers_back_then_removes(tmp_path, monkeypatch):
    d = tmp_path / "tree"
    (d / "x").mkdir(parents=True)
    real_rmtree = rc.shutil.rmtree
    state = {"owned": False}
    chowned = []

    def rmtree(path, *a, **k):
        if not state["owned"]:
            raise PermissionError(13, "Permission denied", str(path))
        return real_rmtree(path, *a, **k)

    def restore_ownership(image, paths):
        chowned.append((image, paths))
        state["owned"] = True

    monkeypatch.setattr(rc.shutil, "rmtree", rmtree)
    monkeypatch.setattr(pb, "restore_ownership", restore_ownership)
    rc.remove_tree(d, ARVO_IMG)
    assert not d.exists() and chowned == [(ARVO_IMG, [str(d)])]


def test_remove_tree_never_raises_and_moves_aside_what_it_cannot_delete(
        tmp_path, monkeypatch):
    d = tmp_path / "tree"
    d.mkdir()

    def rmtree(path, *a, **k):
        raise PermissionError(13, "Permission denied", str(path))

    monkeypatch.setattr(rc.shutil, "rmtree", rmtree)
    monkeypatch.setattr(pb, "restore_ownership", lambda image, paths: None)
    rc.remove_tree(d, ARVO_IMG)               # no exception
    assert not d.exists() and list(tmp_path.glob("tree.stale-*"))


def test_check_entry_refuses_a_work_dir_it_did_not_create(tmp_path, monkeypatch):
    work = tmp_path / "mine"
    (work / "out").mkdir(parents=True)
    (work / "out" / "precious.txt").write_text("keep me")
    monkeypatch.setattr(rc, "extract_tree", lambda *a: pytest.fail("extracted"))
    monkeypatch.setattr(rc, "campaign_conflict", lambda cpus: None)
    with pytest.raises(rc.ScratchRefused):
        rc.check_entry(ARVO, work=work)
    assert (work / "out" / "precious.txt").read_text() == "keep me"
    assert rc.main(["--target", "prework/targets/radare2-arvo-10222",
                    "--work", str(work)]) == 2


def _fake_check(monkeypatch, status=rc.PASS, extract=None):
    def fake_extract(entry, root):
        if extract:
            extract()
        src = Path(root) / "src" / entry["project"]
        src.mkdir(parents=True)
        return str(src)

    monkeypatch.setattr(rc, "extract_tree", fake_extract)
    monkeypatch.setattr(rc, "check_tree", lambda entry, src, out, **kw: {
        "status": status, "reason": "r", "fuzz_target": entry["fuzz_target"],
        "builds": [], "scratch_dir": str(kw["scratch_dir"])})
    monkeypatch.setattr(rc, "image_id", lambda image: "sha256:aaa")


def test_check_entry_deletes_only_its_own_subdirs(tmp_path, monkeypatch):
    _fake_check(monkeypatch)
    work = tmp_path / "w"
    work.mkdir()
    (work / "notes.txt").write_text("unrelated")
    rec = rc.check_entry(ARVO, work=work)
    assert rec["status"] == rc.PASS and rec["recorded"] is True
    assert rec["scratch_dir"] == str(work / "snapshot")
    assert sorted(p.name for p in work.iterdir()) == ["notes.txt"]
    # A marked dir left by an interrupted run is reusable.
    (work / rc.SCRATCH_MARKER).write_text("x")
    (work / "out").mkdir()
    assert rc.check_entry(ARVO, work=work)["status"] == rc.PASS
    # Without --work the temp dir itself goes too.
    made = []
    real = rc.tempfile.mkdtemp
    monkeypatch.setattr(rc.tempfile, "mkdtemp",
                        lambda **kw: made.append(real(dir=tmp_path, **kw)) or made[-1])
    rc.check_entry(ARVO)
    assert made and not Path(made[0]).exists()


def test_check_entry_reports_an_extraction_failure_and_cleans_up(tmp_path, monkeypatch):
    def boom():
        raise RuntimeError("docker cp /src failed")

    _fake_check(monkeypatch, extract=boom)
    work = tmp_path / "w"
    rec = rc.check_entry(ARVO, work=work)
    assert rec["status"] == rc.CHECK_ERROR and "docker cp /src failed" in rec["reason"]
    assert list(work.iterdir()) == []


def test_extract_tree_copies_what_the_campaign_extracts(tmp_path, monkeypatch):
    import phase2_setup
    from prework import extract
    seen = {}

    def copy_src(image, dest, *, tag):
        seen["arvo"] = image
        (Path(dest) / "radare2" / ".git").mkdir(parents=True)
        (Path(dest) / "build.sh").write_text("make\n")

    monkeypatch.setattr(extract, "copy_src_from_image", copy_src)
    proj = rc.extract_tree(ARVO, tmp_path / "a" / "source_tree")
    assert seen["arvo"] == "n132/arvo:10222-vul"       # the ARVO image, as extract_n132_image
    assert proj.endswith("/src/radare2") and not (Path(proj) / ".git").exists()

    def extract_src(image, root):
        seen["upstream"] = image
        (Path(root) / "src" / "libssh" / ".git").mkdir(parents=True)
        return True

    monkeypatch.setattr(phase2_setup, "extract_source_from_image", extract_src)
    root = tmp_path / "b" / "source_tree"
    proj = rc.extract_tree(UP, root)
    assert seen["upstream"] == UP_IMG
    # Upstream: .git moved aside to vcs/, where prework_build.vcs_dir_for finds it.
    assert not (Path(proj) / ".git").exists() and (root / "vcs" / "libssh" / ".git").is_dir()
    assert pb.vcs_dir_for(proj) == root / "vcs"


@pytest.mark.parametrize("status,code", [(rc.PASS, 0), (rc.NOT_REPEATABLE, 3),
                                         (rc.MISSING_BINARY, 3), (rc.CHECK_ERROR, 2),
                                         (rc.FIRST_BUILD_FAILED, 2)])
def test_cli_exit_codes(monkeypatch, capsys, status, code):
    monkeypatch.setattr(rc, "campaign_conflict", lambda cpus: None)
    monkeypatch.setattr(rc, "check_entry", lambda entry, **kw: {"status": status})
    assert rc.main(["--target", "prework/targets/radare2-arvo-10222"]) == code


def test_cli_refuses_next_to_a_campaign_and_resolves_entries(tmp_path, monkeypatch, capsys):
    seen = {}
    monkeypatch.setattr(rc, "check_entry", lambda entry, **kw: seen.update(
        entry=entry, **kw) or {"status": rc.PASS})
    monkeypatch.setattr(rc, "campaign_conflict", lambda cpus: "afl-fuzz on 12")
    assert rc.main(["--target", "prework/targets/radare2-arvo-10222"]) == 4
    assert "REFUSED" in capsys.readouterr().err and not seen
    assert rc.main(["--target", "prework/targets/radare2-arvo-10222", "--force"]) == 0
    # Defaults: the prework cpuset and a memory cap; '' / 'none' turn them off.
    assert (seen["cpus"], seen["memory"]) == (rc.DEFAULT_CPUS, rc.DEFAULT_MEMORY)
    monkeypatch.setattr(rc, "campaign_conflict", lambda cpus: None)
    m = _manifest(tmp_path, [ARVO, FB])
    assert rc.main(["--cve", "arvo-10222", "--manifest", m, "--cpus", "",
                    "--memory", "none"]) == 0
    assert seen["entry"] == ARVO and (seen["cpus"], seen["memory"]) == (None, None)
    seen.clear()
    assert rc.main(["--cve", "fuzzbench-900003", "--manifest", m]) == 0
    assert not seen, "FuzzBench: not applicable, nothing built"
    assert rc.main(["--cve", "nope", "--manifest", m]) == 2


# ------------------------------------------------------------- run_prework

def _prework(tmp_path, monkeypatch, second, *, poc="poc_crash", conflict=None,
             verify_raises=False, script=None):
    """run_prework.main with extraction/image build/PoC replay faked and the
    builds scripted: by default build 1 (step 3) succeeds and every later build
    is ``second`` (ok, makes_binary); ``script`` gives every build explicitly as
    (ok, makes_binary, log, exit)."""
    from prework import run_prework
    from prework.verify import VerifyResult
    work = tmp_path / "work"
    tree = work / "radare2-arvo-10222"
    (tree / "src" / "radare2").mkdir(parents=True)
    (tree / "src" / "build.sh").write_text("make\n")
    (tree / "poc").mkdir()
    (tree / "poc" / "poc_input").write_bytes(b"x")
    monkeypatch.setattr(run_prework, "build_image", lambda *a, **k: (True, ""))
    monkeypatch.setattr(rc, "campaign_conflict", lambda cpus: conflict)

    def verify(*a, **k):
        if verify_raises:
            raise RuntimeError("docker died")
        return VerifyResult(poc == "poc_crash", "heap-buffer-overflow", "log", status=poc)

    monkeypatch.setattr(run_prework, "verify_poc", verify)
    monkeypatch.setattr(rc, "image_id", lambda image: "sha256:img")
    builds = []
    script = list(script) if script is not None else None

    def fake_run_build(entry, project_src, out_dir, **kw):
        builds.append({"src": project_src, "out": out_dir, **kw})
        if script is not None:
            ok, makes, log, code = script.pop(0)
        else:
            ok, makes = (True, True) if len(builds) == 1 else second
            log, code = ("ok", 0) if ok else ("zip error: Nothing to do! (x.zip.zip)", 12)
        if makes:
            (Path(out_dir) / entry["fuzz_target"]).write_bytes(b"bin")
        return rc.BuildResult(ok=ok, log=log, secs=1.0,
                              binary=(Path(out_dir) / entry["fuzz_target"]).is_file(),
                              exit_code=0 if ok else code, cpus=kw.get("cpus"))

    monkeypatch.setattr(rc, "run_build", fake_run_build)
    monkeypatch.setattr("sys.argv", ["run_prework", "--target",
                                     "prework/targets/radare2-arvo-10222",
                                     "--work", str(work), "--skip-extract",
                                     "--cpus", "20-39", "--memory", "32g"])
    code = run_prework.main()
    res = tree / "prework_result.json"
    result = json.loads(res.read_text()) if res.exists() else None
    return code, result, builds, tree


def test_prework_reuses_its_compile_as_build_one_and_flags_a_failed_rebuild(
        tmp_path, monkeypatch):
    code, result, builds, tree = _prework(tmp_path, monkeypatch, (False, False))
    assert code == 7                       # EXIT_REBUILD_NOT_REPEATABLE
    assert result["status"] == rc.NOT_REPEATABLE and result["poc_crash"] is True
    assert result["rebuild_check"]["builds"][0]["source"] == "prework-compile"
    assert "exit 12" in result["rebuild_check"]["reason"]
    # The compile + build 2 + its single-core retry, one scratch copy, one /out,
    # never the extracted work/src that the next image build stages.
    assert len(builds) == 3 and len({b["src"] for b in builds}) == 1
    assert {b["out"] for b in builds} == {str(tree / "out")}
    assert "/rebuild_check/source_tree/src/radare2" in builds[0]["src"]
    assert [b["cpus"] for b in builds] == ["20-39", "20-39", "20"]
    assert all(b["memory"] == "32g" for b in builds)
    assert not (tree / "rebuild_check").exists(), "the scratch tree is removed"
    rec = rc.load_results()[rc.record_key(ARVO_IMG, "ia_fuzz")]
    assert rec["status"] == rc.NOT_REPEATABLE and rec["image_id"] == "sha256:img"


def test_prework_passes_a_repeatable_build(tmp_path, monkeypatch):
    code, result, builds, _ = _prework(tmp_path, monkeypatch, (True, True))
    assert code == 0 and result["status"] == "ready"
    assert result["rebuild_check"]["status"] == rc.PASS and len(builds) == 2


def test_prework_skips_the_second_build_for_a_dropped_target(tmp_path, monkeypatch):
    code, result, builds, _ = _prework(tmp_path, monkeypatch, (False, False),
                                       poc="no_crash")
    assert code == 5 and result["status"] == "dropped_bug_gone"
    assert len(builds) == 1 and "rebuild_check" not in result


def test_prework_removes_the_scratch_copy_even_when_a_step_raises(tmp_path, monkeypatch):
    with pytest.raises(RuntimeError, match="docker died"):
        _prework(tmp_path, monkeypatch, (True, True), verify_raises=True)
    assert not (tmp_path / "work" / "radare2-arvo-10222" / "rebuild_check").exists()


def test_prework_refuses_to_build_next_to_a_campaign(tmp_path, monkeypatch):
    code, result, builds, _ = _prework(tmp_path, monkeypatch, (True, True),
                                       conflict="afl-fuzz on 12")
    assert code == 8 and builds == [] and result is None


def test_prework_compile_gets_the_one_core_retry_for_an_oom_at_the_cap(
        tmp_path, monkeypatch):
    code, result, builds, tree = _prework(tmp_path, monkeypatch, None,
                                          script=[OOM137, OK, OK])
    assert code == 0 and result["status"] == "ready"
    assert [b["cpus"] for b in builds] == ["20-39", "20", "20-39"]
    assert [(b["n"], b["attempt"], b["source"]) for b in
            result["rebuild_check"]["builds"]] == [
        (1, 1, "prework-compile"), (1, 2, "prework-compile-single-core-retry"),
        (2, 1, "check")]
    assert "===== attempt 2 (cpus 20, exit 0)" in (tree / "compile.log").read_text()


def test_prework_compile_still_killed_on_one_core_is_its_own_exit(tmp_path, monkeypatch):
    code, result, builds, _ = _prework(tmp_path, monkeypatch, None,
                                       script=[OOM137, OOM_KILLED])
    assert code == 9 and result is None and len(builds) == 2       # EXIT_COMPILE_OOM
    code, _, builds, _ = _prework(tmp_path / "b", monkeypatch, None,
                                  script=[(False, False, "make: Error 2", 2)] * 2)
    assert code == 4 and len(builds) == 2                          # EXIT_COMPILE_FAILED
    code, _, builds, _ = _prework(tmp_path / "c", monkeypatch, None, script=[TIMEOUT])
    assert code == 4 and len(builds) == 1                          # no retry


def test_prework_refuses_while_the_results_file_is_unreadable(tmp_path, monkeypatch):
    rc.results_path().write_text("{broken")
    code, result, builds, _ = _prework(tmp_path, monkeypatch, (True, True))
    assert code == 10 and builds == [] and result is None


# --------------------------------------------------------------------- misc

def test_entry_from_target_is_the_manifest_shaped_arvo_entry():
    e = rc.entry_from_target("prework/targets/radare2-arvo-10222")
    assert e == {**ARVO}
    assert pb.prework_image_for(e) == ARVO_IMG


def test_decisive_line_prefers_a_tree_state_error():
    log = ("mkdir: cannot create directory 'build': File exists\n"
           "make: *** [all] Error 2\n")
    assert rc.decisive_line(log).endswith("File exists")
    assert rc.decisive_line("make: *** [all] Error 2\n") == "make: *** [all] Error 2"
    assert re.search("Error 2", rc.decisive_line("a\n133 | zError(err)\nmake: Error 2\n"))
