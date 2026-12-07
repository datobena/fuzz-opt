"""lib/afl_timer: the per-image afl-timer build cache and the trials' timer
arguments; and tools/afl_timer/afl-timer.c itself, compiled and run on a real
target under perf (test_the_real_timer_under_perf)."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

import config
from lib import afl_replay, afl_timer


def test_exec_timeout_is_the_trials_fixed_value(monkeypatch):
    monkeypatch.setattr(config, "AFL_TIMEOUT_FLAG", "1000")
    assert afl_timer.exec_timeout_ms() == 1000
    monkeypatch.setattr(config, "AFL_TIMEOUT_FLAG", "5000+")
    assert afl_timer.exec_timeout_ms() == 5000


def test_only_fuzzbench_images_get_the_harness_argument():
    assert afl_timer.target_args("fb-aflpp/openssl_x509") == [config.FUZZBENCH_PERSISTENT_ARG]
    assert afl_timer.target_args("bench-aflpp/libredwg-arvo-31419") == []
    assert afl_timer.target_args("bench-upstream/tor") == []


def test_aflpp_version_comes_from_the_builds_own_afl_fuzz(tmp_path):
    assert afl_timer.aflpp_version_in(tmp_path) is None
    (tmp_path / "afl-fuzz").write_bytes(b"\x7fELF...afl-fuzz++4.21a based on afl\0c++")
    assert afl_timer.aflpp_version_in(tmp_path) == "4.21a"


def test_a_build_of_another_release_is_refused(tmp_path):
    (tmp_path / "afl-fuzz").write_bytes(b"++5.02c")
    t = afl_timer.TimerBinary(path="/t", version="4.21a", image_id="x")
    with pytest.raises(afl_timer.TimerBuildError, match="5.02c"):
        afl_timer.check_timer_matches(t, [tmp_path])
    afl_timer.check_timer_matches(afl_timer.TimerBinary("/t", "5.02c", "x"), [tmp_path])
    afl_timer.check_timer_matches(t, [tmp_path / "no-afl-fuzz-here"])


@pytest.fixture
def docker(monkeypatch, tmp_path):
    """Fake docker: image inspect returns an ID; a build run writes the
    binary and version file into its /timer-out mount (or fails with rc)."""
    monkeypatch.setattr(config, "AFL_TIMER_CACHE_DIR", str(tmp_path / "cache"))
    calls = {"runs": [], "rc": 0}

    def fake_run(cmd, **kw):
        if cmd[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, "sha256:" + "ab" * 32 + "\n", "")
        assert cmd[:2] == ["docker", "run"], cmd
        calls["runs"].append(cmd)
        if calls["rc"] == 0:
            out = next(a.split(":")[0] for a in cmd if a.endswith(":/timer-out"))
            (tmp_path / "x").mkdir(exist_ok=True)
            open(f"{out}/afl-timer", "w").write("bin")
            open(f"{out}/afl-timer.version", "w").write("4.21a /afl\n")
        return subprocess.CompletedProcess(cmd, calls["rc"], "", "AFL_TIMER_NO_SOURCE: none")

    monkeypatch.setattr(afl_timer.subprocess, "run", fake_run)
    return calls


def test_the_timer_is_built_once_per_image_and_cached(docker):
    t = afl_timer.ensure_timer("fb-aflpp/x", cpu=5)
    assert t.version == "4.21a" and open(t.path).read() == "bin"
    cmd = docker["runs"][0]
    assert cmd[:3] == ["docker", "run", "--rm"]
    assert cmd[cmd.index("--name") + 1].startswith("afl-timer-build-")
    assert cmd[cmd.index("--network") + 1] == "none"
    assert cmd[cmd.index("--cpuset-cpus") + 1] == "5"
    assert f"{afl_timer.SRC_DIR}:/timer-src:ro" in cmd
    assert cmd[-3:] == ["fb-aflpp/x", "/timer-src/build.sh", "/timer-out"]
    # Second call: a cache hit, no build.
    assert afl_timer.ensure_timer("fb-aflpp/x") == t
    assert len(docker["runs"]) == 1


def test_an_edit_to_the_timer_source_rebuilds(docker, monkeypatch):
    first = afl_timer.ensure_timer("fb-aflpp/x")
    monkeypatch.setattr(afl_timer, "_source_digest", lambda: "f" * 64)
    second = afl_timer.ensure_timer("fb-aflpp/x")
    assert first.path != second.path and len(docker["runs"]) == 2


def test_an_image_without_aflpp_source_is_reported_not_worked_around(docker):
    docker["rc"] = afl_timer.NO_SOURCE_RC
    with pytest.raises(afl_timer.TimerBuildError, match="no AFL\\+\\+ source"):
        afl_timer.ensure_timer("bench-aflpp/x")


def test_a_failed_compile_leaves_no_cached_binary(docker):
    docker["rc"] = 1
    with pytest.raises(afl_timer.TimerBuildError, match="failed"):
        afl_timer.ensure_timer("bench-aflpp/x")
    docker["rc"] = 0
    afl_timer.ensure_timer("bench-aflpp/x")      # builds now: nothing was cached
    assert len(docker["runs"]) == 2


# --- the real timer: compiled from source, run on a real target under perf ----
#
# Nothing above compiles tools/afl_timer/afl-timer.c or speaks perf's control
# fifo, which is how a profiler bug got through: afl-timer's restart path sent
# perf "disable"/"enable", the "disable" also stopped perf's fork tracking, and
# every child started after a crash or timeout lost its name in the profile.
# This builds the timer the way the pipeline does (lib/afl_timer.ensure_timer
# -> build.sh in a target image, one per AFL++ release in use) and a tiny
# persistent-mode target in the same image, then runs both timer modes under
# a real `perf record` in the profiler image (perf needs --privileged and a
# perf matching the host kernel, which the host itself does not allow:
# kernel.perf_event_paranoid=4).

_TARGET_C = r"""
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

__AFL_FUZZ_INIT();

static volatile unsigned long sink;

__attribute__((noinline)) void aflt_work(unsigned long n) {
  for (unsigned long i = 0; i < n; i++) sink += i ^ (sink >> 3);
}

__attribute__((noinline)) void aflt_hang(void) {
  for (;;) sink++;
}

__attribute__((noinline)) void aflt_crash(void) { abort(); }

/* argv[1]: a log of this process's pid and parent's -- "S" once per fork
   server (before the snapshot), "C" once per child (its first run). */
static void note(const char *log, const char *what) {
  if (!log) return;
  FILE *f = fopen(log, "a");
  if (!f) return;
  fprintf(f, "%s %d %d\n", what, (int)getpid(), (int)getppid());
  fclose(f);
}

/* "I" once per run of an input of 2+ bytes, with its first two bytes, before
   the input does anything: the order the inputs really reached each child.
   The timer's 1-byte absorber input is not logged. */
static void note_input(const char *log, const unsigned char *buf) {
  if (!log) return;
  FILE *f = fopen(log, "a");
  if (!f) return;
  fprintf(f, "I %d %d %c%c\n", (int)getpid(), (int)getppid(), buf[0], buf[1]);
  fclose(f);
}

int main(int argc, char **argv) {
  const char *log = argc > 1 ? argv[1] : NULL;
  note(log, "S");
  __AFL_INIT();
  unsigned char *buf = __AFL_FUZZ_TESTCASE_BUF;
  int first = 1;
  unsigned seen_k = 0;
  while (__AFL_LOOP(1000000)) {
    int len = __AFL_FUZZ_TESTCASE_LEN;
    if (first) { note(log, "C"); first = 0; }
    if (len < 1) continue;
    if (len >= 2) note_input(log, buf);
    switch (buf[0]) {
      case 'C': aflt_crash(); break;               /* crashes, every run   */
      case 'H': aflt_hang(); break;                /* hangs past -t        */
#ifdef CAND_HANG
      case 'X': aflt_hang(); break;                /* hangs in build 1 only */
#endif
      case 'K':                  /* crashes on its 2nd run in one child: fine
                                    in the unprofiled pass, then restarts the
                                    child inside the profiled window */
        if (++seen_k % 2 == 0) aflt_crash();
        aflt_work(300000);
        break;
      default: aflt_work(300000UL * (1 + buf[0] % 4)); break;
    }
  }
  return 0;
}
"""

# Both runs in the profiler image, as root (perf). The gate run is recorded
# too (plain perf record), so every pass's fresh fork server can be checked
# for being tracked; the profiler run is the pipeline's: -D -1 and perf's
# control fifo with an ack fifo, -g, -F 997.
_RUN_SH = r"""
set -u
PERF=$(find /usr/lib -path '*/linux-tools*' -name perf 2>/dev/null | grep -F "$(uname -r)" | head -n 1)
[ -n "$PERF" ] || PERF=$(find /usr/lib -path '*/linux-tools*' -name perf 2>/dev/null | sort | head -n 1)
[ -n "$PERF" ] || { echo "NO_PERF"; exit 3; }
cd /work
rc=0
"$PERF" record -F 997 -o /work/gate.data -- \
  /work/afl-timer -i /work/corpus -t 300 -k 4 -o /work/gate.tsv \
  -b /work/b0/tgt -b /work/b1/tgt -- /work/gate.log > /work/gate.out 2>&1 || rc=$?
echo "gate_rc=$rc"
"$PERF" script -i /work/gate.data -F comm,pid,ip,sym > /work/gate.txt 2>/dev/null || echo "gate_script_failed"
# The input order's seed: two passes each, no perf. The same set again (its
# hash, the default seed), the gate's seed given with -s, another -s, and
# sets that differ from the gate's only in one input's bytes / one name.
SEED=$(awk -F'\t' '$1=="M" && $2=="order_seed" {print $3}' /work/gate.tsv)
B="-b /work/b0/tgt -b /work/b1/tgt"
for run in "again:/work/corpus:" "seeded:/work/corpus:-s $SEED" "other:/work/corpus:-s 12345" \
           "content:/work/corpus2:" "renamed:/work/corpus3:"; do
  IFS=: read -r name dir sflag <<< "$run"
  rc=0
  /work/afl-timer -i "$dir" -t 300 -k 2 $sflag -o "/work/$name.tsv" $B -- > "/work/$name.out" 2>&1 || rc=$?
  echo "${name}_rc=$rc"
done
rc=0; /work/afl-timer -i /work/corpus -s 1 -P /tmp/no-fifo -b /work/b0/tgt > /dev/null 2>&1 || rc=$?
echo "prof_seed_rc=$rc"
rc=0; /work/afl-timer -i /work/corpus -s 12x -b /work/b0/tgt > /dev/null 2>&1 || rc=$?
echo "bad_seed_rc=$rc"
mkfifo /tmp/ctl /tmp/ack
rc=0
"$PERF" record -D -1 --control fifo:/tmp/ctl,/tmp/ack -g --call-graph fp -F 997 \
  -o /work/prof.data -- \
  /work/afl-timer -i /work/corpus -t 300 -k 4 -S 2 -P /tmp/ctl,/tmp/ack \
  -o /work/prof.tsv -b /work/b0/tgt -- /work/prof.log > /work/prof.out 2>&1 || rc=$?
echo "prof_rc=$rc"
"$PERF" script -i /work/prof.data -F comm,pid,ip,sym -G > /work/prof.txt 2>/dev/null || echo "prof_script_failed"
chown -R "$HOSTUID" /work
"""

_SAMPLE_RE = re.compile(r"^\s*(\S.*?)\s+(\d+)\s+[0-9a-f]+\s+(\S.*)$")


def _docker_image(pattern: str) -> str | None:
    if not shutil.which("docker"):
        return None
    try:
        r = subprocess.run(["docker", "images", pattern, "--format",
                            "{{.Repository}}:{{.Tag}}"],
                           capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    imgs = [i for i in r.stdout.split() if not i.endswith(":<none>")]
    return imgs[0] if r.returncode == 0 and imgs else None


def _samples(path: Path) -> list[tuple[str, int, str]]:
    out = []
    for line in path.read_text(errors="replace").splitlines():
        m = _SAMPLE_RE.match(line)
        if m:
            out.append((m.group(1).strip(), int(m.group(2)), m.group(3).strip()))
    return out


def _pid_log(path: Path) -> list[tuple[str, int, int]]:
    """The target log's fork-server ("S") and first-run ("C") lines."""
    return [(f[0], int(f[1]), int(f[2])) for f in
            (line.split() for line in path.read_text().splitlines())
            if len(f) == 3 and f[0] in ("S", "C")]


def _input_log(path: Path) -> list[tuple[int, int, str]]:
    """(pid, parent pid, first two bytes) for every input run, in run order."""
    return [(int(f[1]), int(f[2]), f[3]) for f in
            (line.split() for line in path.read_text().splitlines())
            if len(f) == 4 and f[0] == "I"]


def _runs_under(ilog, fsrv_pid: int) -> list[str]:
    """The inputs (first two bytes) the children of one fork server ran."""
    return [tag for _, pp, tag in ilog if pp == fsrv_pid]


def _input_set_hash(corpus: Path) -> str:
    """afl-timer's input-set hash, as afl-timer.c documents it: FNV-1a 64 over
    every input in name order -- its name, a NUL, its length as 8
    little-endian bytes, its bytes. A flat corpus here."""
    h = 0xcbf29ce484222325
    for p in sorted(corpus.iterdir(), key=lambda q: q.name.encode()):
        data = p.read_bytes()
        for byte in p.name.encode() + b"\0" + len(data).to_bytes(8, "little") + data:
            h = ((h ^ byte) * 0x100000001b3) & _M64
    return f"0x{h:016x}"


_M64 = (1 << 64) - 1


def _shuffled(seed: int, p: int, n: int) -> list[int]:
    """Pass p's order as afl-timer.c documents it: the IDs 0..n-1 in a
    Fisher-Yates shuffle driven by splitmix64 seeded with seed + p, each
    draw in [0, i] unbiased (draws below 2^64 mod (i+1) rejected)."""
    s = (seed + p) & _M64
    ids = list(range(n))
    for i in range(n - 1, 0, -1):
        bound = i + 1
        threshold = ((1 << 64) - bound) % bound
        while True:
            s = (s + 0x9e3779b97f4a7c15) & _M64
            z = s
            z = ((z ^ (z >> 30)) * 0xbf58476d1ce4e5b9) & _M64
            z = ((z ^ (z >> 27)) * 0x94d049bb133111eb) & _M64
            z ^= z >> 31
            if z >= threshold:
                break
        j = z % bound
        ids[i], ids[j] = ids[j], ids[i]
    return ids


# AFL++ release -> the images that carry it (build.sh: /afl in FuzzBench
# images, /src/aflplusplus in ARVO and upstream ones).
_RELEASES = {"4.21a": "fb-aflpp/*", "4.34a": "bench-upstream/*", "5.02c": "bench-aflpp/*"}
_PROFILER_IMAGE = os.environ.get("FUZZ_SOURCE_FOLDS_PROFILER_IMAGE", "bench-sandbox/profiler")


@pytest.mark.slow
@pytest.mark.parametrize("release", sorted(_RELEASES))
def test_the_real_timer_under_perf(release, tmp_path, monkeypatch):
    image = _docker_image(_RELEASES[release])
    if image is None:
        pytest.skip(f"no docker or no {_RELEASES[release]} image (AFL++ {release})")
    if _docker_image(_PROFILER_IMAGE) is None:
        pytest.skip(f"no profiler image {_PROFILER_IMAGE} (perf for this kernel)")

    # 1. The timer, built and cached by the pipeline's own code, in a scratch cache.
    monkeypatch.setattr(config, "AFL_TIMER_CACHE_DIR", str(tmp_path / "cache"))
    timer = afl_timer.ensure_timer(image)
    if timer.version != release:
        pytest.skip(f"{image} carries AFL++ {timer.version}, not {release}")
    work = tmp_path / "work"
    for d in ("b0", "b1", "corpus", "corpus2", "corpus3"):
        (work / d).mkdir(parents=True)
    shutil.copy(timer.path, work / "afl-timer")
    (work / "tgt.c").write_text(_TARGET_C)
    (work / "run.sh").write_text(_RUN_SH)

    # 2. The target, built with the same image's afl-clang-fast; build 1 also
    #    hangs on 'X' (a candidate-only hang).
    tree = Path(timer.path).with_name("afl-timer.version").read_text().split()[1]
    build = subprocess.run(
        ["docker", "run", "--rm", "--network", "none",
         "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", "-e", "AFL_QUIET=1",
         "-v", f"{work}:/work", "--entrypoint", "/bin/bash", image, "-c",
         f"set -e; cd /work; {tree}/afl-clang-fast -O1 -g tgt.c -o b0/tgt; "
         f"{tree}/afl-clang-fast -O1 -g -DCAND_HANG tgt.c -o b1/tgt"],
        capture_output=True, text=True, timeout=600)
    assert build.returncode == 0, build.stdout[-2000:] + build.stderr[-2000:]

    # Normal inputs are small; the special ones are 32 bytes, so none of them
    # is ever among the absorbers (the 1-byte input and the 3 smallest).
    for i in range(6):
        (work / "corpus" / f"n{i}").write_bytes(b"n%d" % i)
    for name, c in (("c_crash", b"C"), ("h_hang", b"H"), ("k_sometimes", b"K"),
                    ("x_candhang", b"X")):
        (work / "corpus" / name).write_bytes(c * 32)
    # The same set but for one input's bytes (same name and size), and but
    # for one input's name (same bytes).
    for f in (work / "corpus").iterdir():
        shutil.copy(f, work / "corpus2" / f.name)
        shutil.copy(f, work / "corpus3" / ("n5r" if f.name == "n5" else f.name))
    (work / "corpus2" / "n5").write_bytes(b"n9")
    tags = {f.name: f.read_bytes()[:2].decode() for f in (work / "corpus").iterdir()}

    # 3. Both modes under perf. 2 GB cap; the target uses a few MB.
    run = subprocess.run(
        ["docker", "run", "--rm", "--privileged", "--network", "none",
         "--ulimit", "core=0", "--memory", "2g", "--memory-swap", "2g",
         "-e", f"HOSTUID={os.getuid()}:{os.getgid()}", "-v", f"{work}:/work",
         _PROFILER_IMAGE, "/bin/bash", "/work/run.sh"],
        capture_output=True, text=True, timeout=600)
    log = run.stdout + run.stderr
    assert "NO_PERF" not in log, log
    assert "gate_rc=0" in log and "prof_rc=0" in log, \
        log + (work / "gate.out").read_text()[-2000:] + (work / "prof.out").read_text()[-2000:]
    assert "script_failed" not in log, log
    for name in ("again", "seeded", "other", "content", "renamed"):
        assert f"{name}_rc=0" in log, log + (work / f"{name}.out").read_text()[-2000:]
    # -s is refused in profiler mode (it never shuffles) and when malformed.
    assert "prof_seed_rc=1" in log and "bad_seed_rc=1" in log, log

    # --- gate mode --------------------------------------------------------
    g = afl_replay.parse_timer_output((work / "gate.tsv").read_text())
    a = afl_replay.analyze_timer_run(g)
    # Which build goes first alternates per pass, in the run and in the output.
    assert a["pass_order"] == [[0, 1], [1, 0], [0, 1], [1, 0]]
    starts = [(s["pass"], s["build"]) for s in g["servers"]]
    assert starts == [(-1, 0), (-1, 1), (0, 0), (0, 1), (1, 1), (1, 0),
                      (2, 0), (2, 1), (3, 1), (3, 0)]
    # A new fork server for every pass of every build: distinct pids, and the
    # very processes the target itself logged before its snapshot, in order.
    pids = [s["fsrv_pid"] for s in g["servers"]]
    assert len(set(pids)) == len(pids)
    glog = _pid_log(work / "gate.log")
    assert [p for k, p, _ in glog if k == "S"] == pids
    # Timeouts charged at exactly -t (300 ms here), the input kept in both
    # totals; the candidate-only hang costs the candidate only.
    b0, b1 = a["builds"]
    assert a["exec_timeout_ms"] == 300
    assert b0["per_input_s"]["h_hang"] == b1["per_input_s"]["h_hang"] == 0.3
    assert b1["per_input_s"]["x_candhang"] == 0.3
    assert b0["per_input_s"]["x_candhang"] < 0.05
    assert (b0["timeout_inputs"], b1["timeout_inputs"]) == (1, 2)
    assert (b0["charged_timeout_runs"], b1["charged_timeout_runs"]) == (4, 8)
    assert a["speedup"] < 0.8
    # The crashing input is dropped from both builds, and only it.
    assert a["dropped"] == 1 and a["clean"] == 9
    assert "c_crash" not in b0["per_input_s"] and "c_crash" not in b1["per_input_s"]
    assert b0["crashed_inputs"] == b1["crashed_inputs"] == 1
    # Each input's time is its MEAN over the 4 passes of its R lines, a
    # timeout counted at -t.
    runs: dict = {}
    for p, b, i, st, t in g["records"]:
        runs.setdefault((b, g["inputs"][i]), []).append(300_000_000 if st == "T" else t)
    for b, build in enumerate((b0, b1)):
        assert len(build["per_input_s"]) == 9
        for name, v in build["per_input_s"].items():
            assert len(runs[(b, name)]) == 4
            assert v == pytest.approx(sum(runs[(b, name)]) / 4 / 1e9, rel=1e-12)
        assert build["cost_s"] == pytest.approx(sum(build["pass_s"]) / 4, rel=1e-12)

    # --- input order -----------------------------------------------------
    # The seed is in the output: the input set's hash, as documented.
    seed = g["meta"]["order_seed"]
    assert re.fullmatch(r"0x[0-9a-f]{16}", seed), seed
    assert g["meta"]["order"] == "shuffled" and g["meta"]["order_seed_from"] == "inputs"
    assert seed == g["meta"]["input_hash"] == _input_set_hash(work / "corpus")
    assert a["order_seed"] == seed
    # Every pass ran its own order: a permutation of the 10 IDs, pass p's
    # being the documented shuffle under seed + p, and no two passes alike.
    orders = g["orders"]
    assert sorted(orders) == [0, 1, 2, 3]
    for p, o in orders.items():
        assert sorted(o) == list(range(10))
        assert o == _shuffled(int(seed, 16), p, 10)
    assert len({tuple(o) for o in orders.values()}) == 4
    # Within a pass both builds ran that order -- as the target itself saw
    # its inputs arrive (every child of the pass's fork server, restarts
    # after the crash and the hangs included).
    ilog = _input_log(work / "gate.log")
    for s in g["servers"][2:]:
        want = [tags[g["inputs"][i]] for i in orders[s["pass"]]]
        assert _runs_under(ilog, s["fsrv_pid"]) == want, (s, want)
    # The same set again gives the same seed and orders; so does the gate's
    # seed given with -s, on record as given.
    first2 = {0: orders[0], 1: orders[1]}
    again, seeded, other, content, renamed = (
        afl_replay.parse_timer_output((work / f"{n}.tsv").read_text())
        for n in ("again", "seeded", "other", "content", "renamed"))
    assert again["meta"]["order_seed"] == seed and again["orders"] == first2
    assert seeded["meta"]["order_seed"] == seed and seeded["orders"] == first2
    assert seeded["meta"]["order_seed_from"] == "-s"
    # Another -s, other orders.
    assert other["meta"]["order_seed"] == "0x0000000000003039"          # 12345
    assert other["meta"]["input_hash"] == seed
    assert all(other["orders"][p] != orders[p] for p in (0, 1))
    # A set that differs in one input's bytes only, or one name only, has
    # another seed (its own hash) and other orders.
    for run_, d in ((content, "corpus2"), (renamed, "corpus3")):
        assert run_["meta"]["order_seed"] == _input_set_hash(work / d) != seed
        assert run_["meta"]["order_seed_from"] == "inputs"
        assert all(run_["orders"][p] != orders[p] for p in (0, 1))
    # perf tracked every fresh fork server: each pass's children (one runs
    # the 300 ms hang) are sampled under the target's name, and no sample
    # anywhere lost its process name (":<pid>").
    gs = _samples(work / "gate.txt")
    assert gs, "perf recorded no samples in gate mode"
    assert not [s for s in gs if s[0].startswith(":")], [s for s in gs if s[0].startswith(":")][:5]
    for s in g["servers"][2:]:
        kids = {p for k, p, pp in glog if k == "C" and pp == s["fsrv_pid"]}
        assert kids, f"fork server {s} logged no child"
        n = sum(1 for comm, pid, _ in gs if pid in kids and comm == "tgt")
        assert n >= 50, f"pass {s['pass']} build {s['build']}: {n} target samples"

    # --- profiler mode ----------------------------------------------------
    pr = afl_replay.parse_timer_output((work / "prof.tsv").read_text())
    assert pr["meta"]["profiler"] == "1"
    assert [(s["pass"], s["build"]) for s in pr["servers"]] == [(-1, 0), (0, 0), (1, 0)]
    p1 = next(p for p in pr["passes"] if p["pass"] == 1)
    # Never shuffled: every pass in name (ID) order, the profiled ones without
    # the crasher and the hang.
    assert pr["meta"]["order"] == "sorted" and "order_seed" not in pr["meta"]
    assert pr["orders"] == {}
    by_name = [tags[n] for n in sorted(tags, key=str.encode)]
    pilog = _input_log(work / "prof.log")
    assert _runs_under(pilog, pr["servers"][1]["fsrv_pid"]) == by_name
    profiled = [t for t in by_name if t not in ("CC", "HH")]
    assert _runs_under(pilog, pr["servers"][2]["fsrv_pid"]) == profiled * p1["n_passes"]
    # The unprofiled pass found the crasher and the hang; they were skipped.
    assert p1["skipped"] == 2 * p1["n_passes"]
    # 'K' restarted the child inside the profiled window.
    assert p1["crash"] >= 2
    prof_fsrv = pr["servers"][2]["fsrv_pid"]
    plog = _pid_log(work / "prof.log")
    kids = [p for k, p, pp in plog if k == "C" and pp == prof_fsrv]
    assert len(kids) >= 3, plog
    ps = _samples(work / "prof.txt")
    tgt = [s for s in ps if s[0] == "tgt"]
    assert len(tgt) >= 100, f"{len(tgt)} target samples of {len(ps)}"
    # Every sample is named: none from a child perf stopped tracking.
    assert not [s for s in ps if s[0].startswith(":")], [s for s in ps if s[0].startswith(":")][:5]
    # Only the profiled fork server and its children were profiled: nothing
    # from the unprofiled pass, whose crash restart used to switch the events
    # on early -- and no sample of its 300 ms hang.
    assert {pid for _, pid, _ in tgt} <= {prof_fsrv, *kids}
    assert not [s for s in ps if s[2] == "aflt_hang"]
    # Children started after a restart in the profiled window are profiled
    # under the target's name.
    post = set(kids[1:])
    assert sum(1 for _, pid, _ in tgt if pid in post) >= 50
