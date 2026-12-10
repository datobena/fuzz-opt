"""Every post-campaign site that decides "same bug" now decides it by crash
LOCATION (lib/crash_location): relabelled crashes at one place are one bug,
one label at two places is two bugs, and fold_* frames do not split a bug.

Each tool runs end to end on a tiny fake campaign; docker never runs (the
replay function is replaced by one that serves canned reports).
"""
from __future__ import annotations

import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "analysis"))

import config  # noqa: E402

TARGET = "yara-arvo-3848"
ENTRY = {"project": "yara", "cve": "arvo-3848", "fuzz_target": "pe_fuzzer"}
HERE = ["wide_string_fits_in_pe", "pe_parse_version_info", "pe_collect_resources"]
ELSEWHERE = ["pe_parse_exports", "pe_parse_header", "pe__load"]


def asan(kind, frames):
    body = "".join(f"    #{i} 0x{0x4d0 + i:x} in {f} /src/yara/libyara/modules/pe.c:{126 + i}:9\n"
                   for i, f in enumerate(frames))
    return (f"==9==ERROR: AddressSanitizer: {kind} on address 0x61d\n{body}\n"
            f"SUMMARY: AddressSanitizer: {kind} pe.c:126:9 in {frames[0]}\n")


def art(i, t):
    return f"id:{i:06d},sig:06,src:000001,time:{t},execs:10,op:havoc"


def campaign(tmp_path, monkeypatch, arts, deployed=False):
    """results/E/yara-arvo-3848 with ``arts`` = {(arm, trial): [artifact names]}."""
    root = tmp_path / "results" / "E" / TARGET
    (root / "baseline" / "bin").mkdir(parents=True)
    (root / "baseline" / "bin" / "pe_fuzzer").write_text("x")
    (root / "poc").mkdir()
    (root / "poc" / "poc_input").write_bytes(b"poc")
    online = root / "optimized" / "online"
    online.mkdir(parents=True)
    for (arm, trial), names in arts.items():
        d = root / arm / trial / "afl_out" / "default" / "crashes"
        d.mkdir(parents=True)
        (root / arm / trial / "metadata.json").write_text(json.dumps({"start_time": 0}))
        for n in names:
            (d / n).write_bytes(n.encode())
    if deployed:
        t = online / "trials" / "trial_00"
        (t / "iter_01" / "bin").mkdir(parents=True)
        (t / "iter_01" / "bin" / "pe_fuzzer").write_text("x")
        # one swap, after every crash: crashes resolve to the baseline build
        (t / "swap_timeline.json").write_text(json.dumps(
            [{"iter": 1, "trial_id": 0, "state_at_swap": {"run_time": "1000000"}}]))
    man = tmp_path / "manifest.json"
    man.write_text(json.dumps([ENTRY]))
    monkeypatch.setattr(config, "RESULTS_DIR", str(tmp_path / "results"))
    monkeypatch.setattr(config, "MANIFEST_PATH", str(man))
    return root


def serve(monkeypatch, module, reports):
    """module.replay -> reports[(bin dir's parent: "baseline" / "iter_NN",
    testcase name)] or reports[testcase name]."""
    def replay(image, bin_dir, target, testcase, cpu, timeout=90):
        key = (Path(bin_dir).parent.name, Path(testcase).name)
        return reports.get(key, reports.get(Path(testcase).name, ""))
    monkeypatch.setattr(module, "replay", replay)


# --------------------------------------------------------------------------- #
# analysis/verify_crash_signatures.py
# --------------------------------------------------------------------------- #
def test_verify_crash_signatures_keeps_relabelled_and_folded_crashes(tmp_path, monkeypatch, capsys):
    import verify_crash_signatures as V
    a = [art(0, 1000), art(1, 2000), art(2, 3000)]
    campaign(tmp_path, monkeypatch, {("baseline", "trial_00"): a})
    monkeypatch.setattr(V, "experiment_image", lambda *x: "img")
    serve(monkeypatch, V, {
        "poc_input": asan("heap-buffer-overflow", HERE),
        a[0]: asan("use-after-poison", HERE),                         # AFL++ input buffer / pool
        a[1]: asan("stack-buffer-overflow", ["fold_wide_fast"] + HERE),  # inline storage, in a fold
        a[2]: asan("heap-buffer-overflow", ELSEWHERE),                 # same label, other bug
    })
    monkeypatch.setattr(sys, "argv", ["x", "--experiment-id", "E"])
    assert V.main() == 0
    out = capsys.readouterr().out
    assert "reference (PoC on baseline): heap-buffer-overflow at wide_string_fits_in_pe@pe.c" in out
    assert "trial_00: 2/3 match" in out
    assert "rejected: heap-buffer-overflow at pe_parse_exports@pe.c@baseline" in out


# --------------------------------------------------------------------------- #
# analysis/cross_check_bugs.py
# --------------------------------------------------------------------------- #
def test_cross_check_groups_per_location_and_reports_relabels(tmp_path, monkeypatch):
    import cross_check_bugs as X
    a = [art(0, 1000), art(1, 2000), art(2, 3000)]
    campaign(tmp_path, monkeypatch, {("baseline", "trial_00"): a}, deployed=True)
    monkeypatch.setattr(X, "experiment_image", lambda *x: "img")
    monkeypatch.setattr(X, "run_all", lambda tasks, jobs, fn=X.one: dict(map(fn, tasks)))
    serve(monkeypatch, X.V, {
        ("baseline", a[0]): asan("heap-buffer-overflow", HERE),
        ("baseline", a[1]): asan("use-after-poison", HERE),      # same bug: one group with a[0]
        ("baseline", a[2]): asan("heap-buffer-overflow", ELSEWHERE),
        # on the folded binary the same artifact is relabelled, not lost
        a[0]: asan("unknown-crash", ["fold_merge"] + HERE),
        a[2]: asan("heap-buffer-overflow", ELSEWHERE),
    })
    out = tmp_path / "x.json"
    monkeypatch.setattr(sys, "argv", ["x", "--experiment-id", "E", "--per-bug", "1",
                                      "--tries", "1", "--json-out", str(out)])
    assert X.main() == 0
    r = json.loads(out.read_text())[TARGET]
    c = r["counts"]
    # two locations -> two groups; the per-bug cap skips the second artifact at HERE
    assert c["baseline:not replayed on optimized (per-bug cap)"] == 1
    assert c["baseline:present on every deployed binary"] == 2
    assert r["removed"] == [] and r["shifted"] == []
    assert [(x["own"], x["other"]) for x in r["relabeled"]] == [
        ("heap-buffer-overflow at wide_string_fits_in_pe@pe.c",
         "unknown-crash at wide_string_fits_in_pe@pe.c")]
    assert c["signature: label changed, same location (same bug)"] == 1


# --------------------------------------------------------------------------- #
# analysis/dedup_crashes.py
# --------------------------------------------------------------------------- #
def test_dedup_counts_one_bug_per_location_with_its_labels(tmp_path, monkeypatch):
    import dedup_crashes as D
    b = [art(0, 1000), art(1, 2000), art(2, 3000), art(3, 4000)]
    o = [art(0, 500)]
    campaign(tmp_path, monkeypatch, {("baseline", "trial_00"): b, ("optimized", "trial_00"): o})
    monkeypatch.setattr(D, "experiment_image", lambda *x: "img")
    monkeypatch.setattr(D, "ProcessPoolExecutor", ThreadPoolExecutor)
    serve(monkeypatch, D.V, {
        b[0]: asan("heap-buffer-overflow", HERE),
        b[1]: asan("use-after-poison", HERE),
        b[2]: asan("stack-buffer-overflow", HERE),
        b[3]: asan("heap-buffer-overflow", ELSEWHERE),
        o[0]: asan("unknown-crash", ["fold_merge"] + HERE),
    })
    out = tmp_path / "d.json"
    monkeypatch.setattr(sys, "argv", ["x", "--experiment-id", "E", "--tries", "1",
                                      "--json-out", str(out)])
    assert D.main() == 0
    r = json.loads(out.read_text())[TARGET]
    base, opt = r["baseline"], r["optimized"]
    # the old alias table made HERE three bugs (heap-buffer-overflow,
    # heap-use-after-free <- use-after-poison, stack-buffer-overflow)
    assert (base["unique_bugs_1frame"], base["unique_bugs_3frame"]) == (2, 2)
    here = next(x for x in base["bugs"] if x["signature"] == "wide_string_fits_in_pe@pe.c")
    assert here["labels"] == {"heap-buffer-overflow": 1, "use-after-poison": 1,
                              "stack-buffer-overflow": 1}
    assert [(x["signature"], x["labels"]) for x in opt["bugs"]] == [
        ("wide_string_fits_in_pe@pe.c", {"unknown-crash": 1})]


# --------------------------------------------------------------------------- #
# analysis/bug_discovery_curve.py
# --------------------------------------------------------------------------- #
def test_bug_discovery_keys_on_location_and_records_labels(tmp_path, monkeypatch):
    import bug_discovery_curve as B
    names = [art(0, 1000), art(1, 2000), art(2, 3000)]
    root = campaign(tmp_path, monkeypatch, {("optimized", "trial_00"): names})
    reps = {names[0]: asan("use-after-poison", ["fold_skip_wide_chars"] + HERE),
            names[1]: asan("heap-buffer-overflow", HERE),
            names[2]: asan("heap-buffer-overflow", ELSEWHERE)}
    monkeypatch.setattr(B, "replay_one", lambda ctx, p: B._located(reps[p.name]))
    _, _, found, labels, reps = B.trial_bugs(("optimized", "trial_00",
                                              str(root / "optimized" / "trial_00"), None))
    assert found == {"wide_string_fits_in_pe@pe.c": 1.0, "pe_parse_exports@pe.c": 3.0}
    assert labels["wide_string_fits_in_pe@pe.c"] == {"use-after-poison": 1,
                                                     "heap-buffer-overflow": 1}
    assert set(reps) == set(found)


def test_bug_discovery_names_one_bug_alike_in_both_arms():
    """Seen on yara: the baseline compiles wide_string_fits_in_pe into
    pe_parse_version_info, an optimized binary does not -- different top
    frames, one bug, one name. Another location keeps its own name."""
    import bug_discovery_curve as B
    from lib.crash_location import crash_location

    def body(frames, pcs):
        return asan("use-after-poison", frames).replace("0x4d0 ", f"{pcs[0]} ").replace(
            "0x4d1 ", f"{pcs[1]} ").replace("0x4d2 ", f"{pcs[2]} ")
    inlined = crash_location(body(HERE, ["0x10", "0x10", "0x20"]))
    outlined = crash_location(asan("heap-buffer-overflow", HERE))
    folded = crash_location(asan("unknown-crash", ["fold_wide_len"] + HERE[1:]))
    names = B.canonical_names({
        "baseline": {inlined.signature(1): inlined},
        "optimized": {outlined.signature(1): outlined, folded.signature(1): folded,
                      "pe_parse_exports@pe.c": crash_location(asan("x", ELSEWHERE))}})
    assert inlined.signature(1) == "pe_parse_version_info@pe.c"
    assert names["optimized"] == {"wide_string_fits_in_pe@pe.c": "pe_parse_version_info@pe.c",
                                  "pe_parse_version_info@pe.c": "pe_parse_version_info@pe.c",
                                  "pe_parse_exports@pe.c": "pe_parse_exports@pe.c"}


def test_cross_check_same_crash_tolerates_inlining_and_folds():
    import cross_check_bugs as X
    base = X.crash_of(asan("use-after-poison", HERE).replace("0x4d1 ", "0x4d0 "))
    assert base.where == "pe_parse_version_info@pe.c"          # inlined on this build
    outlined = X.crash_of(asan("heap-buffer-overflow", HERE))
    folded = X.crash_of(asan("unknown-crash", ["fold_wide_len"] + HERE))
    other = X.crash_of(asan("heap-buffer-overflow", ELSEWHERE))
    assert X.same_crash(outlined, base) and X.same_crash(folded, base)
    assert not X.same_crash(other, base)


# --------------------------------------------------------------------------- #
# analysis/verify_crashes.py
# --------------------------------------------------------------------------- #
def test_verify_crashes_counts_the_pocs_location_not_its_label(tmp_path, monkeypatch, capsys):
    import verify_crashes as VC
    names = [art(0, 1000)]
    root = campaign(tmp_path, monkeypatch, {("optimized", "trial_00"): names})
    (root / "poc" / "repro.log").write_text(asan("heap-buffer-overflow", HERE))
    exp = tmp_path / "results" / "E"
    (exp / "trial_results.json").write_text(json.dumps([{
        "trial": "yara-optimized-trial_00", "max_total_time": 86400,
        "crash_times": [{"artifact": names[0], "timestamp_s": 1.0, "crash_type": "crash"}]}]))
    monkeypatch.setattr(VC, "_target_image", lambda *a: "img")
    monkeypatch.setattr(VC.cc, "replay_crash", lambda *a, **k: (
        True, "use-after-poison", asan("use-after-poison", HERE)))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["x", "--experiment", "E", "--reproduce"])
    VC.main()
    out = capsys.readouterr().out
    assert "labels:[use-after-poison×1]" in out
    assert "at the PoC's location: 1" in out


# --------------------------------------------------------------------------- #
# negative cases (independent audit, Dec 9)
# --------------------------------------------------------------------------- #
UNSYM = ("==1==ERROR: AddressSanitizer: SEGV on unknown address 0x0\n"
         "    #0 0x4d0  (/out/fuzzer+0x4d0)\n    #1 0x4d1  (/out/fuzzer+0x4d1)\n"
         "SUMMARY: AddressSanitizer: SEGV (/out/fuzzer+0x4d0)\n")


def test_frameless_crashes_are_never_one_bug(tmp_path, monkeypatch):
    import bug_discovery_curve as B
    import cross_check_bugs as X
    a, b = X.crash_of(UNSYM), X.crash_of(UNSYM)
    assert not X.same_crash(a, b)
    assert X.group_key(a, "id:1") != X.group_key(b, "id:2")
    assert B._located(UNSYM)[0] == B.UNLOCATED
    names = [art(0, 1000), art(1, 2000)]
    root = campaign(tmp_path, monkeypatch, {("baseline", "trial_00"): names})
    monkeypatch.setattr(B, "replay_one", lambda ctx, p: B._located(UNSYM))
    _, _, found, _, _ = B.trial_bugs(("baseline", "trial_00",
                                      str(root / "baseline" / "trial_00"), None))
    assert found == {}


def test_dedup_reports_frameless_crashes_on_their_own(tmp_path, monkeypatch):
    import dedup_crashes as D
    b = [art(0, 1000), art(1, 2000), art(2, 3000)]
    campaign(tmp_path, monkeypatch, {("baseline", "trial_00"): b})
    monkeypatch.setattr(D, "experiment_image", lambda *x: "img")
    monkeypatch.setattr(D, "ProcessPoolExecutor", ThreadPoolExecutor)
    serve(monkeypatch, D.V, {b[0]: UNSYM, b[1]: UNSYM, b[2]: asan("heap-buffer-overflow", HERE)})
    out = tmp_path / "d.json"
    monkeypatch.setattr(sys, "argv", ["x", "--experiment-id", "E", "--tries", "1",
                                      "--json-out", str(out)])
    assert D.main() == 0
    base = json.loads(out.read_text())[TARGET]["baseline"]
    assert base["unique_bugs_1frame"] == 1 and base["unlocated"] == 2
    assert [x["signature"] for x in base["bugs"]] == ["wide_string_fits_in_pe@pe.c"]


def test_retriage_never_stores_a_frameless_or_abort_replay_as_reference(tmp_path, monkeypatch):
    import retriage_experiment as R
    d = tmp_path / "k" / "poc"
    d.mkdir(parents=True)
    (d / "poc_input").write_bytes(b"x")
    abrt = ("==1==ERROR: AddressSanitizer: ABRT on unknown address 0x1\n"
            "    #0 0x7f in raise (/lib/x86_64-linux-gnu/libc.so.6+0x4300b)\n"
            "    #1 0x4d in parse_thing /src/p/x.c:9:3\n")
    for out in (UNSYM, abrt):
        monkeypatch.setattr(R.afl_triage, "replay_report", lambda ctx, p, o=out: (1, o))
        refs, why = R.target_reference(str(tmp_path), "k", {}, "img", "t", 10)
        assert refs == [] and not (d / "baseline_replay.log").exists(), why


def test_verify_crash_signatures_decides_on_three_frames():
    """--apply rewrites found_bug/TTB from this decision: the top frame alone
    (the old 1-frame identity minus the label) would be looser than before."""
    import verify_crash_signatures as V
    ref = V.location(asan("heap-buffer-overflow", HERE))
    other_caller = V.location(asan("heap-buffer-overflow",
                                   [HERE[0], "pe_parse_rich_signature", "pe_parse_header"]))
    assert V.DEPTH == 3
    assert not V.same_location(other_caller, ref, V.DEPTH)
    assert V.same_location(V.location(asan("use-after-poison", HERE)), ref, V.DEPTH)


def test_bug_discovery_keeps_one_arms_keys_exact():
    """Within one arm two keys stay two bugs even if same_location would
    tolerate them; only another arm's keys are mapped onto the baseline's."""
    import bug_discovery_curve as B
    from lib.crash_location import crash_location
    png = crash_location(asan("SEGV", ["read_header", "load_png", "load"]).replace(
        "pe.c", "png.c"))
    gif = crash_location(asan("SEGV", ["read_header", "load_gif", "load"]).replace(
        "pe.c", "gif.c"))
    names = B.canonical_names({"baseline": {"read_header@png.c": png, "read_header@gif.c": gif}})
    assert names["baseline"] == {"read_header@png.c": "read_header@png.c",
                                 "read_header@gif.c": "read_header@gif.c"}


# --------------------------------------------------------------------------- #
# re-audit (Dec 9): fold shift placed through the round's source diff
# --------------------------------------------------------------------------- #
PE_DIFF = ("--- a/libyara/modules/pe.c\n+++ b/libyara/modules/pe.c\n@@ -100,1 +100,61 @@\n x\n"
           + "".join("+static int pad_%d;\n" % i for i in range(60))
           + "@@ -127,3 +187,3 @@\n a\n-  if (wide_string_fits_in_pe(p))\n+  if (fold_wide(p))\n b\n")
REF_PE = asan("heap-buffer-overflow", HERE)            # pe_parse_version_info at pe.c:127
FOLDED_PE = asan("use-after-poison", ["fold_wide"] + HERE[1:]).replace("pe.c:127:9", "pe.c:188:9")


def _rounds(tmp_path, diff=PE_DIFF):
    """optimized/online/trials/trial_01 with iter_00, a kept iter_01 (diff),
    a rejected iter_02 (its bin holds iter_01's build), and bin_01 = iter_01."""
    root = tmp_path / TARGET
    t = root / "optimized" / "online" / "trials" / "trial_01"
    for it, outcome, body in (("iter_00", None, b"base"), ("iter_01", "kept", b"r1"),
                              ("iter_02", "rejected-no-speedup", b"r1")):
        (t / it / "bin").mkdir(parents=True)
        (t / it / "bin" / "pe_fuzzer").write_bytes(body)
        if outcome:
            (t / it / "round_provenance.json").write_text(json.dumps({"outcome": outcome}))
    (t / "iter_01" / "source_diff").mkdir()
    (t / "iter_01" / "source_diff" / "cumulative.diff").write_text(diff)
    (root / "optimized" / "bin_01").mkdir(parents=True)
    (root / "optimized" / "bin_01" / "pe_fuzzer").write_bytes(b"r1")
    (root / "baseline" / "bin").mkdir(parents=True)
    return root, t


def test_build_sources_finds_each_binarys_round_diff(tmp_path):
    from lib.live_binary import PRISTINE_SOURCES, build_sources, source_line_map
    root, t = _rounds(tmp_path)
    diff = t / "iter_01" / "source_diff" / "cumulative.diff"
    assert build_sources(root / "baseline" / "bin") == PRISTINE_SOURCES
    assert build_sources(t / "iter_00" / "bin") == PRISTINE_SOURCES
    assert build_sources(t / "iter_01" / "bin") == diff
    assert build_sources(t / "iter_02" / "bin") == diff        # not kept: previous best
    assert build_sources(root / "optimized" / "bin_01", "pe_fuzzer") == diff
    assert build_sources(tmp_path / "elsewhere" / "bin") is None
    assert source_line_map(t / "iter_01" / "bin")("pe.c", 188) == 128   # the line it replaced


def test_a_rejected_rounds_bin_dir_holds_its_candidate_unless_it_was_slower(tmp_path):
    """Only rejected-no-speedup puts the previous best back; every other
    rejection leaves the candidate in the bin dir, built from the round's
    candidate diff (or unknown when that was not recorded)."""
    from lib.live_binary import build_sources, source_line_map
    root, t = _rounds(tmp_path)
    kept = t / "iter_01" / "source_diff" / "cumulative.diff"
    for n, outcome, cand in ((3, "rejected-new-crashes", True), (4, "rejected-source-scope", False),
                             (5, "build-failed", False), (6, "rejected-no-speedup", False)):
        d = t / f"iter_{n:02d}"
        (d / "bin").mkdir(parents=True)
        (d / "round_provenance.json").write_text(json.dumps({"outcome": outcome}))
        if cand:
            (d / "source_diff").mkdir()
            (d / "source_diff" / "candidate_cumulative.diff").write_text(PE_DIFF)
    assert build_sources(t / "iter_03" / "bin") == t / "iter_03" / "source_diff" / \
        "candidate_cumulative.diff"
    assert build_sources(t / "iter_04" / "bin") is None
    assert source_line_map(t / "iter_04" / "bin") is None
    assert build_sources(t / "iter_05" / "bin") is None
    # walking back skips the rejected candidates: only a kept round was the best
    assert build_sources(t / "iter_06" / "bin") == kept


def test_source_line_map_knows_the_project_root_and_its_duplicate_names(tmp_path):
    from lib.live_binary import source_line_map
    root, t = _rounds(tmp_path)
    proj = t / "source_root" / "src" / "yara"
    for rel in ("libyara/modules/pe.c", "libyara/pe.c", "other/x.c"):
        (proj / rel).parent.mkdir(parents=True, exist_ok=True)
        (proj / rel).write_text("x\n")
    (t / "source_root" / "src" / "aflplusplus").mkdir()
    lines = source_line_map(t / "iter_01" / "bin")
    assert lines.root == "/src/yara" and "pe.c" in lines.tree_duplicates
    assert lines("/src/yara/libyara/modules/pe.c", 188) == 128
    assert lines("/src/yara/libyara/pe.c", 188) == 188      # the other pe.c: unedited
    assert lines("pe.c", 188) is None                       # basename only: which pe.c?


def test_classify_run_places_a_fold_shift_or_reports_it_unverified(tmp_path):
    from lib.crash_location import LineMap
    from prework.verify import classify_run
    assert classify_run(FOLDED_PE, 1, "", reference=REF_PE, line_map=LineMap(PE_DIFF)) == "poc_crash"
    assert classify_run(FOLDED_PE, 1, "", reference=REF_PE) == "shift_unverified"
    moved = FOLDED_PE.replace("pe.c:188:9", "pe.c:240:9")
    assert classify_run(moved, 1, "", reference=REF_PE, line_map=LineMap(PE_DIFF)) == "other_crash"


def test_afl_triage_derives_the_line_map_from_the_binary_and_counts_unverified(tmp_path, monkeypatch):
    import lib.afl_triage as t
    root, trial = _rounds(tmp_path)
    crashes = tmp_path / "crashes"
    crashes.mkdir()
    (crashes / art(0, 1000)).write_bytes(b"x")
    monkeypatch.setattr(t, "replay_report", lambda ctx, p: (1, FOLDED_PE))
    got = t.triage_trial(crashes, image="i", out_dir=str(trial / "iter_01" / "bin"),
                         fuzz_target="pe_fuzzer", reference=REF_PE)
    assert [g["verdict"] for g in got] == ["poc_crash"]
    got = t.triage_trial(crashes, image="i", out_dir=str(tmp_path / "unknown" / "bin"),
                         fuzz_target="pe_fuzzer", reference=REF_PE)
    assert [g["verdict"] for g in got] == ["shift_unverified"]
    assert t.summarize_triage(got)["shift_unverified"] == 1


def test_check_fuzzbench_pocs_reports_an_unplaceable_fold_shift(tmp_path, monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location("cfp", ROOT / "tools" / "check_fuzzbench_pocs.py")
    cfp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cfp)
    from lib.crash_location import LineMap
    assert cfp.reproduces(FOLDED_PE, REF_PE, LineMap(PE_DIFF)) == "match"
    assert cfp.reproduces(FOLDED_PE, REF_PE, None) == "shift_unverified"
    r = {"pocs": {"p": False}, "shift_unverified": ["p"], "labels": {"p": "use-after-poison"}}
    assert "p=SHIFT-UNVERIFIED" in cfp.poc_summary(r)


def test_cross_check_lists_unverified_shifts_apart():
    import cross_check_bugs as X
    from lib.crash_location import PRISTINE, LineMap
    own, base = X.crash_of(FOLDED_PE), X.crash_of(REF_PE)
    assert X.crash_match(base, own, PRISTINE, LineMap(PE_DIFF)) == "match"
    assert X.crash_match(base, own, PRISTINE, None) == "shift_unverified"
