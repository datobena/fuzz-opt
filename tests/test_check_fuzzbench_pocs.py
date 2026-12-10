"""tools/check_fuzzbench_pocs.py --per-trial: newest deployed binary first, walking
back only while a PoC does not reproduce."""
import importlib.util
import json
from pathlib import Path

_spec = importlib.util.spec_from_file_location(
    "check_fuzzbench_pocs",
    Path(__file__).resolve().parent.parent / "tools" / "check_fuzzbench_pocs.py")
cfp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cfp)

BENCH = "bloaty_fuzz_target_52948c"


def _trial(root: Path, outcomes: dict) -> Path:
    t = root / "optimized" / "online" / "trials" / "trial_00"
    for it, outcome in outcomes.items():
        (t / it / "bin").mkdir(parents=True)
        (t / it / "bin" / "fuzz_target").write_bytes(b"x")
        if outcome:
            (t / it / "round_provenance.json").write_text(json.dumps({"outcome": outcome}))
    return t


def test_deployed_bins_skip_rejected_and_unfinished(tmp_path):
    t = _trial(tmp_path, {"iter_00": None, "iter_01": "kept",
                          "iter_02": "rejected-no-speedup", "iter_03": "kept",
                          "iter_04": None})
    assert [b.parent.name for b in cfp.deployed_bins(t, "fuzz_target")] == [
        "iter_00", "iter_01", "iter_03"]


def _fake_check(repro_on):
    seen = []

    def check(bench, b, cpus, image):
        seen.append(b.parent.name)
        return {"pocs": {"p": b.parent.name in repro_on}, "negatives": {"n": True}}
    return check, seen


def test_per_trial_stops_at_latest_when_it_reproduces(tmp_path, monkeypatch, capsys):
    _trial(tmp_path, {"iter_00": None, "iter_01": "kept", "iter_02": "kept"})
    check, seen = _fake_check({"iter_00", "iter_01", "iter_02"})
    monkeypatch.setattr(cfp, "check", check)
    assert not cfp.per_trial(BENCH, tmp_path, "0", None)
    assert seen == ["iter_02"]


def test_per_trial_walks_back_to_the_fixing_round(tmp_path, monkeypatch, capsys):
    _trial(tmp_path, {"iter_00": None, "iter_01": "kept", "iter_02": "kept",
                      "iter_03": "kept"})
    check, seen = _fake_check({"iter_00", "iter_01"})
    monkeypatch.setattr(cfp, "check", check)
    assert not cfp.per_trial(BENCH, tmp_path, "0", None)
    assert seen == ["iter_03", "iter_02", "iter_01"]
    assert "stops reproducing at iter_02" in capsys.readouterr().out


def test_per_trial_flags_a_trial_that_never_reproduces(tmp_path, monkeypatch):
    _trial(tmp_path, {"iter_00": None, "iter_01": "kept"})
    check, seen = _fake_check(set())
    monkeypatch.setattr(cfp, "check", check)
    assert cfp.per_trial(BENCH, tmp_path, "0", None)
    assert seen == ["iter_01", "iter_00"]


# --------------------------------------------------------------------------- #
# location, not label: stored references
# --------------------------------------------------------------------------- #
LX = "libxml2_xml_e85b9b"


def _uaf(kind, frames, leak=False):
    head = ("==1==ERROR: LeakSanitizer: detected memory leaks\n\n"
            "Direct leak of 64 byte(s) in 1 object(s) allocated from:\n") if leak else (
        f"==1==ERROR: AddressSanitizer: {kind} on address 0x6\nREAD of size 8 at 0x6 thread T0\n")
    body = "".join(f"    #{i} 0x{0x50 + i:x} in {f} /src/libxml2/xinclude.c:{1162 + i}:9\n"
                   for i, f in enumerate(frames))
    return (head + body + "\nfreed by thread T0 here:\n"
            "    #0 0x49 in free /src/llvm-project/compiler-rt/lib/asan/asan_malloc_linux.cpp:52\n"
            "    #1 0x4a in xmlFreeNode /src/libxml2/tree.c:3700:5\n"
            f"\nSUMMARY: AddressSanitizer: {kind} /src/libxml2/xinclude.c:1162:9\n")


XFR = ["xmlXIncludeCopyXPointer", "xmlXIncludeCopyNode", "xmlXIncludeLoadDoc"]


def _pocs(tmp_path, monkeypatch, outputs):
    """A POCS dir holding libxml2's manifest entry, and run_one serving
    ``outputs[bin_dir name][poc name]``."""
    pocs = tmp_path / "pocs"
    (pocs / LX).mkdir(parents=True)
    real = json.loads(cfp.MANIFEST.read_text())
    (pocs / "manifest.json").write_text(json.dumps({LX: real[LX]}))
    monkeypatch.setattr(cfp, "POCS", pocs)
    monkeypatch.setattr(cfp, "MANIFEST", pocs / "manifest.json")
    monkeypatch.setattr(cfp, "image_for", lambda *a: "img")
    monkeypatch.setattr(cfp, "run_one", lambda img, b, d, t, name, cpus: outputs[b.name][name])
    return pocs


def test_record_then_check_matches_relabelled_crash_at_the_same_location(tmp_path, monkeypatch):
    base = _uaf("heap-use-after-free", XFR)
    outputs = {"baseline": {"poc_fuzzer_found.xml": base, "neg_control.xml": "ok\n"},
               "opt_pool": {"poc_fuzzer_found.xml": _uaf("use-after-poison", XFR),
                            "neg_control.xml": "ok\n"},
               "opt_fold": {"poc_fuzzer_found.xml": _uaf("use-after-poison",
                                                         ["fold_copy_fast"] + XFR),
                            "neg_control.xml": "ok\n"},
               "opt_other": {"poc_fuzzer_found.xml": _uaf("heap-use-after-free",
                                                          ["xmlXPathNodeSetDupNs", "xmlXPathNextChild",
                                                           "xmlXPathCompOpEval"]),
                             "neg_control.xml": "ok\n"}}
    pocs = _pocs(tmp_path, monkeypatch, outputs)
    with __import__("pytest").raises(SystemExit, match="no stored reference"):
        cfp.check(LX, tmp_path / "baseline", "0", None)
    assert cfp.record_references(LX, tmp_path / "baseline", "0", None)
    assert (pocs / LX / "reference" / "poc_fuzzer_found.xml.log").read_text() == base
    prov = json.loads((pocs / LX / "reference" / "provenance.json").read_text())
    assert prov["poc_fuzzer_found.xml"]["label"] == "heap-use-after-free"
    for b, want, label in (("baseline", True, "heap-use-after-free"),
                           ("opt_pool", True, "use-after-poison"),     # the old string check: "bug lost"
                           ("opt_fold", True, "use-after-poison"),
                           ("opt_other", False, "heap-use-after-free")):  # same label, elsewhere
        r = cfp.check(LX, tmp_path / b, "0", None)
        assert r["pocs"] == {"poc_fuzzer_found.xml": want}, b
        assert r["labels"] == {"poc_fuzzer_found.xml": label}
        assert r["negatives"] == {"neg_control.xml": True}


def test_record_refuses_a_replay_that_is_not_the_documented_bug(tmp_path, monkeypatch):
    outputs = {"baseline": {"poc_fuzzer_found.xml": _uaf("heap-use-after-free",
                                                         ["xmlParseCharData", "a", "b"])}}
    pocs = _pocs(tmp_path, monkeypatch, outputs)
    assert not cfp.record_references(LX, tmp_path / "baseline", "0", None)
    assert not (pocs / LX / "reference" / "poc_fuzzer_found.xml.log").exists()


def test_assert_poc_is_located_by_its_assert_site():
    out = ("php-fuzz-parser: /src/php-src/Zend/zend_compile.c:9852: void "
           "zend_compile_const_expr_magic_const(zend_ast **): Assertion `x' failed.\nAborted\n")
    loc = cfp.located(out)
    assert loc.kind == "assert"
    assert loc.key() == ("zend_compile_const_expr_magic_const@zend_compile.c",)


def test_leak_poc_is_located_by_its_allocation_stack():
    loc = cfp.located(_uaf("", ["mbedtls_x509_get_name", "x509_parse", "ssl_parse_certificate_request"],
                           leak=True))
    assert loc.kind == "memory-leak"         # "ERROR: LeakSanitizer: detected memory leaks"
    assert loc.frames[0].func == "mbedtls_x509_get_name"
