import importlib.util
from pathlib import Path

import pytest


root = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("parallel_paper_replays", root / "analysis/run_paper_edge_replays_parallel.py")
parallel = importlib.util.module_from_spec(spec)
spec.loader.exec_module(parallel)


def test_forty_process_lanes_own_disjoint_trial_jobs_and_cpus():
    jobs = [{"benchmark": f"b{i//20}", "arm": "baseline" if i%20 < 10 else "optimized",
             "trial": f"trial_{i%10:02d}"} for i in range(320)]
    lanes = parallel.split_jobs(jobs, parallel.cpu_list("0-39"))
    assert [cpu for cpu, _ in lanes] == list(range(40))
    assert all(len(lane) == 8 for _, lane in lanes)
    identities = [(j["benchmark"], j["arm"], j["trial"]) for _, lane in lanes for j in lane]
    assert len(identities) == len(set(identities)) == 320


def test_duplicate_trial_cannot_be_assigned_to_two_processes():
    job = {"benchmark": "b", "arm": "baseline", "trial": "trial_00"}
    with pytest.raises(ValueError, match="duplicate"):
        parallel.split_jobs([job, dict(job)], [0, 1])


@pytest.mark.parametrize("cpus", ["0,0", "0-3,2", "-1"])
def test_invalid_cpu_assignments_fail_closed(cpus):
    with pytest.raises(ValueError):
        parallel.cpu_list(cpus)


def test_reference_cache_is_primed_once_before_any_children(tmp_path):
    helper = parallel.load_helper(root / "analysis/paper_edge_set_replay.py")
    directory = tmp_path / "baseline/bin"
    directory.mkdir(parents=True)
    binary = directory / "fuzzer"
    binary.write_bytes(b"unchanged test binary")
    job = {"baseline_bin": str(directory), "fuzz_target": "fuzzer",
           "expected_binary_sha256": helper.sha256(binary)}
    refs = parallel.prime_references(helper, [job, dict(job)], tmp_path / "scratch")
    key = str(directory.resolve())
    assert list(refs) == [key]
    assert list(helper.REFERENCE_CACHE) == [key]
    assert not helper.REFERENCE_LOCK.locked()
    assert refs[key]["manifest"] is helper.REFERENCE_CACHE[key]
    assert binary.read_bytes() == b"unchanged test binary"


def test_changed_reference_rejected_before_fork(tmp_path):
    helper = parallel.load_helper(root / "analysis/paper_edge_set_replay.py")
    directory = tmp_path / "bin"
    directory.mkdir()
    (directory / "fuzzer").write_bytes(b"different")
    job = {"baseline_bin": str(directory), "fuzz_target": "fuzzer", "expected_binary_sha256": "wrong"}
    with pytest.raises(ValueError, match="differs from campaign"):
        parallel.prime_references(helper, [job], tmp_path / "scratch")
