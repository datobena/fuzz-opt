import importlib.util
import json
from pathlib import Path

import pytest


SPEC = importlib.util.spec_from_file_location(
    "copyback", Path(__file__).parents[1] / "analysis/paper_edge_set_copyback.py")
copyback = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(copyback)


def fixture_group(tmp_path, monkeypatch):
    root, stage = tmp_path / "scratch", tmp_path / "upload"
    benchmark, binary, image = "fixture_fuzzer", "a" * 64, "sha256:" + "b" * 64
    jobs = [{"source_host": "eval", "benchmark": benchmark, "arm": arm,
             "trial": f"trial_{trial:02d}", "expected_binary_sha256": binary,
             "image_id": image, "queue_dir": f"/original/{arm}/{trial}/queue",
             "baseline_bin": "/original/baseline/bin", "historical_edge_count": 123}
            for arm in ("baseline", "optimized") for trial in range(10)]
    plan = root / "plans/replay_plan.json"
    copyback.write(plan, {"jobs": jobs})
    paths, reference = copyback.relative_paths(jobs)
    copyback.write(stage / reference, {"baseline_bin": "/original/baseline/bin", "files": []})
    reference_sha = copyback.digest(stage / reference)
    for job in jobs:
        work = stage / "replays" / benchmark / f"{job['arm']}_{job['trial']}"
        work.mkdir(parents=True)
        for name in copyback.FILES:
            if name != "result.json":
                (work / name).write_bytes(f"{job['arm']} {job['trial']} {name}".encode())
        record = {key: job[key] for key in ("benchmark", "arm", "trial", "image_id",
                  "queue_dir", "baseline_bin", "historical_edge_count")}
        record.update(status="complete", replay_complete=True, finished_utc="2026-11-09T00:00:00+00:00",
                      bulk_maps_removed_after_retention=True, baseline_binary_sha256=binary,
                      baseline_manifest_path=str(root / reference),
                      baseline_manifest_sha256=reference_sha, replay_helper_sha256=copyback.HELPER_SHA,
                      coverage_script_sha256=copyback.COVERAGE_SHA, processed_inputs=1,
                      expected_inputs=1, maps_present=1)
        record.update({key: copyback.digest(work / name) for name, key in copyback.HASHES.items()})
        copyback.write(work / "result.json", record)
    rows = [{"path": path, "size": (stage / path).stat().st_size,
             "sha256": copyback.digest(stage / path)} for path in sorted(paths)]
    manifest = {"benchmark": benchmark, "plan_sha256": copyback.digest(plan),
                "copyback_utility_sha256": copyback.digest(copyback.__file__),
                "reference_path": reference, "reference_sha256": reference_sha, "files": rows}
    manifest_path = stage / "copyback_manifest.json"
    copyback.write(manifest_path, manifest)
    ssd = tmp_path / "ssd/replays"
    destination = ssd / benchmark
    destination.mkdir(parents=True)
    (root / "replays").mkdir()
    (root / "replays" / benchmark).symlink_to(destination, target_is_directory=True)
    monkeypatch.setattr(copyback, "SSD_REPLAYS", ssd)
    return root, stage, manifest_path, manifest, destination


def test_commit_verifies_all201_files_and_preserves_canonical_symlink(tmp_path, monkeypatch):
    root, stage, manifest_path, manifest, destination = fixture_group(tmp_path, monkeypatch)
    result = copyback.commit(root, stage, manifest_path)
    assert result["state"] == "committed" and result["files_verified"] == 201
    assert (root / "replays" / manifest["benchmark"]).is_symlink()
    assert len(list(destination.glob("*/result.json"))) == 20
    copyback.verify_files(root, manifest["files"])
    assert not stage.exists()


def test_same_size_artifact_corruption_fails_before_publish(tmp_path, monkeypatch):
    root, stage, manifest_path, manifest, destination = fixture_group(tmp_path, monkeypatch)
    path = stage / next(row["path"] for row in manifest["files"] if row["path"].endswith("edges.json.gz"))
    path.write_bytes(b"X" * path.stat().st_size)
    with pytest.raises(ValueError, match="artifact changed"):
        copyback.commit(root, stage, manifest_path)
    assert not any(destination.iterdir())
    assert not (root / manifest["reference_path"]).exists()


def test_nonidentical_existing_destination_is_never_overwritten(tmp_path, monkeypatch):
    root, stage, manifest_path, manifest, destination = fixture_group(tmp_path, monkeypatch)
    preserved = destination / "existing.txt"
    preserved.write_bytes(b"preserve me")
    with pytest.raises(FileNotFoundError):
        copyback.commit(root, stage, manifest_path)
    assert preserved.read_bytes() == b"preserve me"
    assert not list(destination.glob("*/result.json"))
