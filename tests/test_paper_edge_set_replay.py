import gzip
import importlib.util
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest


spec = importlib.util.spec_from_file_location(
    "paper_edge_set_replay", Path(__file__).resolve().parents[1] / "analysis/paper_edge_set_replay.py")
replay = importlib.util.module_from_spec(spec)
spec.loader.exec_module(replay)


def fake_coverage():
    def discovery(name):
        matches = re.findall(r"time:(\d+)", name)
        return int(matches[-1]) if matches else None

    def parse_log(data):
        lines = data.decode().splitlines()
        ran = [line.removeprefix("Processing /queue/") for line in lines if line.startswith("Processing /queue/")]
        processed = next((int(line.split()[1]) for line in lines if line.startswith("Processed ")), None)
        return ran, processed

    def growth(maps, order):
        seen, rows = set(), []
        for name in order:
            when = discovery(name)
            if when is None:
                continue
            path = maps / name
            if path.exists():
                seen.update(replay.read_edge_ids(path))
            rows.append((when / 1000, len(rows) + 1, len(seen)))
        return rows, []
    return SimpleNamespace(discovery_ms=discovery, parse_replay_log=parse_log,
                           growth_from_maps=growth)


def fixture_replay(tmp_path):
    names = ["id:0,time:0", "id:1,time:10", "id:2,time:20", "id:3,sync:peer"]
    manifest = [{"name": name, "size": 0 if i == 2 else 1, "sha256": "x"}
                for i, name in enumerate(names)]
    maps = tmp_path / "maps"
    maps.mkdir()
    for name, contents in ((names[0], "1:1\n2:3\n"), (names[1], "2:1\n3:1\n"),
                           (names[3], "99:1\n")):
        (maps / name).write_text(contents)
    nonempty = [r["name"] for r in manifest if r["size"]]
    (tmp_path / "replay.log").write_text(
        "".join(f"Processing /queue/{name}\n" for name in nonempty) + "Processed 3 input files.\n")
    return names, manifest


def test_replay_union_excludes_untimed_and_permits_skipped_empty(tmp_path):
    order, manifest = fixture_replay(tmp_path)
    result = replay.validate_replay(tmp_path, order, manifest, fake_coverage())
    assert result["included"] == {1, 2, 3}
    assert result["ignored"] == {99}
    assert result["expected"] == result["processed"] == result["maps"] == 3


def test_replay_fails_closed_when_log_incomplete(tmp_path):
    order, manifest = fixture_replay(tmp_path)
    path = tmp_path / "replay.log"
    path.write_text(path.read_text().replace("Processed 3 input files.\n", ""))
    with pytest.raises(ValueError, match="incomplete"):
        replay.validate_replay(tmp_path, order, manifest, fake_coverage())


def test_replay_fails_closed_on_missing_or_extra_map(tmp_path):
    order, manifest = fixture_replay(tmp_path)
    (tmp_path / "maps/extra").write_text("8:1\n")
    with pytest.raises(ValueError, match="map/input mismatch"):
        replay.validate_replay(tmp_path, order, manifest, fake_coverage())


def test_command_uses_exact_image_readonly_inputs_and_bounded_named_container(tmp_path):
    image = "sha256:" + "a" * 64
    job = {"fuzz_target": "parse", "image_id": image,
           "baseline_bin": str(tmp_path / "bin"), "queue_dir": str(tmp_path / "queue")}
    command = replay.build_command(job, tmp_path / "work", 3, "paper-edges-test")
    assert command[command.index("--name") + 1] == "paper-edges-test"
    assert command[command.index("--memory") + 1] == "4g"
    assert command[command.index("--cpuset-cpus") + 1] == "3"
    assert image in command
    assert str(tmp_path / "bin") + ":/out:ro" in command
    assert str(tmp_path / "queue") + ":/queue:ro" in command
    assert "-I /w/replay_order.txt" in command[-1]


def test_input_manifest_detects_changed_content_and_rejects_symlinks(tmp_path):
    path = tmp_path / "id:0,time:0"
    path.write_bytes(b"old")
    before = replay.input_manifest(tmp_path, [path.name])
    path.write_bytes(b"new")
    assert replay.input_manifest(tmp_path, [path.name]) != before
    path.unlink()
    path.symlink_to(tmp_path / "elsewhere")
    with pytest.raises(ValueError, match="changed type"):
        replay.input_manifest(tmp_path, [path.name])


def test_edge_ids_gzip_is_reproducible_and_decodable(tmp_path):
    first, second = tmp_path / "first.gz", tmp_path / "second.gz"
    replay.write_gzip_json(first, [1, 5, 9])
    replay.write_gzip_json(second, [1, 5, 9])
    assert replay.sha256(first) == replay.sha256(second)
    with gzip.open(first, "rt") as stream:
        assert json.load(stream) == [1, 5, 9]


def test_resume_rejects_changed_queue_and_corrupt_evidence(tmp_path):
    work, queue, binary_dir = tmp_path / "work", tmp_path / "queue", tmp_path / "bin"
    for path in (work, queue, binary_dir):
        path.mkdir()
    name = "id:0,time:0"
    (queue / name).write_bytes(b"input")
    (binary_dir / "target").write_bytes(b"executable")
    image = "sha256:" + "a" * 64
    job = {"queue_dir": str(queue), "baseline_bin": str(binary_dir), "fuzz_target": "target",
           "image_id": image, "expected_binary_sha256": replay.sha256(binary_dir / "target"),
           "historical_edge_count": 1}
    coverage = SimpleNamespace(replay_order=lambda q: [name])
    replay.write_gzip_json(work / "input_manifest.json.gz", replay.input_manifest(queue, [name]))
    replay.write_gzip_json(work / "edges.json.gz", [1])
    replay.write_gzip_json(work / "ignored_untimed_edges.json.gz", [])
    for filename, contents in (("order.txt", name + "\n"),
                               ("replay_order.txt", "/queue/" + name + "\n"),
                               ("command.json", "{}"), ("replay.log", "complete")):
        (work / filename).write_text(contents)
    reference = tmp_path / "reference.json"
    replay.write_json(reference, {"baseline_bin": str(binary_dir), "files": [
        {"path": "target", "sha256": replay.sha256(binary_dir / "target")}]})
    record = {"status": "complete", "replay_complete": True, "image_id": image,
              "baseline_binary_sha256": job["expected_binary_sha256"],
              "historical_edge_count": 1, "historical_input_rows": None, "edge_count": 1,
              "replay_helper_sha256": replay.sha256(replay.__file__),
              "coverage_script_sha256": replay.EXPECTED_COVERAGE_SCRIPT_SHA256,
              "baseline_manifest_path": str(reference), "baseline_manifest_sha256": replay.sha256(reference)}
    for filename, key in (("edges.json.gz", "edges_sha256"),
                          ("ignored_untimed_edges.json.gz", "ignored_untimed_edges_sha256"),
                          ("input_manifest.json.gz", "input_manifest_sha256"),
                          ("command.json", "command_sha256"), ("replay.log", "replay_log_sha256"),
                          ("order.txt", "order_sha256"), ("replay_order.txt", "replay_order_sha256")):
        record[key] = replay.sha256(work / filename)
    destination = work / "result.json"
    replay.write_json(destination, record)
    assert replay.successful_existing(destination, job, coverage)
    (queue / name).write_bytes(b"changed")
    assert replay.successful_existing(destination, job, coverage) is None
    (queue / name).write_bytes(b"input")
    (work / "replay.log").write_text("corrupt")
    assert replay.successful_existing(destination, job, coverage) is None
