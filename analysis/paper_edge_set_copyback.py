#!/usr/bin/env python3
"""Publish complete replay benchmark groups with byte-verified atomic commits."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import time
import uuid

HELPER_SHA = "32af696daf8e70787651e54eb0d512f94b74bc7eaf49a9a1ea11116ee884c637"
COVERAGE_SHA = "2b86384f0335be10733588f3673dc35748655b7d93093f055d1611c5371fa658"
FILES = ("command.json", "container_stderr.txt", "container_stdout.txt", "edges.json.gz",
         "ignored_untimed_edges.json.gz", "input_manifest.json.gz", "order.txt",
         "replay.log", "replay_order.txt", "result.json")
HASHES = {"command.json": "command_sha256", "edges.json.gz": "edges_sha256",
          "ignored_untimed_edges.json.gz": "ignored_untimed_edges_sha256",
          "input_manifest.json.gz": "input_manifest_sha256", "order.txt": "order_sha256",
          "replay.log": "replay_log_sha256", "replay_order.txt": "replay_order_sha256"}
SUCCESS = {"complete", "complete_with_count_difference"}
SSD_REPLAYS = Path("/tmp/paper-edge-sets-20261108/replays")


def digest(path):
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n")


def selected_jobs(plan, benchmark):
    jobs = [j for j in plan["jobs"] if j["source_host"] == "eval" and j["benchmark"] == benchmark]
    assert len(jobs) == 20 and len({(j["arm"], j["trial"]) for j in jobs}) == 20
    assert len({j["expected_binary_sha256"] for j in jobs}) == 1
    assert len({j["image_id"] for j in jobs}) == 1
    return jobs


def relative_paths(jobs):
    paths = {f"replays/{j['benchmark']}/{j['arm']}_{j['trial']}/{name}"
             for j in jobs for name in FILES}
    reference = f"references/{jobs[0]['expected_binary_sha256']}/manifest.json"
    return paths | {reference}, reference


def verify_files(root, rows):
    for row in rows:
        path = root / row["path"]
        if path.is_symlink() or not stat.S_ISREG(path.stat().st_mode):
            raise ValueError(f"nonregular retained artifact: {path}")
        if path.stat().st_size != row["size"] or digest(path) != row["sha256"]:
            raise ValueError(f"retained artifact changed: {path}")


def validate_records(root, jobs, reference_sha, serialized_scratch=None):
    serialized_scratch = serialized_scratch or root
    for job in jobs:
        work = root / "replays" / job["benchmark"] / f"{job['arm']}_{job['trial']}"
        record = json.loads((work / "result.json").read_text())
        assert record["status"] in SUCCESS and record["replay_complete"] is True
        assert record.get("finished_utc") and record.get("bulk_maps_removed_after_retention") is True
        assert not record.get("error")
        assert (record["benchmark"], record["arm"], record["trial"]) == (
            job["benchmark"], job["arm"], job["trial"])
        assert record["baseline_binary_sha256"] == job["expected_binary_sha256"]
        assert record["image_id"] == job["image_id"]
        assert record["replay_helper_sha256"] == HELPER_SHA
        assert record["coverage_script_sha256"] == COVERAGE_SHA
        assert record["baseline_manifest_sha256"] == reference_sha
        assert record["baseline_manifest_path"] == str(
            serialized_scratch / "references" / job["expected_binary_sha256"] / "manifest.json")
        assert record["queue_dir"] == job["queue_dir"]
        assert record["baseline_bin"] == job["baseline_bin"]
        assert record["historical_edge_count"] == job["historical_edge_count"]
        assert record["processed_inputs"] == record["expected_inputs"] == record["maps_present"]
        assert {p.name for p in work.iterdir()} == set(FILES)
        for filename, key in HASHES.items():
            assert digest(work / filename) == record[key], filename


def prepare(root, plan_path, benchmark):
    jobs = selected_jobs(json.loads(plan_path.read_text()), benchmark)
    for job in jobs:
        path = root / "replays" / benchmark / f"{job['arm']}_{job['trial']}" / "result.json"
        if not path.exists():
            return None
        try:
            record = json.loads(path.read_text())
        except json.JSONDecodeError:
            return None  # A final result write may still be in progress.
        if record.get("status") not in SUCCESS:
            raise ValueError(f"failed local replay requires inspection: {path}")
        if not record.get("finished_utc") or not record.get("bulk_maps_removed_after_retention"):
            return None
    paths, reference = relative_paths(jobs)
    reference_sha = digest(root / reference)
    validate_records(root, jobs, reference_sha)
    rows = [{"path": path, "size": (root / path).stat().st_size,
             "sha256": digest(root / path)} for path in sorted(paths)]
    return {"schema_version": 1, "benchmark": benchmark, "plan_sha256": digest(plan_path),
            "source_hostname": socket.gethostname(), "source_scratch": str(root),
            "helper_sha256": HELPER_SHA, "copyback_utility_sha256": digest(__file__),
            "reference_path": reference, "reference_sha256": reference_sha, "files": rows}


def commit(root, stage, manifest_path):
    manifest = json.loads(manifest_path.read_text())
    plan_path = root / "plans/replay_plan.json"
    assert manifest["plan_sha256"] == digest(plan_path)
    assert manifest["copyback_utility_sha256"] == digest(__file__)
    jobs = selected_jobs(json.loads(plan_path.read_text()), manifest["benchmark"])
    expected, reference = relative_paths(jobs)
    assert len(manifest["files"]) == len(expected) == 201
    assert {r["path"] for r in manifest["files"]} == expected
    assert manifest["reference_path"] == reference
    assert all(not p.is_symlink() for p in stage.rglob("*"))
    actual = {p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()}
    assert actual == expected | {"copyback_manifest.json"}
    verify_files(stage, manifest["files"])
    validate_records(stage, jobs, manifest["reference_sha256"], serialized_scratch=root)
    source_reference = stage / reference
    assert digest(source_reference) == manifest["reference_sha256"]
    destination_reference = root / reference
    destination_reference.parent.mkdir(parents=True, exist_ok=True)
    if destination_reference.exists():
        assert digest(destination_reference) == manifest["reference_sha256"], "reference collision"
    else:
        descriptor, temporary = tempfile.mkstemp(prefix=".copyback-", dir=destination_reference.parent)
        os.close(descriptor)
        try:
            shutil.copy2(source_reference, temporary)
            assert digest(temporary) == manifest["reference_sha256"]
            os.replace(temporary, destination_reference)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)
    canonical = root / "replays" / manifest["benchmark"]
    destination = canonical.resolve()
    allowed = SSD_REPLAYS.resolve()
    assert destination.parent == allowed, "destination is not the approved SSD replay directory"
    source = stage / "replays" / manifest["benchmark"]
    assert source.stat().st_dev == destination.parent.stat().st_dev
    if destination.exists() and any(destination.iterdir()):
        verify_files(root, manifest["files"])
        existing = {p.relative_to(root).as_posix() for p in canonical.rglob("*") if p.is_file()}
        assert existing == {p for p in expected if p.startswith("replays/")}
        state = "already_identical"
    else:
        os.replace(source, destination)  # Replaces the precreated empty directory atomically.
        state = "committed"
    verify_files(root, manifest["files"])
    certificate = {**manifest, "state": state, "committed_unix": time.time(),
                   "files_verified": len(expected), "manifest_sha256": digest(manifest_path),
                   "resolved_destination": str(destination)}
    write(root / "integrity/copyback" / f"{manifest['benchmark']}.json", certificate)
    shutil.rmtree(stage)
    return certificate


def publish(root, plan_path, benchmark, host, remote_script):
    manifest = prepare(root, plan_path, benchmark)
    if manifest is None:
        return None
    verify_files(root, manifest["files"])
    token = f"{benchmark}-{uuid.uuid4().hex}"
    local = root / "copyback/staging" / token
    local.mkdir(parents=True)
    manifest_path = local / "copyback_manifest.json"
    write(manifest_path, manifest)
    listing = local / "files.txt"
    listing.write_text("".join(row["path"] + "\n" for row in manifest["files"]))
    remote_stage = f"/tmp/paper-edge-sets-20261108/copyback-staging/{token}"
    subprocess.run(["ssh", host, shlex.join(["mkdir", "-p", "--", remote_stage])], check=True)
    subprocess.run(["rsync", "-aR", f"--files-from={listing}", str(root) + "/",
                    host + ":" + remote_stage + "/"], check=True)
    subprocess.run(["scp", str(manifest_path), host + ":" + remote_stage + "/copyback_manifest.json"], check=True)
    verify_files(root, manifest["files"])
    command = ["python3", remote_script, "--scratch", str(root), "--commit-stage", remote_stage,
               "--manifest", remote_stage + "/copyback_manifest.json"]
    result = subprocess.run(["ssh", host, shlex.join(command)], check=True, capture_output=True, text=True)
    certificate = json.loads(result.stdout)
    write(root / "copyback/committed" / f"{benchmark}.json", certificate)
    shutil.rmtree(local)
    return certificate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--host", default="eval1")
    parser.add_argument("--remote-script")
    parser.add_argument("--skip", default="re2_fuzzer")
    parser.add_argument("--watch", action="store_true")
    parser.add_argument("--commit-stage", type=Path)
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    if args.commit_stage:
        result = commit(args.scratch, args.commit_stage, args.manifest)
        print(json.dumps(result), flush=True)
        return
    assert args.plan and args.remote_script
    plan = json.loads(args.plan.read_text())
    benchmarks = sorted({j["benchmark"] for j in plan["jobs"] if j["source_host"] == "eval"}
                        - set(args.skip.split(",")))
    done = {p.stem for p in (args.scratch / "copyback/committed").glob("*.json")}
    while True:
        for benchmark in benchmarks:
            if benchmark in done:
                continue
            result = publish(args.scratch, args.plan, benchmark, args.host, args.remote_script)
            if result:
                done.add(benchmark)
                print(json.dumps({k: result[k] for k in ("benchmark", "state", "files_verified")}), flush=True)
        if not args.watch or set(benchmarks) <= done:
            break
        time.sleep(30)


if __name__ == "__main__":
    main()
