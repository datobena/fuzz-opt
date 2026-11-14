#!/usr/bin/env python3
"""Retain common-reference AFL edge identities for immutable paper corpora.

This is analysis only: original binaries and queues are mounted read-only. Each
completed trial retains its input hashes, order, runtime reference, log and ID set.
Historical count differences are preserved and flagged, never silently repaired.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import gzip
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time
import uuid

EXPECTED_COVERAGE_SCRIPT_SHA256 = "2b86384f0335be10733588f3673dc35748655b7d93093f055d1611c5371fa658"
REFERENCE_LOCK = threading.Lock()
REFERENCE_CACHE = {}


def sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".part-" + uuid.uuid4().hex)
    temporary.write_text(json.dumps(data, indent=2) + "\n")
    temporary.replace(path)


def write_gzip_json(path, data):
    # Fixed gzip timestamp keeps fingerprints reproducible for the same payload.
    with Path(path).open("wb") as raw:
        with gzip.GzipFile(fileobj=raw, mode="wb", filename="", mtime=0) as stream:
            stream.write((json.dumps(data, separators=(",", ":")) + "\n").encode())


def load_coverage_script(path):
    path = Path(path)
    if sha256(path) != EXPECTED_COVERAGE_SCRIPT_SHA256:
        raise ValueError("coverage script changed from independently audited source")
    import sys
    sys.path.insert(0, str(path.resolve().parents[1]))
    spec = importlib.util.spec_from_file_location("audited_paper_coverage_growth", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def input_manifest(queue, order):
    queue = Path(queue)
    rows = []
    for name in order:
        if "\n" in name or "\r" in name or "/" in name:
            raise ValueError(f"unsupported queue filename: {name!r}")
        path = queue / name
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"queue input disappeared or changed type: {path}")
        rows.append({"name": name, "size": path.stat().st_size, "sha256": sha256(path)})
    return rows


def baseline_manifest(baseline_bin, binary, scratch):
    baseline_bin, binary = Path(baseline_bin), Path(binary)
    key = str(baseline_bin.resolve())
    with REFERENCE_LOCK:
        if key in REFERENCE_CACHE:
            return REFERENCE_CACHE[key]
        rows = []
        for path in sorted(baseline_bin.rglob("*")):
            if path.is_file():
                row = {"path": str(path.relative_to(baseline_bin)), "size": path.stat().st_size,
                       "sha256": sha256(path)}
                if path.is_symlink():
                    row["symlink_target"] = os.readlink(path)
                rows.append(row)
        binary_sha = sha256(binary)
        destination = Path(scratch) / "references" / binary_sha / "manifest.json"
        write_json(destination, {"baseline_bin": str(baseline_bin), "files": rows})
        result = {"path": str(destination), "sha256": sha256(destination), "files": rows}
        REFERENCE_CACHE[key] = result
        return result


def build_command(job, work, cpu, name):
    target = job["fuzz_target"]
    if not re.fullmatch(r"[A-Za-z0-9_.+-]+", target):
        raise ValueError(f"unsupported fuzz target: {target!r}")
    # This is the independently audited coverage_growth.showmap_maps command,
    # with an explicit container name so timeout cleanup cannot leave orphans.
    return ["docker", "run", "--rm", "--name", name, "--privileged",
            "--cpuset-cpus", str(cpu), "--memory", "4g", "--memory-swap", "4g",
            "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp",
            "-e", "AFL_NO_AFFINITY=1", "-e", "AFL_SKIP_CPUFREQ=1",
            "-e", "AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1", "-e", "ASAN_OPTIONS=detect_leaks=0",
            "-e", "AFL_PRINT_FILENAMES=1",
            "-v", f"{Path(job['baseline_bin']).absolute()}:/out:ro",
            "-v", f"{Path(job['queue_dir']).absolute()}:/queue:ro",
            "-v", f"{Path(work).absolute()}:/w", "--entrypoint", "/bin/bash", job["image_id"], "-lc",
            "rmdir /w/maps 2>/dev/null; "
            f"m=$(AFL_DUMP_MAP_SIZE=1 /out/{target} 2>/dev/null); "
            'case "$m" in ""|*[!0-9]*) ;; *) export AFL_MAP_SIZE=$m;; esac; '
            "/out/afl-showmap -I /w/replay_order.txt -o /w/maps -t 5000+ -m none -- "
            f"/out/{target} >/w/replay.log 2>/dev/null"]


def read_edge_ids(path):
    edges = set()
    with Path(path).open(errors="strict") as stream:
        for line in stream:
            edge, separator, count = line.strip().partition(":")
            if not separator or not edge.isdigit() or not count.isdigit():
                raise ValueError(f"malformed AFL map {path}: {line[:100]!r}")
            edges.add(int(edge))
    return edges


def validate_replay(work, order, manifest, coverage):
    expected = [row["name"] for row in manifest if row["size"] > 0]
    ran, processed = coverage.parse_replay_log((work / "replay.log").read_bytes())
    if ran != expected or processed != len(expected):
        raise ValueError(f"incomplete/out-of-order replay: expected {len(expected)}, "
                         f"started {len(ran)}, processed {processed}")
    maps = work / "maps"
    missing = [name for name in expected if not (maps / name).is_file()]
    actual = {entry.name for entry in os.scandir(maps) if entry.is_file(follow_symlinks=False)}
    if missing or actual != set(expected):
        raise ValueError(f"map/input mismatch: {len(missing)} missing, {len(actual)} maps, {len(expected)} expected")
    included, ignored = set(), set()
    for name in expected:
        edges = read_edge_ids(maps / name)
        (included if coverage.discovery_ms(name) is not None else ignored).update(edges)
    rows, unreadable = coverage.growth_from_maps(maps, order)
    # Empty inputs are deliberately skipped by afl-showmap and therefore have no
    # map. They add no edges; any other unreadable map fails above/read_edge_ids.
    if unreadable:
        raise ValueError(f"unreadable maps reported: {unreadable[:3]}")
    if not rows or rows[-1][2] != len(included):
        raise ValueError("independent ID union differs from historical growth parser")
    return {"included": included, "ignored": ignored, "processed": processed,
            "expected": len(expected), "maps": len(actual), "curve_last": rows[-1],
            "curve_rows": len(rows),
            "ignored_untimed_names": [name for name in expected if coverage.discovery_ms(name) is None]}


def inspect_image(image_id):
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image_id):
        raise ValueError("replay requires an immutable image ID")
    process = subprocess.run(["docker", "image", "inspect", image_id], capture_output=True,
                             text=True, check=True, timeout=30)
    value = json.loads(process.stdout)[0]
    if value["Id"] != image_id:
        raise ValueError("Docker image ID mismatch")
    return {"id": value["Id"], "architecture": value.get("Architecture"),
            "os": value.get("Os"), "tags": value.get("RepoTags")}


def successful_existing(path, job, coverage):
    if not path.exists():
        return None
    record = json.loads(path.read_text())
    if record.get("status") not in ("complete", "complete_with_count_difference") or record.get("replay_complete") is not True:
        return None
    if record.get("baseline_binary_sha256") != job["expected_binary_sha256"] or record.get("image_id") != job["image_id"]:
        return None
    if (record.get("replay_helper_sha256") != sha256(__file__)
            or record.get("coverage_script_sha256") != EXPECTED_COVERAGE_SCRIPT_SHA256
            or record.get("historical_edge_count") != job["historical_edge_count"]
            or record.get("historical_input_rows") != job.get("historical_input_rows")):
        return None
    for filename, key in (("edges.json.gz", "edges_sha256"),
                          ("ignored_untimed_edges.json.gz", "ignored_untimed_edges_sha256"),
                          ("input_manifest.json.gz", "input_manifest_sha256"),
                          ("command.json", "command_sha256"), ("replay.log", "replay_log_sha256"),
                          ("order.txt", "order_sha256"), ("replay_order.txt", "replay_order_sha256")):
        artifact = path.parent / filename
        if not artifact.is_file() or sha256(artifact) != record.get(key):
            return None
    reference = Path(record.get("baseline_manifest_path", ""))
    if not reference.is_file() or sha256(reference) != record.get("baseline_manifest_sha256"):
        return None
    if sha256(Path(job["baseline_bin"]) / job["fuzz_target"]) != job["expected_binary_sha256"]:
        return None
    source_manifest = json.loads(reference.read_text())
    for row in source_manifest["files"]:
        companion = Path(job["baseline_bin"]) / row["path"]
        if not companion.is_file() or sha256(companion) != row["sha256"]:
            return None
    order = coverage.replay_order(Path(job["queue_dir"]))
    with gzip.open(path.parent / "input_manifest.json.gz", "rt") as stream:
        old_manifest = json.load(stream)
    if input_manifest(job["queue_dir"], order) != old_manifest:
        return None
    if (path.parent / "order.txt").read_bytes() != b"".join(os.fsencode(name) + b"\n" for name in order):
        return None
    with gzip.open(path.parent / "edges.json.gz", "rt") as stream:
        edges = json.load(stream)
    if edges != sorted(set(edges)) or len(edges) != record.get("edge_count"):
        return None
    return record


def replay_job(job, *, scratch, cpu, coverage, timeout=3600, resume=False):
    for name in (job["benchmark"], job["arm"], job["trial"]):
        if not re.fullmatch(r"[A-Za-z0-9_.+-]+", name):
            raise ValueError(f"unsupported job component: {name!r}")
    work = Path(scratch) / "replays" / job["benchmark"] / f"{job['arm']}_{job['trial']}"
    destination = work / "result.json"
    if resume:
        existing = successful_existing(destination, job, coverage)
        if existing:
            return existing
    if work.exists() and any(work.iterdir()):
        raise ValueError(f"existing incomplete replay directory; inspect before retry: {work}")
    work.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    record = {"schema_version": 1, "benchmark": job["benchmark"], "arm": job["arm"],
              "trial": job["trial"], "status": "failed", "replay_complete": False,
              "cpu": cpu, "queue_dir": job["queue_dir"], "baseline_bin": job["baseline_bin"],
              "image_id": job["image_id"], "historical_edge_count": job["historical_edge_count"],
              "historical_input_rows": job.get("historical_input_rows"),
              "started_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
              "coverage_script_sha256": EXPECTED_COVERAGE_SCRIPT_SHA256,
              "replay_helper_sha256": sha256(__file__)}
    binary = Path(job["baseline_bin"]) / job["fuzz_target"]
    container = f"paper-edges-{job['benchmark'][:32]}-{job['arm'][:3]}-{job['trial']}-{uuid.uuid4().hex[:10]}"
    record["container_name"] = container
    try:
        record["runtime_image"] = inspect_image(job["image_id"])
        if sha256(binary) != job["expected_binary_sha256"]:
            raise ValueError("baseline executable does not match recorded campaign SHA256")
        record["baseline_binary_sha256"] = sha256(binary)
        reference = baseline_manifest(job["baseline_bin"], binary, scratch)
        record["baseline_manifest_path"] = reference["path"]
        record["baseline_manifest_sha256"] = reference["sha256"]
        order = coverage.replay_order(Path(job["queue_dir"]))
        if not order:
            raise ValueError("queue has no regular files")
        manifest = input_manifest(job["queue_dir"], order)
        write_gzip_json(work / "input_manifest.json.gz", manifest)
        record["input_manifest_sha256"] = sha256(work / "input_manifest.json.gz")
        record["total_input_files"] = len(manifest)
        record["skipped_empty_inputs"] = [row["name"] for row in manifest if row["size"] == 0]
        (work / "order.txt").write_bytes(b"".join(os.fsencode(name) + b"\n" for name in order))
        (work / "replay_order.txt").write_bytes(b"".join(b"/queue/" + os.fsencode(name) + b"\n" for name in order))
        record["order_sha256"] = sha256(work / "order.txt")
        record["replay_order_sha256"] = sha256(work / "replay_order.txt")
        command = build_command(job, work, cpu, container)
        write_json(work / "command.json", {"argv": command, "host_uid": os.getuid(), "host_gid": os.getgid()})
        record["command_sha256"] = sha256(work / "command.json")
        try:
            process = subprocess.run(command, capture_output=True, timeout=timeout)
            record["returncode"] = process.returncode
            (work / "container_stdout.txt").write_bytes(process.stdout)
            (work / "container_stderr.txt").write_bytes(process.stderr)
        finally:
            # Only this named analysis container can be affected. This handles
            # timeout of docker's CLI, which otherwise can leave a live container.
            cleanup = subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=60)
            record["cleanup_returncode"] = cleanup.returncode
            remaining = subprocess.run(["docker", "container", "inspect", container],
                                       capture_output=True, timeout=30)
            record["container_removed"] = remaining.returncode != 0
            if not record["container_removed"]:
                raise ValueError("analysis container still exists after named cleanup")
        result = validate_replay(work, order, manifest, coverage)
        if input_manifest(job["queue_dir"], order) != manifest or coverage.replay_order(Path(job["queue_dir"])) != order:
            raise ValueError("queue changed during replay")
        if sha256(binary) != record["baseline_binary_sha256"]:
            raise ValueError("baseline executable changed during replay")
        edge_file = work / "edges.json.gz"
        write_gzip_json(edge_file, sorted(result["included"]))
        write_gzip_json(work / "ignored_untimed_edges.json.gz", sorted(result["ignored"]))
        record.update(replay_complete=True, edge_count=len(result["included"]),
                      ignored_untimed_edge_count=len(result["ignored"]),
                      ignored_untimed_names=result["ignored_untimed_names"],
                      expected_inputs=result["expected"], processed_inputs=result["processed"],
                      maps_present=result["maps"], curve_last=list(result["curve_last"]),
                      curve_rows=result["curve_rows"],
                      edges_sha256=sha256(edge_file), replay_log_sha256=sha256(work / "replay.log"),
                      ignored_untimed_edges_sha256=sha256(work / "ignored_untimed_edges.json.gz"),
                      count_matches_historical=(len(result["included"]) == job["historical_edge_count"]))
        record["input_rows_match_historical"] = (job.get("historical_input_rows") is None
                                                 or result["curve_rows"] == job["historical_input_rows"])
        record["status"] = ("complete" if record["count_matches_historical"] and record["input_rows_match_historical"]
                            else "complete_with_count_difference")
        if process.returncode:
            record["returncode_warning"] = "nonzero return code with independently verified full replay; inspect input crash notices"
        # Retain result and its small independently verifiable ID set BEFORE
        # deleting bulk per-input maps. Failures preserve maps for diagnosis.
        write_json(destination, record)
        shutil.rmtree(work / "maps")
        record["bulk_maps_removed_after_retention"] = True
    except Exception as error:
        record["error"] = f"{type(error).__name__}: {error}"
    record["elapsed_s"] = round(time.monotonic() - started, 3)
    record["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    write_json(destination, record)
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--coverage-script", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--cpus", default="2,3,4,5")
    parser.add_argument("--benchmarks")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--timeout", type=int, default=3600)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args(argv)
    cpus = [int(cpu) for cpu in args.cpus.split(",")]
    if args.workers < 1 or args.workers > len(cpus) or len(cpus) != len(set(cpus)):
        parser.error("workers must be positive and no greater than distinct listed CPUs")
    plan = json.loads(args.plan.read_text())
    jobs = plan["jobs"]
    if args.benchmarks:
        selected = set(args.benchmarks.split(","))
        jobs = [job for job in jobs if job["benchmark"] in selected]
    if args.limit is not None:
        jobs = jobs[:args.limit]
    if not jobs:
        parser.error("no jobs selected")
    keys = [(job["benchmark"], job["arm"], job["trial"]) for job in jobs]
    if len(keys) != len(set(keys)):
        parser.error("duplicate jobs")
    coverage = load_coverage_script(args.coverage_script)
    args.scratch.mkdir(parents=True, exist_ok=True)
    # Each lane is sequential, so two jobs can never share a physical core.
    def lane(index):
        output = []
        for job in jobs[index::args.workers]:
            record = replay_job(job, scratch=args.scratch, cpu=cpus[index], coverage=coverage,
                                timeout=args.timeout, resume=args.resume)
            output.append(record)
            print(json.dumps({key: record.get(key) for key in
                              ("benchmark", "arm", "trial", "status", "edge_count",
                               "historical_edge_count", "elapsed_s", "error")}), flush=True)
        return output
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as pool:
        records = [record for lane_records in pool.map(lane, range(args.workers)) for record in lane_records]
    summary = {"plan": str(args.plan), "plan_sha256": sha256(args.plan),
               "helper_sha256": sha256(__file__), "jobs": records}
    write_json(args.scratch / f"batch-result-{uuid.uuid4().hex[:10]}.json", summary)
    return 0 if all(row["status"] in ("complete", "complete_with_count_difference") for row in records) else 1


if __name__ == "__main__":
    raise SystemExit(main())
