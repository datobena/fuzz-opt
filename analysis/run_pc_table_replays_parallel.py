#!/usr/bin/env python3
"""Run the frozen replay helper for the separate PC-table study.

Derived from run_paper_edge_replays_parallel.py; the only execution change is
allowing all original source-host cohorts in one locally executed CPU pool.

The parent primes immutable reference manifests before forking, so children
inherit the helper's reference cache and never race to rewrite those manifests.
Replay commands, validation and artifact formats remain the frozen helper's.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import multiprocessing
import os
import platform
from pathlib import Path
import signal
import socket
import threading
import time


EXPECTED_HELPER = "32af696daf8e70787651e54eb0d512f94b74bc7eaf49a9a1ea11116ee884c637"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def cpu_list(value):
    cpus = []
    for part in value.split(","):
        if "-" in part:
            start, end = map(int, part.split("-"))
            cpus.extend(range(start, end+1))
        else:
            cpus.append(int(part))
    if not cpus or min(cpus) < 0 or len(cpus) != len(set(cpus)):
        raise ValueError("CPU IDs must be nonnegative and unique")
    return cpus


def split_jobs(jobs, cpus):
    keys = [(j["benchmark"], j["arm"], j["trial"]) for j in jobs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate replay jobs")
    if not jobs or not cpus or len(cpus) != len(set(cpus)):
        raise ValueError("nonempty jobs and distinct CPU IDs required")
    return [(cpu, jobs[i::len(cpus)]) for i, cpu in enumerate(cpus) if jobs[i::len(cpus)]]


def load_helper(path):
    if sha256(path) != EXPECTED_HELPER:
        raise ValueError("replay helper differs from the frozen audited version")
    spec = importlib.util.spec_from_file_location("frozen_paper_edge_replay", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def prime_references(helper, jobs, scratch):
    references, seen = {}, set()
    for job in jobs:
        directory = Path(job["baseline_bin"])
        binary = directory / job["fuzz_target"]
        key = str(directory.resolve())
        expected = job["expected_binary_sha256"]
        if key in references:
            if references[key]["binary_sha256"] != expected:
                raise ValueError("one reference path is bound to different binaries")
            continue
        if helper.sha256(binary) != expected:
            raise ValueError(f"reference binary differs from campaign: {binary}")
        if expected in seen:
            raise ValueError("one reference digest has multiple canonical paths")
        manifest = helper.baseline_manifest(directory, binary, scratch)
        references[key] = {"binary_sha256": expected, "manifest": manifest}
        seen.add(expected)
    if set(references) - set(helper.REFERENCE_CACHE):
        raise ValueError("reference cache was not primed for every child")
    return references


def run_lane(helper, coverage, scratch, cpu, jobs, resume, timeout, stop, status_directory):
    os.sched_setaffinity(0, {cpu})
    records = []
    path = status_directory / f"cpu-{cpu:02d}.json"
    try:
        for job in jobs:
            if stop.is_set():
                break
            # A stable resolved path is required for the inherited cache hit.
            if str(Path(job["baseline_bin"]).resolve()) not in helper.REFERENCE_CACHE:
                raise ValueError("reference path changed after parent priming")
            record = helper.replay_job(job, scratch=scratch, cpu=cpu, coverage=coverage,
                                       timeout=timeout, resume=resume)
            records.append({k: record.get(k) for k in
                            ("benchmark", "arm", "trial", "status", "edge_count", "error")})
            helper.write_json(path, {"cpu": cpu, "planned_jobs": len(jobs), "records": records})
            print(json.dumps({"cpu": cpu, **records[-1]}), flush=True)
            if record.get("status") not in ("complete", "complete_with_count_difference"):
                stop.set()
                break
        if len(records) != len(jobs) or any(r["status"] not in
                ("complete", "complete_with_count_difference") for r in records):
            raise RuntimeError("lane did not complete all planned jobs successfully")
    except BaseException as error:
        stop.set()
        helper.write_json(path, {"cpu": cpu, "planned_jobs": len(jobs), "records": records,
                                 "error": f"{type(error).__name__}: {error}"})
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--helper", type=Path, required=True)
    parser.add_argument("--coverage-script", type=Path, required=True)
    parser.add_argument("--cpus", default="0-39")
    parser.add_argument("--source-host", default="all")
    parser.add_argument("--benchmarks")
    parser.add_argument("--limit", type=int)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--timeout", type=int, default=3600)
    args = parser.parse_args()
    cpus = cpu_list(args.cpus)
    if not set(cpus) <= os.sched_getaffinity(0):
        raise ValueError("requested CPU unavailable to launcher")
    helper = load_helper(args.helper)
    coverage = helper.load_coverage_script(args.coverage_script)
    plan = json.loads(args.plan.read_text())
    selected = set(args.benchmarks.split(",")) if args.benchmarks else None
    jobs = [j for j in plan["jobs"] if (args.source_host == "all" or j["source_host"] == args.source_host)
            and (selected is None or j["benchmark"] in selected)]
    if args.limit is not None:
        jobs = jobs[:args.limit]
    lanes = split_jobs(jobs, cpus)
    args.scratch.mkdir(parents=True, exist_ok=True)
    status = args.scratch / f"parallel-batch-{time.time_ns()}"
    status.mkdir()
    references = prime_references(helper, jobs, args.scratch)
    # No threads are created before this fork context. All references are stable.
    if threading.active_count() != 1:
        raise ValueError("fork launcher requires a single-threaded parent")
    context = multiprocessing.get_context("fork")
    stop = context.Event()
    processes = [context.Process(target=run_lane,
                  args=(helper, coverage, args.scratch, cpu, lane, args.resume,
                        args.timeout, stop, status), name=f"paper-edge-cpu-{cpu}")
                 for cpu, lane in lanes]
    evidence = {"hostname": socket.gethostname(), "machine": platform.machine(),
                "python_version": platform.python_version(),
                "docker_host": os.environ.get("DOCKER_HOST", "default local daemon"),
                "launcher_sha256": sha256(__file__),
                "helper_sha256": sha256(args.helper), "coverage_sha256": sha256(args.coverage_script),
                "plan_sha256": sha256(args.plan), "process_model": "fork after reference cache priming",
                "jobs": len(jobs), "cpus": [cpu for cpu, _ in lanes],
                "references": references, "lanes": [{"cpu": cpu, "jobs": [
                    [j["benchmark"], j["arm"], j["trial"]] for j in lane]} for cpu, lane in lanes]}
    helper.write_json(status / "launch.json", evidence)
    def request_stop(_signal, _frame):
        stop.set()
    signal.signal(signal.SIGTERM, request_stop)
    signal.signal(signal.SIGINT, request_stop)
    failure = None
    try:
        for process in processes:
            process.start()
        for process in processes:
            process.join()
    except BaseException as error:
        failure = error
        stop.set()
        evidence["parent_error"] = f"{type(error).__name__}: {error}"
    finally:
        # A failed start must not abandon already running replay children.
        # Let each current replay finish its cleanup; the event prevents new jobs.
        for process in processes:
            if process.pid is not None:
                process.join()
    evidence["exit_codes"] = [p.exitcode for p in processes]
    evidence["status"] = "complete" if not stop.is_set() and all(p.exitcode == 0 for p in processes) else "failed"
    helper.write_json(status / "finish.json", evidence)
    if failure is not None:
        raise failure
    return 0 if evidence["status"] == "complete" else 1


if __name__ == "__main__":
    raise SystemExit(main())
