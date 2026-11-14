#!/usr/bin/env python3
"""Build pooled-arm edge sets and their true set differences from fresh replays.

This reader never reconstructs identities from counts. It requires ten complete
reference-binary replay results per arm and retains the actual sorted unions,
intersection, and two exclusive sets with content fingerprints.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
from pathlib import Path
import statistics


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def read_ids(path):
    with gzip.open(path, "rt") as stream:
        values = json.load(stream)
    if not isinstance(values, list) or any(type(value) is not int or value < 0 for value in values):
        raise ValueError(f"edge IDs must be a list of nonnegative integers: {path}")
    if values != sorted(set(values)):
        raise ValueError(f"edge IDs must be unique and sorted: {path}")
    return set(values)


def save_ids(path, values):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as raw:
        with gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as stream:
            stream.write((json.dumps(sorted(values), separators=(",", ":")) + "\n").encode())
    return {"path": str(path), "count": len(values), "sha256": sha256(path)}


def set_parts(baseline, optimized):
    return {"baseline_union": set(baseline), "optimized_union": set(optimized),
            "shared": baseline & optimized,
            "baseline_only": baseline - optimized,
            "optimized_only": optimized - baseline,
            "either_arm": baseline | optimized}


def read_trial(job, scratch):
    directory = scratch / "replays" / job["benchmark"] / f"{job['arm']}_{job['trial']}"
    result = json.loads((directory / "result.json").read_text())
    if result.get("status") not in ("complete", "complete_with_count_difference") or result.get("replay_complete") is not True:
        raise ValueError(f"incomplete replay: {directory}")
    if result.get("error"):
        raise ValueError(f"replay recorded an error: {directory}: {result['error']}")
    for field in ("benchmark", "arm", "trial", "image_id", "historical_edge_count", "historical_input_rows"):
        if result.get(field) != job[field]:
            raise ValueError(f"plan/result {field} mismatch: {directory}")
    if result.get("baseline_binary_sha256") != job["expected_binary_sha256"]:
        raise ValueError(f"reference binary mismatch: {directory}")
    expected = result.get("expected_inputs")
    if (type(expected) is not int or expected < 0
            or not (expected == result.get("processed_inputs") == result.get("maps_present"))):
        raise ValueError(f"processed/map count mismatch: {directory}")
    for filename, field in (("edges.json.gz", "edges_sha256"),
                            ("ignored_untimed_edges.json.gz", "ignored_untimed_edges_sha256"),
                            ("input_manifest.json.gz", "input_manifest_sha256"),
                            ("command.json", "command_sha256"),
                            ("replay.log", "replay_log_sha256"),
                            ("order.txt", "order_sha256"),
                            ("replay_order.txt", "replay_order_sha256")):
        if sha256(directory / filename) != result.get(field):
            raise ValueError(f"artifact fingerprint mismatch: {directory / filename}")
    reference = Path(result["baseline_manifest_path"])
    if sha256(reference) != result.get("baseline_manifest_sha256"):
        raise ValueError(f"baseline companion manifest fingerprint mismatch: {directory}")
    ids = read_ids(directory / "edges.json.gz")
    if len(ids) != result.get("edge_count"):
        raise ValueError(f"edge count/IDs mismatch: {directory}")
    matched = len(ids) == job["historical_edge_count"]
    if matched != result.get("count_matches_historical"):
        raise ValueError(f"historical-count comparison inconsistent: {directory}")
    rows_matched = result.get("curve_rows") == job["historical_input_rows"]
    if rows_matched != result.get("input_rows_match_historical"):
        raise ValueError(f"historical-input comparison inconsistent: {directory}")
    return ids, {"arm": job["arm"], "trial": job["trial"], "result_path": str(directory / "result.json"),
                 "result_sha256": sha256(directory / "result.json"),
                 "edges_path": str(directory / "edges.json.gz"), "edges_sha256": result["edges_sha256"],
                 "edge_count": len(ids), "historical_edge_count": job["historical_edge_count"],
                 "count_matches_historical": matched,
                 "input_rows_match_historical": rows_matched,
                 "curve_rows": result["curve_rows"],
                 "replay_helper_sha256": result["replay_helper_sha256"],
                 "coverage_script_sha256": result["coverage_script_sha256"],
                 "elapsed_s": result.get("elapsed_s")}


def aggregate(plan_path, scratch, output, *, expected_benchmarks=None):
    plan = json.loads(plan_path.read_text())
    grouped = {}
    for job in plan["jobs"]:
        grouped.setdefault(job["benchmark"], []).append(job)
    if expected_benchmarks is None:
        if len(grouped) != 28:
            raise ValueError("publication aggregate requires all 28 benchmarks")
    else:
        expected = list(expected_benchmarks)
        if len(expected) != len(set(expected)) or not expected:
            raise ValueError("explicit benchmark selection must be nonempty and unique")
        if set(grouped) != set(expected):
            raise ValueError("replay plan does not match explicit benchmark selection")
    summary = {"schema_version": 1, "measurement_mode": "uncharged",
               "aggregation": "union of common-reference edge IDs across all ten trials of each arm",
               "baseline_only_definition": "cardinality(B_E setminus O_E)",
               "optimized_only_definition": "cardinality(O_E setminus B_E)",
               "plan_path": str(plan_path), "plan_sha256": sha256(plan_path),
               "source_replay_root": str(scratch), "benchmarks": []}
    all_helpers, all_coverage = set(), set()
    for benchmark, jobs in grouped.items():
        keys = [(job["arm"], job["trial"]) for job in jobs]
        expected = {(arm, f"trial_{n:02d}") for arm in ("baseline", "optimized") for n in range(10)}
        if len(keys) != 20 or set(keys) != expected:
            raise ValueError(f"expected ten unique trial IDs per arm: {benchmark}")
        images = {job["image_id"] for job in jobs}
        binaries = {job["expected_binary_sha256"] for job in jobs}
        if len(images) != 1 or len(binaries) != 1:
            raise ValueError(f"arms lack a common reference: {benchmark}")
        unions = {"baseline": set(), "optimized": set()}
        trials = []
        for job in jobs:
            ids, record = read_trial(job, scratch)
            unions[job["arm"]].update(ids)
            trials.append(record)
            all_helpers.add(record["replay_helper_sha256"])
            all_coverage.add(record["coverage_script_sha256"])
        parts = set_parts(unions["baseline"], unions["optimized"])
        if parts["baseline_only"] & parts["optimized_only"]:
            raise AssertionError("exclusive sets intersect")
        if len(parts["baseline_union"]) != len(parts["shared"]) + len(parts["baseline_only"]):
            raise AssertionError("baseline partition invalid")
        if len(parts["optimized_union"]) != len(parts["shared"]) + len(parts["optimized_only"]):
            raise AssertionError("optimized partition invalid")
        row = {"benchmark": benchmark, "image_id": next(iter(images)),
               "baseline_binary_sha256": next(iter(binaries)), "trials_per_arm": 10,
               "sets": {name: save_ids(output / benchmark / f"{name}.json.gz", values)
                        for name, values in parts.items()},
               "baseline_only_edges": len(parts["baseline_only"]),
               "optimized_only_edges": len(parts["optimized_only"]),
               "shared_edges": len(parts["shared"]),
               "all_historical_counts_match": all(t["count_matches_historical"] and t["input_rows_match_historical"] for t in trials),
               "fresh_median_edges": {arm: statistics.median(t["edge_count"] for t in trials if t["arm"] == arm)
                                      for arm in ("baseline", "optimized")},
               "trials": trials}
        summary["benchmarks"].append(row)
    if len(all_helpers) != 1 or len(all_coverage) != 1:
        raise ValueError("mixed replay/coverage implementation versions; resolve before publication")
    summary["replay_helper_sha256"] = next(iter(all_helpers))
    summary["coverage_script_sha256"] = next(iter(all_coverage))
    summary["all_historical_counts_match"] = all(r["all_historical_counts_match"] for r in summary["benchmarks"])
    summary["replay_count"] = sum(len(r["trials"]) for r in summary["benchmarks"])
    output.mkdir(parents=True, exist_ok=True)
    path = output / "exclusive_edge_summary.json"
    path.write_text(json.dumps(summary, indent=2) + "\n")
    print(f"Wrote {path}: {len(grouped)} benchmarks, {summary['replay_count']} verified replays; "
          f"historical counts all match: {summary['all_historical_counts_match']}")
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--scratch", type=Path, required=True)
    parser.add_argument("--out-dir", type=Path, required=True)
    args = parser.parse_args()
    aggregate(args.plan, args.scratch, args.out_dir)


if __name__ == "__main__":
    main()
