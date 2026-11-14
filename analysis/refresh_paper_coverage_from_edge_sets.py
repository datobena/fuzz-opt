#!/usr/bin/env python3
"""Create a new coverage dataset from retained replays; preserve historical data.

Execution counts remain the original campaign counters. Coverage distributions,
medians and statistical tests come from the same fresh replays as the exclusive
edge columns. Historical deviations remain explicit, never overwritten.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path

from paper_benchmark_results import comparison, holm


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def refresh_row(original, replay, seed):
    row = copy.deepcopy(original)
    if replay["baseline_binary_sha256"] != row["reference_binary"]["sha256"]:
        raise ValueError("reference binary mismatch")
    expected = {(a, f"trial_{i:02d}") for a in ("baseline", "optimized") for i in range(10)}
    trials = replay["trials"]
    keys = [(t["arm"], t["trial"]) for t in trials]
    if len(keys) != 20 or set(keys) != expected:
        raise ValueError("expected ten unique trials per arm")
    differences = []
    lookup = {(t["arm"], t["trial"]): t for t in trials}
    values = {}
    for arm in ("baseline", "optimized"):
        values[arm] = []
        for original_trial in row["per_trial"][arm]:
            trial = lookup[(arm, original_trial["trial"])]
            if trial["input_rows_match_historical"] is not True:
                raise ValueError("input-row mismatch needs investigation")
            if trial["historical_edge_count"] != original_trial["coverage_edges"]:
                raise ValueError("historical coverage provenance mismatch")
            current = trial["edge_count"]
            if type(current) is not int or current < 0:
                raise ValueError("invalid fresh coverage count")
            values[arm].append(current)
            if current != original_trial["coverage_edges"]:
                differences.append({"arm": arm, "trial": trial["trial"],
                                    "historical": original_trial["coverage_edges"],
                                    "fresh": current,
                                    "delta": current - original_trial["coverage_edges"]})
            original_trial["historical_coverage_edges"] = original_trial["coverage_edges"]
            original_trial["historical_coverage_path"] = original_trial.pop("coverage_path")
            original_trial["historical_coverage_sha256"] = original_trial.pop("coverage_sha256")
            original_trial["coverage_edges"] = current
            original_trial["edge_set_path"] = trial["edges_path"]
            original_trial["edge_set_sha256"] = trial["edges_sha256"]
            original_trial["replay_result_path"] = trial["result_path"]
            original_trial["replay_result_sha256"] = trial["result_sha256"]
    row["historical_coverage"] = row["coverage"]
    row["coverage"] = comparison(values["baseline"], values["optimized"], seed)
    row["coverage_family"] = "retained_fresh_edge_sets"
    row["historical_replay_differences"] = differences
    if differences:
        row.setdefault("caveats", []).append(
            "Fresh replay coverage differs from saved historical endpoints; all deviations are retained. "
            "Exclusive IDs and coverage statistics refer to the fresh measurement, not reconstructed historical identities.")
    return row


def refresh(source, edge_summary, output):
    if output.resolve() in (source.resolve(), edge_summary.resolve()):
        raise ValueError("fresh output must not overwrite historical or replay evidence")
    original = json.loads(source.read_text())
    summary = json.loads(edge_summary.read_text())
    if original.get("measurement_mode") != "uncharged" or original.get("optimizer_cpu_time_charged") is not False:
        raise ValueError("requires explicitly uncharged campaign data")
    if summary.get("measurement_mode") != "uncharged" or summary.get("replay_count") != 560:
        raise ValueError("requires all 560 reference replays")
    replays = {r["benchmark"]: r for r in summary["benchmarks"]}
    selected = original["benchmarks"]
    if len(selected) != 28 or len(replays) != 28 or len(summary["benchmarks"]) != 28:
        raise ValueError("requires exactly 28 benchmarks")
    if set(replays) != {r["benchmark"] for r in selected}:
        raise ValueError("benchmark selection mismatch")
    document = copy.deepcopy(original)
    document["benchmarks"] = [refresh_row(r, replays[r["benchmark"]], 20261108+i)
                              for i, r in enumerate(selected)]
    adjusted = holm([r["coverage"]["p_two_sided_mwu"] for r in document["benchmarks"]])
    for row, pvalue in zip(document["benchmarks"], adjusted):
        row["coverage"]["p_holm_28"] = pvalue
    document["coverage_measurement"] = "retained_fresh_edge_sets"
    document["metadata_field_definitions"] = {
        "benchmarks[].host": "Original campaign source host; not the fresh replay host.",
        "replay_hosts": "Per-benchmark replay hosts and execution certificates are recorded in validation/replay_host_contexts.json."
    }
    document["historical_source"] = {"path": str(source), "sha256": digest(source)}
    document["edge_set_summary"] = {"path": str(edge_summary), "sha256": digest(edge_summary),
                                    "plan_sha256": summary["plan_sha256"]}
    document["historical_differences"] = [
        {"benchmark": r["benchmark"], **d} for r in document["benchmarks"]
        for d in r["historical_replay_differences"]]
    document["metric_definition"] += (
        " Coverage was measured again from retained final queues; all coverage statistics and "
        "pooled exclusive-ID sets use these fresh retained observations. Historical coverage is "
        "preserved separately. Fixed-input replay can vary; these are observed instrumented edge "
        "IDs, not a guarantee of deterministic source-level paths. Execution statistics are unchanged.")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2) + "\n")
    print(f"Wrote {output}; {len(document['historical_differences'])} historical endpoint deviations retained.")
    return document


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[1] / "data/paper"
    parser.add_argument("--source", type=Path, default=root / "fuzzbench_results_uncharged.json")
    parser.add_argument("--edge-sets", type=Path, default=root / "edge_sets/results/exclusive_edge_summary.json")
    parser.add_argument("--output", type=Path, default=root / "fuzzbench_results_uncharged_fresh_replay.json")
    args = parser.parse_args()
    refresh(args.source, args.edge_sets, args.output)


if __name__ == "__main__":
    main()
