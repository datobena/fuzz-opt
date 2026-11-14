import gzip
import hashlib
import importlib.util
import json
from pathlib import Path

import pytest


spec = importlib.util.spec_from_file_location(
    "exclusive_table", Path(__file__).resolve().parents[1] / "analysis/generate_fuzzbench_coverage_table.py")
table = importlib.util.module_from_spec(spec)
spec.loader.exec_module(table)


@pytest.fixture
def bound_measurements(tmp_path):
    rows, observed = [], []
    parts = {"baseline_union": [1, 2], "optimized_union": [2, 3], "shared": [2],
             "baseline_only": [1], "optimized_only": [3], "either_arm": [1, 2, 3]}
    for i in range(28):
        benchmark = f"benchmark_{i}"
        directory = tmp_path / benchmark
        directory.mkdir()
        descriptors = {}
        for name, ids in parts.items():
            path = directory / f"{name}.json.gz"
            with gzip.open(path, "wt") as stream:
                json.dump(ids, stream)
            descriptors[name] = {"count": len(ids), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        observed.append({"benchmark": benchmark, "baseline_binary_sha256": "same-reference",
                         "trials_per_arm": 10, "baseline_only_edges": 1, "optimized_only_edges": 1,
                         "shared_edges": 1, "sets": descriptors,
                         "trials": [{"arm": arm, "trial": f"trial_{n:02d}", "edge_count": 2,
                                     "input_rows_match_historical": True}
                                    for arm in ("baseline", "optimized") for n in range(10)]})
        rows.append({"benchmark": benchmark, "type": "coverage", "trials_per_arm": 10,
                     "reference_binary": {"sha256": "same-reference"}, "experiment": "campaign", "host": "source",
                     "coverage": {"baseline_median": 2, "optimized_median": 2,
                                  "baseline_per_trial": [2]*10, "optimized_per_trial": [2]*10,
                                  "p_two_sided_mwu": 1, "p_holm_28": 1},
                     "executions": {"baseline_median": 100, "optimized_median": 200}})
    summary = tmp_path / "summary.json"
    summary.write_text(json.dumps({"measurement_mode": "uncharged", "replay_count": 560,
                                   "plan_sha256": "same-plan", "benchmarks": observed,
                                   "all_historical_counts_match": False}))
    document = {"measurement_mode": "uncharged", "optimizer_cpu_time_charged": False,
                "coverage_measurement": "retained_fresh_edge_sets", "benchmarks": rows,
                "edge_set_summary": {"sha256": hashlib.sha256(summary.read_bytes()).hexdigest(),
                                     "plan_sha256": "same-plan"}}
    source = tmp_path / "fresh.json"
    source.write_text(json.dumps(document))
    return source, summary, document


def test_equal_medians_render_nonzero_exclusives_from_actual_sets(bound_measurements, tmp_path):
    source, summary, _ = bound_measurements
    rows = table.generate(source, tmp_path / "output", summary)
    assert len(rows) == 28
    assert all(r["coverage_change_pct"] == "0" for r in rows)
    assert all(r["baseline_only_edges"] == r["optimized_only_edges"] == 1 for r in rows)
    text = (tmp_path / "output/fuzzbench_results_uncharged_exclusive_edges.tex").read_text()
    assert r"|B_E\setminus O_E|" in text
    assert "source-line" not in text


def test_table_rejects_statistics_from_a_different_replay(bound_measurements, tmp_path):
    source, summary, document = bound_measurements
    document["benchmarks"][0]["coverage"]["optimized_per_trial"][0] = 3
    source.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="distributions disagree"):
        table.generate(source, tmp_path / "output", summary)


def test_table_rejects_changed_summary_even_when_reference_binary_matches(bound_measurements, tmp_path):
    source, summary, _ = bound_measurements
    summary.write_text(summary.read_text()+"\n")
    with pytest.raises(ValueError, match="bound"):
        table.generate(source, tmp_path / "output", summary)


def test_table_rejects_altered_retained_edge_id_artifact(bound_measurements, tmp_path):
    source, summary, _ = bound_measurements
    with gzip.open(tmp_path / "benchmark_0/baseline_only.json.gz", "wt") as stream:
        json.dump([99], stream)
    with pytest.raises(ValueError, match="hash mismatch"):
        table.generate(source, tmp_path / "output", summary)
