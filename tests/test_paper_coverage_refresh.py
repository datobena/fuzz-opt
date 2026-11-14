import importlib.util
from pathlib import Path
import sys

import pytest


directory = Path(__file__).resolve().parents[1] / "analysis"
sys.path.insert(0, str(directory))
spec = importlib.util.spec_from_file_location("refresh_paper_coverage", directory / "refresh_paper_coverage_from_edge_sets.py")
refresh = importlib.util.module_from_spec(spec)
spec.loader.exec_module(refresh)


def evidence():
    original = {"reference_binary": {"sha256": "reference"}, "coverage": {"historical": True},
                "executions": {"baseline_median": 100, "optimized_median": 200},
                "per_trial": {arm: [{"trial": f"trial_{i:02d}", "coverage_edges": 100,
                                     "coverage_path": "historical.csv", "coverage_sha256": "oldcsv"}
                                    for i in range(10)] for arm in ("baseline", "optimized")}}
    replay = {"baseline_binary_sha256": "reference", "trials": [
        {"arm": arm, "trial": f"trial_{i:02d}", "edge_count": 101 if arm == "optimized" else 100,
         "historical_edge_count": 100, "input_rows_match_historical": True,
         "edges_path": "edges.json.gz", "edges_sha256": "newset",
         "result_path": "result.json", "result_sha256": "newresult"}
        for arm in ("baseline", "optimized") for i in range(10)]}
    return original, replay


def test_fresh_coverage_uses_observed_sets_preserves_history_and_executions():
    original, replay = evidence()
    row = refresh.refresh_row(original, replay, 42)
    assert row["coverage"]["baseline_median"] == 100
    assert row["coverage"]["optimized_median"] == 101
    assert row["historical_coverage"] == {"historical": True}
    assert row["executions"] == original["executions"]
    assert len(row["historical_replay_differences"]) == 10
    assert row["per_trial"]["optimized"][0]["historical_coverage_edges"] == 100
    assert original["per_trial"]["optimized"][0]["coverage_edges"] == 100
    assert original["coverage"] == {"historical": True}


@pytest.mark.parametrize("change,match", [
    (lambda r: r["trials"].pop(), "ten unique"),
    (lambda r: r["trials"][0].update(input_rows_match_historical=False), "input-row"),
    (lambda r: r["trials"][0].update(historical_edge_count=99), "provenance"),
    (lambda r: r.update(baseline_binary_sha256="other"), "reference binary"),
])
def test_fresh_refresh_rejects_incomplete_or_unbound_measurements(change, match):
    original, replay = evidence()
    change(replay)
    with pytest.raises(ValueError, match=match):
        refresh.refresh_row(original, replay, 42)
