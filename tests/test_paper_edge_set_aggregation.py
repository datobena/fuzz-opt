import gzip
import importlib.util
import json
from pathlib import Path

import pytest


spec = importlib.util.spec_from_file_location(
    "aggregate_paper_edge_sets",
    Path(__file__).resolve().parents[1] / "analysis/aggregate_paper_edge_sets.py")
aggregate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aggregate)


def test_equal_coverage_counts_can_have_edges_exclusive_to_both_arms():
    baseline, optimized = {1, 2, 3}, {2, 3, 4}
    assert len(baseline) - len(optimized) == 0
    parts = aggregate.set_parts(baseline, optimized)
    assert parts["baseline_only"] == {1}
    assert parts["optimized_only"] == {4}
    assert parts["shared"] == {2, 3}


def test_pooling_trials_is_a_union_and_does_not_double_count_edges():
    baseline = set().union({1, 2}, {2, 3}, {3})
    optimized = set().union({2, 4}, {4})
    parts = aggregate.set_parts(baseline, optimized)
    assert parts["baseline_union"] == {1, 2, 3}
    assert parts["baseline_only"] == {1, 3}
    assert parts["optimized_only"] == {4}
    assert parts["either_arm"] == {1, 2, 3, 4}


@pytest.mark.parametrize("values", [[1, 1], [2, 1], [True, 2], [1.0, 2], [-1, 2], ["1", 2]])
def test_identity_reader_rejects_ambiguous_or_invalid_sets(tmp_path, values):
    path = tmp_path / "edges.json.gz"
    with gzip.open(path, "wt") as stream:
        json.dump(values, stream)
    with pytest.raises(ValueError):
        aggregate.read_ids(path)


def test_retained_set_round_trips_with_exact_cardinality(tmp_path):
    path = tmp_path / "edges.json.gz"
    descriptor = aggregate.save_ids(path, {0, 5, 10001})
    assert descriptor["count"] == 3
    assert descriptor["sha256"] == aggregate.sha256(path)
    assert aggregate.read_ids(path) == {0, 5, 10001}


def test_publication_aggregate_refuses_partial_benchmark_set(tmp_path):
    plan = tmp_path / "plan.json"
    plan.write_text('{"jobs": []}')
    with pytest.raises(ValueError, match="all 28"):
        aggregate.aggregate(plan, tmp_path, tmp_path / "out")


def test_explicit_selection_checks_identities_not_just_count(tmp_path):
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"jobs": [{"benchmark": "a"}, {"benchmark": "b"}]}))
    with pytest.raises(ValueError, match="does not match explicit"):
        aggregate.aggregate(plan, tmp_path, tmp_path / "out",
                            expected_benchmarks=["a", "c"])


def test_explicit_selection_cannot_hide_duplicate_benchmark_ids(tmp_path):
    plan = tmp_path / "plan.json"
    plan.write_text(json.dumps({"jobs": [{"benchmark": "a"}]}))
    with pytest.raises(ValueError, match="nonempty and unique"):
        aggregate.aggregate(plan, tmp_path, tmp_path / "out",
                            expected_benchmarks=["a", "a"])
