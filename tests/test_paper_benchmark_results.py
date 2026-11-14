import importlib.util
from pathlib import Path

import pytest


spec = importlib.util.spec_from_file_location(
    "paper_benchmark_results", Path(__file__).resolve().parents[1] / "analysis/paper_benchmark_results.py")
paper = importlib.util.module_from_spec(spec)
spec.loader.exec_module(paper)

table_spec = importlib.util.spec_from_file_location(
    "coverage_table", Path(__file__).resolve().parents[1] / "analysis/generate_fuzzbench_coverage_table.py")
table = importlib.util.module_from_spec(table_spec)
table_spec.loader.exec_module(table)


def test_execution_parser_uses_total_counter_not_adjacent_rate(tmp_path):
    path = tmp_path / "plot_data"
    path.write_text("# relative_time, execs_per_sec, total_execs\n"
                    "60, 20.5, 1000\n120, 10.25, 2000\n180, 30.0, 1900\n")
    evidence = paper.plot_evidence(path)
    assert evidence["first"] == (60.0, 1000)
    assert evidence["last"] == (180.0, 1900)
    assert evidence["execution_counter_decreases"] == 1


def test_curve_keeps_final_and_nominal_time_endpoint_separate(tmp_path):
    path = tmp_path / "coverage.csv"
    path.write_text("time_s,inputs,cumulative_edges\n0,1,10\n86000,2,20\n86500,3,30\n")
    evidence = paper.curve_evidence(path)
    assert evidence["last"]["cumulative_edges"] == "30"
    assert evidence["at_or_before_86400_afl_seconds"]["cumulative_edges"] == "20"
    assert evidence["monotone_edges"]


def test_coverage_regression_is_reported_as_negative():
    result = paper.comparison([100] * 10, [80] * 10, seed=1)
    assert result["ratio"] == .8
    assert result["change_pct"] == pytest.approx(-20)
    assert result["ratio_ci95"] == [.8, .8]
    assert result["a12_optimized_higher"] == 0


def test_holm_preserves_original_order_and_monotonic_adjustment():
    assert paper.holm([.01, .04, .03]) == pytest.approx([.03, .06, .06])


def test_comparison_requires_complete_trial_groups():
    with pytest.raises(ValueError, match="10 trials"):
        paper.comparison([100] * 9, [120] * 10, seed=1)


def test_table_rounding_is_explicit_at_decimal_halfway_values():
    assert table.significant("7.515") == "7.52"
    assert table.significant("1.695") == "1.70"
    assert table.significant("0.3845") == "0.385"
    assert table.significant("-0.26007802", signed=True) == "-0.260"


def test_median_count_format_keeps_half_edges_and_zero_clear():
    assert table.count("5.5") == "5.5"
    assert table.count("-8.0") == "-8"
    assert table.count("0.0") == "0"


def test_table_refuses_charged_results(tmp_path):
    source = tmp_path / "charged.json"
    source.write_text('{"measurement_mode":"charged","optimizer_cpu_time_charged":true}')
    with pytest.raises(ValueError, match="uncharged"):
        table.generate(source, tmp_path / "output")


def test_same_benchmark_cannot_silently_use_a_different_campaign():
    selected = {"benchmark": "harfbuzz_hb-shape-fuzzer_17863b", "experiment": "online-24h-c1-harfbuzz-20261023-0030", "host": "eval1"}
    campaign = {"selection": {**selected, "experiment": "online-24h-bug-harfbuzz"}}
    with pytest.raises(ValueError, match="selected campaign experiment"):
        paper.require_campaign_selection(campaign, selected)
    paper.require_campaign_selection({"selection": dict(selected)}, selected)


def test_harfbuzz_protocol_marker_follows_campaign_not_benchmark_name():
    row = {"benchmark": "harfbuzz_hb-shape-fuzzer_17863b", "campaign_protocol": {"fixed_mutation_corpus": True}}
    assert table.fixed_corpus_benchmarks([row]) == {row["benchmark"]}
    assert r"\dagger" in table.mutation_protocol_note([row])
    row["campaign_protocol"]["fixed_mutation_corpus"] = False
    assert table.fixed_corpus_benchmarks([row]) == set()
    assert r"\dagger" not in table.mutation_protocol_note([row])
    assert "refreshed" in table.mutation_protocol_note([row])


def test_missing_protocol_metadata_does_not_claim_refresh():
    assert "All selected" not in table.mutation_protocol_note([{"benchmark": "unknown"}])
