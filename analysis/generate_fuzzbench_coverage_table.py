#!/usr/bin/env python3
"""Render uncharged trial medians and genuine pooled-arm exclusive edge counts.

B_E and O_E are unions of reference-binary edge IDs over ten trials per arm.
The final columns count B_E setminus O_E and O_E setminus B_E. Fresh complete
replay identities are mandatory; median-count subtraction is never substituted.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
from decimal import Decimal, ROUND_HALF_UP
import json
from pathlib import Path


def significant(value, signed=False):
    """Three significant decimal digits, including a fixed half-up tie rule."""
    value = Decimal(str(value))
    if value == 0:
        return "0.00"
    quantum = Decimal(1).scaleb(value.copy_abs().adjusted() - 2)
    rounded = value.quantize(quantum, rounding=ROUND_HALF_UP)
    text = format(rounded, "f")
    return "+" + text if signed and rounded > 0 else text


def count(value):
    return format(Decimal(str(value)).normalize(), "f")


def latex_id(value):
    return value.replace("_", r"\_")


def fixed_corpus_benchmarks(benchmarks):
    """Protocol notices follow campaign metadata, not the benchmark's name."""
    return {r["benchmark"] for r in benchmarks
            if r.get("campaign_protocol", {}).get("fixed_mutation_corpus") is True}


def mutation_protocol_note(benchmarks):
    if fixed_corpus_benchmarks(benchmarks):
        return (r"$\dagger$ Marked campaigns reused a fixed optimizer mutation corpus; "
                r"the exact recorded toolchain and protocol are retained in the source JSON.")
    if all(r.get("campaign_protocol", {}).get("fixed_mutation_corpus") is False for r in benchmarks):
        return (r"All selected campaigns record refreshed optimizer mutation corpora; "
                r"their benchmark-specific toolchains and sanitizer settings are retained in the source JSON.")
    return r"Recorded campaign toolchains and mutation-corpus policies are retained in the source JSON."


def load_exclusive_sets(path, benchmarks, document):
    summary = json.loads(path.read_text())
    if summary.get("measurement_mode") != "uncharged" or summary.get("replay_count") != 560:
        raise ValueError("exclusive edges require all 560 complete uncharged reference replays")
    binding = document.get("edge_set_summary", {})
    if (document.get("coverage_measurement") != "retained_fresh_edge_sets"
            or binding.get("sha256") != hashlib.sha256(path.read_bytes()).hexdigest()
            or binding.get("plan_sha256") != summary.get("plan_sha256")):
        raise ValueError("coverage statistics must be bound to the same retained fresh edge sets")
    rows = summary["benchmarks"]
    by_id = {row["benchmark"]: row for row in rows}
    if len(rows) != 28 or len(by_id) != 28 or set(by_id) != {row["benchmark"] for row in benchmarks}:
        raise ValueError("exclusive edge set does not match the 28 selected benchmarks")
    for original in benchmarks:
        row = by_id[original["benchmark"]]
        if row["baseline_binary_sha256"] != original["reference_binary"]["sha256"]:
            raise ValueError("exclusive sets and coverage medians lack the same reference binary")
        if row.get("trials_per_arm") != 10 or len(row["trials"]) != 20:
            raise ValueError("exclusive sets require ten trials per arm")
        for arm in ("baseline", "optimized"):
            trials = sorted((t for t in row["trials"] if t["arm"] == arm), key=lambda t: t["trial"])
            if [t["trial"] for t in trials] != [f"trial_{i:02d}" for i in range(10)]:
                raise ValueError("duplicate or missing replay trials")
            if any(t["input_rows_match_historical"] is not True for t in trials):
                raise ValueError("unresolved input-row mismatch")
            if [t["edge_count"] for t in trials] != original["coverage"][arm+"_per_trial"]:
                raise ValueError("coverage distributions disagree with retained replay counts")
        parts = {}
        for name in ("baseline_union", "optimized_union", "shared", "baseline_only", "optimized_only", "either_arm"):
            descriptor = row["sets"][name]
            artifact = path.parent / row["benchmark"] / f"{name}.json.gz"
            if hashlib.sha256(artifact.read_bytes()).hexdigest() != descriptor["sha256"]:
                raise ValueError(f"exclusive edge artifact hash mismatch: {artifact}")
            with gzip.open(artifact, "rt") as stream:
                values = json.load(stream)
            if any(type(value) is not int or value < 0 for value in values) or values != sorted(set(values)):
                raise ValueError(f"invalid edge identities: {artifact}")
            parts[name] = set(values)
            if len(values) != descriptor["count"]:
                raise ValueError(f"exclusive edge artifact count mismatch: {artifact}")
        b, o = parts["baseline_union"], parts["optimized_union"]
        if (parts["baseline_only"] != b-o or parts["optimized_only"] != o-b
                or parts["shared"] != b&o or parts["either_arm"] != b|o):
            raise ValueError("saved edge sets do not obey set algebra")
        if row["baseline_only_edges"] != len(b-o) or row["optimized_only_edges"] != len(o-b):
            raise ValueError("exclusive summary counts disagree with edge identities")
        if row["shared_edges"] != len(b&o):
            raise ValueError("shared summary count disagrees with edge identities")
    return by_id


def generate(source, output, edge_sets=None):
    document = json.loads(source.read_text())
    if document.get("measurement_mode") != "uncharged" or document.get("optimizer_cpu_time_charged") is not False:
        raise ValueError("only explicitly uncharged source data are accepted")
    benchmarks = document["benchmarks"]
    if len(benchmarks) != 28 or len({r["benchmark"] for r in benchmarks}) != 28:
        raise ValueError("expected exactly the 28 unique author-selected benchmarks")
    if edge_sets is None:
        raise ValueError("actual replay edge sets are required; count differences are not exclusive edges")
    exclusives = load_exclusive_sets(edge_sets, benchmarks, document)
    fixed_corpus = fixed_corpus_benchmarks(benchmarks)
    output.mkdir(parents=True, exist_ok=True)
    tex = [
        r"% Generated by analysis/generate_fuzzbench_coverage_table.py; requires \usepackage{booktabs}.",
        r"% B_E and O_E are pooled reference-binary edge-ID SETS across ten trials per arm.",
        r"\begin{table*}[t]", r"\centering",
        r"\caption{Uncharged results for 28 FuzzBench-derived benchmarks: 10 trials per arm, "
        r"nominally 24\,h, AFL++, and one fuzzing core per trial. Optimizer CPU time is not charged "
        r"to the optimized arm. Coverage is the median edge count obtained by replaying "
        r"each trial's final saved queue on the same baseline binary in a fresh retained replay.}",
        r"\label{tab:fuzzbench-coverage-uncharged-exclusive}", r"{\scriptsize",
        r"\setlength{\tabcolsep}{3pt}", r"\renewcommand{\arraystretch}{1.15}",
        r"\begin{tabular}{@{}llrrrrrr@{}}", r"\toprule",
        r"Benchmark & Type & \shortstack{Baseline coverage\\($10^3$ edges)} & "
        r"\shortstack{Optimized coverage\\($10^3$ edges)} & "
        r"\shortstack{Coverage\\$\Delta$ (\%)} & \shortstack{Executions\\O/B} & "
        r"\shortstack{Baseline-only\\$|B_E\setminus O_E|$} & \shortstack{Optimized-only\\$|O_E\setminus B_E|$} \\",
        r"\midrule",
    ]
    flat, previous = [], None
    for row in benchmarks:
        if row["type"] != previous:
            if previous:
                tex.append(r"\midrule")
            previous = row["type"]
        c, e = row["coverage"], row["executions"]
        unique = exclusives[row["benchmark"]]
        b, o = Decimal(str(c["baseline_median"])), Decimal(str(c["optimized_median"]))
        if row["trials_per_arm"] != 10:
            raise ValueError("each arm must have ten trials")
        change = (o / b - 1) * 100
        ratio = Decimal(str(e["optimized_median"])) / Decimal(str(e["baseline_median"]))
        cb, co = significant(b / 1000), significant(o / 1000)
        significant_coverage = c["p_two_sided_mwu"] < .05
        if significant_coverage:
            if o > b:
                co = r"\textbf{" + co + "}"
            elif b > o:
                cb = r"\textbf{" + cb + "}"
        identifier = r"\texttt{" + latex_id(row["benchmark"]) + "}"
        if row["benchmark"] in fixed_corpus:
            identifier += r"$^{\dagger}$"
        tex.append(f"{identifier} & {row['type'].capitalize()} & {cb} & {co} & "
                   f"{significant(change, signed=True)} & {significant(ratio)}$\\times$ & "
                   f"{unique['baseline_only_edges']} & {unique['optimized_only_edges']} " + r"\\")
        flat.append({"benchmark": row["benchmark"], "type": row["type"],
                     "baseline_median_edges": count(b), "optimized_median_edges": count(o),
                     "baseline_only_edges": unique["baseline_only_edges"],
                     "optimized_only_edges": unique["optimized_only_edges"],
                     "baseline_union_edges": unique["sets"]["baseline_union"]["count"],
                     "optimized_union_edges": unique["sets"]["optimized_union"]["count"],
                     "shared_edges": unique["shared_edges"],
                     "coverage_change_pct": str(change), "executions_ratio": str(ratio),
                     "coverage_p_unadjusted": c["p_two_sided_mwu"],
                     "coverage_p_holm_28": c["p_holm_28"],
                     "bold_unadjusted": significant_coverage,
                     "difference_semantics": "true set differences of pooled-arm edge ID unions across ten trials each",
                     "experiment": row["experiment"], "source_host": row["host"]})
    tex += [r"\bottomrule", r"\end{tabular}}", r"\par\smallskip",
        r"\begin{minipage}{\textwidth}\footnotesize",
        r"All coverage columns use the same fresh retained replays. Fixed-input replay "
        r"can vary; deviations from historical counts are retained in the audit. "
        r"Both arms of each benchmark use one replay host and runtime image; replay "
        r"CPU models vary across benchmarks and are recorded in the audit. "
        r"Edge identities are instrumented map IDs. The coverage columns are medians "
        r"of ten per-trial counts. For the final two "
        r"columns, $B_E$ and $O_E$ are unions of reference-binary edge IDs across all "
        r"ten baseline and optimized trials, respectively. Baseline-only and optimized-only "
        r"are integer set-difference cardinalities, in raw edges; they use pooled unions "
        r"rather than the per-trial medians. Their sum counts edges found by exactly one arm. "
        r"Bold tests apply only to per-trial coverage distributions, not the pooled counts. "
        r"Coverage $\Delta$ is the percentage change between arm median counts. "
        r"Executions O/B is the ratio of median "
        r"total recorded executions; values above one mean more recorded executions "
        r"in the optimized arm. This is not an isolated binary-speed measurement. "
        r"Real swap/restart downtime remains in recorded outcomes; no optimizer CPU-cost "
        r"penalty is applied. Actual shutdown times vary, so endpoints are campaign-end "
        r"rather than a strict common 86,400-second cutoff. "
        r"Bold denotes higher coverage under a two-sided Mann--Whitney U test with "
        r"unadjusted $p<0.05$; Holm-adjusted values across 28 tests are reported in the CSV. "
        r"The first four numeric columns use three significant digits with decimal "
        r"half-up rounding; calculations and the final two columns use unrounded values. "
        + mutation_protocol_note(benchmarks),
        r"\end{minipage}", r"\end{table*}"]
    path = output / "fuzzbench_results_uncharged_exclusive_edges.tex"
    path.write_text("\n".join(tex) + "\n")
    csv_path = path.with_suffix(".csv")
    with csv_path.open("w") as stream:
        writer = csv.DictWriter(stream, fieldnames=flat[0].keys())
        writer.writeheader()
        writer.writerows(flat)
    print(f"Wrote {path} and {csv_path} (28 rows; true pooled-arm exclusive edge counts).")
    return flat


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    directory = Path(__file__).resolve().parents[1] / "data/paper"
    parser.add_argument("--source", type=Path, default=directory / "fuzzbench_results_uncharged_fresh_replay.json")
    parser.add_argument("--out-dir", type=Path, default=directory)
    parser.add_argument("--edge-sets", type=Path, default=directory / "edge_sets/results/exclusive_edge_summary.json")
    args = parser.parse_args()
    generate(args.source, args.out_dir, args.edge_sets)


if __name__ == "__main__":
    main()
