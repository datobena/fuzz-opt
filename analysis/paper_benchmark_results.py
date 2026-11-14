#!/usr/bin/env python3
"""Collect read-only campaign evidence and produce the paper's benchmark table.

Fetch: python3 analysis/paper_benchmark_results.py --fetch
Render: python3 analysis/paper_benchmark_results.py
The collector runs over SSH using the standard library only; it never launches
fuzzers, rebuilds, changes remote files, or reads project source trees.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
from pathlib import Path
import shlex
import subprocess
import sys


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_json(path, default=None):
    return json.loads(path.read_text()) if path.exists() else default


def stats_file(path):
    return {k.strip(): v.strip() for line in path.read_text().splitlines()
            for k, sep, v in [line.partition(":")] if sep}


def curve_evidence(path):
    """Keep independent per-trial endpoints, plus the exact CSV fingerprint."""
    rows = list(csv.DictReader(path.open()))
    if not rows:
        raise ValueError(f"empty coverage curve: {path}")
    before = [r for r in rows if float(r["time_s"]) <= 86400]
    return {"path": str(path), "sha256": digest(path), "rows": len(rows),
            "first": rows[0], "last": rows[-1],
            "at_or_before_86400_afl_seconds": before[-1] if before else None,
            "monotone_edges": all(int(a["cumulative_edges"]) <= int(b["cumulative_edges"])
                                  for a, b in zip(rows, rows[1:]))}


def plot_evidence(path):
    """Read named columns: execs_per_sec and total_execs are adjacent columns."""
    lines = path.read_text().splitlines()
    if not lines:
        return {}
    header = [s.strip() for s in lines[0].lstrip("# ").split(",")]
    if "total_execs" not in header:
        return {"path": str(path), "error": "total_execs column missing", "header": header}
    ti, ei = header.index("relative_time"), header.index("total_execs")
    points = []
    for line in lines[1:]:
        if not line or line.startswith("#"):
            continue
        values = [s.strip() for s in line.split(",")]
        try:
            points.append((float(values[ti]), int(values[ei])))
        except (ValueError, IndexError):
            continue
    return {"path": str(path), "sha256": digest(path), "header": header,
            "rows": len(points), "first": points[0] if points else None,
            "last": points[-1] if points else None,
            "execution_counter_decreases": sum(b[1] < a[1] for a, b in zip(points, points[1:])),
            "relative_time_decreases": sum(b[0] < a[0] for a, b in zip(points, points[1:]))}


def collect(root, selections):
    result = {"root": str(root), "collected_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
              "campaigns": []}
    for selection in selections:
        exp = root / "results" / selection["experiment"]
        targets = list(exp.glob(f"*-fuzzbench-{selection['local_id']}"))
        if len(targets) != 1:
            raise ValueError(f"expected one target in {exp}, got {targets}")
        target = targets[0]
        campaign = {"selection": selection, "target_dir": str(target),
                    "state": read_json(exp / "state.json"), "trials": {}}
        # Official trial_results are a second, independent serialization of the
        # final counters. Do not store their large, irrelevant AFL edge series.
        trial_results = read_json(exp / "trial_results.json", [])
        campaign["trial_results_path"] = str(exp / "trial_results.json")
        campaign["trial_results_sha256"] = digest(exp / "trial_results.json")
        campaign["trial_results_scalars"] = {
            r["trial"]: {k: v for k, v in r.get("final_stats", {}).items()
                         if not isinstance(v, (list, dict))} for r in trial_results}
        for family in ("coverage_growth_eval", "coverage_growth"):
            curves = root / family / selection["experiment"] / target.name
            if len(list(curves.glob("*_trial_*.csv"))) == 20:
                break
        campaign["coverage_family"] = family
        campaign["coverage_dir"] = str(curves)
        for arm in ("baseline", "optimized"):
            trials = []
            for trial in sorted((target / arm).glob("trial_*")):
                metadata = read_json(trial / "metadata.json", {})
                fs = trial / "afl_out/default/fuzzer_stats"
                curve = curves / f"{arm}_{trial.name}.csv"
                record = {"trial": trial.name, "metadata_path": str(trial / "metadata.json"),
                          "metadata": {k: v for k, v in metadata.items()
                                       if not isinstance(v, (dict, list))},
                          "metadata_final_stats": {k: v for k, v in metadata.get("final_stats", {}).items()
                                                   if not isinstance(v, (dict, list))},
                          "fuzzer_stats_path": str(fs),
                          "fuzzer_stats": stats_file(fs) if fs.exists() else None,
                          "fuzzer_stats_sha256": digest(fs) if fs.exists() else None,
                          "coverage": curve_evidence(curve) if curve.exists() else None}
                pd = trial / "afl_out/default/plot_data"
                record["plot_data"] = plot_evidence(pd) if pd.exists() else None
                timeline = target / "optimized/online/trials" / trial.name / "swap_timeline.json"
                if arm == "optimized":
                    record["swap_timeline"] = read_json(timeline, [])
                trials.append(record)
            campaign["trials"][arm] = trials
        binary = target / "baseline/bin" / selection["fuzz_target"]
        campaign["baseline_binary"] = {"path": str(binary), "sha256": digest(binary)}
        provenance_path = target / "optimized/online/campaign_provenance.json"
        provenance = read_json(provenance_path, {})
        campaign["campaign_provenance"] = provenance
        campaign["rounds"] = []
        for path in sorted((target / "optimized/online/trials").glob("trial_*/iter_*/round_provenance.json")):
            row = read_json(path)
            campaign["rounds"].append({"trial": path.parent.parent.name,
                **{k: row.get(k) for k in ("iter", "outcome", "speedup", "prebuild_stage", "prebuild_failure")}})
        logs = exp / "analysis_logs"
        campaign["analysis_logs"] = {
            path.name: path.read_text(errors="replace")
            for path in logs.glob("*.log") if path.stat().st_size < 200000}
        campaign["summary_stats"] = read_json(exp / "summary_stats.json")
        campaign["dedup_crashes"] = read_json(exp / "dedup_crashes.json")
        result["campaigns"].append(campaign)
    return result


def fetch(selection, output):
    from concurrent.futures import ThreadPoolExecutor
    output.mkdir(parents=True, exist_ok=True)
    source = Path(__file__).read_text()

    def one(host_root):
        host, root = host_root
        rows = [r for r in selection["benchmarks"] if r["host"] == host]
        remote = shlex.join(["python3", "-", "--collect", "--root", root,
                             "--selection-json", json.dumps(rows)])
        process = subprocess.run(["ssh", "-C", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
                                  host, remote], input=source, capture_output=True, text=True,
                                 timeout=600, check=True)
        data = json.loads(process.stdout)
        path = output / f"{host}.json.gz"
        with gzip.open(path, "wt") as stream:
            json.dump(data, stream, indent=2)
        print(f"Collected {len(data['campaigns'])} campaigns from {host}: {path}")
    with ThreadPoolExecutor(max_workers=len(selection["hosts"])) as pool:
        list(pool.map(one, selection["hosts"].items()))


def holm(pvalues):
    """Holm correction within one metric's full 28-benchmark family."""
    order = sorted(range(len(pvalues)), key=lambda i: pvalues[i])
    adjusted, previous = [0.0] * len(pvalues), 0.0
    for rank, i in enumerate(order):
        previous = min(1.0, max(previous, (len(pvalues) - rank) * pvalues[i]))
        adjusted[i] = previous
    return adjusted


def comparison(baseline, optimized, seed):
    import numpy as np
    from scipy.stats import mannwhitneyu
    b, o = np.array(baseline, dtype=float), np.array(optimized, dtype=float)
    if len(b) != 10 or len(o) != 10 or np.median(b) <= 0:
        raise ValueError("expected 10 trials per arm and a positive baseline median")
    rng = np.random.default_rng(seed)
    boot_b = np.median(rng.choice(b, (10000, len(b)), replace=True), axis=1)
    boot_o = np.median(rng.choice(o, (10000, len(o)), replace=True), axis=1)
    ratio = float(np.median(o) / np.median(b))
    lo, hi = np.percentile(boot_o / boot_b, [2.5, 97.5])
    return {"baseline_per_trial": baseline, "optimized_per_trial": optimized,
            "baseline_median": float(np.median(b)), "optimized_median": float(np.median(o)),
            "ratio": ratio, "change_pct": 100 * (ratio - 1),
            "ratio_ci95": [float(lo), float(hi)],
            "change_pct_ci95": [float(100 * (lo - 1)), float(100 * (hi - 1))],
            "p_two_sided_mwu": float(mannwhitneyu(o, b, alternative="two-sided",
                                                 method="asymptotic").pvalue),
            "a12_optimized_higher": float(np.mean(o[:, None] > b[None, :])
                                          + 0.5 * np.mean(o[:, None] == b[None, :]))}


def number(value):
    return f"{value:,.1f}" if value % 1 else f"{int(value):,}"


def pct(value):
    return "0.00" if abs(value) < .005 else f"{value:+.2f}"


def format_pvalue(value):
    return "$<0.001$" if value < .001 else f"{value:.3f}"


def latex(text):
    return text.replace("\\", r"\textbackslash{}").replace("_", r"\_").replace("%", r"\%")


def require_campaign_selection(campaign, selected):
    for field, expected in selected.items():
        if campaign["selection"].get(field) != expected:
            raise ValueError(f"selected campaign {field} does not match raw source: {selected['benchmark']}")


def render(selection, directory):
    campaigns = {}
    for path in sorted((directory / "raw").glob("*.json.gz")):
        with gzip.open(path, "rt") as stream:
            for campaign in json.load(stream)["campaigns"]:
                campaigns[campaign["selection"]["benchmark"]] = campaign
    rows, audit = [], []
    for i, selected in enumerate(selection["benchmarks"]):
        campaign = campaigns[selected["benchmark"]]
        require_campaign_selection(campaign, selected)
        if campaign["state"].get("success") is not True:
            raise ValueError(f"campaign did not complete: {selected['experiment']}")
        values = {"coverage": {}, "executions": {}}
        durations, issues, trials = {}, [], {}
        for arm in ("baseline", "optimized"):
            group = campaign["trials"][arm]
            if len(group) != 10:
                raise ValueError(f"expected 10 trials in {selected['experiment']} {arm}")
            values["coverage"][arm], values["executions"][arm], trials[arm] = [], [], []
            wall, run = [], []
            for trial in group:
                fs, metadata, curve = trial["fuzzer_stats"], trial["metadata"], trial["coverage"]
                if not curve or not curve["monotone_edges"]:
                    raise ValueError(f"missing/nonmonotone replay: {selected['benchmark']} {arm} {trial['trial']}")
                count = int(fs["execs_done"])
                official = campaign["trial_results_scalars"][metadata["trial_name"]]["total_execs"]
                if count != int(official) or count != int(trial["metadata_final_stats"]["total_execs"]):
                    raise ValueError(f"execution source mismatch: {metadata['trial_name']}")
                if metadata["duration_seconds"] != 86400:
                    raise ValueError(f"not a nominal 24-hour trial: {metadata['trial_name']}")
                values["coverage"][arm].append(int(curve["last"]["cumulative_edges"]))
                values["executions"][arm].append(count)
                wall.append(metadata["end_time"] - metadata["start_time"])
                run.append(int(fs["run_time"]))
                trials[arm].append({"trial": trial["trial"], "execs": count,
                                    "coverage_edges": int(curve["last"]["cumulative_edges"]),
                                    "coverage_path": curve["path"], "coverage_sha256": curve["sha256"],
                                    "fuzzer_stats_path": trial["fuzzer_stats_path"],
                                    "fuzzer_stats_sha256": trial["fuzzer_stats_sha256"],
                                    "run_time_s": int(fs["run_time"]),
                                    "wall_duration_s": wall[-1]})
            durations[arm] = {"wall_min_s": min(wall), "wall_max_s": max(wall),
                              "run_min_s": min(run), "run_max_s": max(run)}
        provenance = campaign["campaign_provenance"]
        if provenance.get("design", {}).get("fixed_mutation_corpus"):
            issues.append("This campaign used a fixed mutation corpus; other selected campaigns refresh it.")
        if selected["project"] == "php-src" and selected["type"] == "bug":
            issues.append("Documented persistent-process restart confound: observed execution ratio includes restart effects.")
        if selected["benchmark"] == "mbedtls_fuzz_dtlsclient_7c6b0e":
            issues.append("Target bug is a memory leak not detectable by the live AFL configuration; bug rate needs separate leak-enabled replay.")
        row = {**selected, "trials_per_arm": 10, "reference_binary": campaign["baseline_binary"],
               "coverage_family": campaign["coverage_family"], "durations": durations,
               "campaign_protocol": {
                   "fixed_mutation_corpus": provenance.get("design", {}).get("fixed_mutation_corpus"),
                   "image": provenance.get("baseline_toolchain", {}).get("image"),
                   "image_id": provenance.get("baseline_toolchain", {}).get("image_id"),
                   "compiler_markers": provenance.get("baseline_toolchain", {}).get("compilers", []),
                   "fuzzbench": provenance.get("baseline_toolchain", {}).get("fuzzbench"),
               },
               "coverage": comparison(**values["coverage"], seed=20261108 + i),
               "executions": comparison(**values["executions"], seed=20261208 + i),
               "rounds": len(campaign["rounds"]),
               "rounds_kept": sum(r["outcome"] == "kept" for r in campaign["rounds"]),
               "optimizer": provenance.get("optimizer"), "per_trial": trials, "caveats": issues}
        rows.append(row)
        audit.append(f"- **{selected['project']} ({selected['type']})**: `{selected['host']}:"
                     f"{selected['experiment']}`; `{campaign['coverage_family']}`; "
                     f"baseline/optimized active seconds {durations['baseline']['run_min_s']}–"
                     f"{durations['baseline']['run_max_s']} / {durations['optimized']['run_min_s']}–"
                     f"{durations['optimized']['run_max_s']}; {row['rounds_kept']}/{row['rounds']} rounds kept."
                     + (" " + " ".join(issues) if issues else ""))
    for metric in ("coverage", "executions"):
        adjusted = holm([row[metric]["p_two_sided_mwu"] for row in rows])
        for row, pvalue in zip(rows, adjusted):
            row[metric]["p_holm_28"] = pvalue
    document = {"selection": selection, "measurement_mode": "uncharged",
                "optimizer_cpu_time_charged": False,
                "metric_definition":
                "Final trial endpoints of completed nominal 24-hour campaigns, 10 independent trials per arm. "
                "Both corpora replayed on the same unmodified baseline binary within each benchmark. "
                "Execution counts are cumulative fuzzer_stats.execs_done, cross-checked against metadata "
                "and trial_results.json; ratios are ratios of arm medians. No optimizer CPU charge. "
                "Actual wall/active durations are retained; these are not reconstructed exact-86400-second endpoints.",
                "uncertainty": "10000 independent bootstrap resamples of arm medians, percentile 95% CI; "
                               "two-sided asymptotic Mann-Whitney U, Holm-adjusted across 28 benchmarks separately per metric; "
                               "CIs are pointwise, not multiple-comparison-adjusted.",
                "benchmarks": rows}
    (directory / "fuzzbench_results_uncharged.json").write_text(json.dumps(document, indent=2) + "\n")
    flat = []
    for row in rows:
        item = {key: row[key] for key in ("project", "type", "benchmark", "experiment", "host", "trials_per_arm")}
        item["measurement_mode"] = "uncharged"
        for metric in ("coverage", "executions"):
            item.update({metric + "_" + key: value for key, value in row[metric].items()
                         if not isinstance(value, list)})
            for name in ("ratio_ci95", "change_pct_ci95"):
                item[metric + "_" + name + "_low"], item[metric + "_" + name + "_high"] = row[metric][name]
        item["caveats"] = " ".join(row["caveats"])
        flat.append(item)
    with (directory / "fuzzbench_results_uncharged.csv").open("w") as stream:
        writer = csv.DictWriter(stream, fieldnames=flat[0].keys())
        writer.writeheader()
        writer.writerows(flat)
    md = ["# FuzzBench per-benchmark results (uncharged)", "", document["metric_definition"], "",
          "Coverage delta = 100 × (optimized median / baseline median − 1). "
          "Executions ratio = optimized median / baseline median. Decreases are retained.", "",
          "| Type | Project | Baseline edges | Optimized edges | Coverage Δ | Executions ratio |",
          "|---|---|---:|---:|---:|---:|"]
    tex = [r"% Generated by analysis/paper_benchmark_results.py; source runs in data/paper/fuzzbench_completed_runs.json.",
           r"\begin{table*}[t]", r"\centering", r"\scriptsize", r"\renewcommand{\arraystretch}{1.1}",
           r"\setlength{\tabcolsep}{3pt}", r"\begin{tabular}{@{}llrrrr@{}}", r"\hline",
           r"\textbf{Project} & \textbf{FuzzBench benchmark ID} & \textbf{Cov. B} & \textbf{Cov. O} & \textbf{Cov. $\Delta$ (\%)} & \textbf{Exec. O/B} \\",
           r"\hline"]
    previous = None
    for row in rows:
        c, e = row["coverage"], row["executions"]
        md.append(f"| {row['type']} | {row['project']} | {number(c['baseline_median'])} | "
                  f"{number(c['optimized_median'])} | {pct(c['change_pct'])}% | {e['ratio']:.2f}× |")
        if row["type"] != previous:
            if previous:
                tex.append(r"\hline")
            title, count = ("Bug", 6) if row["type"] == "bug" else ("Coverage", 22)
            tex.append(r"\multicolumn{6}{@{}l}{\textit{" + f"{title} benchmarks ({count})" + r"}} \\")
            previous = row["type"]
        tex.append(f"{latex(row['project'])} & \\texttt{{{latex(row['benchmark'])}}} & "
                   f"{number(c['baseline_median'])} & {number(c['optimized_median'])} & "
                   f"{pct(c['change_pct'])} & ${e['ratio']:.2f}\\times$ " + r"\\")
    tex.extend([r"\hline", r"\end{tabular}",
        r"\caption{Uncharged final results of nominal 24-hour campaigns (10 trials per arm). "
        r"B and O denote baseline and optimized arm medians. Coverage is edge coverage from "
        r"replaying both corpora on the same baseline binary. Execution ratios use cumulative "
        r"executions over the whole trial and include restart effects; optimizer CPU cost is not charged. "
        r"Actual shutdown times vary slightly; these are final campaign endpoints.}",
        r"\label{tab:fuzzbench-results-uncharged}", r"\end{table*}"])
    (directory / "fuzzbench_results_uncharged.tex").write_text("\n".join(tex) + "\n")
    stats_tex = [r"\begin{table*}[t]", r"\centering", r"\scriptsize",
                 r"\renewcommand{\arraystretch}{1.1}", r"\begin{tabular}{@{}lrrrr@{}}", r"\hline",
                 r"\textbf{Project} & \textbf{Cov. $\Delta$ [95\% CI]} & \textbf{Exec. O/B [95\% CI]} & \textbf{Cov. $p_H$} & \textbf{Exec. $p_H$} \\",
                 r"\hline"]
    previous = None
    for row in rows:
        if row["type"] != previous:
            if previous:
                stats_tex.append(r"\hline")
            group = "Bug" if row["type"] == "bug" else "Coverage"
            stats_tex.append(r"\multicolumn{5}{@{}l}{\textit{" + group + r" benchmarks}} \\")
            previous = row["type"]
        c, e = row["coverage"], row["executions"]
        cl, ch = c["change_pct_ci95"]
        el, eh = e["ratio_ci95"]
        stats_tex.append(f"{latex(row['project'])} & {pct(c['change_pct'])} [{pct(cl)}, {pct(ch)}] & "
                         f"{e['ratio']:.2f} [{el:.2f}, {eh:.2f}] & "
                         f"{format_pvalue(c['p_holm_28'])} & {format_pvalue(e['p_holm_28'])} " + r"\\")
    stats_tex.extend([r"\hline", r"\end{tabular}",
        r"\caption{Uncharged per-benchmark uncertainty. Coverage differences are percentages; "
        r"execution ratios compare optimized to baseline medians. Pointwise percentile 95\% "
        r"confidence intervals use 10,000 independent bootstrap resamples. $p_H$ denotes "
        r"two-sided Mann--Whitney U p-values, Holm-adjusted across 28 benchmarks separately "
        r"for coverage and executions. Confidence intervals are not multiplicity-adjusted.}",
        r"\label{tab:fuzzbench-uncharged-statistics}", r"\end{table*}"])
    (directory / "fuzzbench_results_uncharged_stats.tex").write_text("\n".join(stats_tex) + "\n")
    md.extend(["", "The CSV/JSON include per-trial data, 95% bootstrap confidence intervals, "
               "effect sizes, unadjusted p-values and Holm-adjusted p-values. " + document["uncertainty"],
               "", "## Source audit and limitations", "",
               "All 560 final execution counters agree exactly across fuzzer_stats, metadata.json, "
               "and trial_results.json. All 560 coverage curves are present and monotone. "
               "Coverage families and mutation-corpus policies are retained per selected campaign in JSON.",
               "", "Campaign selection is explicit in the manifest, including author-requested corrections and the "
               "second stb run after the header symbolization fix. Earlier failed/aborted runs are excluded. "
               "Systemd is outside the author's 28-row list and its campaign failed setup. "
               "Full benchmark IDs and explicit source-run mapping are in the CSV and selection JSON.",
               "", "Reported execution gains describe the entire optimization system on its evolving inputs. "
               "They do not isolate source-code speedup from restart effects or corpus differences. "
               "Optimizer CPU cost is excluded. No new experiments or replays were run to generate this table.",
               "", "Target-bug success rates/time-to-bug are not inferred from generic saved-crash counts. "
               "The collected snapshots contain target-specific dedup summaries only for bloaty and php-src; "
               "the other four need verified bug classification (and mbedTLS needs leak-enabled replay).", "",
               *audit, "", "## Reproduce", "", "```sh",
               "python3 analysis/paper_benchmark_results.py --fetch",
               "python3 analysis/paper_benchmark_results.py", "```"])
    (directory / "fuzzbench_results_uncharged.md").write_text("\n".join(md) + "\n")
    print(f"Wrote {len(rows)} benchmark rows to {directory}/fuzzbench_results_uncharged.{{tex,md,csv,json}}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fetch", action="store_true")
    parser.add_argument("--collect", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--root", type=Path, help=argparse.SUPPRESS)
    parser.add_argument("--selection-json", help=argparse.SUPPRESS)
    parser.add_argument("--data-dir", type=Path,
                        default=Path(__file__).resolve().parents[1] / "data/paper")
    args = parser.parse_args()
    if args.collect:
        print(json.dumps(collect(args.root, json.loads(args.selection_json))))
        return
    selection = read_json(args.data_dir / "fuzzbench_completed_runs.json")
    if args.fetch:
        fetch(selection, args.data_dir / "raw")
    render(selection, args.data_dir)


if __name__ == "__main__":
    main()
