#!/usr/bin/env python3
"""Join observed baseline map IDs to final-binary function visibility.

Removed means absent symbol and absent matching inline DWARF, as classified by
the retained visibility analysis. It does not identify eliminated edge IDs or
establish that a fold caused a saved corpus to miss an input.
"""
import argparse
import csv
import gzip
import hashlib
import json
from pathlib import Path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    with (gzip.open(path, 'rt') if path.suffix == '.gz' else path.open()) as stream:
        return json.load(stream)


def edge_ids(record):
    path = Path(record['path'])
    if sha(path) != record['sha256']:
        raise ValueError(f'edge fingerprint mismatch: {path}')
    values = load(path)
    if values != sorted(set(values)) or len(values) != record['count']:
        raise ValueError(f'invalid edge identities: {path}')
    return set(values)


def analyze(mapping_path, visibility_path, summary_path, plan_path, selection_path, output):
    mapping, visibility, summary = map(load, (mapping_path, visibility_path, summary_path))
    if mapping['source_summary_sha256'] != sha(summary_path):
        raise ValueError('mapping does not match current edge summary')
    if visibility['selection_sha256'] != sha(selection_path):
        raise ValueError('visibility selection mismatch')
    if visibility['source_replay_plan_sha256'] != sha(plan_path):
        raise ValueError('visibility reference plan mismatch')
    records = {}
    for row in visibility['functions']:
        if row['status'] not in {'visible', 'removed', 'inlined', 'lost',
                                 'partially_hidden', 'uninstrumented_both'}:
            raise ValueError('unexpected visibility status')
        key = row['benchmark'], int(row['trial']), row['source_relative_file']
        records.setdefault(key, {}).setdefault(row['demangled'], []).append(row)
    mapped = {(r['benchmark'], r['edge_id']): r for r in mapping['rows']}
    if len(mapped) != len(mapping['rows']):
        raise ValueError('duplicate mapping identity')
    counts, details = [], []
    for benchmark in summary['benchmarks']:
        name = benchmark['benchmark']
        baseline = edge_ids(benchmark['sets']['baseline_union'])
        lost = edge_ids(benchmark['sets']['baseline_only'])
        totals = {'benchmark': name, 'baseline_ids': len(baseline),
                  'baseline_only_ids': len(lost)}
        for group in ('removed_in_any_final_variant', 'not_removed_in_all_final_variants',
                      'unknown', 'inlined_in_any_final_variant',
                      'lost_instrumentation_in_any_final_variant',
                      'partially_hidden_in_any_final_variant'):
            totals[group + '_baseline_ids'] = 0
            totals[group + '_baseline_only_ids'] = 0
        cache = {}
        for edge in sorted(baseline):
            mapped_row = mapped.get((name, edge))
            statuses = {}
            if mapped_row and mapped_row.get('status') == 'verified':
                if mapped_row['baseline_binary_sha256'] != benchmark['baseline_binary_sha256']:
                    raise ValueError('mapping baseline mismatch')
                file = mapped_row.get('source_relative_file')
                function = mapped_row.get('demangled_name')
                linkage = mapped_row.get('linkage_name')
                key = file, function, linkage
                if key not in cache:
                    found = {}
                    if file and function:
                        for trial in range(10):
                            candidates = records.get((name, trial, file), {}).get(function, [])
                            exact = [r for r in candidates if linkage and r['pgo_key'] in
                                     {linkage, Path(file).name + ':' + linkage}]
                            candidates = exact
                            if len(candidates) != 1:
                                continue
                            row = candidates[0]
                            if row['baseline_binary_sha256'] != benchmark['baseline_binary_sha256']:
                                raise ValueError('visibility baseline mismatch')
                            proof = visibility['proofs'][row['proof_id']]
                            if proof.get('baseline_matches_current_replay_plan') is not True:
                                raise ValueError('unbound visibility reference')
                            found[trial] = row['status']
                    cache[key] = found
                statuses = cache[key]
            removed = [t for t, s in statuses.items() if s == 'removed']
            classification = ('removed_in_any_final_variant' if removed else
                'not_removed_in_all_final_variants' if len(statuses) == 10 else 'unknown')
            groups = [classification]
            for status, group in (('inlined', 'inlined_in_any_final_variant'),
                                 ('lost', 'lost_instrumentation_in_any_final_variant'),
                                 ('partially_hidden', 'partially_hidden_in_any_final_variant')):
                if status in statuses.values():
                    groups.append(group)
            for group in groups:
                totals[group + '_baseline_ids'] += 1
                totals[group + '_baseline_only_ids'] += edge in lost
            if edge in lost:
                details.append({'benchmark': name, 'edge_id': edge,
                    'physical_function': mapped_row.get('demangled_name') if mapped_row else None,
                    'classification': classification, 'removed_final_variant_trials': removed,
                    'final_variant_status_by_trial': statuses})
        for group in ('removed_in_any_final_variant', 'not_removed_in_all_final_variants'):
            denominator = totals[group + '_baseline_ids']
            totals[group + '_observed_loss_rate'] = (
                totals[group + '_baseline_only_ids'] / denominator if denominator else None)
        counts.append(totals)
    result = {'definition': 'Observed baseline IDs in physical functions absent as symbols and inline DWARF in at least one final deployed variant.',
        'limitations': ['This is removed-function overlap, not an identified set of eliminated edge IDs.',
            'Final deployed variants do not represent every intermediate deployed variant.',
            'Removed/inlined/instrumentation-lost categories can overlap across different trials.',
            'Unknown mappings or function identities are not negative matches.',
            'No correlation coefficient, independence p-value or causal conclusion is reported.'],
        'inputs': {str(p): sha(p) for p in (mapping_path, visibility_path, summary_path, plan_path, selection_path)},
        'benchmarks': counts, 'baseline_only_edges': details}
    output.mkdir(parents=True, exist_ok=True)
    (output / 'removed_function_overlap.json').write_text(json.dumps(result, indent=2) + '\n')
    with (output / 'removed_function_overlap.csv').open('w') as stream:
        writer = csv.DictWriter(stream, fieldnames=counts[0].keys())
        writer.writeheader()
        writer.writerows(counts)
    return result


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1] / 'data/paper'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--mapping', type=Path, default=root / 'fold_edge_overlap/association_edge_functions.json')
    parser.add_argument('--visibility', type=Path, default=root / 'fold_edge_overlap/function_visibility_manifest.json.gz')
    parser.add_argument('--summary', type=Path, default=root / 'edge_sets/results/exclusive_edge_summary.json')
    parser.add_argument('--plan', type=Path, default=root / 'edge_sets/replay_plan.json')
    parser.add_argument('--selection', type=Path, default=root / 'fuzzbench_completed_runs.json')
    parser.add_argument('--output', type=Path, default=root / 'fold_edge_overlap')
    args = parser.parse_args()
    analyze(args.mapping, args.visibility, args.summary, args.plan, args.selection, args.output)
