#!/usr/bin/env python3
"""Describe verified edge overlap with deployed edited baseline owners.

This is a source-owner association, not a causal test or a semantic inventory
of folded-away callees. Unverified map numbering never becomes a negative match.
"""
import argparse
import csv
import gzip
import hashlib
import json
from pathlib import Path


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def ids(record):
    path = Path(record['path'])
    if digest(path) != record['sha256']:
        raise ValueError(f'edge-set fingerprint mismatch: {path}')
    with gzip.open(path, 'rt') as stream:
        values = json.load(stream)
    if values != sorted(set(values)) or len(values) != record['count']:
        raise ValueError(f'invalid edge set: {path}')
    return set(values)


def owner_matches(row, functions):
    """Require exact physical symbol identity; retain lexical ambiguity."""
    linkage = row.get('linkage_name')
    name = row.get('demangled_name')
    source = row.get('source_relative_file')
    line = row.get('line')
    candidates = [f for f in functions if f['source_relative_file'] == source
                  and isinstance(line, int) and f['start'] <= line <= f['end']]
    exact = [f for f in candidates if
             (linkage and linkage in (f.get('linkage_name'), f.get('pgo_name')))
             or (name and name == f.get('demangled_name'))]
    if exact:
        return exact, False
    # A location inside a changed range with a different spelling cannot safely
    # be called unchanged: templates, macros and compiler names can differ.
    symbol_candidates = [f for f in functions if
        (linkage and linkage in (f.get('linkage_name'), f.get('pgo_name')))
        or (name and name == f.get('demangled_name'))]
    return [], bool(candidates or symbol_candidates)


def analyze(mapping_path, manifest_path, summary_path, output):
    mapping = json.loads(mapping_path.read_text())
    manifest = json.loads(manifest_path.read_text())
    summary = json.loads(summary_path.read_text())
    if mapping.get('source_summary_sha256') != digest(summary_path):
        raise ValueError('mapping is not bound to the current edge summary')
    selection_path = manifest_path.parent.parent / 'fuzzbench_completed_runs.json'
    if manifest.get('selection_sha256') != digest(selection_path):
        raise ValueError('fold manifest is not bound to current campaign selection')
    functions = {}
    for function in manifest['functions']:
        functions.setdefault(function['benchmark'], []).append(function)
    complete = {row['benchmark']: row.get('membership_complete', row.get('status') == 'mapped')
                for row in manifest.get('benchmarks', [])}
    mapped = {}
    for row in mapping['rows']:
        key = row['benchmark'], row['edge_id']
        if key in mapped:
            raise ValueError(f'duplicate map identity: {key}')
        mapped[key] = row
    # Infer exact harness source files from symbolized entry points. They are
    # excluded from the exploratory source-owner denominators, not 'unchanged'.
    harness_files = {(row['benchmark'], frame.get('source_relative_file'))
        for row in mapping['rows'] for frame in row.get('inline_frames', [])
        if 'LLVMFuzzerTestOneInput' in frame.get('function', '')
        and frame.get('source_relative_file')}
    details, totals = [], []
    for benchmark in summary['benchmarks']:
        name = benchmark['benchmark']
        baseline = ids(benchmark['sets']['baseline_union'])
        lost = ids(benchmark['sets']['baseline_only'])
        available = name in functions
        counts = {k: 0 for k in ('baseline_ids', 'baseline_only_ids',
                  'verified_baseline_owner_ids', 'verified_baseline_only_owner_ids',
                  'edited_baseline_ids', 'edited_baseline_only_ids',
                  'unchanged_baseline_ids', 'unchanged_baseline_only_ids',
                  'excluded_harness_baseline_ids', 'excluded_harness_baseline_only_ids',
                  'unknown_baseline_ids', 'unknown_baseline_only_ids')}
        for edge in sorted(baseline):
            row = mapped.get((name, edge))
            matches, ambiguous = [], False
            classification = 'unknown'
            if row and row.get('status') == 'verified':
                if row['baseline_binary_sha256'] != benchmark['baseline_binary_sha256']:
                    raise ValueError(f'wrong baseline binary: {name}')
                counts['verified_baseline_owner_ids'] += 1
                counts['verified_baseline_only_owner_ids'] += edge in lost
                if (available and row.get('source_relative_file')
                        and type(row.get('line')) is int and row['line'] > 0
                        and (row.get('linkage_name') or row.get('demangled_name'))):
                    matches, ambiguous = owner_matches(row, functions[name])
                    if (name, row['source_relative_file']) in harness_files:
                        classification = 'excluded_harness'
                    elif matches and any(f['any_deployed_trials'] for f in matches):
                        classification = 'edited'
                    elif not ambiguous and complete.get(name) is True:
                        classification = 'unchanged'
            counts['baseline_ids'] += 1
            counts['baseline_only_ids'] += edge in lost
            counts[f'{classification}_baseline_ids'] += 1
            counts[f'{classification}_baseline_only_ids'] += edge in lost
            if edge in lost:
                details.append({'benchmark': name, 'edge_id': edge,
                    'physical_owner_class': classification,
                    'matching_function_ids': [f['function_id'] for f in matches],
                    'any_deployed_trials': sorted({t for f in matches for t in f['any_deployed_trials']}),
                    'final_trials': sorted({t for f in matches for t in f['final_trials']}),
                    'lexical_match_ambiguous': ambiguous,
                    'mapping_status': row.get('status') if row else 'absent',
                    'physical_function': row.get('demangled_name') if row else None,
                    'source_file': row.get('file') if row else None,
                    'source_line': row.get('line') if row else None,
                    'inline_frames': row.get('inline_frames', []) if row else []})
        for group in ('edited', 'unchanged'):
            denominator = counts[f'{group}_baseline_ids']
            counts[f'{group}_observed_loss_rate'] = (
                counts[f'{group}_baseline_only_ids'] / denominator if denominator else None)
        totals.append({'benchmark': name, **counts})
    result = {'scope': 'exploratory physical edited-owner overlap; ever-deployed exposure',
        'limitations': ['Source edits are not equivalent to semantic folds.',
            'Partial mapping yields observed-subset rates, not full-benchmark enrichment.',
            'Physical owner and inline callee can differ; inline frames are retained.',
            'No independence assumption or significance test is made.'],
        'inputs': {str(p): digest(p) for p in (mapping_path, manifest_path, summary_path, selection_path)},
        'benchmarks': totals, 'baseline_only_edges': details}
    output.mkdir(parents=True, exist_ok=True)
    (output / 'edited_owner_overlap.json').write_text(json.dumps(result, indent=2) + '\n')
    with (output / 'edited_owner_overlap.csv').open('w') as stream:
        writer = csv.DictWriter(stream, fieldnames=totals[0].keys())
        writer.writeheader()
        writer.writerows(totals)
    return result


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[1] / 'data/paper'
    parser.add_argument('--mapping', type=Path, required=True)
    parser.add_argument('--manifest', type=Path, default=root / 'fold_edge_overlap/deployed_function_manifest.json')
    parser.add_argument('--summary', type=Path, default=root / 'edge_sets/results/exclusive_edge_summary.json')
    parser.add_argument('--output', type=Path, default=root / 'fold_edge_overlap')
    args = parser.parse_args()
    analyze(args.mapping, args.manifest, args.summary, args.output)
