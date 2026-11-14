#!/usr/bin/env python3
"""Render exact new-reference corpus coverage counts without mixing old IDs."""
import csv
from decimal import Decimal, localcontext
import hashlib
import json
from pathlib import Path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    root = Path(__file__).resolve().parents[1] / 'data/paper/pc_table_replay'
    summary_path = root / 'edge_sets/results/exclusive_edge_summary.json'
    mapping_path = root / 'mappings/index.json'
    summary = json.loads(summary_path.read_text())
    mapping = json.loads(mapping_path.read_text())
    selection = json.loads((root / 'selection.json').read_text())
    if (summary['replay_count'] != 440 or len(summary['benchmarks']) != 22
            or summary['measurement_namespace'] != 'native_pc_table_reference'
            or mapping['summary_sha256'] != sha(summary_path)):
        raise ValueError('requires the fully bound22-benchmark native-reference measurement')
    by = {r['benchmark']: r for r in summary['benchmarks']}
    mapped = {r['benchmark']: r for r in mapping['benchmarks']}
    rows = []
    for source in selection['benchmarks']:
        record = by[source['benchmark']]
        b, o = (record['fresh_median_edges'][arm] for arm in ('baseline', 'optimized'))
        with localcontext() as context:
            context.prec = 50
            delta = str((Decimal(str(o)) / Decimal(str(b)) - 1) * 100) if b else None
        rows.append({'benchmark': source['benchmark'], 'project': source['project'],
            'experiment': source['experiment'], 'source_host': source['host'],
            'replay_host': 'ftc2c',
            'baseline_median_observed_ids': b, 'optimized_median_observed_ids': o,
            'median_coverage_change_pct': delta,
            'baseline_only_observed_ids': record['baseline_only_edges'],
            'optimized_only_observed_ids': record['optimized_only_edges'],
            'baseline_union_ids': record['sets']['baseline_union']['count'],
            'optimized_union_ids': record['sets']['optimized_union']['count'],
            'shared_union_ids': record['shared_edges'],
            'either_arm_union_ids': record['sets']['either_arm']['count'],
            'pc_mapped_observed_ids': mapped[source['benchmark']]['observed_ids'],
            'reference_binary_sha256': record['baseline_binary_sha256']})
    if any(r['either_arm_union_ids'] != r['pc_mapped_observed_ids'] for r in rows):
        raise ValueError('observed IDs lack complete PC-table mappings')
    document = {'measurement_namespace': 'native_pc_table_reference',
        'metric': 'Observed nonzero bitmap IDs; hit-count buckets ignored.',
        'scope': '22 coverage benchmarks;10 retained final corpora per arm; new common native-PC baseline per benchmark.',
        'limitations': 'Wrapping native byte counters and5s per-input timeout mean absence is not proof of never executing a CFG edge. Source/fold attribution is separate.',
        'summary_path': str(summary_path), 'summary_sha256': sha(summary_path),
        'mapping_index_path': str(mapping_path), 'mapping_index_sha256': sha(mapping_path),
        'benchmarks': rows}
    (root / 'coverage_results_22.json').write_text(json.dumps(document, indent=2) + '\n')
    with (root / 'coverage_results_22.csv').open('w') as stream:
        writer = csv.DictWriter(stream, fieldnames=rows[0].keys())
        writer.writeheader()
        writer.writerows(rows)
    print('Saved22 coverage rows; every observed ID has a PC-table mapping.')


if __name__ == '__main__':
    main()
