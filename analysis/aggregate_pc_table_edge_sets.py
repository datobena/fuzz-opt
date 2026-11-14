#!/usr/bin/env python3
"""Aggregate the separately selected22 PC-table coverage reference replays."""
import argparse
import hashlib
import json
from pathlib import Path

from aggregate_paper_edge_sets import aggregate


def main():
    root = Path(__file__).resolve().parents[1] / 'data/paper/pc_table_replay'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--selection', type=Path, default=root / 'selection.json')
    parser.add_argument('--plan', type=Path, default=root / 'replay_plan.json')
    parser.add_argument('--scratch', type=Path, default=Path('/home/sefcom/bena/paper-edge-sets-20261108/pc_table_replay'))
    parser.add_argument('--out-dir', type=Path, default=root / 'edge_sets/results')
    args = parser.parse_args()
    selection = json.loads(args.selection.read_text())
    names = [r['benchmark'] for r in selection['benchmarks']]
    if (len(names) != 22 or len(set(names)) != 22
            or any(r['type'] != 'coverage' for r in selection['benchmarks'])):
        raise ValueError('requires exactly22 selected coverage benchmarks')
    plan = json.loads(args.plan.read_text())
    if plan.get('measurement_namespace') != 'native_pc_table_reference':
        raise ValueError('not a separately identified PC-table replay plan')
    selection_sha = hashlib.sha256(args.selection.read_bytes()).hexdigest()
    if plan.get('selection_sha256') != selection_sha:
        raise ValueError('plan is not bound to the current PC-table selection')
    summary = aggregate(args.plan, args.scratch, args.out_dir,
                        expected_benchmarks=names)
    if summary['replay_count'] != 440:
        raise ValueError('requires all440 PC-table corpus replays')
    summary['measurement_namespace'] = 'native_pc_table_reference'
    summary['selection_path'] = str(args.selection)
    summary['selection_sha256'] = selection_sha
    summary['instrumentation_change'] = (
        'Original source rebuilt with single nativeSanCov trace-pc-guard,pc-table pass; '
        'map IDs and instrumentation sites may differ from original AFL custom-pass references.')
    (args.out_dir / 'exclusive_edge_summary.json').write_text(json.dumps(summary, indent=2) + '\n')


if __name__ == '__main__':
    main()
