#!/usr/bin/env python3
"""Bind unchanged campaign queues to independently gated new PC references."""
import argparse
import hashlib
import json
from pathlib import Path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def make_plan(data, output, benchmarks=None):
    selection_path = data / 'selection.json'
    selection = json.loads(selection_path.read_text())
    selected = {r['benchmark']: r for r in selection['benchmarks']}
    if len(selected) != 22 or any(r['type'] != 'coverage' for r in selected.values()):
        raise ValueError('requires22 selected coverage campaigns')
    wanted = set(selected) if benchmarks is None else set(benchmarks)
    if not wanted or not wanted <= set(selected):
        raise ValueError('unknown/empty benchmark subset')
    sources_path = data / 'original_jobs.json'
    sources = json.loads(sources_path.read_text())['jobs']
    original_plan_path = data / 'original_reference_plan.json'
    if sha(original_plan_path) != selection['original_replay_plan_sha256']:
        raise ValueError('original reference plan no longer matches study selection')
    original_jobs = {(j['benchmark'], j['arm'], j['trial']): j
                     for j in json.loads(original_plan_path.read_text())['jobs']}
    if any(original_jobs.get((j['benchmark'], j['arm'], j['trial'])) != j for j in sources):
        raise ValueError('source queue jobs differ from original audited reference plan')
    gates, jobs = {}, []
    for name in sorted(wanted):
        gate_path = data / 'validation/reference_gates' / (name + '.json')
        gate = json.loads(gate_path.read_text())
        if gate.get('verdict') != 'PASS' or gate.get('benchmark') != name:
            raise ValueError(f'new reference not independently approved: {name}')
        for path_field, sha_field in (
            ('build_proof_path', 'build_proof_sha256'),
            ('pc_table_proof_path', 'pc_table_proof_sha256'),
            ('runtime_numbering_proof_path', 'runtime_numbering_proof_sha256')):
            if sha(Path(gate[path_field])) != gate[sha_field]:
                raise ValueError(f'reference proof changed: {name}/{path_field}')
        metadata = json.loads(Path(gate['build_proof_path']).read_text())
        if metadata.get('binary_sha256', gate['binary_sha256']) != gate['binary_sha256']:
            raise ValueError('build and independent gate disagree on new binary')
        chosen = [j for j in sources if j['benchmark'] == name]
        expected = {(arm, f'trial_{i:02d}') for arm in ('baseline', 'optimized') for i in range(10)}
        if len(chosen) != 20 or {(j['arm'], j['trial']) for j in chosen} != expected:
            raise ValueError('original queues lack ten trials per arm')
        bin_path = Path(gate['baseline_bin'])
        target = selected[name]['fuzz_target']
        if gate['fuzz_target'] != target:
            raise ValueError('independent reference gate has wrong fuzz target')
        if sha(bin_path / target) != gate['binary_sha256']:
            raise ValueError('new reference executable changed after approval')
        gates[name] = {'path': str(gate_path), 'sha256': sha(gate_path)}
        for old in chosen:
            if old['experiment'] != selected[name]['experiment']:
                raise ValueError('selected source campaign mismatch')
            if old['source_host'] != selected[name]['host'] or old['fuzz_target'] != target:
                raise ValueError('source host or harness differs from explicit campaign selection')
            if old['image_id'] != gate['image_id']:
                raise ValueError('reference runtime image differs from source campaign')
            job = dict(old)
            job.update(baseline_bin=str(bin_path), expected_binary_sha256=gate['binary_sha256'],
                original_binary_sha256=old['expected_binary_sha256'],
                reference_gate_path=str(gate_path), reference_gate_sha256=sha(gate_path),
                measurement_namespace='native_pc_table_reference')
            jobs.append(job)
    plan = {'schema_version': 1, 'measurement_namespace': 'native_pc_table_reference',
        'measurement_mode': 'uncharged', 'scope': 'full22' if len(wanted) == 22 else 'pilot_subset',
        'selection_path': str(selection_path), 'selection_sha256': sha(selection_path),
        'original_jobs_path': str(sources_path), 'original_jobs_sha256': sha(sources_path),
        'original_reference_plan_path': str(original_plan_path),
        'original_reference_plan_sha256': sha(original_plan_path),
        'expected_benchmarks': sorted(wanted), 'expected_replays': len(jobs),
        'historical_counts_source': 'Original custom-AFL reference counts; diagnostic only because the new native-PC reference has a different instrumentation namespace.',
        'reference_gates': gates, 'jobs': jobs}
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists() and json.loads(output.read_text()) != plan:
        raise ValueError('refusing to replace a different replay plan')
    output.write_text(json.dumps(plan, indent=2) + '\n')
    return plan


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1] / 'data/paper/pc_table_replay'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, default=root)
    parser.add_argument('--output', type=Path, default=root / 'replay_plan.json')
    parser.add_argument('--benchmarks', nargs='+')
    args = parser.parse_args()
    plan = make_plan(args.data_dir, args.output, args.benchmarks)
    print(f"Saved {len(plan['jobs'])} independently gated replay jobs to {args.output}")
