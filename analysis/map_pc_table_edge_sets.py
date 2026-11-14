#!/usr/bin/env python3
"""Map new-reference observed IDs through the compiler's paired PC tables.

Unlike a reverse disassembly pattern matcher, the native compiler table is the
authoritative slot-to-PC contract. Machine-code audit coverage is retained as
supporting evidence; absent source lines remain explicitly unknown.
"""
import argparse
import bisect
import gzip
import hashlib
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile
from map_baseline_only_functions import symbolize


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    with (gzip.open(path, 'rt') if path.suffix == '.gz' else path.open()) as stream:
        return json.load(stream)


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('wb') as raw:
        with gzip.GzipFile(filename='', fileobj=raw, mode='wb', mtime=0) as stream:
            stream.write((json.dumps(value, separators=(',', ':')) + '\n').encode())


def read_set(record):
    path = Path(record['path'])
    if sha(path) != record['sha256']:
        raise ValueError('edge-set checksum mismatch')
    values = load(path)
    if values != sorted(set(values)) or len(values) != record['count']:
        raise ValueError('invalid edge identity array')
    return set(values)


def map_reference(benchmark, jobs, summary_sha, output):
    name = benchmark['benchmark']
    first = jobs[0]
    keys = {(j['arm'], j['trial']) for j in jobs}
    expected_keys = {(arm, f'trial_{i:02d}') for arm in ('baseline', 'optimized') for i in range(10)}
    if len(jobs) != 20 or keys != expected_keys or len({j['expected_binary_sha256'] for j in jobs}) != 1:
        raise ValueError('requires20 jobs on one common new reference')
    gate_path = Path(first['reference_gate_path'])
    if any(j['reference_gate_sha256'] != sha(gate_path)
           or j['reference_gate_path'] != str(gate_path) for j in jobs):
        raise ValueError('reference approval changed since replay planning')
    gate = load(gate_path)
    if gate['verdict'] != 'PASS' or gate['binary_sha256'] != benchmark['baseline_binary_sha256']:
        raise ValueError('reference gate does not match retained replay sets')
    if (any(j['expected_binary_sha256'] != gate['binary_sha256']
            or j['image_id'] != gate['image_id'] for j in jobs)
            or benchmark['image_id'] != gate['image_id']):
        raise ValueError('replay plan does not use the approved image and reference')
    runtime_path = Path(gate['runtime_numbering_proof_path'])
    if sha(runtime_path) != gate['runtime_numbering_proof_sha256']:
        raise ValueError('runtime numbering proof changed')
    runtime = load(runtime_path)
    if runtime['verdict'] != 'PASS' or runtime['guard_slot_increment'] != 1:
        raise ValueError('unsupported runtime numbering')
    base = runtime['base_guard_id']
    binary = Path(gate['baseline_bin']) / gate['fuzz_target']
    if sha(binary) != gate['binary_sha256'] or runtime['binary_sha256'] != gate['binary_sha256']:
        raise ValueError('reference executable/numbering mismatch')
    baseline = read_set(benchmark['sets']['baseline_union'])
    optimized = read_set(benchmark['sets']['optimized_union'])
    either = read_set(benchmark['sets']['either_arm'])
    if either != baseline | optimized:
        raise ValueError('pooled-arm union mismatch')
    with binary.open('rb') as stream:
        elf = ELFFile(stream)
        if elf.elfclass != 64 or not elf.little_endian or elf['e_type'] != 'ET_EXEC':
            raise ValueError('unsupported or relocation-dependent ELF')
        guards = elf.get_section_by_name('__sancov_guards')
        pcs = elf.get_section_by_name('__sancov_pcs')
        if not guards or not pcs or guards['sh_size'] % 4 or pcs['sh_size'] % 16:
            raise ValueError('malformed paired native coverage tables')
        pairs = list(struct.iter_unpack('<QQ', pcs.data()))
        if len(pairs) != guards['sh_size'] // 4 or guards.data() != bytes(guards['sh_size']):
            raise ValueError('guard/PC cardinality or initial-state mismatch')
        guard_start = guards['sh_addr']
        executable = [(s['sh_addr'], s['sh_addr'] + s['sh_size'])
                      for s in elf.iter_sections() if s['sh_flags'] & 4]
        symbols = sorted((s['st_value'], s['st_size'], s.name, str(s['st_info']['bind']))
            for s in elf.get_section_by_name('.symtab').iter_symbols()
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size'])
    selected = {}
    for edge in sorted(either):
        slot = edge - base
        if type(edge) is not int or not 0 <= slot < len(pairs):
            raise ValueError(f'observed ID outside certified guard table: {name}/{edge}')
        pc, flags = pairs[slot]
        if flags not in (0, 1) or not any(start <= pc < end for start, end in executable):
            raise ValueError('invalid compiler PC table record')
        selected[edge] = slot, pc, flags
    frames, raw = symbolize(binary, sorted({pc for slot, pc, flags in selected.values()}))
    save(output / name / 'symbolizer_output.json.gz', {'llvm_addr2line_18_output': raw})
    starts = [s[0] for s in symbols]
    maximum_ends = []
    for address, size, symbol, binding in symbols:
        maximum_ends.append(max(address + size, maximum_ends[-1] if maximum_ends else 0))
    rows = []
    for edge, (slot, pc, flags) in selected.items():
        index = bisect.bisect_right(starts, pc) - 1
        aliases = []
        while index >= 0 and maximum_ends[index] > pc:
            address, size, symbol, binding = symbols[index]
            if address <= pc < address + size:
                aliases.append({'linkage_name': symbol, 'binding': binding,
                                'address': hex(address), 'size': size})
            index -= 1
        stack = frames.get(pc, [])
        outer = stack[-1] if stack else {}
        rows.append({'benchmark': name, 'baseline_binary_sha256': gate['binary_sha256'],
            'edge_id': edge, 'status': 'verified', 'mapping_basis': 'certified_native_compiler_pc_table',
            'guard_slot': slot, 'guard_address': hex(guard_start + slot * 4),
            'pc': hex(pc), 'pc_flags': flags,
            'linkage_name': aliases[0]['linkage_name'] if len(aliases) == 1 else None,
            'symbol_binding': aliases[0]['binding'] if len(aliases) == 1 else None,
            'physical_owner_ambiguous': len(aliases) != 1,
            'physical_owner_status': ('unique_elf_owner' if len(aliases) == 1 else
                                      'multiple_elf_owners' if aliases else 'no_elf_owner'),
            'symbol_aliases': aliases,
            'demangled_name': outer.get('function'), 'file': outer.get('file'),
            'source_relative_file': outer.get('source_relative_file'), 'line': outer.get('line'),
            'inline_frames': stack, 'baseline_covered': edge in baseline,
            'optimized_covered': edge in optimized,
            'baseline_only': edge in baseline and edge not in optimized,
            'optimized_only': edge in optimized and edge not in baseline})
    document = {'measurement_namespace': 'native_pc_table_reference', 'benchmark': name,
        'binary_path': str(binary), 'baseline_binary_sha256': gate['binary_sha256'],
        'source_summary_sha256': summary_sha, 'reference_gate_path': str(gate_path),
        'reference_gate_sha256': sha(gate_path), 'runtime_base_guard_id': base,
        'guard_count': len(pairs), 'mapped_observed_id_count': len(rows),
        'source_attribution_limit': 'PC mapping does not imply unambiguous source ownership or transfer of old physical-symbol removal statuses.',
        'rows': rows}
    destination = output / name / 'observed_edge_functions.json.gz'
    save(destination, document)
    return {'benchmark': name, 'path': str(destination), 'sha256': sha(destination),
            'observed_ids': len(rows), 'baseline_only_ids': len(baseline - optimized),
            'optimized_only_ids': len(optimized - baseline),
            'source_line_resolved_ids': sum(bool(r['source_relative_file']) and bool(r['line']) for r in rows)}


if __name__ == '__main__':
    root = Path(__file__).resolve().parents[1] / 'data/paper/pc_table_replay'
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, default=root / 'replay_plan.json')
    parser.add_argument('--summary', type=Path, default=root / 'edge_sets/results/exclusive_edge_summary.json')
    parser.add_argument('--output', type=Path, default=root / 'mappings')
    args = parser.parse_args()
    plan, summary = load(args.plan), load(args.summary)
    if (plan['measurement_namespace'] != 'native_pc_table_reference'
            or summary['measurement_namespace'] != 'native_pc_table_reference'
            or summary['plan_sha256'] != sha(args.plan)):
        raise ValueError('not one consistently bound new native-PC measurement')
    rows = []
    for benchmark in summary['benchmarks']:
        jobs = [j for j in plan['jobs'] if j['benchmark'] == benchmark['benchmark']]
        rows.append(map_reference(benchmark, jobs, sha(args.summary), args.output))
        print(benchmark['benchmark'], rows[-1]['observed_ids'], 'IDs mapped', flush=True)
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / 'index.json').write_text(json.dumps({'measurement_namespace': 'native_pc_table_reference',
        'plan_sha256': sha(args.plan), 'summary_sha256': sha(args.summary), 'benchmarks': rows}, indent=2) + '\n')
