#!/usr/bin/env python3
"""Compare original/native AFL frontend macros and source-used feature queries."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import subprocess


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def inside():
    root = Path('/evidence')
    row = json.loads((root / 'input.json').read_text())
    results = {}
    for language, wrapper, flags in (
        ('c', '/afl/afl-clang-fast', row['baseline_toolchain']['cflags']),
        ('c++', '/afl/afl-clang-fast++', row['baseline_toolchain']['cxxflags'])):
        results[language] = {}
        for mode in ('PCGUARD', 'LLVMNATIVE'):
            env = os.environ.copy()
            for key in ('AFL_LLVM_USE_TRACE_PC', 'AFL_LLVM_CMPLOG', 'AFL_CODE_COVERAGE',
                        'AFL_LLVM_ALLOWLIST', 'AFL_LLVM_DENYLIST'):
                env.pop(key, None)
            env.update(AFL_LLVM_INSTRUMENT=mode, AFL_QUIET='1')
            command = [wrapper, *shlex.split(flags), '-E', '-x', language, '-']
            macros = subprocess.check_output(command[:-1] + ['-dM', '-'], input='',
                                             text=True, env=env)
            macro_map = {}
            for line in macros.splitlines():
                if not line.startswith('#define '):
                    raise ValueError('unexpected compiler macro output')
                key, _, value = line[8:].partition(' ')
                macro_map[key] = value
            source = []
            for kind, names in row['queries'].items():
                for name in names:
                    label = kind + '_' + name
                    source += [f'#if {kind}({name})', label + ' 1', '#else', label + ' 0', '#endif']
            features = subprocess.check_output(command, input='\n'.join(source)+'\n',
                                               text=True, env=env)
            values = {}
            for line in features.splitlines():
                if not line or line.startswith('#'):
                    continue
                key, value = line.split()
                values[key] = int(value)
            results[language][mode] = {'macros': macro_map, 'features': values,
                                       'compiler_command': command}
    (root / 'raw_results.json').write_text(json.dumps(results, indent=2) + '\n')


def host(benchmark):
    repo = Path(__file__).resolve().parents[1]
    data = repo / 'data/paper/pc_table_replay'
    inventory = json.loads((data / 'source_inventory.json').read_text())
    row = next(r for r in inventory['rows'] if r['benchmark'] == benchmark)
    queries = {'__has_feature': {'coverage_sanitizer', 'address_sanitizer',
        'undefined_behavior_sanitizer', 'memory_sanitizer', 'thread_sanitizer'},
        '__has_attribute': set()}
    occurrences = []
    roots = [Path(row['source_root']) / name for name in row['src_copy']]
    extensions = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.inc', '.in', '.tcc', '.ipp'}
    for base in roots:
        for path in ([base] if base.is_file() else base.rglob('*')):
            if not path.is_file() or path.suffix not in extensions:
                continue
            text = path.read_text(errors='replace')
            for match in re.finditer(r'(__has_feature|__has_attribute)\s*\(\s*([A-Za-z_]\w*)\s*\)', text):
                kind, name = match.groups()
                queries[kind].add(name)
                occurrences.append({'path': str(path), 'file_sha256': sha(path),
                    'line': text.count('\n', 0, match.start())+1, 'kind': kind, 'query': name})
    work = Path('/home/sefcom/bena/paper-edge-sets-20261108/pc_table_replay/preprocessor') / benchmark
    work.mkdir(parents=True, exist_ok=True)
    row = dict(row, queries={k: sorted(v) for k, v in queries.items()})
    (work / 'input.json').write_text(json.dumps(row, indent=2) + '\n')
    command = ['docker', '-H', 'unix:///tmp/paper-edge-dind/docker.sock', 'run', '--rm',
        '--network', 'none', '--cpuset-cpus', '0', '--memory', '2g', '--memory-swap', '2g',
        '-v', str(Path(__file__).resolve()) + ':/analysis/probe.py:ro',
        '-v', str(work) + ':/evidence', '--entrypoint', 'python3', row['image_id'],
        '/analysis/probe.py', '--inside']
    subprocess.run(command, check=True, capture_output=True, timeout=180)
    raw = json.loads((work / 'raw_results.json').read_text())
    differences = []
    for language, modes in raw.items():
        for category in ('macros', 'features'):
            old, new = modes['PCGUARD'][category], modes['LLVMNATIVE'][category]
            for key in sorted(set(old) | set(new)):
                if old.get(key) != new.get(key):
                    differences.append({'language': language, 'category': category,
                                        'key': key, 'old': old.get(key), 'new': new.get(key)})
    relevant = [d for d in differences if d['category'] == 'macros' or any(
        d['key'] == o['kind'] + '_' + o['query'] for o in occurrences)]
    result = {'benchmark': benchmark, 'image_id': row['image_id'],
        'verdict': 'PASS' if not relevant else 'REVIEW_REQUIRED',
        'scope': 'Same original base C/C++ flags and AFL wrapper frontend macros/features; source-used literal feature queries scanned. Not a full target behavior equivalence test.',
        'script_sha256': sha(Path(__file__)), 'source_inventory_sha256': sha(data / 'source_inventory.json'),
        'command': command, 'raw_results_path': str(work / 'raw_results.json'),
        'raw_results_sha256': sha(work / 'raw_results.json'), 'differences': differences,
        'source_relevant_differences': relevant, 'source_feature_occurrences': occurrences}
    destination = data / 'preprocessor_gates' / (benchmark + '.json')
    destination.parent.mkdir(exist_ok=True)
    destination.write_text(json.dumps(result, indent=2) + '\n')
    print(benchmark, result['verdict'], 'differences', len(differences), 'source-relevant', len(relevant), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--inside', action='store_true')
    parser.add_argument('--benchmarks', nargs='+')
    args = parser.parse_args()
    if args.inside:
        inside()
    else:
        for name in args.benchmarks:
            host(name)
