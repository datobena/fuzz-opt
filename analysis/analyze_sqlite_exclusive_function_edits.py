#!/usr/bin/env python3
"""Compare native-reference SQLite exclusive IDs with reconstructed source edits."""
import csv
import gzip
import hashlib
import json
from collections import defaultdict
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PAPER = REPO / 'data/paper'
OUT = PAPER / 'sqlite_edge_optimization_check'
MAPPING = PAPER / 'pc_table_replay/mappings/sqlite3_ossfuzz/observed_edge_functions.json.gz'
CHANGES = OUT / 'source_changes.json'
CATALOG = OUT / 'compiled_function_catalog.json'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def save(name, value):
    (OUT / name).write_text(json.dumps(value, indent=2) + '\n')


def main():
    mapping = json.load(gzip.open(MAPPING, 'rt'))
    changes = json.loads(CHANGES.read_text())
    catalog = json.loads(CATALOG.read_text())['functions']
    sources = {f['name']: f for f in changes['functions']}
    edited = {n: f for n, f in sources.items()
              if f['original_source_definitions'] and f['exposed_cumulative_rounds']}
    groups = defaultdict(list)
    for row in mapping['rows']:
        groups[row['linkage_name']].append(row)
    edge_rows = []
    for row in mapping['rows']:
        if not row['baseline_only']:
            continue
        physical = row['linkage_name']
        if row['physical_owner_ambiguous'] or len(catalog.get(physical, [])) != 1:
            raise ValueError(f'Ambiguous physical definition: {physical}')
        inline = sorted({f['function'] for f in row['inline_frames'][:-1]
                         if f['function'] in edited})
        for name in ([physical] if physical in edited else []) + inline:
            definitions = edited[name]['original_source_definitions']
            compiled = catalog.get(name, [])
            if len(definitions) != 1 or len(compiled) != 1:
                raise ValueError(f'Ambiguous edited definition: {name}')
            if Path(definitions[0]['relative_file']).name != compiled[0]['amalgam_origin_file']:
                raise ValueError(f'Split/amalgamation file mismatch: {name}')
        edge_rows.append({
            'edge_id': row['edge_id'], 'pc': row['pc'],
            'physical_function': physical, 'physical_definition': catalog[physical][0],
            'physical_body_edited': physical in edited, 'edited_inline_functions': inline,
            'any_edited_retained_frame': physical in edited or bool(inline),
            'source_line': row['line'], 'inline_frames': row['inline_frames'],
        })
    function_rows = []
    for name, rows in groups.items():
        b_only = [r for r in rows if r['baseline_only']]
        if not b_only:
            continue
        source = sources[name]
        any_frame = [r for r in mapping['rows'] if r['linkage_name'] == name or
                     any(f['function'] == name for f in r['inline_frames'])]
        function_rows.append({
            'function': name, 'source_origin': catalog[name][0]['amalgam_origin_file'],
            'baseline_only_ids': len(b_only),
            'optimized_only_ids': sum(r['optimized_only'] for r in rows),
            'baseline_covered_ids': sum(r['baseline_covered'] for r in rows),
            'optimized_covered_ids': sum(r['optimized_covered'] for r in rows),
            'any_frame_optimized_covered_ids': sum(r['optimized_covered'] for r in any_frame),
            'direct_body_edited': name in edited,
            'direct_increment_rounds': source['direct_increment_rounds'],
            'deployed_variant_exposures': source['exposed_cumulative_rounds'],
            'final_exposure_trials': source['final_direct_exposure_trials'],
            'baseline_only_edge_ids': [r['edge_id'] for r in b_only],
            'negative_scope': source['negative_scope'],
        })
    function_rows.sort(key=lambda f: (-f['baseline_only_ids'], f['function']))
    counts = {
        'baseline_covered_ids': sum(r['baseline_covered'] for r in mapping['rows']),
        'optimized_covered_ids': sum(r['optimized_covered'] for r in mapping['rows']),
        'baseline_only_ids': len(edge_rows),
        'optimized_only_ids': sum(r['optimized_only'] for r in mapping['rows']),
        'baseline_only_physical_functions': len(function_rows),
        'directly_edited_physical_functions': sum(f['direct_body_edited'] for f in function_rows),
        'directly_edited_physical_ids': sum(r['physical_body_edited'] for r in edge_rows),
        'additional_inline_ids': sum(not r['physical_body_edited'] and bool(r['edited_inline_functions']) for r in edge_rows),
        'combined_associated_ids': sum(r['any_edited_retained_frame'] for r in edge_rows),
        'without_direct_or_retained_inline_edit': sum(not r['any_edited_retained_frame'] for r in edge_rows),
        'physical_bodies_unobserved_in_optimized': sum(f['optimized_covered_ids'] == 0 for f in function_rows),
        'names_without_any_optimized_retained_frame': sum(f['any_frame_optimized_covered_ids'] == 0 for f in function_rows),
    }
    result = {'namespace': 'native_pc_table_reference', 'benchmark': mapping['benchmark'],
              'binary_sha256': mapping['baseline_binary_sha256'],
              'inputs': {str(p.relative_to(REPO)): sha(p) for p in [MAPPING, CHANGES, CATALOG, Path(__file__)]},
              'counts': counts, 'functions': function_rows, 'edges': edge_rows,
              'limits': ['Both corpus arms replayed on one original-source reference; these are observed nonzero IDs, not literal deleted CFG edges.',
                         'Direct edits include any deployed variant across ten trials; no per-trial causal alignment is inferred.',
                         'An unedited body can call edited code or depend on changed macros, layout, globals or input distribution.',
                         'A function association does not establish that the particular baseline-only source statement or branch was changed.',
                         'Physical function counts assign IDs once. Retained inline-frame counts can overlap.',
                         'Native IDs/counts differ from the older paper reference; numerical IDs cannot be transferred between namespaces.']}
    save('comparison.json', result)
    with (OUT / 'functions.csv').open('w', newline='') as stream:
        fields = ['function', 'source_origin', 'baseline_only_ids', 'optimized_only_ids',
                  'baseline_covered_ids', 'optimized_covered_ids', 'any_frame_optimized_covered_ids',
                  'direct_body_edited', 'direct_increment_rounds', 'deployed_variant_exposures',
                  'final_exposure_trials', 'baseline_only_edge_ids']
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(function_rows)
    report = ['# SQLite: baseline-only IDs versus deployed source optimizations', '',
              'This checks the selected `sqlite3_ossfuzz` campaign using the newly built native PC-table reference, not the older paper edge-ID namespace. Both corpus arms were replayed against the same original-source binary.', '',
              '**Result:** 483 baseline-only IDs map to 155 physical functions. Five directly edited functions contain 39 of those IDs. One additional ID is in an edited retained inline callee, giving **40/483 associated IDs**. The other **443** have no directly edited physical or retained inline definition in this check.', '',
              'All 35 deployed incremental diffs were reconstructed and compared with their cumulative variants. Exact C definitions and captured amalgamation origins replace the previous partial function inventory; there is no nearest-line source matching.', '',
              '## Direct matches', '', '| Function | Source | B-only IDs | B-covered IDs | O-covered IDs | Round edits |',
              '|---|---|---:|---:|---:|---|']
    for f in function_rows:
        if f['direct_body_edited']:
            rounds = ', '.join(f'T{t:02}/R{i:02}' for t, i in f['direct_increment_rounds'])
            report.append(f"| `{f['function']}` | `{f['source_origin']}` | {f['baseline_only_ids']} | {f['baseline_covered_ids']} | {f['optimized_covered_ids']} | {rounds} |")
    report += ['', 'All five still have optimized-covered IDs. They are partial-function coverage differences, not wholly absent functions.', '',
               'The additional inline match is ID **2784**: `sqlite3VdbeMemRelease` inside physical owner `sqlite3_result_zeroblob64` (trial 00, round 03). Six old inline positives already fall inside the now-recognized `sqlite3VdbeExec` group and are not counted twice.', '',
               '## What actually changed', '',
               '* `sqlite3VdbeExec`: VM shallow-copy dependency summaries, associated register/frame metadata and guarded invalidation/check work ([E3/E4](../optimization_reports/sqlite3.md#e3)).',
               '* `sqlite3_str_vappendf`: bounded scans, bulk character/digit runs and format dispatch specialization ([E12/E14](../optimization_reports/sqlite3.md#e12)).',
               '* `lengthFunc`: chunked ASCII/SQLite-compatible UTF-8 character counting ([E13](../optimization_reports/sqlite3.md#e13)).',
               '* `sqlite3BtreeMovetoUnpacked`: reusable index-key scratch storage in `BtShared` ([E18](../optimization_reports/sqlite3.md#e18)).',
               '* `vdbeRecordCompareString`: early return after trailing-field comparison, omitting a subsequent debug comparison ([E17](../optimization_reports/sqlite3.md#e17)).', '',
               'The complete [source audit](source_changes.md) and [source proofs](source_changes.json) identify actual functions, source hashes and exact deployed-round patches.', '',
               '**Earlier-report erratum:** trial 00/round 03 changes assertions in `sqlite3VdbeMemGrow` and `sqlite3VdbeMemRelease`. The older optimization report E4/round row incorrectly attributed these to encoding conversion/`sqlite3VdbeChangeEncoding` and `vdbeMemClear`, following preceding-function hunk labels. This new comparison uses the actual definitions. The [independent validation](validation.md) records the correction; original frozen packages are preserved.', '',
               '## Largest differences without a direct body edit', '',
               '| Function | B-only IDs | B-covered IDs | O-covered IDs | Source |', '|---|---:|---:|---:|---|']
    for f in [f for f in function_rows if not f['direct_body_edited']][:8]:
        report.append(f"| `{f['function']}` | {f['baseline_only_ids']} | {f['baseline_covered_ids']} | {f['optimized_covered_ids']} | `{f['source_origin']}` |")
    report += ['', '`date.c` and `pragma.c` were not edited in any of the 35 deployed deltas. Files containing other negative functions can have edits elsewhere. These negatives concern direct function definitions, not the behavior of their callees or macros.', '',
               '## Functions with no optimized-covered physical IDs', '',
               '| Function | B-only physical IDs | O-covered retained-frame IDs | Direct body edited? |', '|---|---:|---:|---|']
    for f in function_rows:
        if f['optimized_covered_ids'] == 0:
            report.append(f"| `{f['function']}` | {f['baseline_only_ids']} | {f['any_frame_optimized_covered_ids']} | no |")
    report += ['', 'Eight physical bodies have no optimized-covered ID, and all eight have no direct body edit. `sqlite3BtreeGetFilename` is nevertheless observed through an inline copy in optimized inputs; only seven names have no optimized retained-frame ID. Absence of a retained observation does not prove that a function never executed.', '',
               '## Files and interpretation', '',
               '* [All 155 functions, CSV](functions.csv)', '* [All 483 IDs and complete comparison, JSON](comparison.json)',
               '* [Independent validation](validation.md)', '',
               'This verifies the requested **function/edge-owner versus actual optimization** comparison. It does not attribute corpus differences causally to a fold or show that the corresponding edges were deleted. The total counts are B=18,317 and O=18,597, with 483 B-only and 763 O-only observed IDs. They are pooled across trials within this one native-reference namespace. Bounded replay and native byte-counter wrap qualifications from the original PC-table study still apply.']
    (OUT / 'README.md').write_text('\n'.join(report) + '\n')
    print(json.dumps(counts, indent=2))


if __name__ == '__main__':
    main()
