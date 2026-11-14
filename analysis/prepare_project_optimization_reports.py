#!/usr/bin/env python3
"""Freeze source evidence and check completeness of historical project reports."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import runpy
import zipfile

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO / 'data/paper/optimization_reports'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def write(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2) + '\n')


def prepare():
    inventory = REPO / 'data/paper/fold_edge_overlap/fold_inventory.json'
    selection = REPO / 'data/paper/fuzzbench_completed_runs.json'
    selected = json.loads(selection.read_text())['benchmarks']
    campaigns = json.loads(inventory.read_text())['campaigns']
    assert {(c['benchmark'], c['experiment']) for c in campaigns} == {
        (c['benchmark'], c['experiment']) for c in selected}
    projects = {}
    for c in campaigns:
        project = c['selection']['project']
        out = {'selection': c['selection'], 'facts': c.get('facts'), 'trials': []}
        for t in c['trials']:
            trial = int(str(t['trial']).replace('trial_', ''))
            tr = {'trial': trial, 'deployed_rounds': t['deployed_rounds'],
                  'final_deployed_round': t['final_deployed_round'], 'rounds': []}
            for r in t['rounds']:
                if not r.get('deployed'):
                    continue
                iteration = r.get('round', r.get('iter'))
                rr = {'round': iteration, 'outcome': r.get('outcome'), 'deployed': True}
                ev = r.get('local_source_evidence')
                for key, alt in [('round_delta_diff', 'source_diff/optimization.diff'),
                                 ('cumulative_diff', 'source_diff/cumulative.diff'),
                                 ('round_provenance', 'round_provenance.json')]:
                    value = dict(ev[alt] if ev else r[key])
                    path = Path(value.get('local_path', value['path']))
                    value['path'] = str(path)
                    assert path.is_file(), path
                    assert sha(path) == value['sha256'], path
                    target = ROOT / 'evidence' / 'sources' / c['benchmark'] / f'trial_{trial:02}' / f'iter_{iteration:02}' / Path(alt).name
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, target)
                    value['report_relative_path'] = str(target.relative_to(ROOT))
                    rr[key] = value
                tr['rounds'].append(rr)
            assert sorted(r['round'] for r in tr['rounds']) == sorted(tr['deployed_rounds'])
            out['trials'].append(tr)
        projects.setdefault(project, []).append(out)
    index = []
    for project, cs in projects.items():
        slug = project.lower()
        count = sum(len(t['rounds']) for c in cs for t in c['trials'])
        write(ROOT / 'evidence' / f'{slug}.json', {
            'project': project, 'campaigns': cs, 'deployed_round_count': count})
        index.append({'project': project, 'slug': slug, 'campaigns': len(cs),
                      'deployed_rounds': count, 'evidence': f'evidence/{slug}.json',
                      'report': f'{slug}.md'})
    write(ROOT / 'project_index.json', index)
    write(ROOT / 'evidence/source_binding.json', {
        'selection': {'path': str(selection), 'sha256': sha(selection)},
        'inventory': {'path': str(inventory), 'sha256': sha(inventory)},
        'projects': len(index), 'campaigns': len(campaigns),
        'deployed_rounds': sum(p['deployed_rounds'] for p in index)})
    print('Prepared', len(index), 'projects; all source hashes verified.')


def check():
    # run_path avoids importing a local module and creating __pycache__ in the
    # downloadable bundle, whose manifest deliberately checks its exact file set.
    verifier = runpy.run_path(str(ROOT / 'verify.py'), run_name='bundle_verification')
    result = verifier['verify_content'](ROOT)
    write(ROOT / 'completeness.json', result)
    print(json.dumps(result, indent=2))
    return result['status'] == 'PASS'


def index():
    rows = []
    for p in json.loads((ROOT / 'project_index.json').read_text()):
        slug = p['slug']
        certificate = ROOT / 'validation' / f'{slug}.json'
        state = 'pending'
        if certificate.exists():
            c = json.loads(certificate.read_text())
            state = c.get('status', 'reviewed; inspect certificate')
        rows.append(f"| [{p['project']}]({p['report']}) | {p['campaigns']} | {p['deployed_rounds']} | [{state}](validation/{slug}.md) |")
    addition = '\n## Project reports\n\n| Project | Campaigns | Deployed rounds | Independent review |\n|---|---:|---:|---|\n' + '\n'.join(rows)
    addition += '\n'
    readme = ROOT / 'README.md'
    content = readme.read_text().split('<!-- GENERATED INDEX -->')[0]
    content = content.replace('The final project index and validation status will be added after the independent reviews finish. Until then, reports without a matching completed validation record remain drafts.', 'The table below links each report and its independent validation record. The claims sidecars preserve the categories and source-patch hashes for every round. See [the overall validation index](validation/index.md) and [the completeness check](completeness.json).')
    readme.write_text(content.rstrip() + '\n\n<!-- GENERATED INDEX -->\n' + addition)


def package():
    if not check():
        raise SystemExit('Reports incomplete; refusing to package as final.')
    entries = {str(p.relative_to(ROOT)): {'sha256': sha(p), 'bytes': p.stat().st_size}
               for p in sorted(ROOT.rglob('*')) if p.is_file() and p.name != 'artifacts_manifest.json'}
    write(ROOT / 'artifacts_manifest.json', entries)
    dest = ROOT.with_suffix('.zip')
    with zipfile.ZipFile(dest, 'w', zipfile.ZIP_DEFLATED) as z:
        for p in sorted(ROOT.rglob('*')):
            if p.is_file():
                z.write(p, str(p.relative_to(ROOT.parent)))
    with zipfile.ZipFile(dest) as z:
        assert z.testzip() is None
    print(dest, dest.stat().st_size, sha(dest))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['prepare', 'check', 'index', 'package'])
    args = parser.parse_args()
    if args.action == 'check':
        raise SystemExit(0 if check() else 1)
    {'prepare': prepare, 'index': index, 'package': package}[args.action]()
