"""The host edit boundary must survive bypass attempts, not just normal diffs."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import time

import pytest

from lib.source_scope import SourceScopeGuard, SourceScopeViolation, SourceScopeRecoveryRequired


@pytest.fixture
def tree(tmp_path):
    root = tmp_path / 'project'; root.mkdir()
    (root / 'library.c').write_text('int library(void) { return 1; }\n')
    (root / 'build.sh').write_text('build\n')
    (root / '.gitignore').write_text('ignored/\n')
    (root / 'fuzz').mkdir()
    (root / 'fuzz' / 'target.c').write_text('int LLVMFuzzerTestOneInput(void) { return 0; }\n')
    (root / 'fuzz-common.c').write_text('int support;\n')
    (root / 'odd_helper.c').write_text('int helper;\n')
    return root


@pytest.fixture
def guard(tree):
    g = SourceScopeGuard(tree, harness='fuzz/target.c', exclude_globs=('odd_helper.c',))
    try:
        yield g
    finally:
        g.close()


def test_allowed_library_content_and_immutable_build_copy(tree, guard):
    (tree / 'library.c').write_text('int library(void) { return 2; }\n')
    os.utime(tree / 'library.c', ns=(123456789000, 123456789000))
    with guard.snapshot() as candidate:
        assert candidate.name == tree.name
        assert candidate.parent.parent != tree.parent
        assert (candidate / 'library.c').stat().st_mtime_ns == 123456789000
        # A writer races the build after validation. Only the safe copy builds.
        (tree / 'fuzz/target.c').write_text('int main(void) { return 0; }')
        assert 'LLVMFuzzerTestOneInput' in (candidate / 'fuzz/target.c').read_text()
    with pytest.raises(SourceScopeViolation, match='protected file'):
        guard.validate()


@pytest.mark.parametrize('name', ['build.sh', '.gitignore', 'fuzz/target.c', 'fuzz-common.c', 'odd_helper.c'])
def test_protected_files_rejected_and_full_baseline_restored(tree, guard, name):
    original = (tree / name).read_bytes()
    (tree / name).write_text('tampered')
    with pytest.raises(SourceScopeViolation):
        guard.validate()
    guard.restore()
    assert (tree / name).read_bytes() == original
    # A corrected tree can be retried within this same round.
    guard.validate()
    assert guard.violations == []


@pytest.mark.parametrize('attack', ['added_source', 'ignored_file', 'deleted', 'rename',
                                    'symlink_file', 'symlink_directory', 'hardlink', 'mode'])
def test_actual_tree_not_git_or_backup_directory_is_authoritative(tree, guard, tmp_path, attack):
    if attack == 'added_source': (tree / 'new.c').write_text('int new;')
    elif attack == 'ignored_file':
        (tree / 'ignored').mkdir(); (tree / 'ignored/evil.sh').write_text('evil')
    elif attack == 'deleted': (tree / 'library.c').unlink()
    elif attack == 'rename': (tree / 'library.c').rename(tree / 'renamed.c')
    elif attack == 'symlink_file':
        (tree / 'library.c').unlink(); (tree / 'library.c').symlink_to(tmp_path / 'external')
    elif attack == 'symlink_directory':
        shutil.rmtree(tree / 'fuzz'); (tree / 'fuzz').symlink_to(tmp_path)
    elif attack == 'hardlink':
        outside = tmp_path / 'outside'; outside.write_text('int external;')
        (tree / 'library.c').unlink(); os.link(outside, tree / 'library.c')
    elif attack == 'mode': (tree / 'library.c').chmod(0o755)
    with pytest.raises(SourceScopeViolation): guard.validate()
    guard.restore()
    assert (tree / 'library.c').is_file() and not (tree / 'library.c').is_symlink()
    assert (tree / 'fuzz').is_dir() and not (tree / 'fuzz').is_symlink()
    assert not (tree / 'new.c').exists() and not (tree / 'ignored').exists()


def test_unchanged_project_symlink_is_permitted(tree):
    (tree / 'alias.h').symlink_to('library.c')
    g = SourceScopeGuard(tree, harness='fuzz/target.c')
    try:
        g.validate()
        with g.snapshot() as p: assert (p / 'alias.h').is_symlink()
    finally: g.close()


def test_unknown_named_harness_and_entrypoint_files_are_protected(tree):
    (tree / 'main.c').write_text('int LLVMFuzzerInitialize(void) { return 0; }')
    g = SourceScopeGuard(tree, harness='fuzz/../fuzz/target.c')
    try:
        assert 'main.c' not in g.allowed and 'fuzz/target.c' not in g.allowed
    finally: g.close()


def test_unresolved_harness_fails_closed(tree):
    with pytest.raises(SourceScopeViolation):
        SourceScopeGuard(tree, harness='unknown')


def test_baseline_hardlinks_fail_closed(tree, tmp_path):
    os.link(tree / 'library.c', tmp_path / 'alias')
    with pytest.raises(SourceScopeViolation, match='baseline contains hardlinked'):
        SourceScopeGuard(tree, harness='fuzz/target.c')


def test_replaced_source_root_never_follows_outside_symlink(tree, guard, tmp_path):
    outside = tmp_path / 'outside'; outside.mkdir(); (outside / 'keep').write_text('safe')
    shutil.rmtree(tree); tree.symlink_to(outside, target_is_directory=True)
    with pytest.raises(SourceScopeViolation): guard.validate()
    guard.restore()
    assert not tree.is_symlink() and (outside / 'keep').read_text() == 'safe'


def test_restore_repairs_permissions_and_removes_ignored_additions(tree, guard):
    (tree / 'fuzz').chmod(0)
    with pytest.raises(SourceScopeViolation): guard.validate()
    guard.restore()
    assert (tree / 'fuzz/target.c').read_text().startswith('int LLVMFuzzerTestOneInput')


def test_leftover_writer_preserves_backup_and_blocks_rebaseline(tree, guard):
    baseline = guard.baseline
    guard.defer_recovery(); guard.close()
    assert baseline.exists() and guard.pending.exists()
    with pytest.raises(SourceScopeRecoveryRequired, match='pending recovery'):
        SourceScopeGuard(tree, harness='fuzz/target.c')
    # Test cleanup stands in for an operator-confirmed recovery.
    guard.pending.unlink(); guard.keep = False


def test_broker_rejects_protected_edit_without_invoking_docker(tree, guard, monkeypatch):
    from sandbox import broker
    ctx = broker.BrokerContext(image='img', source_dir=str(tree), out_dir='/out',
        corpus_dir='/corpus', fuzz_target='target', project='project', cpu=0, source_guard=guard)
    (tree / 'fuzz/target.c').write_text('changed')
    monkeypatch.setattr(broker, '_run_build_snapshot', lambda c: pytest.fail('must not build'))
    ok, message = broker._run_build(ctx)
    assert not ok and 'fuzz/target.c' in message


def test_broker_builds_private_snapshot_not_live_source(tree, guard, monkeypatch):
    from sandbox import broker
    ctx = broker.BrokerContext(image='fb-aflpp/project', source_dir=str(tree), out_dir='/out',
        corpus_dir='/corpus', fuzz_target='target', project='project', cpu=0, source_guard=guard)
    def build(c):
        assert c.build_source_dir != str(tree)
        command = broker._build_command(c)
        assert f'{c.build_source_dir}:/fold/src:ro' in command
        (tree / 'fuzz/target.c').write_text('evil')
        assert 'LLVMFuzzerTestOneInput' in (Path(c.build_source_dir) / 'fuzz/target.c').read_text()
        return True, 'built from frozen source'
    monkeypatch.setattr(broker, '_run_build_snapshot', build)
    assert broker._run_build(ctx)[0]
    with pytest.raises(SourceScopeViolation): guard.validate()


def test_broker_without_host_policy_cannot_build(tree):
    from sandbox import broker
    ctx = broker.BrokerContext(image='img', source_dir=str(tree), out_dir='/out',
        corpus_dir='/corpus', fuzz_target='target', project='project', cpu=0)
    assert broker._run_build(ctx)[0] is False


def _optimize(monkeypatch, tree, tmp_path, agent, build):
    import phase2_setup as p
    monkeypatch.setenv('FUZZ_TARGET', os.environ.get('FUZZ_TARGET', ''))
    monkeypatch.setattr(p, '_stage_project_fuzz_support', lambda *a: None)
    monkeypatch.setattr(p, '_prebuild_phase2_corpus_and_profile', lambda *a: True)
    monkeypatch.setattr(p, '_find_harness_source', lambda *a: 'fuzz/target.c')
    monkeypatch.setattr(p, '_invoke_agent_capture', agent)
    return p.optimize_and_build(str(tree), 'target', str(tmp_path / 'diff'),
        project='project', build_fn=build, max_attempts=1, codex_extra_env={'dummy':'yes'})


def test_post_agent_rejection_precedes_build_and_restores_every_path(tree, tmp_path, monkeypatch):
    def agent(*a, **k):
        (tree / 'fuzz/target.c').write_text('evil')
        return {'ok':False, 'timed_out':True, 'stdout':'', 'stderr':''}
    assert not _optimize(monkeypatch, tree, tmp_path, agent, lambda: pytest.fail('must not build'))
    assert 'LLVMFuzzerTestOneInput' in (tree / 'fuzz/target.c').read_text()
    report = json.loads((tmp_path / 'diff/source_scope_violation.json').read_text())
    assert any('fuzz/target.c' in s for s in report['violations'])


def test_authoritative_build_retains_source_edits_but_not_generated_files(tree, tmp_path, monkeypatch):
    def agent(*a, **k):
        (tree / 'library.c').write_text('int faster;')
        return {'ok':True, 'timed_out':False, 'stdout':'done', 'stderr':''}
    def build():
        (tree / 'generated.o').write_text('object')
        return True, 'built'
    assert _optimize(monkeypatch, tree, tmp_path, agent, build)
    assert (tree / 'library.c').read_text() == 'int faster;'
    assert not (tree / 'generated.o').exists()


def test_protected_symlink_alias_protects_its_library_named_target(tree):
    (tree / 'fuzz-common.c').unlink()
    (tree / 'fuzz-common.c').symlink_to('odd_helper.c')
    g = SourceScopeGuard(tree, harness='fuzz/target.c')
    try:
        assert 'odd_helper.c' not in g.allowed
        (tree / 'odd_helper.c').write_text('changed support')
        with pytest.raises(SourceScopeViolation): g.validate()
    finally: g.close()


def test_touching_protected_file_rejected_but_source_timestamp_allowed(tree, guard):
    os.utime(tree / 'library.c', ns=(1, 1))
    guard.validate()
    os.utime(tree / 'build.sh', ns=(1, 1))
    with pytest.raises(SourceScopeViolation): guard.validate()


def test_pending_recovery_is_checked_before_any_host_tree_activity(tree, guard, tmp_path, monkeypatch):
    import phase2_setup as p
    guard.defer_recovery(['agent-old'])
    monkeypatch.setattr(p, '_optimize_and_build', lambda *a, **k: pytest.fail('must not stage/profile/Git'))
    with pytest.raises(SourceScopeRecoveryRequired):
        p.optimize_and_build(str(tree), 'target', str(tmp_path / 'd'), project='p', build_fn=lambda: None)
    guard.pending.unlink(); guard.keep = False


def test_confirmed_orphan_recovery_restores_ignored_paths(tree, guard):
    from lib.source_scope import recover_pending
    guard.defer_recovery(['agent-old'])
    (tree / 'ignored').mkdir(); (tree / 'ignored/evil').write_text('untracked')
    with pytest.raises(SourceScopeRecoveryRequired): recover_pending(tree)
    assert recover_pending(tree, writers_stopped=True)
    assert not (tree / 'ignored').exists() and not guard.pending.exists()
    guard.keep = False


def test_protected_directory_alias_protects_all_descendants(tree):
    shutil.rmtree(tree / 'fuzz')
    (tree / 'helpers').mkdir()
    (tree / 'helpers/target.c').write_text('int entry;')
    (tree / 'helpers/support.c').write_text('int support;')
    (tree / 'fuzz').symlink_to('helpers', target_is_directory=True)
    g = SourceScopeGuard(tree, harness='fuzz/target.c')
    try:
        assert 'helpers/support.c' not in g.allowed
        (tree / 'helpers/support.c').write_text('changed support')
        with pytest.raises(SourceScopeViolation): g.validate()
    finally: g.close()


def test_directory_exclusion_glob_follows_trusted_alias_to_protected_files(tree):
    (tree / 'libsupport').mkdir()
    (tree / 'libsupport/helper.c').write_text('int shared;')
    (tree / 'support').symlink_to('libsupport', target_is_directory=True)
    g = SourceScopeGuard(tree, harness='fuzz/target.c', exclude_globs=('support/**',))
    try:
        assert 'libsupport/helper.c' not in g.allowed
        (tree / 'libsupport/helper.c').write_text('changed')
        with pytest.raises(SourceScopeViolation): g.validate()
    finally: g.close()


def test_protected_alias_of_source_root_fails_closed_for_every_source(tree):
    shutil.rmtree(tree / 'fuzz')
    (tree / 'entry.c').write_text('int entry;')
    (tree / 'fuzz').symlink_to('.', target_is_directory=True)
    g = SourceScopeGuard(tree, harness='entry.c')
    try:
        assert not g.allowed
    finally: g.close()


@pytest.mark.parametrize('name', ['config.h', 'config.hh', 'config.hpp', 'config.hxx'])
def test_conventional_configuration_headers_are_protected(tree, name):
    (tree / name).write_text('#define PARSE_ENABLED 1')
    g = SourceScopeGuard(tree, harness='fuzz/target.c')
    try:
        assert name not in g.allowed
        (tree / name).write_text('#define PARSE_ENABLED 0')
        with pytest.raises(SourceScopeViolation): g.validate()
    finally: g.close()


def test_protected_alias_closure_reaches_transitive_library_named_target(tree):
    shutil.rmtree(tree / 'fuzz')
    (tree / 'entry.c').write_text('int entry;')
    (tree / 'helpers').mkdir()
    (tree / 'helpers/support.c').symlink_to('../odd_helper.c')
    (tree / 'fuzz').symlink_to('helpers', target_is_directory=True)
    g = SourceScopeGuard(tree, harness='entry.c')
    try:
        assert 'odd_helper.c' not in g.allowed
        (tree / 'odd_helper.c').write_text('changed shared helper')
        with pytest.raises(SourceScopeViolation): g.validate()
    finally: g.close()


def test_protected_script_alias_target_cannot_be_edited_as_source(tree):
    (tree / 'build.sh').unlink(); (tree / 'build.sh').symlink_to('odd_helper.c')
    g = SourceScopeGuard(tree, harness='fuzz/target.c')
    try:
        assert 'odd_helper.c' not in g.allowed
    finally: g.close()


def test_ordinary_include_alias_does_not_block_library_headers(tree):
    (tree / 'headers').mkdir()
    (tree / 'headers/library.h').write_text('int library(void);')
    (tree / 'include').symlink_to('headers', target_is_directory=True)
    g = SourceScopeGuard(tree, harness='fuzz/target.c')
    try:
        assert 'headers/library.h' in g.allowed
        (tree / 'headers/library.h').write_text('int library(int arg);')
        g.validate()
    finally: g.close()


@pytest.mark.parametrize('pattern', ['support/inc/foo.c', 'sup*/inc/*.c'])
def test_explicit_exclusion_through_composed_directory_aliases(tree, pattern):
    (tree / 'helpers').mkdir(); (tree / 'real').mkdir()
    (tree / 'real/foo.c').write_text('int protected;')
    (tree / 'helpers/inc').symlink_to('../real', target_is_directory=True)
    (tree / 'support').symlink_to('helpers', target_is_directory=True)
    g = SourceScopeGuard(tree, harness='fuzz/target.c', exclude_globs=(pattern,))
    try:
        assert 'real/foo.c' not in g.allowed
        (tree / 'real/foo.c').write_text('changed')
        with pytest.raises(SourceScopeViolation): g.validate()
    finally: g.close()


def test_resuming_same_output_directory_archives_stale_violation(tree, tmp_path, monkeypatch):
    def bad_agent(*a, **k):
        (tree / 'fuzz/target.c').write_text('bad')
        return {'ok':False, 'timed_out':False, 'stdout':'', 'stderr':''}
    assert not _optimize(monkeypatch, tree, tmp_path, bad_agent, lambda: pytest.fail('forbidden build'))
    def good_agent(*a, **k):
        (tree / 'library.c').write_text('int valid_change;')
        return {'ok':True, 'timed_out':False, 'stdout':'done', 'stderr':''}
    assert _optimize(monkeypatch, tree, tmp_path, good_agent, lambda: (True, 'built'))
    assert not (tmp_path / 'diff/source_scope_violation.json').exists()
    assert list((tmp_path / 'diff').glob('source_scope_violation.previous-*.json'))


def _restore_protected_file(tree, guard, name, content):
    path = tree / name
    path.write_bytes(content)
    metadata = guard.entries[name]
    path.chmod(metadata['mode'])
    os.utime(path, ns=(path.stat().st_atime_ns, metadata['mtime_ns']))


def test_repaired_broker_build_keeps_valid_library_edits_and_forensic_history(tree, tmp_path, monkeypatch):
    from sandbox import broker
    report = tmp_path / 'reports/source_scope_violation.json'
    g = SourceScopeGuard(tree, harness='fuzz/target.c', report_path=report)
    try:
        original = (tree / 'fuzz/target.c').read_bytes()
        (tree / 'library.c').write_text('int good_optimization;')
        (tree / 'fuzz/target.c').write_text('bad harness')
        ctx = broker.BrokerContext(image='img', source_dir=str(tree), out_dir='/out',
            corpus_dir='/corpus', fuzz_target='target', project='project', cpu=0, source_guard=g)
        built = []
        def build(candidate):
            built.append(Path(candidate.build_source_dir))
            assert (built[-1] / 'library.c').read_text() == 'int good_optimization;'
            assert (built[-1] / 'fuzz/target.c').read_bytes() == original
            return True, 'built'
        monkeypatch.setattr(broker, '_run_build_snapshot', build)
        ok, message = broker._run_build(ctx)
        assert not ok and not built and 'retry the build' in message
        assert f"mtime_ns={g.entries['fuzz/target.c']['mtime_ns']}" in message
        _restore_protected_file(tree, g, 'fuzz/target.c', original)
        assert broker._run_build(ctx)[0] and len(built) == 1
        assert (tree / 'library.c').read_text() == 'int good_optimization;'
        assert not report.exists() and g.violations == []
        events = [json.loads(line)['event'] for line in report.with_name('source_scope_history.jsonl').read_text().splitlines()]
        assert events == ['rejected', 'resolved']
        assert list(report.parent.glob('source_scope_violation.resolved-*.json'))
    finally: g.close()


def test_repeated_invalid_broker_build_still_rejects_and_keeps_tree_untouched(tree, tmp_path, monkeypatch):
    from sandbox import broker
    report = tmp_path / 'reports/source_scope_violation.json'
    g = SourceScopeGuard(tree, harness='fuzz/target.c', report_path=report)
    try:
        (tree / 'library.c').write_text('int keep_this;')
        (tree / 'fuzz/target.c').write_text('invalid')
        ctx = broker.BrokerContext(image='img', source_dir=str(tree), out_dir='/out',
            corpus_dir='/corpus', fuzz_target='target', project='project', cpu=0, source_guard=g)
        monkeypatch.setattr(broker, '_run_build_snapshot', lambda c: pytest.fail('must not build'))
        assert not broker._run_build(ctx)[0]
        assert not broker._run_build(ctx)[0]
        assert report.exists()
        assert (tree / 'fuzz/target.c').read_text() == 'invalid'
        assert (tree / 'library.c').read_text() == 'int keep_this;'
        assert len(report.with_name('source_scope_history.jsonl').read_text().splitlines()) == 2
    finally: g.close()


def test_timestamp_only_feedback_explains_how_to_repair_without_reverting_library(tree, guard):
    original = (tree / 'fuzz/target.c').read_bytes()
    (tree / 'library.c').write_text('int keep_optimization;')
    (tree / 'fuzz/target.c').write_bytes(original)
    expected = guard.entries['fuzz/target.c']['mtime_ns']
    os.utime(tree / 'fuzz/target.c', ns=(1, expected + 1000))
    with pytest.raises(SourceScopeViolation, match=f'protected timestamp changed.*mtime_ns={expected}'):
        guard.validate()
    _restore_protected_file(tree, guard, 'fuzz/target.c', original)
    guard.validate()
    assert (tree / 'library.c').read_text() == 'int keep_optimization;'


@pytest.mark.parametrize('retry_build', [False, True])
def test_corrected_broker_violation_passes_authoritative_rebuild(tree, tmp_path, monkeypatch, retry_build):
    from sandbox import broker
    from lib import source_scope
    original = (tree / 'fuzz/target.c').read_bytes()
    checked = []
    monkeypatch.setattr(broker, '_run_build_snapshot', lambda c: (True, 'broker built'))
    def agent(*args, **kwargs):
        g = source_scope.current_guard()
        (tree / 'library.c').write_text('int good_optimization;')
        (tree / 'fuzz/target.c').write_text('bad')
        ctx = broker.BrokerContext(image='img', source_dir=str(tree), out_dir='/out',
            corpus_dir='/corpus', fuzz_target='target', project='project', cpu=0, source_guard=g)
        assert not broker._run_build(ctx)[0]
        _restore_protected_file(tree, g, 'fuzz/target.c', original)
        if retry_build: assert broker._run_build(ctx)[0]
        return {'ok':True, 'timed_out':False, 'stdout':'done', 'stderr':''}
    def build():
        checked.append(True)
        assert (tree / 'library.c').read_text() == 'int good_optimization;'
        assert (tree / 'fuzz/target.c').read_bytes() == original
        return True, 'authoritative build'
    assert _optimize(monkeypatch, tree, tmp_path, agent, build)
    assert checked == [True]
    assert source_scope.active_rejection(tmp_path / 'diff/source_scope_violation.json') is None
    assert (tmp_path / 'diff/source_scope_history.jsonl').exists()


def test_active_scope_status_ignores_history_and_successful_report(tmp_path):
    from lib.source_scope import active_rejection
    report = tmp_path / 'source_scope_violation.json'
    report.with_name('source_scope_history.jsonl').write_text('{"event":"rejected"}\n')
    assert active_rejection(report) is None
    report.write_text('{"ok":true}')
    assert active_rejection(report) is None
    report.write_text('{"ok":false,"violations":["bad"]}')
    assert active_rejection(report)['violations'] == ['bad']
    report.write_text('broken')
    assert active_rejection(report)['ok'] is False


# --- upstream source only: gitignored files are build outputs -------------------
def _ignored_tree(tree):
    (tree / 'lib').mkdir()
    (tree / 'lib/.gitignore').write_text('lexer.c\nout/\n')
    (tree / 'lib/lexer.c').write_text('int yylex(void) { return 0; }\n')   # flex output
    (tree / 'lib/lexer.l').write_text('%%\n')
    (tree / 'lib/parse.c').write_text('int parse(void) { return 0; }\n')
    (tree / 'lib/out').mkdir()
    (tree / 'lib/out/built.c').write_text('int built;\n')
    (tree / '.gitignore').write_text('ignored/\n*.gen.c\n!keep.gen.c\n')
    (tree / 'a.gen.c').write_text('int a;\n')
    (tree / 'keep.gen.c').write_text('int keep;\n')
    return tree


def test_gitignored_source_is_protected_and_the_violation_says_why(tree):
    _ignored_tree(tree)
    g = SourceScopeGuard(tree, harness='fuzz/target.c')
    try:
        assert {'lib/parse.c', 'keep.gen.c', 'library.c'} <= g.allowed
        assert g.ignored == {'lib/lexer.c', 'lib/out/built.c', 'a.gen.c'}
        assert not g.ignored & g.allowed
        (tree / 'lib/lexer.c').write_text('int yylex(void) { return 1; }\n')
        with pytest.raises(SourceScopeViolation,
                           match=r'lib/lexer.c: protected file content modified \(generated or '
                                 r'gitignored file.*cannot be edited\)'):
            g.validate()
        g.restore()
        os.utime(tree / 'lib/lexer.c', ns=(1, 1))
        with pytest.raises(SourceScopeViolation,
                           match=r'lib/lexer.c: protected timestamp changed \(generated or gitignored'):
            g.validate()
        g.restore()
        # The generator input stays protected too, timestamps included.
        os.utime(tree / 'lib/lexer.l', ns=(1, 1))
        with pytest.raises(SourceScopeViolation, match='lib/lexer.l: protected timestamp'):
            g.validate()
        g.restore()
        (tree / 'lib/parse.c').write_text('int parse(void) { return 1; }\n')
        g.validate()
    finally:
        g.close()


def test_a_file_the_trees_own_git_tracks_stays_source_even_if_ignored(tree):
    _ignored_tree(tree)
    env = {**os.environ, 'GIT_AUTHOR_NAME': 'b', 'GIT_AUTHOR_EMAIL': 'b@b',
           'GIT_COMMITTER_NAME': 'b', 'GIT_COMMITTER_EMAIL': 'b@b'}
    for cmd in (['init', '-q'], ['add', '-f', 'lib/lexer.c'], ['commit', '-qm', 't']):
        subprocess.run(['git', *cmd], cwd=tree, check=True, capture_output=True, env=env)
    g = SourceScopeGuard(tree, harness='fuzz/target.c')
    try:
        assert 'lib/lexer.c' in g.allowed and 'lib/lexer.c' not in g.ignored
        assert 'a.gen.c' in g.ignored                      # ignored and untracked
    finally:
        g.close()


def test_ignore_judgement_uses_only_the_trees_files_and_never_writes_it(tree, tmp_path, monkeypatch):
    _ignored_tree(tree)
    home = tmp_path / 'home'
    (home / '.config/git').mkdir(parents=True)
    (home / '.config/git/ignore').write_text('*.c\n')
    (home / '.gitconfig').write_text(f'[core]\n\texcludesFile = {home}/.config/git/ignore\n')
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.setenv('GIT_DIR', str(tmp_path / 'elsewhere'))
    before = sorted(p.relative_to(tree).as_posix() for p in tree.rglob('*'))
    g = SourceScopeGuard(tree, harness='fuzz/target.c')
    try:
        assert 'library.c' in g.allowed and 'lib/parse.c' in g.allowed
        assert g.ignored == {'lib/lexer.c', 'lib/out/built.c', 'a.gen.c'}
    finally:
        g.close()
    assert sorted(p.relative_to(tree).as_posix() for p in tree.rglob('*')) == before


def test_editable_files_is_the_guards_own_verdict(tree):
    from lib.source_scope import editable_files
    _ignored_tree(tree)
    (tree / 'config.h').write_text('#define X 1\n')
    listed = editable_files(tree, harness=tree / 'fuzz/target.c', exclude_globs=('odd_helper.c',))
    g = SourceScopeGuard(tree, harness=tree / 'fuzz/target.c', exclude_globs=('odd_helper.c',))
    try:
        assert set(listed['editable']) == g.allowed
        assert set(listed['ignored']) == g.ignored
    finally:
        g.close()


def test_unjudgeable_ignore_rules_fail_closed(tree, monkeypatch):
    from lib import source_scope
    real = source_scope.subprocess.run

    def broken(cmd, *a, **k):
        if 'check-ignore' in cmd:
            raise OSError('git missing')
        return real(cmd, *a, **k)
    monkeypatch.setattr(source_scope.subprocess, 'run', broken)
    with pytest.raises(SourceScopeViolation, match='cannot judge which files .gitignore ignores'):
        SourceScopeGuard(tree, harness='fuzz/target.c')


# --- builds compile the pristine tree plus the recorded diff, nothing else ---------
@pytest.fixture
def pristine(tree, tmp_path):
    """The experiment's pristine copy; the live tree carries an earlier kept fold."""
    p = tmp_path / 'pristine' / 'project'
    shutil.copytree(tree, p, symlinks=True)
    for rel in ('build.sh', 'library.c', 'odd_helper.c'):
        os.utime(p / rel, ns=(1_000_000_000_000_000_000, 1_000_000_000_000_000_000))
    (tree / 'library.c').write_text('int library(void) { return 2; }\n')     # earlier round
    return p


def _independent_apply(pristine_dir, diff_text, dest):
    shutil.copytree(pristine_dir, dest, symlinks=True)
    patch = dest.parent / 'recorded.diff'
    patch.write_text(diff_text)
    r = subprocess.run(['patch', '-p1', '--fuzz=0', '-s', '-i', str(patch)], cwd=dest,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


def _same_files(a, b):
    from lib import recorded_tree
    return recorded_tree.content_differences(a, b) == []


def test_broker_build_tree_is_pristine_plus_recorded_diff(tree, pristine, tmp_path, monkeypatch):
    from sandbox import broker
    g = SourceScopeGuard(tree, harness='fuzz/target.c', pristine_dir=pristine)
    try:
        (tree / 'library.c').write_text('int library(void) { return 3; }\n')   # this round
        ctx = broker.BrokerContext(image='img', source_dir=str(tree), out_dir='/out',
            corpus_dir='/corpus', fuzz_target='target', project='project', cpu=0,
            source_guard=g, audit_log=str(tmp_path / 'audit.log'))
        seen = {}
        def build(c):
            built = Path(c.build_source_dir)
            assert built.name == tree.name and built != tree
            audit = (tmp_path / 'audit.log').read_text()
            diff = audit.split('===== build_recorded_diff', 1)[1].split('=====\n', 1)[1]
            _independent_apply(pristine, diff.rstrip('\n') + '\n', tmp_path / 'indep' / 'project')
            assert _same_files(built, tmp_path / 'indep' / 'project')
            assert (built / 'library.c').read_text() == 'int library(void) { return 3; }\n'
            # Untouched files keep the PRISTINE timestamps; the patched file is fresh.
            assert (built / 'build.sh').stat().st_mtime_ns == (pristine / 'build.sh').stat().st_mtime_ns
            assert (built / 'library.c').stat().st_mtime > time.time() - 60
            seen['tree'] = built
            return True, 'built'
        monkeypatch.setattr(broker, '_run_build_snapshot', build)
        assert broker._run_build(ctx)[0]
        assert seen['tree'].exists()                    # kept until the session ends
        assert not list(seen['tree'].parent.parent.glob('candidate-*'))   # snapshot dropped
    finally:
        g.close()


def test_a_recorded_diff_that_does_not_apply_fails_the_build_without_fallback(
        tree, pristine, monkeypatch):
    from sandbox import broker
    from lib import source_scope
    g = SourceScopeGuard(tree, harness='fuzz/target.c', pristine_dir=pristine)
    try:
        (tree / 'library.c').write_text('int library(void) { return 3; }\n')
        monkeypatch.setattr(source_scope.SourceScopeGuard, 'recorded_diff',
                            lambda self, c: 'diff --git a/library.c b/library.c\n--- a/library.c\n'
                                            '+++ b/library.c\n@@ -1 +1 @@\n-int nope;\n+int x;\n')
        ctx = broker.BrokerContext(image='img', source_dir=str(tree), out_dir='/out',
            corpus_dir='/corpus', fuzz_target='target', project='project', cpu=0, source_guard=g)
        monkeypatch.setattr(broker, '_run_build_snapshot', lambda c: pytest.fail('must not build'))
        ok, message = broker._run_build(ctx)
        assert not ok and 'BUILD REFUSED' in message and 'does not apply' in message
    finally:
        g.close()


def _optimize_with_pristine(monkeypatch, tree, tmp_path, agent, build, pristine_dir):
    import phase2_setup as p
    monkeypatch.setattr(p, '_stage_project_fuzz_support', lambda *a: None)
    monkeypatch.setattr(p, '_prebuild_phase2_corpus_and_profile', lambda *a: True)
    monkeypatch.setattr(p, '_find_harness_source', lambda *a: 'fuzz/target.c')
    monkeypatch.setattr(p, '_invoke_agent_capture', agent)
    return p.optimize_and_build(str(tree), 'target', str(tmp_path / 'diff'),
        project='project', build_fn=build, max_attempts=1, codex_extra_env={'dummy': 'yes'},
        pristine_dir=str(pristine_dir))


def test_round_records_every_byte_and_builds_only_the_record(tree, pristine, tmp_path, monkeypatch):
    _ignored_tree(tree)
    _ignored_tree(pristine)
    env = {**os.environ, 'GIT_AUTHOR_NAME': 'b', 'GIT_AUTHOR_EMAIL': 'b@b',
           'GIT_COMMITTER_NAME': 'b', 'GIT_COMMITTER_EMAIL': 'b@b'}
    # An in-tree repo that tracks the ignored lexer.c, shipped in both copies.
    for cmd in (['init', '-q'], ['add', '-f', 'lib/lexer.c'], ['commit', '-qm', 't']):
        subprocess.run(['git', *cmd], cwd=tree, check=True, capture_output=True, env=env)
    shutil.copytree(tree / '.git', pristine / '.git', symlinks=True)
    diff_dir = tmp_path / 'diff'
    def agent(*a, **k):
        (tree / 'lib/lexer.c').write_text('int yylex(void) { return 9; }\n')   # tracked, ignored
        (tree / 'lib/parse.c').write_text('int parse(void) { return 9; }\n')
        return {'ok': True, 'timed_out': False, 'stdout': 'done', 'stderr': ''}
    checked = []
    def build():
        recorded = (diff_dir / 'candidate_cumulative.diff').read_text()
        assert 'a/library.c b/library.c' in recorded and 'a/lib/lexer.c b/lib/lexer.c' in recorded
        _independent_apply(pristine, recorded, tmp_path / 'indep' / 'project')
        assert _same_files(tree, tmp_path / 'indep' / 'project')
        assert (tree / 'build.sh').stat().st_mtime_ns == (pristine / 'build.sh').stat().st_mtime_ns
        (tree / 'generated.o').write_text('object')
        checked.append(True)
        return True, 'built'
    assert _optimize_with_pristine(monkeypatch, tree, tmp_path, agent, build, pristine)
    assert checked == [True]
    round_diff = (diff_dir / 'optimization.diff').read_text()
    # vs the ROUND's baseline: this round's two files, not the earlier kept fold.
    assert 'a/lib/lexer.c b/lib/lexer.c' in round_diff and 'a/lib/parse.c b/lib/parse.c' in round_diff
    assert 'library.c' not in round_diff
    assert 'lib/lexer.c' in (diff_dir / 'changes_summary.txt').read_text()
    # The agent's candidate (with its own timestamps) is back; build output is gone.
    assert (tree / 'lib/parse.c').read_text() == 'int parse(void) { return 9; }\n'
    assert not (tree / 'generated.o').exists()


def test_round_build_refused_when_its_record_does_not_apply(tree, pristine, tmp_path, monkeypatch):
    from lib import source_scope
    monkeypatch.setattr(source_scope.SourceScopeGuard, 'recorded_diff',
                        lambda self, c: 'diff --git a/x.c b/x.c\n--- a/x.c\n+++ b/x.c\n'
                                        '@@ -1 +1 @@\n-a\n+b\n')
    def agent(*a, **k):
        (tree / 'library.c').write_text('int library(void) { return 4; }\n')
        return {'ok': True, 'timed_out': False, 'stdout': 'done', 'stderr': ''}
    assert not _optimize_with_pristine(monkeypatch, tree, tmp_path, agent,
                                       lambda: pytest.fail('must not build'), pristine)
    assert 'BUILD REFUSED' in (tmp_path / 'diff' / 'build_log_0.txt').read_text()
    assert (tree / 'library.c').read_text() == 'int library(void) { return 4; }\n'
