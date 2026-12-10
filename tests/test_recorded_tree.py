"""lib/recorded_tree: the recorded diff is a byte comparison of every file, and a
tree rebuilt from it is byte-identical to what was recorded."""
import os
from pathlib import Path
import shutil
import subprocess
import time

import pytest

from lib import recorded_tree as rt


def _tree(root: Path) -> Path:
    (root / 'src').mkdir(parents=True)
    (root / 'src/f.c').write_text('static int\nfoo(int a)\n{\n  return a;\n}\n'
                                  'int bar(void) {\n  return 1;\n}')       # no final newline
    (root / '.gitignore').write_text('gen.c\nbuild/\n')
    (root / 'gen.c').write_text('int generated;\n')                        # gitignored
    (root / 'nested').mkdir()
    (root / 'nested/n.c').write_text('int n;\n')
    ident = {**os.environ, 'GIT_AUTHOR_NAME': 'b', 'GIT_AUTHOR_EMAIL': 'b@b',
             'GIT_COMMITTER_NAME': 'b', 'GIT_COMMITTER_EMAIL': 'b@b'}
    for cmd in (['init', '-q'], ['add', '-A'], ['commit', '-qm', 'n']):     # an embedded repo
        subprocess.run(['git', *cmd], cwd=root / 'nested', check=True, env=ident,
                       capture_output=True)
    (root / 'run.sh').write_text('echo\n')
    (root / 'gone.c').write_text('int gone;\n')
    (root / 'empty_dir').mkdir()
    (root / 'alias.h').symlink_to('src/f.c')
    return root


@pytest.fixture
def pair(tmp_path):
    old = _tree(tmp_path / 'old' / 'proj')
    new = tmp_path / 'new' / 'proj'
    shutil.copytree(old, new, symlinks=True)
    (new / 'src/f.c').write_text('static int\nfoo(int a)\n{\n  return a;\n}\n'
                                 'int bar(void) {\n  return 2;\n}\n')
    (new / 'gen.c').write_text('int generated_and_edited;\n')
    (new / 'nested/n.c').write_text('int n2;\n')
    (new / 'run.sh').chmod(0o755)
    (new / 'gone.c').unlink()
    (new / 'added.c').write_text('int added;\n')
    shutil.rmtree(new / 'empty_dir')                      # not recordable, not compared
    os.chmod(new / '.gitignore', 0o664)                   # group bit only: not recorded
    return old, new


def _git_diff_head_misses(tmp_path, old, new):
    """What `git diff HEAD` (the old recorder) sees for the same edit."""
    git = tmp_path / 'g'
    env = {**os.environ, 'GIT_AUTHOR_NAME': 'b', 'GIT_AUTHOR_EMAIL': 'b@b',
           'GIT_COMMITTER_NAME': 'b', 'GIT_COMMITTER_EMAIL': 'b@b'}
    work = tmp_path / 'w' / 'proj'
    shutil.copytree(old, work, symlinks=True)
    g = ['git', f'--git-dir={git}', f'--work-tree={work}']
    subprocess.run(g + ['init', '-q'], check=True, capture_output=True)
    subprocess.run(g + ['add', '-A'], check=True, capture_output=True, cwd=work)
    subprocess.run(g + ['commit', '-qm', 'b'], check=True, capture_output=True, cwd=work, env=env)
    shutil.rmtree(work)
    shutil.copytree(new, work, symlinks=True)
    return subprocess.run(g + ['diff', 'HEAD'], capture_output=True, text=True, cwd=work).stdout


def test_every_changed_file_is_recorded_even_where_git_looks_away(tmp_path, pair):
    old, new = pair
    diff = rt.tree_diff(old, new)
    for rel in ('src/f.c', 'gen.c', 'nested/n.c', 'run.sh', 'gone.c', 'added.c'):
        assert f'diff --git a/{rel} b/{rel}\n' in diff
    assert 'old mode 100644\nnew mode 100755' in diff
    assert 'deleted file mode 100644' in diff and 'new file mode 100644' in diff
    assert '.gitignore' not in diff and 'empty_dir' not in diff
    # The old recorder missed the gitignored file and the one under a nested .git.
    legacy = _git_diff_head_misses(tmp_path, old, new)
    assert 'a/src/f.c b/src/f.c' in legacy
    assert 'a/gen.c b/gen.c' not in legacy and 'a/nested/n.c b/nested/n.c' not in legacy


@pytest.mark.parametrize('tool', ['git apply', 'patch -p1'])
def test_diff_is_accepted_by_git_apply_and_patch(tmp_path, pair, tool):
    old, new = pair
    diff = rt.tree_diff(old, new)
    work = tmp_path / 'apply' / 'proj'
    shutil.copytree(old, work, symlinks=True)
    (tmp_path / 'p.diff').write_text(diff)
    cmd = (['git', 'apply', '-p1', str(tmp_path / 'p.diff')] if tool == 'git apply'
           else ['patch', '-p1', '--fuzz=0', '-s', '-i', str(tmp_path / 'p.diff')])
    env = {**os.environ, 'GIT_CEILING_DIRECTORIES': str(tmp_path)}
    r = subprocess.run(cmd, cwd=work, capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stderr + r.stdout
    assert rt.content_differences(work, new) == []


def test_rebuilt_tree_keeps_pristine_timestamps_and_patched_files_are_fresh(tmp_path, pair):
    old, new = pair
    os.utime(old / 'src/f.c', (1_000_000_000, 1_000_000_000))
    os.utime(old / 'run.sh', (1_000_000_000, 1_000_000_000))
    os.utime(old / 'gen.c', (1_000_000_000, 1_000_000_000))
    os.utime(new / 'nested/n.c', (5, 5))         # the candidate's own mtimes never matter
    diff = rt.tree_diff(old, new)
    dest = tmp_path / 'build' / 'proj'
    dest.parent.mkdir()
    started = time.time() - 1
    rt.apply_to_copy(old, diff, dest)
    assert rt.content_differences(dest, new) == []
    assert (dest / '.gitignore').stat().st_mtime_ns == (old / '.gitignore').stat().st_mtime_ns
    assert (dest / 'empty_dir').is_dir()         # from the pristine tree
    for rel in ('src/f.c', 'gen.c', 'nested/n.c', 'added.c'):
        assert (dest / rel).stat().st_mtime > started, rel
    assert (dest / 'alias.h').is_symlink()


def test_a_diff_that_does_not_apply_fails_and_never_falls_back(tmp_path, pair):
    old, new = pair
    diff = rt.tree_diff(old, new).replace('-  return 1;', '-  return 7;')
    dest = tmp_path / 'build' / 'proj'
    dest.parent.mkdir()
    with pytest.raises(rt.RecordedTreeError, match='does not apply'):
        rt.apply_to_copy(old, diff, dest)


@pytest.mark.parametrize('change', ['binary', 'symlink', 'type'])
def test_changes_a_text_diff_cannot_carry_are_refused_not_dropped(tmp_path, pair, change):
    old, new = pair
    if change == 'binary':
        (new / 'src/f.c').write_bytes(b'int x;\0\n')
    elif change == 'symlink':
        (new / 'alias.h').unlink()
        (new / 'alias.h').symlink_to('gen.c')
    else:
        (new / 'alias.h').unlink()
        (new / 'alias.h').write_text('int x;\n')
    with pytest.raises(rt.RecordedTreeError):
        rt.tree_diff(old, new)


def test_user_git_config_cannot_change_the_format(tmp_path, pair, monkeypatch):
    old, new = pair
    home = tmp_path / 'home'
    home.mkdir()
    (home / '.gitconfig').write_text('[diff]\n\tnoprefix = true\n\tcontext = 0\n'
                                     '[color]\n\tui = always\n')
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.setenv('GIT_DIR', str(tmp_path / 'nowhere'))
    diff = rt.tree_diff(old, new)
    assert '--- a/src/f.c\n+++ b/src/f.c\n@@ -4,5 +4,5 @@ foo(int a)\n' in diff
    assert '\x1b[' not in diff


def test_hunk_function_context_still_feeds_the_diff_consumers(tmp_path, pair):
    import phase3_online
    from lib import provenance
    old, new = pair
    diff = rt.tree_diff(old, new)
    assert 'foo' in phase3_online.functions_from_diff(diff)
    path = tmp_path / 'optimization.diff'
    path.write_text(diff)
    att = provenance.diff_attribution(path)
    assert 'src/f.c' in att['files_changed'] and 'gen.c' in att['files_changed']
    assert 'foo' in att['functions_touched']


def test_identical_trees_give_an_empty_diff_and_diffstat(tmp_path, pair):
    old, _ = pair
    assert rt.tree_diff(old, old) == ''
    assert rt.diffstat('') == ''
    stat = rt.diffstat(rt.tree_diff(*pair))
    assert ' src/f.c | 4 ++--' in stat and 'files changed' in stat
