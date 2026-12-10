"""Record a source tree as a diff against a trusted tree, and rebuild it from that diff.

What a round builds and what it records must be the same thing. ``git diff`` on
the round's tree skips every gitignored file and stops at any nested ``.git``, so
a build could compile edits that no recorded diff contains. Here the recorded
diff comes from a byte comparison of EVERY file of two trees, and a build input
is made only from a copy of the trusted tree plus that recorded diff.

``git diff --no-index`` is used only to format the hunks of a file pair that the
byte comparison already found different. It runs outside any repository with
system/global config, attributes and excludes disabled, so it cannot decide or
hide which files changed. ``git apply`` applies the diff to a copy, strict (no
fuzz) and all-or-nothing.

Recorded per file: content and the executable bit (what a ``diff --git`` patch
carries). Not recorded: other permission bits, timestamps and empty
directories; a build tree takes those from the trusted tree. Symlink changes,
type changes and binary content cannot be carried safely by a text patch, so
they raise RecordedTreeError instead of being dropped.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

CHUNK = 1024 * 1024
GIT_TIMEOUT_SECS = 600


class RecordedTreeError(RuntimeError):
    """The tree cannot be recorded, or rebuilt from its record, exactly."""


def git_env(home: str, cwd) -> dict:
    """Environment for a git run that no user, system or repository setting can steer.

    ``home`` is an empty private dir. Repository discovery stops at ``cwd``: the
    caller runs git from a directory with no ``.git`` (a repository there would
    bring its config and the tree's .gitattributes into play).
    """
    env = {k: v for k, v in os.environ.items() if not k.startswith('GIT_')}
    env.update({'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
                'GIT_ATTR_NOSYSTEM': '1', 'HOME': home, 'XDG_CONFIG_HOME': home,
                'GIT_CEILING_DIRECTORIES': str(Path(cwd).absolute().parent),
                'LC_ALL': 'C', 'LANG': 'C'})
    return env


GIT_SAFE_ARGS = ['-c', 'core.fsmonitor=false', '-c', f'core.attributesFile={os.devnull}',
                 '-c', f'core.excludesFile={os.devnull}', '-c', 'core.quotePath=true',
                 '-c', f'core.hooksPath={os.devnull}']


def _walk(root: Path) -> dict:
    """{rel: ('file', exec_bit, size) | ('link', target)}, never following a symlink."""
    out = {}

    def walk(path: Path, rel: str):
        with os.scandir(path) as it:
            entries = sorted(it, key=lambda e: e.name)
        for e in entries:
            r = f'{rel}/{e.name}' if rel else e.name
            st = e.stat(follow_symlinks=False)
            if stat.S_ISLNK(st.st_mode):
                out[r] = ('link', os.readlink(e.path))
            elif stat.S_ISDIR(st.st_mode):
                walk(Path(e.path), r)
            elif stat.S_ISREG(st.st_mode):
                out[r] = ('file', bool(st.st_mode & stat.S_IXUSR), st.st_size)
            else:
                raise RecordedTreeError(f'{r}: unsupported filesystem object')
    walk(Path(root), '')
    return out


def _same_bytes(a: Path, b: Path) -> bool:
    with open(a, 'rb') as fa, open(b, 'rb') as fb:
        while True:
            x, y = fa.read(CHUNK), fb.read(CHUNK)
            if x != y:
                return False
            if not x:
                return True


def _quote(path: str) -> str:
    """A path as git writes it in a patch header (C-quoted when needed)."""
    raw = path.encode('utf-8', 'surrogateescape')
    if not any(c < 0x20 or c in (0x22, 0x5c, 0x7f) or c >= 0x80 for c in raw):
        return path
    esc = {0x07: 'a', 0x08: 'b', 0x09: 't', 0x0a: 'n', 0x0b: 'v', 0x0c: 'f',
           0x0d: 'r', 0x22: '"', 0x5c: '\\'}
    body = ''.join(('\\' + esc[c]) if c in esc else
                   (f'\\{c:03o}' if c < 0x20 or c >= 0x7f else chr(c)) for c in raw)
    return f'"{body}"'


def _blob_id(path: Path | None) -> str:
    if path is None:
        return '0' * 40
    data = path.read_bytes()
    return hashlib.sha1(b'blob %d\0' % len(data) + data).hexdigest()


def _hunks(old: Path | None, new: Path | None, rel: str, home: str) -> str:
    """The hunks (from the first ``@@``) git writes for this file pair."""
    for p in (old, new):
        if p is not None and b'\0' in p.read_bytes():
            raise RecordedTreeError(f'{rel}: binary content cannot be recorded in a text diff')
    cmd = ['git', *GIT_SAFE_ARGS, 'diff', '--no-index', '--no-color', '--no-ext-diff',
           '--no-textconv', '--no-renames', '-U3', '--src-prefix=a/', '--dst-prefix=b/',
           '--', str(old) if old is not None else os.devnull,
           str(new) if new is not None else os.devnull]
    r = subprocess.run(cmd, capture_output=True, cwd=home, env=git_env(home, home),
                       timeout=GIT_TIMEOUT_SECS)
    if r.returncode not in (0, 1):
        raise RecordedTreeError(f'{rel}: git diff failed (rc={r.returncode}): '
                                f'{r.stderr.decode(errors="replace")[-300:]}')
    text = r.stdout.decode('utf-8', 'surrogateescape')
    if 'Binary files ' in text and '\n@@' not in text:
        raise RecordedTreeError(f'{rel}: binary content cannot be recorded in a text diff')
    at = text.find('\n@@')
    return '' if at < 0 else text[at + 1:]


def _file_patch(rel: str, old: Path | None, new: Path | None, old_exec: bool,
                new_exec: bool, same_content: bool, home: str) -> str:
    q = _quote
    mode = lambda x: '100755' if x else '100644'  # noqa: E731
    lines = [f'diff --git {q("a/" + rel)} {q("b/" + rel)}']
    if old is None:
        lines.append(f'new file mode {mode(new_exec)}')
    elif new is None:
        lines.append(f'deleted file mode {mode(old_exec)}')
    elif old_exec != new_exec:
        lines += [f'old mode {mode(old_exec)}', f'new mode {mode(new_exec)}']
    if same_content:
        return '\n'.join(lines) + '\n'
    hunks = _hunks(old, new, rel, home)
    keep = '' if (old is None or new is None or old_exec != new_exec) else f' {mode(new_exec)}'
    lines.append(f'index {_blob_id(old)}..{_blob_id(new)}{keep}')
    if hunks:
        lines.append('--- ' + (q('a/' + rel) if old is not None else '/dev/null'))
        lines.append('+++ ' + (q('b/' + rel) if new is not None else '/dev/null'))
    return '\n'.join(lines) + '\n' + hunks


def tree_diff(old_root, new_root) -> str:
    """Unified diff (``diff --git a/<rel> b/<rel>``) taking ``old_root`` to ``new_root``.

    Every file of both trees is compared byte for byte; no ignore file, index or
    nested repository is consulted. Accepted by ``git apply`` and ``patch -p1``.
    """
    old_root, new_root = Path(old_root), Path(new_root)
    a, b = _walk(old_root), _walk(new_root)
    chunks = []
    with tempfile.TemporaryDirectory(prefix='recorded-tree-git-') as home:
        for rel in sorted(set(a) | set(b)):
            x, y = a.get(rel), b.get(rel)
            if x is not None and y is not None and x[0] == y[0] == 'file':
                same = x[2] == y[2] and _same_bytes(old_root / rel, new_root / rel)
                if same and x[1] == y[1]:
                    continue
                chunks.append(_file_patch(rel, old_root / rel, new_root / rel,
                                          x[1], y[1], same, home))
            elif x is not None and y is not None and x == y:
                continue                                   # identical symlink
            elif x is None and y[0] == 'file':
                chunks.append(_file_patch(rel, None, new_root / rel, False, y[1],
                                          y[2] == 0, home))
            elif y is None and x[0] == 'file':
                chunks.append(_file_patch(rel, old_root / rel, None, x[1], False,
                                          x[2] == 0, home))
            else:
                what = ('symlink added' if x is None else 'symlink removed' if y is None
                        else 'symlink target changed' if x[0] == y[0]
                        else 'file type changed')
                raise RecordedTreeError(f'{rel}: {what}; a text diff cannot record it')
    return ''.join(chunks)


def apply_to_copy(pristine_root, diff_text: str, dest) -> None:
    """``dest`` := a copy of ``pristine_root`` (timestamps and modes kept) + ``diff_text``.

    ``dest`` must not exist. Patched files get a fresh timestamp, as from ``git
    apply`` or ``patch``. A diff that does not apply exactly raises
    RecordedTreeError; nothing falls back to any other tree.
    """
    pristine_root, dest = Path(pristine_root), Path(dest)
    if dest.exists() or dest.is_symlink():
        raise RecordedTreeError(f'build tree {dest} already exists')
    shutil.copytree(pristine_root, dest, symlinks=True)
    if not diff_text.strip():
        return
    if (dest.parent / '.git').exists():
        raise RecordedTreeError(f'{dest.parent} holds a .git; refusing to apply inside a repository')
    with tempfile.TemporaryDirectory(prefix='recorded-tree-git-') as home:
        patch = Path(home) / 'recorded.diff'
        patch.write_bytes(diff_text.encode('utf-8', 'surrogateescape'))
        # Run from dest's PARENT with --directory: git looks for a repository
        # only there (never in dest, which may ship a .git), so neither a
        # repository's config nor the tree's .gitattributes rewrite the result.
        r = subprocess.run(['git', *GIT_SAFE_ARGS, 'apply', '-p1', '--whitespace=nowarn',
                            f'--directory={dest.name}', str(patch)], capture_output=True,
                           cwd=dest.parent, env=git_env(home, dest.parent),
                           timeout=GIT_TIMEOUT_SECS)
    if r.returncode != 0:
        raise RecordedTreeError('the recorded diff does not apply to the trusted tree: '
                                + r.stderr.decode(errors='replace').strip()[-600:])


def content_differences(a_root, b_root) -> list[str]:
    """Paths whose content, executable bit, type or symlink target differ.

    Timestamps, other permission bits and empty directories are not compared.
    """
    a_root, b_root = Path(a_root), Path(b_root)
    a, b = _walk(a_root), _walk(b_root)
    out = []
    for rel in sorted(set(a) | set(b)):
        x, y = a.get(rel), b.get(rel)
        if x is None or y is None or x[0] != y[0]:
            out.append(rel)
        elif x[0] == 'link':
            if x != y:
                out.append(rel)
        elif x[1] != y[1] or x[2] != y[2] or not _same_bytes(a_root / rel, b_root / rel):
            out.append(rel)
    return out


def diffstat(diff_text: str) -> str:
    """``git diff --stat``-like summary of a recorded diff."""
    files, cur = [], None
    for line in diff_text.splitlines():
        if line.startswith('diff --git '):
            pair = line[len('diff --git '):]
            name = pair[(len(pair) + 1) // 2:]      # "a/X b/X": the halves match
            name = name[1:-1] if name.startswith('"') else name
            cur = [name[2:] if name.startswith('b/') else name, 0, 0]
            files.append(cur)
        elif cur is not None and line.startswith('+') and not line.startswith('+++ '):
            cur[1] += 1
        elif cur is not None and line.startswith('-') and not line.startswith('--- '):
            cur[2] += 1
    if not files:
        return ''
    out = [f' {name} | {add + rem} {"+" * min(add, 40)}{"-" * min(rem, 40)}'
           for name, add, rem in files]
    out.append(f' {len(files)} file{"s" if len(files) != 1 else ""} changed, '
               f'{sum(f[1] for f in files)} insertions(+), '
               f'{sum(f[2] for f in files)} deletions(-)')
    return '\n'.join(out) + '\n'
