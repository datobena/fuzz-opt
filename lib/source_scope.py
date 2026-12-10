"""Host-owned edit policy; agent-visible Git state is never an authority.

Only contents of pre-existing library C/C++ files that are upstream source may
change: a file the tree's .gitignore files ignore is a build output (flex/bison
output an in-place build left behind, say) and stays protected, unless an
in-tree .git tracks it. Build from a validated private copy while an agent is
live: validating a writable mount and then compiling that mount leaves a
check/use race. A build never compiles that copy itself: it compiles the
trusted pristine tree plus the candidate's recorded diff (lib/recorded_tree),
so what is built is exactly what is recorded, and never a recorded diff that
turns AddressSanitizer off (lib/asan_policy).
"""
from __future__ import annotations

from contextlib import contextmanager
from contextvars import ContextVar
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import time
import uuid

from lib import asan_policy, recorded_tree
from lib.asan_policy import AsanDisabledError  # noqa: F401  (re-exported)
from lib.recorded_tree import RecordedTreeError  # noqa: F401  (re-exported)

SOURCE_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx'}
FUZZ_DIRS = {'fuzz', 'fuzzer', 'fuzzers', 'fuzzing', 'oss-fuzz', 'oss_fuzz',
             'fuzz-targets', 'fuzz_targets', 'fuzzing-headers'}
CONFIG_HEADERS = {'config.h', 'config.hh', 'config.hpp', 'config.hxx'}
FUZZ_ENTRY = re.compile(rb'\b(?:LLVMFuzzerTestOneInput|LLVMFuzzerInitialize|'
                        rb'__AFL_LOOP|__AFL_INIT|__AFL_FUZZ_INIT)\b')
_current: ContextVar = ContextVar('source_scope_guard', default=None)


class SourceScopeRecoveryRequired(RuntimeError):
    """A prior writer's absence/restoration has not been established."""


def recovery_marker(source_dir):
    p = Path(source_dir).absolute()
    return p.parent / ('.source-scope-recovery-' + p.name + '.json')


def require_recovered(source_dir):
    marker = recovery_marker(source_dir)
    if marker.exists():
        raise SourceScopeRecoveryRequired(
            'source has pending recovery; stop all previous writers and restore '
            'the trusted backup before retrying')


class SourceScopeViolation(RuntimeError):
    def __init__(self, violations):
        self.violations = list(violations)
        super().__init__('Source edit scope rejected: ' + '; '.join(self.violations[:25])
                         + '. Restore the listed protected paths and metadata, then retry the build; '
                         'valid library source edits may be kept.')


def _copy_and_inventory(root: Path, destination: Path | None = None):
    """Walk through directory FDs, never following an untrusted symlink.

    No glob/rglob/copytree follows a raced parent directory. Files are opened
    O_NOFOLLOW and copied through their FD; changes during a read fail closed.
    """
    entries = {}
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        def walk(dfd, rel):
            ds = os.fstat(dfd)
            entries[rel] = {'kind': 'dir', 'mode': stat.S_IMODE(ds.st_mode)}
            if destination is not None:
                (destination / rel).mkdir(parents=True, exist_ok=True)
            for name in sorted(os.listdir(dfd)):
                path = f'{rel}/{name}' if rel else name
                st = os.stat(name, dir_fd=dfd, follow_symlinks=False)
                mode = stat.S_IMODE(st.st_mode)
                if stat.S_ISDIR(st.st_mode):
                    child = os.open(name, flags, dir_fd=dfd)
                    try:
                        if (st.st_dev, st.st_ino) != (os.fstat(child).st_dev, os.fstat(child).st_ino):
                            raise SourceScopeViolation([f'{path}: directory changed during capture'])
                        walk(child, path)
                    finally:
                        os.close(child)
                elif stat.S_ISLNK(st.st_mode):
                    target = os.readlink(name, dir_fd=dfd)
                    entries[path] = {'kind': 'symlink', 'mode': mode, 'target': target}
                    if destination is not None:
                        (destination / path).symlink_to(target)
                        os.utime(destination / path, ns=(st.st_atime_ns, st.st_mtime_ns), follow_symlinks=False)
                elif stat.S_ISREG(st.st_mode):
                    f = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
                    try:
                        before = os.fstat(f)
                        if not stat.S_ISREG(before.st_mode) or (st.st_dev, st.st_ino) != (before.st_dev, before.st_ino):
                            raise SourceScopeViolation([f'{path}: file changed during capture'])
                        h = hashlib.sha256()
                        output = (destination / path).open('wb') if destination is not None else None
                        try:
                            while True:
                                data = os.read(f, 1024 * 1024)
                                if not data:
                                    break
                                h.update(data)
                                if output is not None:
                                    output.write(data)
                        finally:
                            if output is not None:
                                output.close()
                        after = os.fstat(f)
                        fields = ('st_dev', 'st_ino', 'st_size', 'st_mtime_ns', 'st_ctime_ns', 'st_mode', 'st_nlink')
                        if any(getattr(before, k) != getattr(after, k) for k in fields):
                            raise SourceScopeViolation([f'{path}: file changed during capture'])
                    finally:
                        os.close(f)
                    entries[path] = {'kind': 'file', 'mode': mode, 'sha256': h.hexdigest(),
                                     'nlink': before.st_nlink, 'mtime_ns': before.st_mtime_ns}
                    if destination is not None:
                        target = destination / path
                        target.chmod(mode)
                        os.utime(target, ns=(before.st_atime_ns, before.st_mtime_ns))
                else:
                    raise SourceScopeViolation([f'{path}: unsupported filesystem object'])
            if destination is not None:
                (destination / rel).chmod(stat.S_IMODE(ds.st_mode))
                os.utime(destination / rel, ns=(ds.st_atime_ns, ds.st_mtime_ns))
        walk(fd, '')
    finally:
        os.close(fd)
    return entries


IGNORED_NOTE = ('generated or gitignored file, matched by .gitignore: a build output, '
                'not upstream source; it cannot be edited')


def _gitignored(tree: Path, rels) -> set:
    """Which of ``rels`` the tree's own .gitignore files ignore, judged as git would.

    A temporary empty git dir with ``--work-tree`` and ``check-ignore
    --no-index``: only .gitignore files inside ``tree`` count (no index, no
    info/exclude, no user or system excludes) and ``tree`` is never written.
    """
    rels = sorted(rels)
    if not rels:
        return set()
    with tempfile.TemporaryDirectory(prefix='source-scope-git-') as tmp:
        home = Path(tmp) / 'home'
        home.mkdir()
        env = recorded_tree.git_env(str(home), home)
        try:
            init = subprocess.run(['git', 'init', '-q', '--template=', str(Path(tmp) / 'repo')],
                                  capture_output=True, env=env, cwd=home, timeout=120)
            r = subprocess.run(
                ['git', f'--git-dir={Path(tmp) / "repo" / ".git"}', f'--work-tree={tree}',
                 *recorded_tree.GIT_SAFE_ARGS, 'check-ignore', '--no-index', '--stdin', '-z'],
                input=b'\0'.join(n.encode('utf-8', 'surrogateescape') for n in rels) + b'\0',
                capture_output=True, env=env, cwd=tree, timeout=600)
        except (OSError, subprocess.SubprocessError) as exc:
            raise SourceScopeViolation([f'cannot judge which files .gitignore ignores '
                                        f'({type(exc).__name__}); refusing to guess edit scope']) from None
    if init.returncode != 0 or r.returncode not in (0, 1):
        raise SourceScopeViolation([
            'cannot judge which files .gitignore ignores (git check-ignore rc='
            f'{r.returncode}: {r.stderr.decode(errors="replace").strip()[-200:]}); '
            'refusing to guess edit scope'])
    return {n.decode('utf-8', 'surrogateescape') for n in r.stdout.split(b'\0') if n}


def _tracked(tree: Path) -> set:
    """Files the tree's own .git index tracks; empty when there is no usable one."""
    if not (tree / '.git').exists():
        return set()
    with tempfile.TemporaryDirectory(prefix='source-scope-git-') as home:
        try:
            r = subprocess.run(['git', f'--git-dir={tree / ".git"}', f'--work-tree={tree}',
                                *recorded_tree.GIT_SAFE_ARGS, 'ls-files', '-z', '--cached'],
                               capture_output=True, cwd=tree, timeout=600,
                               env=recorded_tree.git_env(home, tree))
        except (OSError, subprocess.SubprocessError):
            return set()
    if r.returncode != 0:
        return set()
    return {n.decode('utf-8', 'surrogateescape') for n in r.stdout.split(b'\0') if n}


def _edit_policy(source: Path, entries: dict, read_root: Path, harness, exclude_globs):
    """(allowed, ignored): the ONE definition of an editable file.

    ``source`` is the tree as the agent sees it (harness and alias resolution),
    ``read_root`` a byte-identical copy to read file contents from (the guard's
    private baseline, or ``source`` itself). ``ignored`` lists the C/C++ files
    that pass every other rule but are gitignored and untracked. Used by
    SourceScopeGuard and by editable_files(), which the hotspot table's ``ed``
    column is built from, so the two can never disagree.
    """
    hp = Path(harness)
    if not hp.is_absolute():
        hp = source / hp
    try:
        hp = hp.resolve(strict=True)
    except (OSError, RuntimeError):
        raise SourceScopeViolation(['harness path did not resolve; refusing to guess edit scope']) from None
    try:
        harness_relative = str(hp.relative_to(source))
    except ValueError:
        harness_relative = None
    if not harness or not hp.is_file():
        raise SourceScopeViolation(['harness path did not resolve; refusing to guess edit scope'])
    def protected_name(name):
        p = Path(name)
        return (p.name.lower() in CONFIG_HEADERS
                or any(part.lower() in FUZZ_DIRS for part in p.parts)
                or 'fuzz' in p.stem.lower()
                or any(fnmatch.fnmatchcase(name, pattern) for pattern in exclude_globs))

    aliases = []
    for name, entry in entries.items():
        if entry['kind'] != 'symlink':
            continue
        try:
            resolved = (source / name).resolve(strict=True)
            target = resolved.relative_to(source)
        except (OSError, ValueError, RuntimeError):
            continue
        aliases.append((name, str(target), resolved.is_dir()))

    def under(name, target):
        return target == '.' or name == target or name.startswith(target + '/')

    # Closure is needed for fuzz -> helpers -> real.c, and for globs
    # designating logical descendants behind an otherwise ordinary
    # directory alias. Non-source file aliases (build.sh -> helper.c)
    # protect their targets too; ordinary include-directory aliases do
    # not blanket-disable library edits.
    protected_alias_targets = {harness_relative} if harness_relative else set()
    changed = True
    while changed:
        previous = set(protected_alias_targets)
        for name, target, is_dir in aliases:
            if (protected_name(name)
                    or (not is_dir and Path(name).suffix.lower() not in SOURCE_SUFFIXES)
                    or any(under(name, item) for item in protected_alias_targets)):
                protected_alias_targets.add(target)
            if is_dir:
                # A pattern can continue through another alias not
                # enumerated under this directory. Conservatively
                # protect the target subtree when this alias matches a
                # directory prefix of an explicit exclusion.
                if any(fnmatch.fnmatchcase(name, '/'.join(pattern.split('/')[:depth]))
                       for pattern in exclude_globs
                       for depth in range(1, len(pattern.split('/')))):
                    protected_alias_targets.add(target)
                prefix = '' if target == '.' else target + '/'
                for actual in entries:
                    if actual.startswith(prefix):
                        logical = name + '/' + actual[len(prefix):]
                        if any(fnmatch.fnmatchcase(logical, pattern) for pattern in exclude_globs):
                            protected_alias_targets.add(actual)
        changed = previous != protected_alias_targets
    candidates = set()
    for name, entry in entries.items():
        p = Path(name)
        if entry['kind'] != 'file' or entry['nlink'] != 1 or p.suffix.lower() not in SOURCE_SUFFIXES:
            continue
        if name == harness_relative or protected_name(name) or any(target == '.' or name == target or name.startswith(target + '/') for target in protected_alias_targets):
            continue
        if any(fnmatch.fnmatchcase(name, pattern) for pattern in exclude_globs):
            continue
        # Protect harnesses with unconventional names, and headers that
        # implement fuzz-only entry points, independently of filenames.
        if FUZZ_ENTRY.search((read_root / name).read_bytes()):
            continue
        candidates.add(name)
    # Upstream source only: a gitignored file is a build output an in-place
    # build left in the tree. `make` regenerates it only when its generator
    # is newer, so an edit to it would be compiled, yet no source diff of the
    # project records it. A file the tree's own .git tracks stays source.
    ignored = _gitignored(read_root, candidates) - _tracked(read_root)
    return candidates - ignored, ignored


def editable_files(source_dir, *, harness, exclude_globs=()) -> dict:
    """{'editable': [...], 'ignored': [...]}: the policy SourceScopeGuard enforces.

    Computed from the tree as it is now, without copying it. The profiler's
    hotspot table takes its ``ed`` column from this (PHASE2_PROFILE_EDITABLE_LIST).
    """
    source = Path(source_dir).absolute().resolve(strict=True)
    entries = _copy_and_inventory(source)
    allowed, ignored = _edit_policy(source, entries, source, harness, exclude_globs)
    return {'editable': sorted(allowed), 'ignored': sorted(ignored)}


class SourceScopeGuard:
    def __init__(self, source_dir, *, harness='', exclude_globs=(), report_path=None,
                 pristine_dir=None):
        self.source = Path(source_dir).absolute()
        if self.source.is_symlink():
            raise SourceScopeViolation(['source root is a symlink'])
        # Resolve trusted ancestor symlinks once; the original root identity is
        # pinned below, and all subsequent traversal is no-follow.
        self.source = self.source.resolve(strict=True)
        self._identity = self._root_identity()
        self.pending = self.source.parent / ('.source-scope-recovery-' + self.source.name + '.json')
        if self.pending.exists():
            raise SourceScopeRecoveryRequired('source has pending recovery; refusing to establish a new baseline')
        self.keep = False
        self._private = Path(tempfile.mkdtemp(prefix='fuzz-source-scope-'))
        self.baseline = self._private / 'baseline' / self.source.name
        self.report_path = Path(report_path) if report_path else None
        self.violations = []
        self._asan_macros = None        # the pristine tree's macros, read on first build
        try:
            # The trusted tree every build starts from: the experiment's pristine
            # source when the caller has one (online rounds), else this round's
            # own trusted baseline copy (a single-round optimizer).
            self.pristine = (Path(pristine_dir).resolve(strict=True) if pristine_dir
                             else self.baseline)
            self.entries = _copy_and_inventory(self.source, self.baseline)
            if any(e.get('nlink', 1) != 1 for e in self.entries.values()):
                raise SourceScopeViolation(['baseline contains hardlinked files; refusing an ambiguous edit boundary'])
            self.allowed, self.ignored = _edit_policy(
                self.source, self.entries, self.baseline, harness, exclude_globs)
            (self._private / 'policy.json').write_text(json.dumps({
                'source': str(self.source), 'allowed': sorted(self.allowed),
                'ignored': sorted(self.ignored),
                'protected': sorted(set(self.entries) - self.allowed),
                'entries': self.entries}, indent=2))
        except BaseException:
            self.close()
            raise

    def _root_identity(self):
        st = self.source.lstat()
        if not stat.S_ISDIR(st.st_mode):
            raise SourceScopeViolation(['source root is not a directory'])
        return st.st_dev, st.st_ino

    def _check(self, entries):
        problems = []
        for name in sorted(set(self.entries) | set(entries)):
            before, after = self.entries.get(name), entries.get(name)
            label = name or '.'
            if before is None:
                problems.append(f'{label}: added path; remove it')
            elif after is None:
                problems.append(f'{label}: deleted path; restore it')
            elif before['kind'] != after['kind']:
                problems.append(f"{label}: file type changed (expected {before['kind']})")
            elif before['mode'] != after['mode']:
                problems.append(f"{label}: mode changed (expected {before['mode']:#o})")
            elif before['kind'] == 'file':
                if before['nlink'] != after['nlink']:
                    problems.append(f"{label}: hardlink count changed (expected {before['nlink']})")
                elif name not in self.allowed:
                    metadata = f"mtime_ns={before['mtime_ns']}, mode={before['mode']:#o}"
                    why = f' ({IGNORED_NOTE})' if name in self.ignored else ''
                    if before['sha256'] != after['sha256']:
                        problems.append(f'{label}: protected file content modified{why}; '
                                        f'restore original bytes and {metadata}')
                    elif before['mtime_ns'] != after['mtime_ns']:
                        problems.append(f'{label}: protected timestamp changed{why} '
                                        f'(expected {metadata})')
            elif before != after:
                problems.append(f'{label}: protected path modified')
        if problems:
            raise SourceScopeViolation(problems)

    def _record_event(self, event, violations):
        if self.report_path:
            self.report_path.parent.mkdir(parents=True, exist_ok=True)
            history = self.report_path.with_name('source_scope_history.jsonl')
            with history.open('a') as output:
                output.write(json.dumps({'event': event, 'timestamp': time.time(),
                                         'violations': list(violations)}) + '\n')

    def _reject(self, problems):
        # This report describes the CURRENT candidate only. Earlier rejected
        # builds remain in history, but cannot poison a corrected candidate.
        self.violations = list(problems)
        self._record_event('rejected', self.violations)
        if self.report_path:
            self.report_path.write_text(json.dumps({'ok': False,
                'violations': self.violations}, indent=2))
        raise SourceScopeViolation(problems)

    def _clear_rejection(self):
        previous = self.violations
        if self.report_path and self.report_path.exists():
            # Preserve the forensic record separately from the active filename
            # that the outer acceptance gate uses to identify invalid outputs.
            self.report_path.replace(self.report_path.with_name(
                'source_scope_violation.resolved-' + uuid.uuid4().hex + '.json'))
        if previous:
            self._record_event('resolved', previous)
        self.violations = []

    def validate(self):
        try:
            if self._root_identity() != self._identity:
                raise SourceScopeViolation(['source root was replaced'])
            self._check(_copy_and_inventory(self.source))
        except SourceScopeViolation as exc:
            self._reject(exc.violations)
        except OSError as exc:
            self._reject([f'cannot safely inspect source ({type(exc).__name__})'])
        self._clear_rejection()

    @contextmanager
    def snapshot(self):
        """Validated, private build input. Agent writes cannot race the build."""
        work = Path(tempfile.mkdtemp(prefix='candidate-', dir=self._private))
        candidate = work / self.source.name
        try:
            if self._root_identity() != self._identity:
                raise SourceScopeViolation(['source root was replaced'])
            entries = _copy_and_inventory(self.source, candidate)
            self._check(entries)
        except SourceScopeViolation as exc:
            self._reject(exc.violations)
        except OSError as exc:
            self._reject([f'cannot safely snapshot source ({type(exc).__name__})'])
        self._clear_rejection()
        # Kept until the complete optimizer session is confirmed stopped:
        # a failed docker client can leave a builder using this snapshot.
        yield candidate

    def recorded_diff(self, candidate) -> str:
        """The candidate's cumulative diff: every byte that differs from the pristine tree."""
        return recorded_tree.tree_diff(self.pristine, candidate)

    def refuse_asan_disabling(self, candidate, diff_text) -> None:
        """Raise AsanDisabledError when ``diff_text`` adds code that turns ASan off.

        The gate measures speed only, so a fold that drops ASan's checks would
        pass it and hide every memory bug in that code. ``candidate`` is the tree
        the diff produces; the pristine tree's macros are read once per guard.
        """
        if self._asan_macros is None:
            self._asan_macros = asan_policy.MacroTable.from_tree(self.pristine)
        asan_policy.refuse_asan_disabling(candidate, diff_text, self._asan_macros)

    def build_from_record(self, candidate, diff_text, dest) -> None:
        """``dest`` := a copy of the pristine tree (timestamps kept) + ``diff_text``.

        Refused (RecordedTreeError) when the diff turns AddressSanitizer off
        (AsanDisabledError, before anything is copied), when it does not apply,
        or when the result's files differ from the validated candidate's in any
        byte: a change the diff cannot carry is never built silently, and
        nothing falls back to compiling the agent's tree.
        """
        self.refuse_asan_disabling(candidate, diff_text)
        self._apply_record(candidate, diff_text, dest)

    def _apply_record(self, candidate, diff_text, dest) -> None:
        recorded_tree.apply_to_copy(self.pristine, diff_text, dest)
        bad = recorded_tree.content_differences(dest, candidate)
        if bad:
            raise RecordedTreeError(
                f'the tree rebuilt from the recorded diff differs from the candidate in '
                f'{len(bad)} file(s), e.g. {bad[:5]}; refusing to build')

    @contextmanager
    def recorded_build(self):
        """(build tree, recorded cumulative diff) for one broker build.

        The tree is private, made only from the pristine tree plus the validated
        candidate's recorded diff, and kept until close() like a snapshot (a
        failed docker client can leave a builder using it). The candidate copy
        itself is mounted by nothing and is removed once the tree is built.
        """
        with self.snapshot() as candidate:
            diff_text = self.recorded_diff(candidate)
            tree = Path(tempfile.mkdtemp(prefix='build-', dir=self._private)) / self.source.name
            try:
                self.build_from_record(candidate, diff_text, tree)
            finally:
                _remove_tree(candidate.parent)
            yield tree, diff_text

    def build_in_place(self, candidate, diff_text) -> None:
        """The live source path := pristine + ``diff_text`` (build_from_record).

        Only once every agent and broker writer has stopped. The caller restores
        the candidate afterwards (restore(candidate)), as for any host build. A
        diff that turns ASan off is refused before the live tree is touched.
        """
        self.refuse_asan_disabling(candidate, diff_text)
        _remove_tree(self.source)
        self._apply_record(candidate, diff_text, self.source)
        self._identity = self._root_identity()

    def restore(self, snapshot=None):
        """Restore ignored/untracked paths too, only after all writers stopped."""
        _remove_tree(self.source)
        shutil.copytree(snapshot or self.baseline, self.source, symlinks=True)
        self._identity = self._root_identity()

    def defer_recovery(self, containers=()):
        self.keep = True
        self.pending.write_text(json.dumps({'source': str(self.source),
                                            'baseline': str(self.baseline),
                                            'policy': str(self._private / 'policy.json'),
                                            'containers': list(containers)}, indent=2))
        self.pending.chmod(0o600)

    def close(self):
        if not self.keep:
            _remove_tree(self._private)


def _remove_tree(path):
    """Repair directory permissions without following symlinks before removal.

    Called on private snapshots or an agent tree AFTER writers are stopped.
    """
    path = Path(path)
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode):
        path.unlink()
        return
    if stat.S_IMODE(st.st_mode) & 0o700 != 0o700:
        path.chmod(stat.S_IMODE(st.st_mode) | 0o700)
    for child in path.iterdir():
        _remove_tree(child)
    path.rmdir()


def active_rejection(report_path):
    """Read only the active candidate report, never forensic history."""
    try:
        report = json.loads(Path(report_path).read_text())
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        return {'ok': False, 'violations': ['active scope report could not be read']}
    if not isinstance(report, dict) or not isinstance(report.get('ok'), bool):
        return {'ok': False, 'violations': ['active scope report is malformed']}
    return report if not report['ok'] else None


def current_guard():
    return _current.get()


def start_guard(*args, **kwargs):
    guard = SourceScopeGuard(*args, **kwargs)
    _current.set(guard)
    return guard


@contextmanager
def scope_session():
    token = _current.set(None)
    try:
        yield
    finally:
        guard = _current.get()
        if guard is not None:
            guard.close()
        _current.reset(token)


def recover_pending(source_dir, *, writers_stopped=False):
    """Host recovery, only AFTER all old agent/build containers are gone."""
    marker = recovery_marker(source_dir)
    if not marker.exists():
        return False
    if not writers_stopped:
        raise SourceScopeRecoveryRequired('refusing recovery while writers may be live')
    record = json.loads(marker.read_text())
    source = Path(source_dir).absolute()
    baseline = Path(record['baseline'])
    if str(source.resolve(strict=False)) != record['source'] and not source.is_symlink():
        raise SourceScopeRecoveryRequired('pending recovery source does not match')
    _remove_tree(source)
    shutil.copytree(baseline, source, symlinks=True)
    _remove_tree(baseline.parent.parent)
    marker.unlink()
    return True
