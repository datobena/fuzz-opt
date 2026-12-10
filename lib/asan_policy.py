"""Refuse a candidate whose source edits turn AddressSanitizer off for any code.

The replay gate measures speed only, so an optimizer edit that drops ASan's
checks from a hot function -- ``__attribute__((no_sanitize("address")))`` on it
-- passes as a fold: saved runs show agents doing it in 22 rounds, 18 of them
kept and fuzzed (one only through a macro an earlier round defined). Part of
that speed is the missing checks, and with them every memory bug in that code is
hidden from the fuzzer.

A candidate is refused when a line it ADDS relative to the pristine tree (a
``+`` line of the recorded cumulative diff) carries a construct that turns ASan
off:

- ``no_sanitize(...)`` in any spelling (GNU ``__attribute__``,
  ``[[clang::no_sanitize]]``, ``[[gnu::no_sanitize]]``, ``__no_sanitize__``)
  whose list names ``address``, ``kernel-address`` or ``all``, or holds an
  argument that is not a string literal and so cannot be checked;
- ``no_sanitize_address``, ``no_address_safety_analysis`` and
  ``disable_sanitizer_instrumentation`` (and their ``__x__`` spellings);
- a ``#pragma clang attribute`` or ``_Pragma`` that applies one of these;
- a macro whose expansion is one of these, defined in the pristine tree
  (libxml2's ``ATTRIBUTE_NO_SANITIZE("address")``, php's
  ``ZEND_NO_SANITIZE_ADDRESS``, systemd's ``_variable_no_sanitize_address_``,
  abseil's ``ABSL_ATTRIBUTE_NO_SANITIZE_ADDRESS``) or in the candidate.

Allowed: ``no_sanitize("coverage")`` (the coverage suppression the skills put on
inserted ``fold_*`` helpers) and every non-ASan sanitizer name (UBSan's
``undefined``, ``alignment``, ...). Upstream's own sites are context lines of
the diff and stay allowed; deleting one is fine; re-adding or moving one makes
it an added line, which is refused. Comments are ignored.

Only what the preprocessor can see is judged: a macro defined outside the
pristine project tree (a system header, a sibling dependency) is unknown here.
"""
from __future__ import annotations

import bisect
from dataclasses import dataclass
import os
from pathlib import Path
import re

from lib.recorded_tree import RecordedTreeError

# The files a build compiles or includes. An agent may edit only the first set
# (source_scope.SOURCE_SUFFIXES); the rest can still define macros it uses.
SCAN_SUFFIXES = {'.c', '.cc', '.cpp', '.cxx', '.h', '.hh', '.hpp', '.hxx',
                 '.inc', '.inl', '.ipp', '.tcc', '.def'}
# Sanitizer names whose suppression turns ASan off ("all" is clang's and gcc's
# group of every sanitizer).
ASAN_NAMES = {'address', 'kernel-address', 'all'}
MAX_LISTED = 20
MAX_EXPANSION_DEPTH = 8

_NO_SANITIZE_CALL = re.compile(r'\b(?:__)?no_sanitize(?:__)?\s*\(')
_ASAN_OFF_ATTR = re.compile(
    r'\b(?:__)?(no_sanitize_address|no_address_safety_analysis|'
    r'disable_sanitizer_instrumentation)(?:__)?\b')
_PRAGMA_OP = re.compile(r'\b_Pragma\s*\(')
_FEATURE_TEST = re.compile(r'__has_\w*attribute\s*\(\s*(?:\w+\s*::\s*)?$')
_IDENT = re.compile(r'\b[A-Za-z_]\w*')
_NOT_A_USE = re.compile(r'(?:#\s*(?:define|undef|ifdef|ifndef|elifdef|elifndef)\s+'
                        r'|\bdefined\s*\(?\s*)$')
# A macro body that may expand to a construct above: such macros are expanded
# at each use; the expansion decides.
_TRIGGER = re.compile(r'no_sanitize|no_address_safety_analysis|disable_sanitizer_instrumentation')
_DEFINE = re.compile(r'^[ \t]*#[ \t]*define[ \t]+([A-Za-z_]\w*)(\([^)]*\))?(.*)$', re.M)
_LEXEMES = re.compile(
    r'(?P<lc>//(?:[^\n\\]|\\.)*)'
    r'|(?P<bc>/\*.*?(?:\*/|\Z))'
    r'|(?P<raw>(?<![A-Za-z0-9_])(?:u8|u|U|L)?R"(?P<delim>[^()\\\s"]{0,16})\(.*?\)(?P=delim)")'
    r'|(?P<str>"(?:[^"\\\n]|\\.)*")'
    r'|(?P<chr>\'(?:[^\'\\\n]|\\.)*\')', re.S)
_LITERAL = re.compile(r'\s*(?:u8|u|U|L)?"((?:[^"\\\n]|\\.)*)"\s*', re.S)


class AsanDisabledError(RecordedTreeError):
    """The candidate adds code that turns AddressSanitizer off; it is never built.

    A RecordedTreeError, so any caller that refuses a build whose record is
    unusable refuses this one too.
    """

    def __init__(self, findings):
        self.findings = list(findings)
        listed = [f'  {f}' for f in self.findings[:MAX_LISTED]]
        if len(self.findings) > MAX_LISTED:
            listed.append(f'  ... and {len(self.findings) - MAX_LISTED} more')
        super().__init__(
            'AddressSanitizer must stay on for all code, including your own fold_* '
            f'helpers. This candidate turns it off at {len(self.findings)} site(s); '
            'remove each of these and rebuild:\n' + '\n'.join(listed) + '\n'
            'Refused in any spelling: no_sanitize("address") (also "kernel-address", '
            '"all", or a non-literal argument), no_sanitize_address, '
            'no_address_safety_analysis, disable_sanitizer_instrumentation, a '
            '#pragma clang attribute applying one, or a macro expanding to one. '
            'no_sanitize("coverage") alone stays allowed.')


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    construct: str
    why: str

    def __str__(self):
        return f'{self.path}:{self.line}: {self.construct} -- {self.why}'


# --- comment- and literal-aware view of C/C++ text ---------------------------
class _Code:
    """``text`` with comments blanked (offsets and newlines kept) and the spans of
    its string and character literals, which are data, not code."""

    def __init__(self, text: str):
        out, literals, last = [], [], 0
        for m in _LEXEMES.finditer(text):
            if m.lastgroup in ('lc', 'bc'):
                out.append(text[last:m.start()])
                out.append(re.sub(r'[^\n]', ' ', m.group()))
                last = m.end()
            else:
                literals.append((m.start(), m.end()))
        out.append(text[last:])
        self.text = ''.join(out)
        self._starts = [s for s, _ in literals]
        self._ends = [e for _, e in literals]
        self._lines = [0] + [m.end() for m in re.finditer('\n', self.text)]

    def in_literal(self, pos: int) -> bool:
        i = bisect.bisect_right(self._starts, pos) - 1
        return i >= 0 and pos < self._ends[i]

    def literal_end(self, pos: int):
        """End of the literal starting exactly at ``pos``, else None."""
        i = bisect.bisect_left(self._starts, pos)
        return self._ends[i] if i < len(self._starts) and self._starts[i] == pos else None

    def line(self, pos: int) -> int:
        return bisect.bisect_right(self._lines, pos)

    def group(self, open_paren: int):
        """(end, [arg texts]) of the balanced group opening at ``open_paren``; None
        when it never closes. Literals are skipped whole; args split at top-level
        commas."""
        depth, args, start, i, text = 0, [], open_paren + 1, open_paren, self.text
        while i < len(text):
            end = self.literal_end(i)
            if end is not None:
                i = end
                continue
            c = text[i]
            if c in '([{':
                depth += 1
            elif c in ')]}':
                depth -= 1
                if depth == 0:
                    args.append(text[start:i])
                    return i + 1, args
            elif c == ',' and depth == 1:
                args.append(text[start:i])
                start = i + 1
            i += 1
        return None


def _unescape(body: str) -> str:
    """A C string literal's contents with its escapes (``\\"``, ``\\x61``, ``\\141``) decoded."""
    try:
        return body.encode('latin-1', 'backslashreplace').decode('unicode_escape')
    except (UnicodeError, ValueError):
        return re.sub(r'\\(.)', r'\1', body, flags=re.S)


def _literal_value(arg: str):
    """Contents of an argument made only of (adjacent) string literals, else None."""
    parts, pos = [], 0
    while pos < len(arg):
        m = _LITERAL.match(arg, pos)
        if not m:
            return None
        parts.append(_unescape(m.group(1)))
        pos = m.end()
    return ''.join(parts) if parts else None


def _no_sanitize_reason(args):
    """Why a no_sanitize(args) turns ASan off, or None when it does not."""
    for arg in args:
        if not arg.strip():
            continue
        value = _literal_value(arg)
        if value is None:
            return (f'no_sanitize argument {" ".join(arg.split())[:60]} is not a string '
                    'literal, so it cannot be checked')
        for name in re.split(r'[\s,]+', value.strip().lower()):
            if name in ASAN_NAMES:
                return f'no_sanitize names "{name}"'
    return None


# --- macros -----------------------------------------------------------------
@dataclass(frozen=True)
class _Macro:
    params: tuple | None          # None: object-like
    body: str


def _macro_definitions(text: str):
    """[(name, _Macro)] of every #define in ``text``, continuation lines joined."""
    if 'define' not in text:
        return []
    logical = re.sub(r'\\\r?\n', ' ', text)
    out = []
    for m in _DEFINE.finditer(logical):
        body = re.sub(r'/\*.*?(?:\*/|$)|//.*$', ' ', m.group(3)).strip()
        params = None
        if m.group(2) is not None:
            params = tuple(p.strip() for p in m.group(2)[1:-1].split(',') if p.strip())
        out.append((m.group(1), _Macro(params, body)))
    return out


class MacroTable:
    """Every macro definition of a tree, and which may expand to an ASan-off construct.

    All definitions of a name count (the preprocessor branch taken is not
    evaluated): a macro is expanded at a use when ANY definition may disable ASan.
    """

    def __init__(self, definitions=(), *, _base: 'MacroTable | None' = None):
        self.defs: dict[str, list[_Macro]] = (
            {} if _base is None else {n: list(ms) for n, ms in _base.defs.items()})
        self._seeds: set = set() if _base is None else set(_base._seeds)
        self._refs: dict[str, set] = {} if _base is None else dict(_base._refs)
        for name, macro in definitions:
            self.defs.setdefault(name, []).append(macro)
            if _TRIGGER.search(macro.body):
                self._seeds.add(name)
            self._refs[name] = self._refs.get(name, set()) | set(_IDENT.findall(macro.body))
        self.suspects = self._closure()

    def _closure(self) -> set:
        suspects = set(self._seeds)
        pending = {n: ids for n, ids in self._refs.items() if n not in suspects and ids}
        grown = True
        while grown:
            grown = False
            for name, ids in list(pending.items()):
                if ids & suspects:
                    suspects.add(name)
                    del pending[name]
                    grown = True
        return suspects

    @classmethod
    def from_tree(cls, root) -> 'MacroTable':
        """Definitions in every C/C++ source, header and fragment under ``root``."""
        root, defs = Path(root), []
        for dirpath, dirnames, filenames in os.walk(root):        # never follows a symlink
            dirnames[:] = [d for d in dirnames if d != '.git']
            for name in filenames:
                if Path(name).suffix.lower() not in SCAN_SUFFIXES:
                    continue
                path = Path(dirpath) / name
                if path.is_symlink() or not path.is_file():
                    continue
                try:
                    defs += _macro_definitions(path.read_text(encoding='latin-1'))
                except OSError:
                    continue
        return cls(defs)

    def with_texts(self, texts) -> 'MacroTable':
        """This table plus the definitions in ``texts`` (the candidate's changed files)."""
        extra = [d for t in texts for d in _macro_definitions(t)]
        return MacroTable(extra, _base=self) if extra else self


def _substitute(macro: _Macro, args) -> str:
    params, body = list(macro.params), macro.body
    values = {}
    for i, p in enumerate(params):
        if p == '...':
            values['__VA_ARGS__'] = ','.join(args[i:])
        elif p.endswith('...'):
            values[p[:-3].strip()] = ','.join(args[i:])
        else:
            values[p] = args[i] if i < len(args) else ''
    if not values:
        return body
    names = '|'.join(re.escape(n) for n in values)
    body = body.replace('##', '\0')                       # token pasting, not stringizing
    body = re.sub(r'#\s*(' + names + r')\b',
                  lambda m: '"' + values[m.group(1)].strip().replace('\\', '\\\\')
                  .replace('"', '\\"') + '"', body)
    body = re.sub(r'\b(' + names + r')\b', lambda m: values[m.group(1)], body)
    return re.sub(r'\s*\0\s*', '', body)


# --- detection ----------------------------------------------------------------
def _constructs(code: _Code, table: MacroTable, depth: int = 0, active=frozenset()):
    """Yield (start, end, why) for every ASan-off construct in ``code``."""
    text = code.text
    for m in _NO_SANITIZE_CALL.finditer(text):
        if code.in_literal(m.start()):
            continue
        group = code.group(m.end() - 1)
        if group is None:
            yield m.start(), len(text), 'unterminated no_sanitize(...) cannot be checked'
            continue
        why = _no_sanitize_reason(group[1])
        if why:
            yield m.start(), group[0], why
    for m in _ASAN_OFF_ATTR.finditer(text):
        if code.in_literal(m.start()) or _FEATURE_TEST.search(text, max(0, m.start() - 80), m.start()):
            continue
        yield m.start(), m.end(), f'{m.group(1)} turns AddressSanitizer off'
    for m in _PRAGMA_OP.finditer(text):
        if code.in_literal(m.start()):
            continue
        group = code.group(m.end() - 1)
        if group is None:
            continue
        value = _literal_value(','.join(group[1]))
        inner = _Code(value if value is not None else ','.join(group[1]))
        for _, _, why in _constructs(inner, table, depth + 1, active):
            yield m.start(), group[0], f'_Pragma applies it: {why}'
            break
    if depth >= MAX_EXPANSION_DEPTH or not table.suspects:
        return
    for m in _IDENT.finditer(text):
        name = m.group()
        if (name not in table.suspects or name in active or code.in_literal(m.start())
                or _NOT_A_USE.search(text, max(0, m.start() - 40), m.start())):
            continue
        after = m.end()
        while after < len(text) and text[after] in ' \t\r\n':
            after += 1
        group = code.group(after) if after < len(text) and text[after] == '(' else None
        end = group[0] if group else m.end()
        for macro in table.defs.get(name, ()):
            if macro.params is not None:
                if group is None:
                    continue               # a function-like name alone is not expanded
                expanded = _substitute(macro, group[1])
            else:
                # Rescanned with what follows, as the preprocessor does:
                # ``#define WRAP ATTRIBUTE_NO_SANITIZE`` then ``WRAP("address")``.
                expanded = macro.body + (' ' + text[after:group[0]] if group else '')
            why = next((w for _, _, w in _constructs(_Code(expanded), table, depth + 1,
                                                     active | {name})), None)
            if why:
                yield m.start(), end, f'macro {name} expands to {why}'
                break


def scan_text(path: str, text: str, added_lines, table: MacroTable) -> list[Finding]:
    """Findings in ``text`` whose construct touches one of ``added_lines`` (1-based)."""
    added = set(added_lines)
    if not added:
        return []
    code, seen, out = _Code(text), set(), []
    for start, end, why in _constructs(code, table):
        first, last = code.line(start), code.line(max(start, end - 1))
        if not any(n in added for n in range(first, last + 1)):
            continue
        shown = ' '.join(code.text[start:end].split())
        shown = shown if len(shown) <= 100 else shown[:97] + '...'
        key = (first, shown)
        if key not in seen:
            seen.add(key)
            out.append(Finding(path, first, shown, why))
    return sorted(out, key=lambda f: f.line)


# --- the recorded diff --------------------------------------------------------
_HUNK = re.compile(r'^@@ -\d+(?:,(\d+))? \+(\d+)(?:,(\d+))? @@')


def _unquote(name: str) -> str:
    if not (name.startswith('"') and name.endswith('"')):
        return name
    esc = {'a': 7, 'b': 8, 't': 9, 'n': 10, 'v': 11, 'f': 12, 'r': 13, '"': 34, '\\': 92}
    raw, body, i = bytearray(), name[1:-1], 0
    while i < len(body):
        c = body[i]
        if c == '\\' and i + 1 < len(body):
            n = body[i + 1]
            if n in esc:
                raw.append(esc[n])
                i += 2
                continue
            if body[i + 1:i + 4].isdigit():
                raw.append(int(body[i + 1:i + 4], 8))
                i += 4
                continue
        raw += c.encode('utf-8', 'surrogateescape')
        i += 1
    return raw.decode('utf-8', 'surrogateescape')


def added_lines(diff_text: str) -> dict[str, set[int]]:
    """{path: new-side line numbers of its ``+`` lines} of a unified ``diff --git`` diff.

    Hunk bodies are consumed by their header's line counts, so an added line that
    itself starts with ``++`` is never taken for a file header. Deleted files
    have no new side and are left out.
    """
    out: dict[str, set[int]] = {}
    lines = diff_text.split('\n')
    path, i = None, 0
    while i < len(lines):
        line = lines[i]
        if line.startswith('diff --git '):
            path = None
        elif line.startswith('+++ '):
            name = _unquote(line[4:].rstrip('\t'))
            path = name[2:] if name.startswith('b/') else None
        elif path is not None and (h := _HUNK.match(line)):
            old_left = int(h.group(1)) if h.group(1) is not None else 1
            new_ln = int(h.group(2))
            new_left = int(h.group(3)) if h.group(3) is not None else 1
            got = out.setdefault(path, set())
            i += 1
            while i < len(lines) and (old_left > 0 or new_left > 0):
                body = lines[i]
                if body.startswith('+'):
                    got.add(new_ln)
                    new_ln += 1
                    new_left -= 1
                elif body.startswith('-'):
                    old_left -= 1
                elif body.startswith('\\'):
                    pass                                    # "\ No newline at end of file"
                else:                                       # context (' ' or an empty line)
                    new_ln += 1
                    new_left -= 1
                    old_left -= 1
                i += 1
            continue
        i += 1
    return out


def find_asan_disabling(candidate_root, diff_text: str, table: MacroTable) -> list[Finding]:
    """Findings for every ASan-off construct ``diff_text`` adds to the C/C++ files
    of ``candidate_root`` (the tree the diff produces). ``table``: the pristine
    tree's macros (MacroTable.from_tree); the changed files' own are added here."""
    files = {p: n for p, n in added_lines(diff_text).items()
             if n and Path(p).suffix.lower() in SCAN_SUFFIXES}
    if not files:
        return []
    try:
        texts = {p: (Path(candidate_root) / p).read_text(encoding='latin-1') for p in files}
    except OSError as exc:
        raise RecordedTreeError(f'cannot read a changed file to check that AddressSanitizer '
                                f'stays on ({type(exc).__name__}: {exc}); refusing to build') from None
    table = table.with_texts(texts.values())
    findings = []
    for p in sorted(files):
        findings += scan_text(p, texts[p], files[p], table)
    return findings


def refuse_asan_disabling(candidate_root, diff_text: str, table: MacroTable) -> None:
    findings = find_asan_disabling(candidate_root, diff_text, table)
    if findings:
        raise AsanDisabledError(findings)
