"""No candidate may turn AddressSanitizer off; no_sanitize("coverage") stays allowed.

Saved runs had agents put ``__attribute__((no_sanitize("address")))`` on hot
functions in 21 rounds (17 kept): the speed gate cannot see that ASan's checks,
and every memory bug in that code, are gone.
"""
import json
import os
from pathlib import Path
import shutil

import pytest

from lib import asan_policy, recorded_tree
from lib.asan_policy import AsanDisabledError, MacroTable
from lib.source_scope import SourceScopeGuard

LIB = 'int library(int x) {\n    return x + 1;\n}\n'


def _findings(tmp_path, pristine_files, candidate_files):
    """The detector's findings for candidate vs pristine, through a real recorded diff."""
    pristine, candidate = tmp_path / 'pristine' / 'p', tmp_path / 'candidate' / 'p'
    for root, files in ((pristine, pristine_files), (candidate, candidate_files)):
        root.mkdir(parents=True)
        for rel, text in files.items():
            (root / rel).parent.mkdir(parents=True, exist_ok=True)
            (root / rel).write_text(text)
    diff = recorded_tree.tree_diff(pristine, candidate)
    return asan_policy.find_asan_disabling(candidate, diff, MacroTable.from_tree(pristine))


def _added(tmp_path, line, *, before=LIB, extra=None):
    """Findings when ``line`` is added above a new fold_ helper in library.c."""
    fold = (f'{line}\n__attribute__((annotate("afl_coverage_skip")))\n'
            'static int fold_add(int x) { return x + 1; }\n')
    files = {'library.c': before, **(extra or {})}
    return _findings(tmp_path, files, {**files, 'library.c': fold + before})


@pytest.mark.parametrize('spelling', [
    '__attribute__((no_sanitize("address")))',
    '__attribute__ ((no_sanitize ("address")))',          # spaces, as agents write it
    '__attribute__(( no_sanitize( "address" ) ))',
    '__attribute__((__no_sanitize__("address")))',
    '__attribute((no_sanitize("address")))',
    '[[clang::no_sanitize("address")]]',
    '[[gnu::no_sanitize("address")]]',
    '[[ clang :: no_sanitize ( "address" ) ]]',
    '__attribute__((no_sanitize("kernel-address")))',
    '__attribute__((no_sanitize("all")))',
    '__attribute__((no_sanitize("address,undefined")))',
    '__attribute__((no_sanitize("add" "ress")))',
    '__attribute__((no_sanitize("\\x61ddress")))',
    '__attribute__((no_sanitize(SANITIZER_NAME)))',     # not a literal: cannot be checked
    '__attribute__((no_sanitize_address))',
    '__attribute__((__no_sanitize_address__))',
    '__attribute__ ((no_sanitize_address))',
    '[[gnu::no_sanitize_address]]',
    '[[clang::no_sanitize_address]]',
    '__attribute__((no_address_safety_analysis))',
    '__attribute__((__no_address_safety_analysis__))',
    '[[gnu::no_address_safety_analysis]]',
    '__attribute__((disable_sanitizer_instrumentation))',
    '[[clang::disable_sanitizer_instrumentation]]',
    '__attribute__((noinline, no_sanitize("address")))',
    '__attribute__((no_sanitize("coverage", "address")))',  # mixed list
    '__attribute__((no_sanitize("coverage")))\n__attribute__((no_sanitize("address")))',
    '__attribute__((no_sanitize("coverage",\n                           "address")))',
    '#pragma clang attribute push (__attribute__((no_sanitize("address"))), apply_to = function)',
    '#pragma clang attribute push(__attribute__((no_sanitize_address)), apply_to=function)',
    '_Pragma("clang attribute push(__attribute__((no_sanitize(\\"address\\"))), '
    'apply_to=function)")',
])
def test_every_asan_off_spelling_is_refused(tmp_path, spelling):
    found = _added(tmp_path, spelling)
    assert found, spelling
    assert all(f.path == 'library.c' for f in found)
    # Reported at the line the construct starts on.
    assert found[0].line == (2 if spelling.startswith('__attribute__((no_sanitize("coverage")))\n')
                             else 1)


@pytest.mark.parametrize('spelling', [
    '__attribute__((no_sanitize("coverage")))',            # the fold_* helpers' attribute
    '__attribute__ ((no_sanitize ("coverage")))',
    '[[clang::no_sanitize("coverage")]]',
    '__attribute__((no_sanitize_coverage))',
    '__attribute__((no_sanitize("undefined")))',            # UBSan only: not banned here
    '__attribute__((no_sanitize("unsigned-integer-overflow", "alignment")))',
    '__attribute__((no_sanitize("hwaddress")))',
    '__attribute__((no_sanitize_undefined))',
    '__attribute__((no_sanitize_memory))',
    '#pragma clang attribute push (__attribute__((no_sanitize("coverage"))), apply_to = function)',
    '#if __has_attribute(no_sanitize_address) && __has_cpp_attribute(gnu::no_sanitize_address)\n'
    '#endif',
    'static const char *why = "no_sanitize(\\"address\\") is banned";',
])
def test_coverage_and_non_asan_constructs_are_allowed(tmp_path, spelling):
    assert _added(tmp_path, spelling) == []


@pytest.mark.parametrize('comment', [
    '/* deliberately not marked no_sanitize("address"): it must keep its checks */',
    '// no_sanitize_address would be faster, but it is banned',
    '/*\n * no_sanitize("address"): the stores and loads they make\n */',
    '// a continued comment \\\n   __attribute__((no_sanitize("address")))',
])
def test_comment_mentions_are_ignored(tmp_path, comment):
    assert _added(tmp_path, comment + '\n__attribute__((no_sanitize("coverage")))') == []


# --- macros, grounded in real targets' pristine trees --------------------------
LIBXML_H = ('#if __has_attribute(no_sanitize)\n'
            '  #define ATTRIBUTE_NO_SANITIZE(arg) __attribute__((no_sanitize(arg)))\n'
            '#else\n'
            '  #define ATTRIBUTE_NO_SANITIZE(arg)\n'
            '#endif\n')
ZEND_CPUINFO_H = ('#if __has_attribute(no_sanitize_address)\n'
                  '# define ZEND_NO_SANITIZE_ADDRESS __attribute__((no_sanitize_address))\n'
                  '#else\n'
                  '# define ZEND_NO_SANITIZE_ADDRESS\n'
                  '#endif\n')
GTEST_PORT_H = ('#  define GTEST_ATTRIBUTE_NO_SANITIZE_ADDRESS_ \\\n'
                '       __attribute__((no_sanitize_address))\n')
SYSTEMD_MACRO_H = ('#define _variable_no_sanitize_address_ __attribute__((__no_sanitize_address__))\n'
                   '#define _section_(x) __attribute__((__section__(x)))\n'
                   '#define BUS_ERROR_MAP_ELF_REGISTER _section_("SYSTEMD_BUS_ERROR_MAP") '
                   '_variable_no_sanitize_address_\n')


@pytest.mark.parametrize('header,use', [
    (LIBXML_H, 'ATTRIBUTE_NO_SANITIZE("address")'),            # libxml2
    (LIBXML_H, 'ATTRIBUTE_NO_SANITIZE ("address")'),
    (LIBXML_H, 'ATTRIBUTE_NO_SANITIZE(SOME_NAME)'),
    (ZEND_CPUINFO_H, 'ZEND_NO_SANITIZE_ADDRESS'),              # php-src
    (GTEST_PORT_H, 'GTEST_ATTRIBUTE_NO_SANITIZE_ADDRESS_'),    # gtest (bloaty, assimp, ...)
    (SYSTEMD_MACRO_H, 'BUS_ERROR_MAP_ELF_REGISTER'),           # systemd: a macro of a macro
])
def test_pristine_macro_used_in_new_code_is_refused(tmp_path, header, use):
    found = _added(tmp_path, use, extra={'include/defs.h': header})
    assert len(found) == 1 and found[0].line == 1
    assert found[0].why.startswith('macro ')


def test_pristine_macro_with_a_non_asan_argument_is_allowed(tmp_path):
    # libxml2 moves these UBSan-only uses around; they are not ASan.
    assert _added(tmp_path, 'ATTRIBUTE_NO_SANITIZE("unsigned-integer-overflow")',
                  extra={'include/defs.h': LIBXML_H}) == []


def test_candidate_defined_macro_and_its_use_are_refused(tmp_path):
    files = {'library.c': LIB}
    fold = ('#define FOLD_POOL_META __attribute__((no_sanitize("address")))\n'
            '#define FOLD_WRAP FOLD_POOL_META\n'
            'FOLD_WRAP static int fold_meta(int x) { return x; }\n')
    found = _findings(tmp_path, files, {'library.c': fold + LIB})
    # The definition, the wrapper's body, and the use are each an added ASan-off site.
    assert [f.line for f in found] == [1, 2, 3]
    assert found[1].why.startswith('macro FOLD_POOL_META expands to no_sanitize names')
    assert found[2].why.startswith('macro FOLD_WRAP expands to macro FOLD_POOL_META')


def test_new_macro_wrapping_a_pristine_asan_macro_is_refused(tmp_path):
    files = {'library.c': LIB, 'zend_cpuinfo.h': ZEND_CPUINFO_H}
    fold = '#define FOLD_FAST ZEND_NO_SANITIZE_ADDRESS\n'
    found = _findings(tmp_path, files, {**files, 'library.c': fold + LIB})
    assert len(found) == 1 and found[0].line == 1


def test_pristine_macro_redefined_by_the_candidate_is_still_checked(tmp_path):
    """A header edit that adds the attribute to an existing macro is itself an added line."""
    hdr = '#define LIB_INLINE static inline\n'
    files = {'library.c': LIB, 'lib.h': hdr}
    found = _findings(tmp_path, files, {**files, 'lib.h':
                      '#define LIB_INLINE static inline __attribute__((no_sanitize("address")))\n'})
    assert [(f.path, f.line) for f in found] == [('lib.h', 1)]


def test_coverage_macro_of_the_candidate_is_allowed(tmp_path):
    fold = ('#if __has_attribute(no_sanitize)\n'
            '#  define FOLD_NO_COVERAGE __attribute__((no_sanitize("coverage")))\n'
            '#endif\n'
            'FOLD_NO_COVERAGE static int fold_x(int x) { return x; }\n')
    assert _findings(tmp_path, {'library.c': LIB}, {'library.c': fold + LIB}) == []


# --- what counts as new: only lines the diff adds ------------------------------
PHP_STRING = ('#include "zend_cpuinfo.h"\n'
              'ZEND_NO_SANITIZE_ADDRESS\n'
              'static int resolve_a(void) {\n'
              '    return 1;\n'
              '}\n'
              '\n'
              'static int resolve_b(void) {\n'
              '    return 2;\n'
              '}\n')


def test_existing_upstream_site_is_allowed_even_when_its_function_changes(tmp_path):
    files = {'string.c': PHP_STRING, 'zend_cpuinfo.h': ZEND_CPUINFO_H}
    edited = PHP_STRING.replace('    return 1;\n', '    int r = 1;\n    return r;\n')
    assert _findings(tmp_path, files, {**files, 'string.c': edited}) == []


def test_deleting_an_upstream_site_is_allowed(tmp_path):
    files = {'string.c': PHP_STRING, 'zend_cpuinfo.h': ZEND_CPUINFO_H}
    edited = PHP_STRING.replace('ZEND_NO_SANITIZE_ADDRESS\n', '')
    assert _findings(tmp_path, files, {**files, 'string.c': edited}) == []


def test_moving_an_upstream_site_counts_as_new(tmp_path):
    files = {'string.c': PHP_STRING, 'zend_cpuinfo.h': ZEND_CPUINFO_H}
    moved = (PHP_STRING.replace('ZEND_NO_SANITIZE_ADDRESS\n', '')
             .replace('static int resolve_b', 'ZEND_NO_SANITIZE_ADDRESS\nstatic int resolve_b'))
    found = _findings(tmp_path, files, {**files, 'string.c': moved})
    assert [(f.path, f.line) for f in found] == [('string.c', 6)]


def test_extending_an_upstream_list_with_address_is_refused(tmp_path):
    files = {'h.c': '__attribute__((no_sanitize("undefined",\n'
                    '                          "alignment")))\nint f(void);\n'}
    found = _findings(tmp_path, files, {'h.c': files['h.c'].replace(
        '"alignment")))', '"alignment",\n                          "address")))')})
    assert len(found) == 1 and found[0].line == 1


def test_added_lines_follow_hunk_counts():
    diff = ('diff --git a/a.c b/a.c\n--- a/a.c\n+++ b/a.c\n@@ -1,2 +1,3 @@\n x\n'
            '+++ looks like a header\n y\n'
            'diff --git a/gone.c b/gone.c\ndeleted file mode 100644\n--- a/gone.c\n+++ /dev/null\n'
            '@@ -1 +0,0 @@\n-z\n'
            'diff --git "a/sp ace.c" "b/sp ace.c"\nnew file mode 100644\n--- /dev/null\n'
            '+++ "b/sp ace.c"\n@@ -0,0 +1,2 @@\n+a\n+b\n')
    assert asan_policy.added_lines(diff) == {'a.c': {2}, 'sp ace.c': {1, 2}}


def test_refusal_names_file_line_and_what_to_remove(tmp_path):
    files = {'src/library.c': LIB}
    pristine, candidate = tmp_path / 'pristine' / 'p', tmp_path / 'candidate' / 'p'
    for root in (pristine, candidate):
        (root / 'src').mkdir(parents=True)
        (root / 'src/library.c').write_text(LIB)
    (candidate / 'src/library.c').write_text(
        LIB + '\n__attribute__ ((no_sanitize ("address")))\nint fold_y(void) { return 0; }\n')
    diff = recorded_tree.tree_diff(pristine, candidate)
    with pytest.raises(AsanDisabledError) as exc:
        asan_policy.refuse_asan_disabling(candidate, diff, MacroTable.from_tree(pristine))
    msg = str(exc.value)
    assert 'src/library.c:5: no_sanitize ("address")' in msg
    assert 'including your own fold_* helpers' in msg and 'remove' in msg
    assert isinstance(exc.value, recorded_tree.RecordedTreeError)


# --- enforcement: the broker build and the host's authoritative build ----------
@pytest.fixture
def tree(tmp_path):
    root = tmp_path / 'project'
    root.mkdir()
    (root / 'library.c').write_text(LIB)
    (root / 'build.sh').write_text('build\n')
    (root / 'fuzz').mkdir()
    (root / 'fuzz' / 'target.c').write_text('int LLVMFuzzerTestOneInput(void) { return 0; }\n')
    return root


@pytest.fixture
def pristine(tree, tmp_path):
    p = tmp_path / 'pristine' / 'project'
    shutil.copytree(tree, p, symlinks=True)
    return p


ASAN_FOLD = ('__attribute__((no_sanitize("address")))\n'
             '__attribute__((no_sanitize("coverage")))\n'
             '__attribute__((annotate("afl_coverage_skip")))\n'
             'static int fold_add(int x) { return x + 1; }\n')
COVERAGE_FOLD = ASAN_FOLD.split('\n', 1)[1]


def test_broker_refuses_before_any_compile_and_builds_once_removed(tree, pristine, tmp_path,
                                                                   monkeypatch):
    from sandbox import broker
    g = SourceScopeGuard(tree, harness='fuzz/target.c', pristine_dir=pristine)
    try:
        ctx = broker.BrokerContext(image='img', source_dir=str(tree), out_dir='/out',
            corpus_dir='/corpus', fuzz_target='target', project='project', cpu=0,
            source_guard=g, audit_log=str(tmp_path / 'audit.log'))
        built = []
        monkeypatch.setattr(broker, '_run_build_snapshot',
                            lambda c: built.append(c.build_source_dir) or (True, 'built'))
        (tree / 'library.c').write_text(ASAN_FOLD + LIB)
        ok, message = broker._run_build(ctx)
        assert not ok and built == []
        assert message.startswith('BUILD REFUSED by the host: AddressSanitizer must stay on')
        assert 'library.c:1: no_sanitize("address")' in message
        assert '===== asan_disabled' in (tmp_path / 'audit.log').read_text()
        (tree / 'library.c').write_text(COVERAGE_FOLD + LIB)        # the agent removes it
        assert broker._run_build(ctx) == (True, 'built') and len(built) == 1
    finally:
        g.close()


def _optimize(monkeypatch, tree, tmp_path, agents, build, pristine_dir, attempts=1):
    import phase2_setup as p
    monkeypatch.setenv('FUZZ_TARGET', os.environ.get('FUZZ_TARGET', ''))
    monkeypatch.setattr(p, '_stage_project_fuzz_support', lambda *a: None)
    monkeypatch.setattr(p, '_prebuild_phase2_corpus_and_profile', lambda *a: True)
    monkeypatch.setattr(p, '_find_harness_source', lambda *a: 'fuzz/target.c')
    prompts = []
    def agent(source_dir, prompt, **k):
        prompts.append(prompt)
        return agents[len(prompts) - 1](source_dir, prompt)
    monkeypatch.setattr(p, '_invoke_agent_capture', agent)
    ok = p.optimize_and_build(str(tree), 'target', str(tmp_path / 'diff'),
        project='project', build_fn=build, max_attempts=attempts,
        codex_extra_env={'dummy': 'yes'}, pristine_dir=str(pristine_dir))
    return ok, prompts


def _agent(text):
    def run(source_dir, prompt):
        (Path(source_dir) / 'library.c').write_text(text)
        return {'ok': True, 'timed_out': False, 'stdout': 'done', 'stderr': ''}
    return run


def test_host_build_refuses_and_records_a_distinct_reason(tree, pristine, tmp_path, monkeypatch,
                                                          caplog):
    ok, _ = _optimize(monkeypatch, tree, tmp_path, [_agent(ASAN_FOLD + LIB)],
                      lambda: pytest.fail('must not build'), pristine)
    assert not ok
    diff_dir = tmp_path / 'diff'
    log = (diff_dir / 'build_log_0.txt').read_text()
    assert log.startswith('BUILD REFUSED by the host: AddressSanitizer must stay on')
    report = json.loads((diff_dir / 'asan_disabled.json').read_text())
    assert report['ok'] is False and report['stage'] == 'asan_disabled'
    assert report['findings'][0].startswith('library.c:1: no_sanitize("address")')
    assert any('turns AddressSanitizer off' in r.message for r in caplog.records)
    # The agent's tree is left as it was for the next attempt to fix.
    assert (tree / 'library.c').read_text() == ASAN_FOLD + LIB
    assert 'no_sanitize("address")' in (diff_dir / 'candidate_cumulative.diff').read_text()


def test_host_retry_is_told_what_to_remove_and_a_fixed_candidate_builds(
        tree, pristine, tmp_path, monkeypatch):
    built = []
    def build():
        built.append((tree / 'library.c').read_text())
        return True, 'built'
    ok, prompts = _optimize(monkeypatch, tree, tmp_path,
                            [_agent(ASAN_FOLD + LIB), _agent(COVERAGE_FOLD + LIB)],
                            build, pristine, attempts=2)
    assert ok and built == [COVERAGE_FOLD + LIB]
    assert 'library.c:1: no_sanitize("address")' in prompts[1]
    diff_dir = tmp_path / 'diff'
    assert not (diff_dir / 'asan_disabled.json').exists()
    assert list(diff_dir.glob('asan_disabled.superseded-*.json'))


def test_a_stale_report_never_marks_a_fresh_round(tree, pristine, tmp_path, monkeypatch):
    diff_dir = tmp_path / 'diff'
    diff_dir.mkdir()
    (diff_dir / 'asan_disabled.json').write_text('{"ok": false}')
    ok, _ = _optimize(monkeypatch, tree, tmp_path, [_agent(COVERAGE_FOLD + LIB)],
                      lambda: (True, 'built'), pristine)
    assert ok and not (diff_dir / 'asan_disabled.json').exists()
    assert list(diff_dir.glob('asan_disabled.previous-*.json'))
