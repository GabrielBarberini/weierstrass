"""Unit tests covering mocked runner, complexity, topos, and asymptotic
branches."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

import pytest
from returns.io import IOFailure, IOSuccess
from returns.result import Failure, Success
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import (
    asymptotic_expr,
    asymptotic_gate,
    asymptotic_lean,
    codeql_enforcer,
    complexity_ast,
    complexity_gate,
    crosshair_contracts,
    crosshair_gate,
    deep_gates,
    dependency_gate,
    git_base,
    interface_gate,
    runner,
    semgrep_gate,
    sonar_gate,
    sonar_http,
    sonarcloud_client,
    topos_ast,
    topos_gate,
    topos_graph,
)

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


def _io_val(outcome: Any) -> Any:
    return unsafe_perform_io(outcome.unwrap())


def _fake_proc(
    code: int = 0, out: bytes = b'', err: bytes = b''
) -> types.SimpleNamespace:
    return types.SimpleNamespace(returncode=code, stdout=out, stderr=err)


class RunnersAndAnalysisEdgesTest(unittest.TestCase):
    """Cover mocked external runners, sonar, crosshair, complexity, and
    topos."""

    def test_semgrep_sonar_and_http_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'a.py').write_text('x = 1\n', encoding='utf-8')
            with unittest.mock.patch(
                'weierstrass.audit.semgrep_gate.shutil.which',
                return_value=None,
            ):
                self.assertEqual(
                    _io_val(
                        semgrep_gate.default_docker_runner(
                            root, ['a.py'], root
                        )
                    )[0],
                    127,
                )
            with (
                unittest.mock.patch(
                    'weierstrass.audit.semgrep_gate.shutil.which',
                    return_value='/usr/bin/docker',
                ),
                unittest.mock.patch(
                    'weierstrass.audit.git_base.run_command',
                    return_value=IOSuccess(_fake_proc(0, b'{"results":[]}')),
                ),
            ):
                self.assertEqual(
                    _io_val(
                        semgrep_gate.default_docker_runner(
                            root, ['a.py'], root
                        )
                    )[0],
                    0,
                )
            self.assertEqual(
                semgrep_gate._parse_semgrep_output(root, 127, '', 'no docker')[
                    0
                ],
                'fail',
            )
            self.assertEqual(
                semgrep_gate._parse_semgrep_output(root, 1, '', '')[0],
                'fail',
            )
            self.assertEqual(
                semgrep_gate._parse_semgrep_output(root, 0, '[]', '')[0],
                'fail',
            )
            self.assertEqual(
                semgrep_gate._parse_semgrep_output(
                    root, 2, '{"results":[],"errors":[{"message":"e"}]}', ''
                )[0],
                'fail',
            )
            self.assertEqual(
                semgrep_gate._parse_semgrep_output(
                    root, 2, '{"results":[],"errors":[]}', 'boom'
                )[0],
                'fail',
            )
            self.assertEqual(
                semgrep_gate._collect_semgrep_findings(
                    root, {'errors': 'no', 'results': 'no'}
                ),
                [],
            )
            floor = json.dumps(
                {
                    'schema_version': 2,
                    'issues': [{'path': 'a.py', 'message': 'm', 'count': 2}],
                }
            ).encode()
            disp = json.dumps(
                {
                    'schema_version': 2,
                    'dispositions': [
                        {
                            'path': 'a.py',
                            'message': 'm',
                            'count': 1,
                            'evidence': [],
                        }
                    ],
                }
            ).encode()
            self.assertEqual(
                _io_val(sonar_gate.verify_sonar(root, floor, disp, b'', None))[
                    0
                ],
                'fail',
            )
            disp_bad_ev = json.dumps(
                {
                    'schema_version': 2,
                    'dispositions': [
                        {
                            'path': 'a.py',
                            'message': 'm',
                            'count': 2,
                            'evidence': [
                                {'kind': 'bad', 'ref': 'x'},
                                {'kind': 'code_path', 'ref': 'missing.py'},
                                {'kind': 'pytest_node', 'ref': 'no_colons'},
                                {'kind': 'pytest_node', 'ref': 't.py::f'},
                                {'kind': 'symbol', 'ref': 'nosym'},
                                {'kind': 'symbol', 'ref': 'pkg.fn'},
                                'non-dict',
                            ],
                        }
                    ],
                }
            ).encode()
            self.assertEqual(
                _io_val(
                    sonar_gate.verify_sonar(
                        root, floor, disp_bad_ev, b'ok.py', []
                    )
                )[0],
                'fail',
            )
            self.assertEqual(
                _io_val(sonar_gate.verify_sonar(root, b'{bad', disp, b'', []))[
                    0
                ],
                'fail',
            )
            self.assertEqual(
                _io_val(
                    sonar_gate.verify_sonar(
                        root, floor, b'{"schema_version":1}', b'', []
                    )
                )[0],
                'fail',
            )
            self.assertEqual(
                _io_val(
                    sonar_gate.verify_sonar(
                        root,
                        floor,
                        b'{"schema_version":2,"dispositions":"no"}',
                        b'',
                        [],
                    )
                )[0],
                'fail',
            )
            self.assertEqual(
                _io_val(
                    sonar_gate.verify_sonar(
                        root,
                        b'{"schema_version":2,"issues":[]}',
                        b'{"schema_version":2,"dispositions":[]}',
                        b'',
                        None,
                    )
                )[0],
                'skipped',
            )
            self.assertFalse(
                sonarcloud_client._matches_commit(
                    ['bad'], 'name', 'main', 'a' * 40
                )
            )
            self.assertEqual(
                sonarcloud_client._extract_issue_rows(['bad']), []
            )
            self.assertIsInstance(
                sonarcloud_client.fetch_open_issues(
                    'org_r',
                    branch='main',
                    fetcher=lambda _u: IOSuccess({'issues': 'bad'}),
                ),
                IOFailure,
            )

        class _FakeResp:
            def __init__(self, status: int, body: bytes) -> None:
                self.status = status
                self._body = body

            def read(self) -> bytes:
                return self._body

        class _FakeConn:
            resp = _FakeResp(200, b'{"ok":true}')

            def __init__(self, _host: str, timeout: int = 30) -> None:
                _ = timeout

            def request(self, _m: str, _p: str, headers: Any = None) -> None:
                _ = headers

            def getresponse(self) -> _FakeResp:
                return self.resp

            def close(self) -> None:
                return None

        with unittest.mock.patch(
            'weierstrass.audit.sonar_http.http.client.HTTPSConnection',
            _FakeConn,
        ):
            self.assertEqual(
                sonar_http.default_https_get('/api'), IOSuccess({'ok': True})
            )
            _FakeConn.resp = _FakeResp(500, b'err')
            self.assertIsInstance(
                sonar_http.default_https_get('/api'), IOFailure
            )
            _FakeConn.resp = _FakeResp(200, b'[]')
            self.assertIsInstance(
                sonar_http.default_https_get('/api'), IOFailure
            )

    def test_crosshair_complexity_and_topos_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with unittest.mock.patch(
                'weierstrass.audit.crosshair_gate.shutil.which',
                return_value=None,
            ):
                self.assertEqual(
                    _io_val(
                        crosshair_gate.default_crosshair_runner(root, 'm.f')
                    )[0],
                    127,
                )
            with (
                unittest.mock.patch(
                    'weierstrass.audit.crosshair_gate.shutil.which',
                    return_value='/usr/bin/crosshair',
                ),
                unittest.mock.patch(
                    'weierstrass.audit.git_base.run_command',
                    return_value=IOSuccess(_fake_proc(0, b'ok')),
                ),
            ):
                self.assertEqual(
                    _io_val(
                        crosshair_gate.default_crosshair_runner(root, 'm.f')
                    )[0],
                    0,
                )
            tree = ast.parse('def f(x: int) -> int:\n    return x\n')
            self.assertTrue(
                crosshair_contracts.verify_callable_contract(
                    root, 'a.py', tree, 'f'
                )
            )
            self.assertTrue(
                crosshair_contracts.verify_callable_contract(
                    root, 'a.py', tree, 'g'
                )
            )
            (root / 'bad.py').write_text('def (:\n', encoding='utf-8')
            bad_sha = hashlib.sha256(b'def (:\n').hexdigest()
            inv = json.dumps(
                {
                    'contracts': [
                        'not-dict',
                        {
                            'path': 'missing.py',
                            'module': 'm',
                            'module_sha256': '0',
                        },
                        {
                            'path': 'bad.py',
                            'module': 'b',
                            'module_sha256': bad_sha,
                        },
                    ]
                }
            ).encode()
            seal = json.dumps(
                {
                    'schema_version': '1.0.0',
                    'inventory_sha256': hashlib.sha256(inv).hexdigest(),
                }
            ).encode()
            self.assertEqual(
                _io_val(crosshair_gate.verify_crosshair(root, inv, b'{bad'))[
                    0
                ],
                'fail',
            )
            bad_inv = b'{bad'
            bad_seal = json.dumps(
                {
                    'schema_version': '1.0.0',
                    'inventory_sha256': hashlib.sha256(bad_inv).hexdigest(),
                }
            ).encode()
            self.assertEqual(
                _io_val(
                    crosshair_gate.verify_crosshair(root, bad_inv, bad_seal)
                )[0],
                'fail',
            )
            nl_inv = b'{"contracts":"no"}'
            nl_seal = json.dumps(
                {
                    'schema_version': '1.0.0',
                    'inventory_sha256': hashlib.sha256(nl_inv).hexdigest(),
                }
            ).encode()
            self.assertEqual(
                _io_val(
                    crosshair_gate.verify_crosshair(root, nl_inv, nl_seal)
                )[0],
                'fail',
            )
            self.assertEqual(
                _io_val(crosshair_gate.verify_crosshair(root, inv, seal))[0],
                'fail',
            )
            match_src = (
                'def m(x):\n'
                '    f = lambda a: a and True and False\n'
                '    match x:\n'
                '        case 1:\n'
                '            return f(x)\n'
                '        case _:\n'
                '            return 0\n'
            )
            scores = complexity_gate.score_file_methods(match_src, 'm.py')
            self.assertGreater(scores['m.py::m']['cyclomatic'], 1)
            self.assertTrue(
                complexity_gate._check_single_method(
                    root,
                    'm.py',
                    'm.py::m',
                    {'cyclomatic': 2, 'cognitive': 16},
                    {'m.py::m': {'cyclomatic': 1, 'cognitive': 1}},
                    (10, 15),
                )
            )
            self.assertEqual(
                complexity_gate._check_method_scores(
                    root, ['nope.py'], {}, {'cyclomatic': 10, 'cognitive': 15}
                ),
                [],
            )
            self.assertEqual(
                len(
                    complexity_gate._verify_candidate_integrity(
                        root,
                        {
                            'source_digest': 'bad',
                            'policy_mode': 'bad',
                            'limits': {},
                            'methods': {},
                        },
                        'good',
                        {'a': {'cyclomatic': 1, 'cognitive': 0}},
                    )
                ),
                4,
            )
            self.assertEqual(
                _io_val(
                    complexity_gate.verify_complexity(
                        root, 'HEAD', 'HEAD', b'{bad', b'{}', [], {}
                    )
                )[0],
                'fail',
            )

    def test_topos_ast_gate_and_graph_edges(self) -> None:
        """Cover Topos AST, gate, MDG, and CPG edge branches."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(topos_ast.compute_ast_entropy(''), 0.5)
            self.assertFalse(
                topos_ast.extract_ast_nav_metrics('def (:\n')['parse_ok']
            )
            self.assertEqual(topos_ast._uast_kgrams('def (:\n'), {})
            self.assertEqual(topos_ast.compute_uast_drift('', ''), 0.0)
            self.assertEqual(topos_ast._public_declarations('def (:\n'), set())
            self.assertEqual(topos_ast._referenced_names('def (:\n'), set())
            self.assertEqual(
                topos_gate._evaluate_single_file('def (:\n', {'fan_out': 0})[
                    'medal'
                ],
                'SLOP',
            )
            (root / 'src').mkdir()
            (root / 'src/bad.py').write_text('def (:\n', encoding='utf-8')
            (root / 'src/ok.py').write_text('X = 1\n', encoding='utf-8')
            rep = _io_val(
                topos_gate.evaluate_repository_topos(
                    root, ['src/bad.py', 'src/ok.py']
                )
            )
            self.assertTrue(
                topos_gate._check_file_regressions(
                    root,
                    rep,
                    {'src/bad.py': {'medal': 'PLATINUM'}},
                    'PLATINUM',
                )
            )
            self.assertEqual(
                _io_val(
                    topos_gate._check_single_drift(
                        root, 'missing.py', 'HEAD', 0.1
                    )
                ),
                [],
            )
            self.assertTrue(
                topos_gate._drift_finding(
                    root,
                    'a.py',
                    b'X = 1\n',
                    b'def f(x):\n    return x\n',
                    0.01,
                )
            )
            self.assertEqual(
                _io_val(
                    topos_gate.verify_topos_ratchet(
                        root, ['src/ok.py'], ['src/ok.py'], b'{bad', {}, 'HEAD'
                    )
                )[0],
                'fail',
            )
            (root / 'tests').mkdir()
            (root / 'tests/t.py').write_text('X = 1\n', encoding='utf-8')
            self.assertEqual(
                _io_val(
                    topos_gate.verify_topos_ratchet(
                        root,
                        ['src/ok.py'],
                        ['src/ok.py'],
                        b'{"files":{}}',
                        {},
                        'HEAD',
                    )
                )[0],
                'pass',
            )
            self.assertEqual(
                topos_graph._resolve_repo_target('a.b.c', {'a': 'src/a.py'}),
                'src/a.py',
            )
            self.assertEqual(
                topos_graph._module_aliases_for_path('pkg/__init__.py'),
                ['pkg'],
            )
            self.assertEqual(
                _io_val(
                    topos_graph._parse_file_imports(root / 'no.py', 'no.py')
                ),
                (set(), set()),
            )
            self.assertEqual(
                topos_graph._imports_from_text('def (:\n', 'b.py'),
                (set(), set()),
            )
            self.assertEqual(
                _io_val(
                    topos_graph.build_repo_mdg(
                        root, ['src/bad.py', 'src/ok.py']
                    )
                )['src/ok.py']['fan_in'],
                0,
            )
            (root / 'src/imp.py').write_text(
                'import typing\nfrom src import ok\nimport pkg.other\n',
                encoding='utf-8',
            )
            self.assertIn(
                'src/imp.py',
                _io_val(
                    topos_graph.build_repo_mdg(
                        root, ['src/imp.py', 'src/ok.py']
                    )
                ),
            )
            yaml_expr = ast.parse('yaml.load(d, Loader=yaml.SafeLoader)').body[
                0
            ]
            assert isinstance(yaml_expr, ast.Expr)
            assert isinstance(yaml_expr.value, ast.Call)
            self.assertFalse(
                topos_graph._is_unsafe_yaml_load(
                    yaml_expr.value,
                    'yaml.load',
                )
            )
            self.assertTrue(
                topos_graph._expr_is_tainted(
                    ast.parse('request.args').body[0].value, set()  # type: ignore[attr-defined]
                )
            )
            self.assertIsNone(
                topos_graph._dotted_name(ast.parse('1').body[0].value)  # type: ignore[attr-defined]
            )
            self.assertEqual(
                topos_graph._is_taint_sink(
                    ast.parse('db.execute(q)').body[0].value  # type: ignore[attr-defined]
                ),
                'db.execute',
            )
            self.assertIsNone(
                topos_graph._is_taint_sink(
                    ast.parse('safe_fn(q)').body[0].value  # type: ignore[attr-defined]
                )
            )
            topos_graph._record_taint_assign(
                ast.parse('a[0] = input()').body[0], set()  # type: ignore[arg-type]
            )
            self.assertEqual(
                topos_graph.extract_cpg_security_metrics('def (:\n')[
                    'dangerous_calls'
                ],
                1,
            )

    def test_asymptotic_and_git_base_unit_edges(self) -> None:
        self.assertIsInstance(
            asymptotic_gate.parse_complexity_expr('(OAdd O1 bad)'), Failure
        )
        self.assertIsInstance(
            asymptotic_gate.parse_complexity_expr('O1(O1)'), Failure
        )
        self.assertIsInstance(
            asymptotic_expr._parse_tokens(['OAdd', 'O1', 'bad'], 0, []),
            Failure,
        )
        with (
            unittest.mock.patch.dict(os.environ, {'LEAN_BIN': '/no/lean'}),
            unittest.mock.patch(
                'weierstrass.audit.asymptotic_lean.shutil.which',
                return_value='/usr/bin/lean',
            ),
        ):
            self.assertEqual(
                asymptotic_gate.find_lean_binary(), '/usr/bin/lean'
            )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_lean = root / 'lean'
            fake_lean.write_text('', encoding='utf-8')
            with unittest.mock.patch.dict(
                os.environ, {'LEAN_BIN': str(fake_lean)}
            ):
                self.assertEqual(
                    asymptotic_gate.find_lean_binary(), str(fake_lean)
                )
            with (
                unittest.mock.patch.dict(os.environ, {'LEAN_BIN': ''}),
                unittest.mock.patch(
                    'weierstrass.audit.asymptotic_lean.shutil.which',
                    return_value=None,
                ),
                unittest.mock.patch(
                    'weierstrass.audit.asymptotic_lean.Path.home',
                    return_value=root,
                ),
            ):
                self.assertIsNone(asymptotic_gate.find_lean_binary())
            with unittest.mock.patch(
                'weierstrass.audit.asymptotic_lean.find_lean_binary',
                return_value=None,
            ):
                self.assertFalse(
                    _io_val(
                        asymptotic_gate.default_lean_runner(
                            root, 'k.lean', 'def x := 1'
                        )
                    )[0]
                )
            self.assertIsInstance(
                asymptotic_expr._collect_manifest_rows(
                    {}, {'a': {'time': 'bad'}}, ('O1', 'O1')
                ),
                Failure,
            )
            self.assertIsInstance(
                asymptotic_expr._collect_manifest_rows(
                    {'a': {'time': 'bad'}},
                    {
                        'a': {
                            'time': 'O1',
                            'space': 'O1',
                            'time_threshold': 'O1',
                            'space_threshold': 'O1',
                        }
                    },
                    ('O1', 'O1'),
                ),
                Failure,
            )
            self.assertIsInstance(
                asymptotic_expr._collect_manifest_rows(
                    {},
                    {
                        'new': {
                            'time': 'O1',
                            'space': 'O1',
                            'time_threshold': 'O1',
                            'space_threshold': 'O1',
                        }
                    },
                    ('O1', 'O1'),
                ),
                Success,
            )
            self.assertEqual(
                asymptotic_expr._chunk_theorems('p', 'fn', []),
                ['theorem p_0 : fn [] = true := rfl'],
            )
            self.assertIsInstance(
                asymptotic_gate.render_lean_manifest(
                    None, {'default_thresholds': {'time': 'bad'}}
                ),
                Failure,
            )
            self.assertIsInstance(
                asymptotic_gate.render_lean_manifest(
                    None,
                    {
                        'default_thresholds': {'time': 'O1', 'space': 'O1'},
                        'segments': {'a': {'time': 'bad'}},
                    },
                ),
                Failure,
            )
            self.assertTrue(
                asymptotic_gate._check_segment_ratchet(
                    root,
                    'k',
                    ((0, 0, 0), (0, 0, 0), (0, 2, 0), (0, 0, 0)),
                    None,
                    ((0, 1, 0), (0, 1, 0)),
                )
            )
            self.assertTrue(
                asymptotic_gate._check_segment_ratchet(
                    root,
                    'k',
                    ((0, 0, 0), (0, 0, 0), (0, 0, 0), (0, 0, 0)),
                    {'time': 'bad'},
                    ((0, 1, 0), (0, 1, 0)),
                )
            )
            self.assertTrue(
                asymptotic_gate._check_segment_entry(
                    root, 'k', 'not-dict', None, ((0, 1, 0), (0, 1, 0))
                )
            )
            self.assertTrue(
                asymptotic_gate._check_segment_entry(
                    root,
                    'k',
                    {
                        'time': 'ON2',
                        'space': 'ON2',
                        'time_threshold': 'O1',
                        'space_threshold': 'O1',
                        'rationale': '',
                    },
                    None,
                    ((0, 1, 0), (0, 1, 0)),
                )
            )
            self.assertTrue(
                asymptotic_gate._check_segment_entry(
                    root,
                    'k',
                    {'time': 'bad', 'rationale': 'x'},
                    None,
                    ((0, 1, 0), (0, 1, 0)),
                )
            )
            self.assertTrue(
                asymptotic_gate._check_defaults_and_keys(
                    root, None, {'segments': 'bad'}, {}, ''
                )[0]
            )
            self.assertTrue(
                asymptotic_gate._check_defaults_and_keys(
                    root,
                    None,
                    {'segments': {}, 'default_thresholds': {'time': 'bad'}},
                    {},
                    '',
                )[0]
            )
            self.assertEqual(
                _io_val(
                    asymptotic_gate._run_lean_stage(
                        root,
                        None,
                        {'default_thresholds': {'time': 'bad'}},
                        'k.lean',
                        False,
                        lambda *_: IOSuccess((True, 'ok')),
                        {'lean_verified': False, 'segment_count': 0},
                    )
                )[0],
                'fail',
            )
            self.assertIsInstance(
                asymptotic_gate._parse_base_and_cand(root, None, b'{bad'),
                Failure,
            )
            self.assertIsInstance(
                asymptotic_gate._parse_base_and_cand(root, b'{bad', b'{}'),
                Failure,
            )
            self.assertIsInstance(
                asymptotic_gate._parse_base_and_cand(root, None, b'{}'),
                Success,
            )
            kernel = root / 'k.lean'
            kernel.write_text('def ok := 1\n', encoding='utf-8')
            self.assertEqual(
                _io_val(
                    asymptotic_gate.verify_asymptotic_complexity(
                        root, None, b'{bad', {}, 'd', kernel_rel='k.lean'
                    )
                )[0],
                'fail',
            )
            self.assertEqual(
                _io_val(
                    asymptotic_gate.verify_asymptotic_complexity(
                        root,
                        None,
                        json.dumps(
                            {
                                'source_digest': 'd',
                                'default_thresholds': {
                                    'time': 'O1',
                                    'space': 'O1',
                                },
                                'segments': {},
                            }
                        ).encode(),
                        {},
                        'd',
                        kernel_rel='k.lean',
                        lean_runner=lambda *_: IOSuccess((True, 'ok')),
                    )
                )[0],
                'pass',
            )
        self.assertIsInstance(
            git_base._parse_ls_tree_line(b'no-tab', 'a.py'), Failure
        )
        self.assertIsInstance(
            git_base._parse_ls_tree_line(b'100644 blob\ta.py', 'a.py'), Failure
        )
        self.assertEqual(
            git_base._parse_rev_tree_pairs(
                b'100644 blob abc\treadme.md\x00160000 commit def\tsub.py\x00'
            ),
            [],
        )

    def test_remaining_branch_edges(self) -> None:
        """Cover remaining parser, gate, MDG, and dangerous-call branches."""
        self.assertIsInstance(
            asymptotic_gate.parse_complexity_expr('(OAdd bad O1)'), Failure
        )
        self.assertFalse(asymptotic_lean._interpret_lean_result(1, b'err')[0])
        self.assertEqual(
            codeql_enforcer._collect_run_errors(
                {
                    'invocations': [
                        {
                            'executionSuccessful': True,
                            'toolExecutionNotifications': [],
                        }
                    ]
                }
            ),
            [],
        )
        bool_expr = ast.BoolOp(
            op=ast.And(),
            values=[
                ast.Name(id='a'),
                ast.BoolOp(
                    op=ast.And(),
                    values=[ast.Name(id='b'), ast.Name(id='c')],
                ),
            ],
        )
        self.assertEqual(complexity_ast._bool_op_switches(bool_expr), 1)
        self.assertEqual(
            dependency_gate._iter_declared_requirements(
                {'build-system': 'bad', 'project': 'bad'}
            ),
            [],
        )
        self.assertTrue(
            runner._gate_passed('semgrep', {'status': 'no-eligible'})
        )
        self.assertEqual(topos_ast.compute_uast_drift('def (:', 'def (:'), 0.0)
        self.assertIsNone(
            topos_graph._resolve_repo_target('', {'a': 'src/a.py'})
        )
        self.assertEqual(
            topos_graph._module_aliases_for_path('src/__init__.py'), []
        )
        cpg = topos_graph.extract_cpg_security_metrics(
            'import subprocess, yaml\n'
            'subprocess.run("ls", shell=True)\n'
            'yaml.load(d)\n'
        )
        self.assertEqual(cpg['dangerous_calls'], 2)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(
                _io_val(
                    asymptotic_gate.verify_asymptotic_complexity(
                        root, None, b'{}', {}, 'd', kernel_rel='missing.lean'
                    )
                )[0],
                'fail',
            )
            kernel = root / 'k.lean'
            kernel.write_text('def ok := 1\n', encoding='utf-8')
            self.assertEqual(
                _io_val(
                    asymptotic_gate.verify_asymptotic_complexity(
                        root,
                        None,
                        b'{"source_digest":"d","segments":"bad"}',
                        {},
                        'd',
                        kernel_rel='k.lean',
                    )
                )[0],
                'fail',
            )
            self.assertTrue(
                _io_val(
                    codeql_enforcer.enforce_codeql_quality(root, None, None)
                )['blocking']
            )
            self.assertTrue(
                _io_val(
                    codeql_enforcer.enforce_codeql_quality(root, b'{}', None)
                )['blocking']
            )
            self.assertIsNone(
                _io_val(deep_gates._load_sonar_issues(root, None))
            )
            self.assertEqual(
                _io_val(
                    interface_gate._check_file_invariants(
                        root, 'src/missing.py'
                    )
                ),
                [],
            )
            (root / 'src').mkdir()
            mod = root / 'src/ok.py'
            mod.write_text(
                'def inc(x: int) -> int:\n'
                '    """post: __return__ > x"""\n'
                '    return x + 1\n',
                encoding='utf-8',
            )
            mod_sha = hashlib.sha256(mod.read_bytes()).hexdigest()
            valid_inv = json.dumps(
                {
                    'contracts': [
                        {
                            'module': 'ok',
                            'path': 'src/ok.py',
                            'module_sha256': mod_sha,
                            'callables': ['inc'],
                        }
                    ]
                }
            ).encode()
            valid_seal = json.dumps(
                {
                    'schema_version': '1.0.0',
                    'inventory_sha256': hashlib.sha256(valid_inv).hexdigest(),
                }
            ).encode()
            self.assertEqual(
                _io_val(
                    crosshair_gate.verify_crosshair(
                        root, valid_inv, valid_seal, run_symbolic=False
                    )
                )[0],
                'pass',
            )
            (root / 'src/plain.py').write_text('X = 1\n', encoding='utf-8')
            self.assertEqual(
                _io_val(
                    topos_gate.verify_topos_ratchet(
                        root,
                        ['src/plain.py'],
                        ['src/plain.py'],
                        None,
                        {},
                        'HEAD',
                    )
                )[0],
                'pass',
            )
            (root / 'src/imp.py').write_text('import ok\n', encoding='utf-8')
            mdg = _io_val(
                topos_graph.build_repo_mdg(root, ['src/imp.py', 'src/ok.py'])
            )
            self.assertEqual(mdg['src/ok.py']['fan_in'], 1)
