"""Unit tests covering edge and error branches across weierstrass.audit."""

from __future__ import annotations

import ast
import hashlib
import json
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

import pytest
from returns.io import IOSuccess
from returns.result import Failure
from returns.unsafe import unsafe_perform_io

from weierstrass import adapters, lattice, templates
from weierstrass.audit import (
    charter_gate,
    codeql_binder,
    codeql_enforcer,
    commands,
    contract_gates,
    coverage_gate,
    deep_gates,
    dependency_gate,
    evidence,
    functional_gate,
    interface_gate,
    runner,
)

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


def _io_val(outcome: Any) -> Any:
    return unsafe_perform_io(outcome.unwrap())


def _fake_proc(
    code: int = 0, out: bytes = b'', err: bytes = b''
) -> types.SimpleNamespace:
    return types.SimpleNamespace(returncode=code, stdout=out, stderr=err)


class CoreAndHelperEdgesTest(unittest.TestCase):
    """Cover edge branches in adapters, lattice, templates, and helpers."""

    def test_adapters_lattice_templates_and_evidence_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            res = adapters.PythonAdapter().discover_files(root)
            self.assertEqual(res, IOSuccess([]))
        self.assertEqual(lattice.score_navigable(12.0), (0.0, False))
        self.assertEqual(lattice.score_navigable(11.0), (0.195, False))
        asym = templates.render_starter_asymptotic(
            '0' * 40,
            'd',
            {'src/m.py::f': {}},
            {
                'src/m.py::f': {
                    'time': 'O1',
                    'space': 'O1',
                    'time_threshold': 'O1',
                    'space_threshold': 'O1',
                    'rationale': 'base',
                }
            },
        )
        self.assertEqual(asym['segments']['src/m.py::f']['rationale'], 'base')
        self.assertEqual(
            evidence.normalize_rel_path('./a.py', Path('/tmp/x')), 'a.py'
        )
        self.assertEqual(evidence.redact_text('ok', Path('/')), 'ok')

    def test_commands_contract_deep_coverage_and_runner_edges(self) -> None:
        rc, txt = commands._format_topos(
            {
                'project_medal': 'PLATINUM',
                'project_verdict': 'IDEAL',
                'file_count': 0,
                'files': 'not-a-dict',
            },
            as_json=False,
        )
        self.assertEqual(rc, 0)
        self.assertIn('PLATINUM', txt)
        self.assertEqual(contract_gates._none_bytes('err'), IOSuccess(None))
        self.assertIsInstance(deep_gates._extract_issues_list(b'[]'), Failure)
        self.assertEqual(
            coverage_gate.compare_branch_coverage(Path('.'), b'{bad', b'{}')[
                0
            ],
            'fail',
        )
        self.assertTrue(
            runner._gate_passed('complexity', {'status': 'partial'})
        )
        self.assertFalse(runner._gate_passed('topos', {'status': 'partial'}))


class GateValidationEdgesTest(unittest.TestCase):
    """Cover validation failure branches across charter, codeql, dep,
    functional, and interface gates."""

    def test_charter_and_codeql_binder_edges(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            st, _ = _io_val(
                charter_gate.verify_invariant_charter(root, b'{bad', [], [])
            )
            self.assertEqual(st, 'fail')
            bad_c = json.dumps(
                {
                    'target_medal': 'GOLD',
                    'required_openspec': 'missing.md',
                    'max_changed_files': 5,
                }
            ).encode()
            st2, f2 = _io_val(
                charter_gate.verify_invariant_charter(root, bad_c, [], [])
            )
            self.assertEqual(st2, 'fail')
            self.assertGreaterEqual(len(f2), 3)
        self.assertIsInstance(
            codeql_binder.bind_sarif_source_root({}, {}, '/tmp'), Failure
        )
        self.assertIsInstance(
            codeql_binder.bind_sarif_source_root({'runs': []}, {}, '/tmp'),
            Failure,
        )
        self.assertIsInstance(
            codeql_binder.bind_sarif_source_root(
                {'runs': ['bad']}, {'sourceLocationPrefix': '/tmp'}, '/tmp'
            ),
            Failure,
        )

    def test_codeql_enforcer_edges(self) -> None:
        """Cover fixture schema, invocation error, and malformed SARIF
        branches."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertIn(
                'schema', codeql_enforcer._check_fixture_entry('bad')
            )
            base_f = {
                'rule': 'r',
                'path': 'a.py',
                'line': 1,
                'max_occurrences': 2,
                'sha256': 'a' * 64,
                'reviewer': 'x',
                'permission_contract_reason': 'y',
                'openspec_ref': 'z',
                'review_thread_url': 'u',
            }
            self.assertIn(
                'max_occurrences', codeql_enforcer._check_fixture_entry(base_f)
            )
            base_f['max_occurrences'] = 1
            base_f['line'] = 0
            self.assertIn('line', codeql_enforcer._check_fixture_entry(base_f))
            base_f['line'] = 1
            base_f['sha256'] = 'short'
            self.assertIn(
                'sha256', codeql_enforcer._check_fixture_entry(base_f)
            )
            self.assertTrue(codeql_enforcer._validate_manifest(b'{bad')[2])
            self.assertTrue(
                codeql_enforcer._validate_manifest(
                    b'{"schema_version":1,"fixtures":"no"}'
                )[2]
            )
            self.assertEqual(
                codeql_enforcer._collect_run_errors(
                    {
                        'invocations': [
                            {
                                'executionSuccessful': False,
                                'toolExecutionNotifications': [
                                    {'level': 'info'},
                                    {
                                        'level': 'error',
                                        'message': {'text': 'err'},
                                    },
                                ],
                            }
                        ]
                    }
                ),
                ['SARIF invocation executionSuccessful=false', 'err'],
            )
            self.assertFalse(codeql_enforcer._run_root_matches_repo({}, root))
            self.assertFalse(
                codeql_enforcer._run_root_matches_repo(
                    {
                        'originalUriBaseIds': {
                            '%SRCROOT%': {'uri': 'https://x'}
                        }
                    },
                    root,
                )
            )
            self.assertIsNone(codeql_enforcer._extract_result_location({}))
            self.assertIsNone(
                codeql_enforcer._extract_result_location(
                    {
                        'ruleId': 'r',
                        'locations': [{'physicalLocation': {}}],
                    }
                )
            )
            sarif = json.dumps(
                {
                    'runs': [
                        {'results': 'bad'},
                        {'results': [{}]},
                    ]
                }
            ).encode()
            self.assertTrue(
                _io_val(
                    codeql_enforcer.enforce_codeql_quality(root, sarif, None)
                )['blocking']
            )
            self.assertTrue(
                _io_val(
                    codeql_enforcer.enforce_codeql_quality(root, b'{bad', None)
                )['blocking']
            )
            self.assertEqual(
                _io_val(
                    codeql_enforcer._read_optional_safe('/etc/passwd', root)
                ),
                None,
            )

    def test_dependency_functional_and_interface_edges(self) -> None:
        root = Path('/tmp/dep-edges')
        self.assertEqual(dependency_gate._collect_mapping_groups([]), [])
        self.assertEqual(
            dependency_gate._collect_mapping_groups(
                {'g': 'bad', 'ok': [1, 's']}, strings_only=True
            ),
            ['s'],
        )
        self.assertEqual(
            dependency_gate._iter_declared_requirements(
                {
                    'build-system': {'requires': ['hatchling']},
                    'project': {'optional-dependencies': {'dev': ['pytest']}},
                    'dependency-groups': {'lint': ['ruff']},
                }
            ),
            ['hatchling', 'pytest', 'ruff'],
        )
        self.assertFalse(dependency_gate._has_valid_sha256('bad'))
        self.assertTrue(
            dependency_gate._check_registry_hashes(
                root, 'pkg', {'sdist': {'hash': 'bad'}}
            )
        )
        self.assertTrue(
            dependency_gate._check_registry_hashes(root, 'pkg', {})
        )
        self.assertTrue(
            dependency_gate._check_lock_package(
                root, {'name': 'p', 'source': 'bad'}
            )
        )
        self.assertEqual(
            dependency_gate.verify_dependency_admission_bytes(
                root,
                json.dumps(
                    {
                        'pyproject_sha256': hashlib.sha256(
                            b'[project]\nname="d"\n'
                        ).hexdigest(),
                        'uv_lock_sha256': hashlib.sha256(
                            b'package = "bad"\n'
                        ).hexdigest(),
                    }
                ).encode(),
                b'[project]\nname="d"\n',
                b'package = "bad"\n',
            )[0],
            'fail',
        )
        self.assertEqual(
            dependency_gate.verify_dependency_admission_bytes(
                root, b'{bad', b'', b''
            )[0],
            'fail',
        )
        self.assertEqual(
            dependency_gate._evaluate_parsed(
                root,
                {
                    'pyproject_sha256': hashlib.sha256(b'').hexdigest(),
                    'uv_lock_sha256': hashlib.sha256(b'').hexdigest(),
                },
                {},
                {'package': ['not-dict']},
                b'',
                b'',
            )[0],
            'pass',
        )
        with tempfile.TemporaryDirectory() as tmp:
            troot = Path(tmp)
            self.assertEqual(
                _io_val(
                    functional_gate.verify_functional_paradigm(troot, [], {})
                )[0],
                'fail',
            )
            (troot / 'pyproject.toml').write_text('[bad', encoding='utf-8')
            self.assertEqual(
                _io_val(
                    functional_gate.verify_functional_paradigm(
                        troot, ['src/missing.py'], {}
                    )
                )[0],
                'fail',
            )
            (troot / 'src').mkdir()
            (troot / 'src/bad.py').write_text('def (:\n', encoding='utf-8')
            (troot / 'src/ok.py').write_text(
                'import returns\n', encoding='utf-8'
            )
            (troot / 'src/u.py').write_text(
                'X = unsafe_perform_io\n', encoding='utf-8'
            )
            self.assertEqual(
                _io_val(
                    functional_gate.verify_functional_paradigm(
                        troot,
                        ['src/bad.py', 'src/ok.py', 'src/u.py'],
                        {},
                    )
                )[0],
                'fail',
            )
            dec_call = ast.parse('@mod.dataclass\nclass A: pass\n').body[0]
            assert isinstance(dec_call, ast.ClassDef)
            self.assertTrue(
                interface_gate._is_dataclass_decorator(
                    dec_call.decorator_list[0]
                )
            )
            self.assertFalse(
                interface_gate._is_dataclass_decorator(
                    ast.parse('1').body[0].value  # type: ignore[attr-defined]
                )
            )
            cls_attr = ast.parse(
                'import pydantic\nclass B(pydantic.BaseModel):\n'
                '    x = 1\n    model_config = 1\n'
            ).body[1]
            assert isinstance(cls_attr, ast.ClassDef)
            self.assertTrue(
                interface_gate._inherits_name(cls_attr, 'BaseModel')
            )
            self.assertFalse(interface_gate._is_frozen_extra_forbid(cls_attr))
            (troot / 'src/models.py').write_text('def (:\n', encoding='utf-8')
            self.assertTrue(
                interface_gate._check_file_bytes(
                    troot, 'src/models.py', b'def (:\n'
                )
            )
            self.assertTrue(
                interface_gate._inspect_models_ast(
                    troot, 'src/models.py', b'def (:\n'
                )
            )
