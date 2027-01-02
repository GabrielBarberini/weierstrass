"""Unit tests for typed audit contracts and convention-driven gate registry."""

from __future__ import annotations

import argparse
import json
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError
from returns import io
from returns.result import Failure, Success
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import (
    contract_gates,
    contracts,
    deep_gates,
    paradigm_gates,
    registry,
    runner,
    static_gates,
)

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


class _StubProducerGate(contracts.BaseGate):
    name = 'stub-producer'
    phase = 'static'
    order = 1

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        _ = ctx
        return io.IOSuccess(
            contracts.build_outcome(
                self.name,
                'pass',
                [
                    {
                        'tool': self.name,
                        'path': 'src/a.py',
                        'message': 'note',
                    }
                ],
                {'extra': 1},
            )
        )


class _StubConsumerGate(contracts.BaseGate):
    name = 'stub-consumer'
    phase = 'deep'
    order = 2
    pass_statuses = ('pass', 'partial')

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        prior = ctx.status_of('stub-producer', 'fail')
        status = 'pass' if prior == 'pass' else 'fail'
        return io.IOSuccess(contracts.build_outcome(self.name, status, []))


class _StubFailingGate(contracts.BaseGate):
    name = 'stub-failing'
    phase = 'deep'
    order = 3

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        _ = ctx
        return io.IOFailure('boom')


def _fake_sonar_blob(
    _root: Path,
    _rev: str,
    rel_path: str,
    allow_working_tree_fallback: bool = False,
) -> io.IOResult[tuple[bytes, str], str]:
    _ = allow_working_tree_fallback
    blobs = {
        '.weierstrass/scope-policy.json': b'{}',
        '.weierstrass/sonar-baseline.json': (
            b'{"schema_version":2,"issues":[]}'
        ),
        '.weierstrass/sonar-dispositions.json': (
            b'{"schema_version":2,"dispositions":[]}'
        ),
        '.weierstrass/sonar-disposition-evidence-files.txt': b'',
    }
    return io.IOSuccess((blobs[rel_path], 'blob'))


class AuditContractsAndRegistryTest(unittest.TestCase):
    """Verify Pydantic manifest contracts, BaseGate conventions, and fold."""

    def test_scope_policy_parsing_and_immutability(self) -> None:
        """Accept valid scope-policy dicts and reject unknown extra keys."""
        ok = contracts.parse_scope_policy(
            {
                'schema_version': '1.0.0',
                'limits': {'cyclomatic': 10, 'cognitive': 15},
                'topos': {'entropy_target': 0.5},
            }
        )
        self.assertIsInstance(ok, Success)
        policy = ok.unwrap()
        self.assertEqual(policy.limits.cyclomatic, 10)
        self.assertEqual(policy.topos.entropy_target, 0.5)
        with self.assertRaises(ValidationError):
            policy.max_scoped_files = 10  # type: ignore[misc]
        bad = contracts.parse_scope_policy({'unknown_key': True})
        self.assertIsInstance(bad, Failure)

    def test_audit_context_and_gate_outcome_helpers(self) -> None:
        """Thread immutable prior statuses and serialize GateOutcome dicts."""
        req = contracts.AuditRequest(repo_root=Path('.'))
        ctx = contracts.AuditContext(
            request=req, policy=contracts.ScopePolicy()
        )
        self.assertEqual(ctx.status_of('dep', 'missing'), 'missing')
        updated = ctx.with_status('dep', 'pass')
        self.assertEqual(ctx.status_of('dep', 'missing'), 'missing')
        self.assertEqual(updated.status_of('dep', 'missing'), 'pass')
        outcome = contracts.build_outcome(
            'topos',
            'pass',
            [{'tool': 'topos', 'path': 'src/x.py', 'message': 'ok'}],
            {'medal': 'PLATINUM'},
        )
        self.assertEqual(
            outcome.tool_payload(), {'status': 'pass', 'medal': 'PLATINUM'}
        )
        self.assertEqual(
            outcome.finding_dicts(),
            [{'tool': 'topos', 'path': 'src/x.py', 'message': 'ok'}],
        )

    def test_registry_discovers_builtin_gates_in_order(self) -> None:
        """Discover all 10 built-in gates with derived flags and phases."""
        expected = (
            'dependency-admission',
            'semgrep',
            'complexity',
            'topos',
            'invariants',
            'functional',
            'interfaces',
            'asymptotic',
            'crosshair',
            'sonar',
        )
        found = registry.discover_gates()
        names = tuple(g.name for g in found)
        self.assertEqual(names, expected)
        for gate in found:
            self.assertIsInstance(gate, contracts.GatePort)
        sem = registry.gate_by_name('semgrep')
        assert sem is not None
        self.assertEqual(sem.enforce_flag, '--enforce-semgrep')
        self.assertEqual(sem.enforce_attr, 'enforce_semgrep')
        self.assertTrue(sem.default_enabled)
        self.assertTrue(sem.accepts_status('no-eligible'))
        sonar = registry.gate_by_name('sonar')
        assert sonar is not None
        self.assertFalse(sonar.default_enabled)
        self.assertIsNone(registry.gate_by_name('nonexistent-gate'))
        self.assertTrue(
            runner._gate_passed('nonexistent-gate', {'status': 'pass'})
        )
        self.assertFalse(
            runner._gate_passed('nonexistent-gate', {'status': 'fail'})
        )

    def test_fold_gates_threads_prior_status_and_findings(self) -> None:
        """Thread producer status into consumer gate inside IOResult fold."""
        ctx = contracts.AuditContext(
            request=contracts.AuditRequest(repo_root=Path('.')),
            policy=contracts.ScopePolicy(),
        )
        gates: tuple[contracts.GatePort, ...] = (
            _StubProducerGate(),
            _StubConsumerGate(),
        )
        tools, findings = unsafe_perform_io(
            registry.fold_gates(gates, ctx).unwrap()
        )
        self.assertEqual(
            tools['stub-producer'], {'status': 'pass', 'extra': 1}
        )
        self.assertEqual(tools['stub-consumer'], {'status': 'pass'})
        self.assertEqual(len(findings), 1)

    def test_sonar_skipped_without_issues_file(self) -> None:
        """Record sonar status skipped and enforce failure when requested."""
        with (
            tempfile.TemporaryDirectory() as tmp,
            unittest.mock.patch(
                'weierstrass.audit.git_base.list_changed_python_files',
                return_value=io.IOSuccess([]),
            ),
            unittest.mock.patch(
                'weierstrass.audit.git_base.list_changed_files',
                return_value=io.IOSuccess([]),
            ),
            unittest.mock.patch(
                'weierstrass.audit.git_base.fetch_base_blob',
                side_effect=_fake_sonar_blob,
            ),
        ):
            root = Path(tmp)
            parser = runner.build_parser()
            for enforce, expected_code in ((False, 0), (True, 1)):
                out_path = root / f'report-{enforce}.json'
                argv = [
                    '--repo-root',
                    str(root),
                    '--only-tools',
                    'sonar',
                    '--output',
                    str(out_path),
                ]
                if enforce:
                    argv.append('--enforce-sonar')
                exit_code = unsafe_perform_io(
                    runner.run_audit(parser.parse_args(argv)).unwrap()
                )
                self.assertEqual(exit_code, expected_code)
                report = json.loads(out_path.read_text(encoding='utf-8'))
                self.assertEqual(report['tools']['sonar']['status'], 'skipped')
                self.assertEqual(report['findings'], [])

    def test_fold_gates_and_runner_preserve_completed_evidence(self) -> None:
        """Keep earlier gate tools and findings when a later gate fails."""
        ctx = contracts.AuditContext(
            request=contracts.AuditRequest(repo_root=Path('.')),
            policy=contracts.ScopePolicy(),
        )
        sink: dict[str, Any] = {'tools': {}, 'findings': []}
        gates: tuple[contracts.GatePort, ...] = (
            _StubProducerGate(),
            _StubFailingGate(),
        )
        outcome = registry.fold_gates(gates, ctx, sink=sink)
        self.assertIsInstance(outcome, io.IOFailure)
        self.assertEqual(
            sink['tools']['stub-producer'], {'status': 'pass', 'extra': 1}
        )
        self.assertEqual(len(sink['findings']), 1)

        with (
            tempfile.TemporaryDirectory() as tmp,
            unittest.mock.patch(
                'weierstrass.audit.git_base.list_changed_python_files',
                return_value=io.IOSuccess([]),
            ),
            unittest.mock.patch(
                'weierstrass.audit.git_base.list_changed_files',
                return_value=io.IOSuccess([]),
            ),
            unittest.mock.patch(
                'weierstrass.audit.git_base.fetch_base_blob',
                side_effect=_fake_sonar_blob,
            ),
            unittest.mock.patch(
                'weierstrass.audit.runner.registry.discover_gates',
                return_value=gates,
            ),
        ):
            out_path = Path(tmp) / 'report.json'
            args = runner.build_parser().parse_args(
                [
                    '--repo-root',
                    tmp,
                    '--only-tools',
                    'stub-producer,stub-failing',
                    '--output',
                    str(out_path),
                ]
            )
            exit_code = unsafe_perform_io(runner.run_audit(args).unwrap())
            self.assertEqual(exit_code, 1)
            report = json.loads(out_path.read_text(encoding='utf-8'))
            self.assertEqual(
                report['tools']['stub-producer'],
                {'status': 'pass', 'extra': 1},
            )
            tools_seen = [item['tool'] for item in report['findings']]
            self.assertEqual(tools_seen, ['runner', 'stub-producer'])
            self.assertIn('boom', report['findings'][0]['message'])

    def test_gate_classes_policies_and_audit_joint(self) -> None:
        """Reference all gate classes, policy models, load_asset, and
        joints."""
        self.assertEqual(contracts.ComplexityLimits().cyclomatic, 10)
        self.assertEqual(contracts.ToposPolicy().entropy_target, 0.5)
        self.assertTrue(
            contracts.FunctionalPolicy().require_returns_mypy_plugin
        )
        self.assertTrue(
            contracts.InterfacesPolicy().require_pydantic_mypy_plugin
        )
        self.assertEqual(
            contracts.AsymptoticPolicy().proof_kernel_path,
            'proofs/TimeSpace/Asymptotic.lean',
        )
        gate_types = (
            static_gates.ComplexityGate,
            static_gates.DependencyAdmissionGate,
            static_gates.SemgrepGate,
            contract_gates.AsymptoticGate,
            contract_gates.InvariantsGate,
            contract_gates.ToposGate,
            paradigm_gates.FunctionalGate,
            paradigm_gates.InterfacesGate,
            deep_gates.CrossHairGate,
            deep_gates.SonarGate,
        )
        self.assertEqual(len(gate_types), 10)
        parser = argparse.ArgumentParser()
        runner.add_audit_arguments(parser)
        parsed = parser.parse_args(['--repo-root', '.'])
        self.assertEqual(parsed.repo_root, '.')
        with unittest.mock.patch(
            'weierstrass.audit.git_base.fetch_base_blob',
            return_value=io.IOSuccess((b'{}', 'blob')),
        ):
            self.assertEqual(
                unsafe_perform_io(
                    static_gates.load_asset(
                        Path('.'), 'HEAD', 'x.json'
                    ).unwrap()
                ),
                b'{}',
            )

        class _ZeroOp:
            def execute(
                self, request: contracts.AuditRequest
            ) -> io.IOResult[int, str]:
                _ = request
                return io.IOSuccess(0)

        req = contracts.AuditRequest(repo_root=Path('.'))
        joint_res = contracts.run_audit_joint(req, _ZeroOp())
        self.assertEqual(joint_res, io.IOSuccess(0))
