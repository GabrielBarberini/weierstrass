"""Unit tests for typed audit contracts and convention-driven gate registry."""

from __future__ import annotations

import unittest
from pathlib import Path

import pytest
from pydantic import ValidationError
from returns import io
from returns.result import Failure, Success
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import contracts, registry, runner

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
