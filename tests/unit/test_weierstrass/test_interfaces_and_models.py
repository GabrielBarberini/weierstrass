"""
Unit tests for Pydantic InvariantModel contracts and cross-sectional interface
joints.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import pytest
from pydantic import ValidationError
from returns.io import IOFailure, IOResult, IOSuccess
from returns.result import Failure, Success
from returns.unsafe import unsafe_perform_io

from weierstrass import interfaces, lattice, models

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


class _RecordingLogger:
    def __init__(self) -> None:
        self.events: list[str] = []

    def emit(self, event: models.LogEvent) -> IOResult[None, str]:
        self.events.append(event.event)
        return IOSuccess(None)


class _RecordingTracer:
    def __init__(self) -> None:
        self.spans: list[tuple[str, str]] = []

    def start_span(
        self, ctx: models.TraceContext
    ) -> IOResult[models.TraceContext, str]:
        self.spans.append(('start', ctx.span_name))
        return IOSuccess(ctx)

    def finish_span(
        self, ctx: models.TraceContext, status: str
    ) -> IOResult[None, str]:
        _ = ctx
        self.spans.append(('finish', status))
        return IOSuccess(None)


class _DenyControl:
    def authorize(
        self, ctx: models.TraceContext, payload: models.InvariantModel
    ) -> IOResult[models.ControlDecision, str]:
        _ = (ctx, payload)
        return IOSuccess(
            models.ControlDecision(
                allowed=False, control_name='deny-all', reason='blocked'
            )
        )


class _FailVerifier:
    def __init__(self, findings: tuple[str, ...]) -> None:
        self._findings = findings

    def verify(
        self, subject: models.InvariantModel
    ) -> IOResult[models.VerificationOutcome, str]:
        _ = subject
        return IOSuccess(
            models.VerificationOutcome(
                gate='policy', status='fail', findings=self._findings
            )
        )


class _EchoOp:
    def __init__(self, fail: bool = False) -> None:
        self._fail = fail

    def execute(self, request: models.AsymptoticBound) -> IOResult[str, str]:
        if self._fail:
            return IOFailure('boom')
        return IOSuccess(request.method_id)


class InterfacesAndModelsTest(unittest.TestCase):
    """
    Verify frozen Pydantic models, classify_verdict, and every joint lifecycle
    path.
    """

    def _sample_bound(self) -> models.AsymptoticBound:
        return models.AsymptoticBound(
            method_id='m.fn',
            time='O1',
            space='O1',
            time_threshold='O1',
            space_threshold='O1',
            rationale='constant work',
        )

    def test_invariant_model_frozen_extra_forbid_and_parsers(self) -> None:
        bound = self._sample_bound()
        with self.assertRaises(ValidationError):
            bound.time = 'ON'  # type: ignore[misc]
        extra_payload = {**bound.model_dump(), 'unexpected': 1}
        with self.assertRaises(ValidationError):
            models.AsymptoticBound.model_validate(extra_payload)
        ok = models.validate_asymptotic_bound(bound.model_dump())
        self.assertIsInstance(ok, Success)
        bad = models.validate_asymptotic_bound({'method_id': ''})
        self.assertIsInstance(bad, Failure)
        self.assertEqual(
            lattice.classify_verdict(15),
            Success(
                models.LatticeVerdict(
                    mask=15, verdict='IDEAL', medal='PLATINUM'
                )
            ),
        )
        self.assertIsInstance(lattice.classify_verdict(-1), Failure)

    def test_default_hooks_and_joint_lifecycle_paths(self) -> None:
        ctx = models.TraceContext(
            trace_id='t1', span_name='s1', operation='demo'
        )
        req = self._sample_bound()
        res = interfaces.run_through_joint(
            ctx, req, _EchoOp(), interfaces.default_hooks()
        )
        self.assertEqual(res, IOSuccess('m.fn'))

        logger = _RecordingLogger()
        tracer = _RecordingTracer()
        ok_hooks = interfaces.CrossCuttingHooks(
            control=interfaces.AllowAllControl(),
            tracer=tracer,
            logger=logger,
            verifier=interfaces.PassThroughVerifier(),
        )
        ok_res = interfaces.run_through_joint(ctx, req, _EchoOp(), ok_hooks)
        self.assertEqual(ok_res, IOSuccess('m.fn'))
        self.assertEqual(logger.events, ['joint.start', 'joint.ok'])
        self.assertEqual(tracer.spans, [('start', 's1'), ('finish', 'ok')])

        deny_hooks = ok_hooks.model_copy(update={'control': _DenyControl()})
        denied = interfaces.run_through_joint(ctx, req, _EchoOp(), deny_hooks)
        self.assertIsInstance(denied, IOFailure)
        self.assertIn('control denied', unsafe_perform_io(denied.failure()))

        ver_logger = _RecordingLogger()
        ver_tracer = _RecordingTracer()
        ver_fail = interfaces.CrossCuttingHooks(
            control=interfaces.AllowAllControl(),
            tracer=ver_tracer,
            logger=ver_logger,
            verifier=_FailVerifier(('bad input',)),
        )
        ver_res = interfaces.run_through_joint(ctx, req, _EchoOp(), ver_fail)
        self.assertEqual(unsafe_perform_io(ver_res.failure()), 'bad input')
        self.assertEqual(
            ver_logger.events, ['joint.start', 'joint.verify_failed']
        )
        self.assertEqual(
            ver_tracer.spans, [('start', 's1'), ('finish', 'failed')]
        )

        empty_ver = ver_fail.model_copy(update={'verifier': _FailVerifier(())})
        empty_res = interfaces.run_through_joint(
            ctx, req, _EchoOp(), empty_ver
        )
        self.assertEqual(
            unsafe_perform_io(empty_res.failure()), 'gate policy failed'
        )

        op_logger = _RecordingLogger()
        op_tracer = _RecordingTracer()
        op_hooks = interfaces.CrossCuttingHooks(
            control=interfaces.AllowAllControl(),
            tracer=op_tracer,
            logger=op_logger,
            verifier=interfaces.PassThroughVerifier(),
        )
        op_res = interfaces.run_through_joint(
            ctx, req, _EchoOp(fail=True), op_hooks
        )
        self.assertEqual(unsafe_perform_io(op_res.failure()), 'boom')
        self.assertEqual(op_logger.events, ['joint.start', 'joint.error'])
        self.assertEqual(
            op_tracer.spans, [('start', 's1'), ('finish', 'error')]
        )

    def test_models_and_ports_public_surface(self) -> None:
        """Instantiate all public InvariantModels and check Protocol ports."""
        finding = models.AuditFinding(
            tool='topos', path='src/a.py', message='ok'
        )
        self.assertEqual(finding.tool, 'topos')
        boundary = models.LayerBoundary(
            module_prefix='src/a', forbidden_imports=('os',)
        )
        charter = models.CharterSpec(
            project_name='demo',
            problem_statement='Solve',
            non_goals=('UI',),
            maintainer='maint',
            allowed_source_roots=('src/demo',),
            protected_paths=('.weierstrass/',),
            layer_boundaries=(boundary,),
            max_changed_files=200,
        )
        self.assertEqual(charter.target_medal, 'PLATINUM')
        seal = models.CrossHairSeal(
            schema_version='1.0.0', inventory_sha256='0' * 64
        )
        self.assertEqual(seal.schema_version, '1.0.0')
        summary = models.MintSummary(
            crosshair_inventory_sha256='0' * 64,
            uv_lock_sha256='1' * 64,
            complexity_source_digest='2' * 64,
            topos_medal='PLATINUM',
            topos_verdict='IDEAL',
        )
        self.assertEqual(summary.topos_medal, 'PLATINUM')
        req = models.ScaffoldRequest(
            target_dir=Path('/tmp/demo'),
            project_name='demo',
            problem_statement='Solve',
            non_goals=('UI',),
            maintainer='maint',
            template_root=Path('/tmp/tpl'),
        )
        self.assertTrue(req.init_git)
        parsed = models.parse_invariant_model(
            models.AuditFinding, finding.model_dump()
        )
        self.assertEqual(parsed, Success(finding))
        self.assertIsInstance(
            models.parse_invariant_model(models.AuditFinding, {}), Failure
        )
        self.assertIsInstance(
            interfaces.AllowAllControl(), interfaces.ControlPort
        )
        self.assertIsInstance(interfaces.NullLogger(), interfaces.LoggerPort)
        self.assertIsInstance(interfaces.NullTracer(), interfaces.TracerPort)
        self.assertIsInstance(
            interfaces.PassThroughVerifier(), interfaces.VerificationPort
        )
        self.assertIsInstance(_EchoOp(), interfaces.OperationPort)
        self.assertTrue(hasattr(interfaces.LanguageAdapter, 'verify_file'))
