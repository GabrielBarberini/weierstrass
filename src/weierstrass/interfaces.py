"""Fixed-joint Protocol interfaces and cross-sectional pipeline hooks."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, TypeVar, runtime_checkable

from pydantic import BaseModel, ConfigDict
from returns.io import IOFailure, IOResult, IOSuccess

from . import models

ReqT_contra = TypeVar(
    'ReqT_contra', bound=models.InvariantModel, contravariant=True
)
ResT_co = TypeVar('ResT_co', covariant=True)
OpReqT = TypeVar('OpReqT', bound=models.InvariantModel)
OutT = TypeVar('OutT')


@runtime_checkable
class LanguageAdapter(Protocol):
    """Protocol implemented by language stacks supported by weierstrass."""

    language: str
    file_extensions: tuple[str, ...]

    def discover_files(self, repo_root: Path) -> IOResult[list[str], str]:
        """Return sorted repo-relative source files handled by this adapter."""

    def verify_file(
        self, rel_path: str, repo_root: Path
    ) -> IOResult[str, str]:
        """Return IOSuccess(rel_path) or IOFailure(error) for a single file."""


@runtime_checkable
class VerificationPort(Protocol):
    """Cross-sectional invariant verification seam."""

    def verify(
        self, subject: models.InvariantModel
    ) -> IOResult[models.VerificationOutcome, str]:
        """Validate a domain payload before entering an operation."""


@runtime_checkable
class LoggerPort(Protocol):
    """Cross-sectional structured logging seam."""

    def emit(self, event: models.LogEvent) -> IOResult[None, str]:
        """Record a structured lifecycle event."""


@runtime_checkable
class TracerPort(Protocol):
    """Cross-sectional distributed tracing seam."""

    def start_span(
        self, ctx: models.TraceContext
    ) -> IOResult[models.TraceContext, str]:
        """Open a tracing span for the current interface invocation."""

    def finish_span(
        self, ctx: models.TraceContext, status: str
    ) -> IOResult[None, str]:
        """Close the active tracing span with a terminal status label."""


@runtime_checkable
class ControlPort(Protocol):
    """Cross-sectional authorization and policy control seam."""

    def authorize(
        self, ctx: models.TraceContext, payload: models.InvariantModel
    ) -> IOResult[models.ControlDecision, str]:
        """Return whether execution is permitted for the given payload."""


@runtime_checkable
class OperationPort(Protocol[ReqT_contra, ResT_co]):
    """Generic business operation plugged into the cross-sectional joint."""

    def execute(self, request: ReqT_contra) -> IOResult[ResT_co, str]:
        """Execute the domain operation using validated input contracts."""


class CrossCuttingHooks(BaseModel):
    """Immutable bundle of cross-sectional ports attached to a joint."""

    model_config = ConfigDict(
        frozen=True, extra='forbid', arbitrary_types_allowed=True
    )

    control: ControlPort
    tracer: TracerPort
    logger: LoggerPort
    verifier: VerificationPort


class AllowAllControl:
    """Default ControlPort adapter permitting validated requests."""

    def authorize(
        self, ctx: models.TraceContext, payload: models.InvariantModel
    ) -> IOResult[models.ControlDecision, str]:
        """Allow the request with explicit trace metadata."""
        return IOSuccess(
            models.ControlDecision(
                allowed=True,
                control_name='allow-all',
                reason=(
                    f'authorized {ctx.operation} ({type(payload).__name__})'
                ),
            )
        )


class NullTracer:
    """Default TracerPort adapter that performs no external export."""

    def start_span(
        self, ctx: models.TraceContext
    ) -> IOResult[models.TraceContext, str]:
        """Return the active trace context unchanged."""
        return IOSuccess(ctx)

    def finish_span(
        self, ctx: models.TraceContext, status: str
    ) -> IOResult[None, str]:
        """Close a span with no external side effect."""
        _ = (ctx, status)
        return IOSuccess(None)


class NullLogger:
    """Default LoggerPort adapter that drops events deterministically."""

    def emit(self, event: models.LogEvent) -> IOResult[None, str]:
        """Accept a log event with no external side effect."""
        _ = event
        return IOSuccess(None)


class PassThroughVerifier:
    """Default VerificationPort adapter accepting already-validated models."""

    def verify(
        self, subject: models.InvariantModel
    ) -> IOResult[models.VerificationOutcome, str]:
        """Return a pass VerificationOutcome for the validated payload."""
        return IOSuccess(
            models.VerificationOutcome(
                gate=type(subject).__name__, status='pass', findings=()
            )
        )


def default_hooks() -> CrossCuttingHooks:
    """Construct the default no-op cross-sectional hook bundle."""
    return CrossCuttingHooks(
        control=AllowAllControl(),
        tracer=NullTracer(),
        logger=NullLogger(),
        verifier=PassThroughVerifier(),
    )


def _emit(
    logger: LoggerPort,
    ctx: models.TraceContext,
    level: models.LogLevel,
    event: str,
    detail: str = '',
) -> IOResult[None, str]:
    return logger.emit(
        models.LogEvent(
            level=level, event=event, trace_id=ctx.trace_id, detail=detail
        )
    )


def _check_control(
    ctx: models.TraceContext,
    request: models.InvariantModel,
    control: ControlPort,
) -> IOResult[None, str]:
    return control.authorize(ctx, request).bind(
        lambda decision: (
            IOSuccess(None)
            if decision.allowed
            else IOFailure(
                f'control denied ({decision.control_name}): {decision.reason}'
            )
        )
    )


def _check_verifier(
    ctx: models.TraceContext,
    request: models.InvariantModel,
    hooks: CrossCuttingHooks,
) -> IOResult[None, str]:
    def _inspect(outcome: models.VerificationOutcome) -> IOResult[None, str]:
        if outcome.status != 'fail':
            return IOSuccess(None)
        detail = '; '.join(outcome.findings) or f'gate {outcome.gate} failed'
        return _emit(
            hooks.logger, ctx, 'ERROR', 'joint.verify_failed', detail
        ).bind(
            lambda _: hooks.tracer.finish_span(ctx, 'failed').bind(
                lambda _: IOFailure(detail)
            )
        )

    return hooks.verifier.verify(request).bind(_inspect)


def _complete_ok(
    ctx: models.TraceContext, hooks: CrossCuttingHooks, result: OutT
) -> IOResult[OutT, str]:
    return _emit(hooks.logger, ctx, 'INFO', 'joint.ok').bind(
        lambda _: hooks.tracer.finish_span(ctx, 'ok').map(lambda _: result)
    )


def _complete_err(
    ctx: models.TraceContext, hooks: CrossCuttingHooks, err: str
) -> IOResult[OutT, str]:
    return _emit(hooks.logger, ctx, 'ERROR', 'joint.error', err).bind(
        lambda _: hooks.tracer.finish_span(ctx, 'error').bind(
            lambda _: IOFailure(err)
        )
    )


def run_through_joint(
    ctx: models.TraceContext,
    request: OpReqT,
    operation: OperationPort[OpReqT, OutT],
    hooks: CrossCuttingHooks,
) -> IOResult[OutT, str]:
    """Execute OperationPort through control, tracing, and logging seams."""
    return _check_control(ctx, request, hooks.control).bind(
        lambda _: hooks.tracer.start_span(ctx).bind(
            lambda span_ctx: _emit(
                hooks.logger, span_ctx, 'INFO', 'joint.start'
            ).bind(
                lambda _: _check_verifier(span_ctx, request, hooks).bind(
                    lambda _: operation.execute(request)
                    .bind(lambda res: _complete_ok(span_ctx, hooks, res))
                    .lash(lambda err: _complete_err(span_ctx, hooks, err))
                )
            )
        )
    )
