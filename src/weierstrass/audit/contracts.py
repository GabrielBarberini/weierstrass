"""Typed Pydantic contracts and convention-driven GatePort primitives."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable

from pydantic import Field
from returns import io, result

from .. import interfaces, models

GatePhase = Literal['static', 'contract', 'deep']


class ComplexityLimits(models.InvariantModel):
    """Cyclomatic and cognitive method score caps."""

    cyclomatic: int = Field(default=10, ge=1)
    cognitive: int = Field(default=15, ge=1)


class ToposPolicy(models.InvariantModel):
    """Policy thresholds for the Topos structural ratchet."""

    required_medal: models.MedalName = 'PLATINUM'
    required_verdict: str = 'IDEAL'
    max_topological_drift: float = Field(default=1.0, ge=0.0, le=1.0)
    min_bipartite_coverage: float = Field(default=0.5, ge=0.0, le=1.0)
    entropy_target: float = Field(default=0.5, ge=0.0, le=1.0)


class FunctionalPolicy(models.InvariantModel):
    """Policy settings for dry-python/returns enforcement."""

    io_boundary_suffixes: tuple[str, ...] = ('/cli.py',)
    require_returns_mypy_plugin: bool = True


class InterfacesPolicy(models.InvariantModel):
    """Policy settings for Pydantic invariant and Protocol enforcement."""

    require_pydantic_mypy_plugin: bool = True
    required_ports: tuple[str, ...] = (
        'LanguageAdapter',
        'VerificationPort',
        'LoggerPort',
        'TracerPort',
        'ControlPort',
    )


class AsymptoticPolicy(models.InvariantModel):
    """Policy settings for Lean 4 symbolic complexity verification."""

    proof_kernel_path: str = 'proofs/TimeSpace/Asymptotic.lean'


class ScopePolicy(models.InvariantModel):
    """Validated declarative policy loaded from scope-policy.json."""

    schema_version: str = '1.0.0'
    policy_version: str = '1.0.0'
    max_scoped_files: int = Field(default=200, ge=1, le=200)
    limits: ComplexityLimits = Field(default_factory=ComplexityLimits)
    tool_modes: dict[str, str] = Field(default_factory=dict)
    topos: ToposPolicy = Field(default_factory=ToposPolicy)
    functional: FunctionalPolicy = Field(default_factory=FunctionalPolicy)
    interfaces: InterfacesPolicy = Field(default_factory=InterfacesPolicy)
    asymptotic: AsymptoticPolicy = Field(default_factory=AsymptoticPolicy)


class AuditRequest(models.InvariantModel):
    """Validated input envelope for executing wst audit through the joint."""

    repo_root: Path
    base_rev: str = 'HEAD'
    head_rev: str = 'HEAD'
    selected_tools: tuple[str, ...] = ()
    enforced_tools: tuple[str, ...] = ()
    output_path: Path = Path('agent-verification.json')
    allow_protected_edits: bool = False
    require_lean: bool = False
    sonar_issues: Path | None = None
    sonar_candidate: Path | None = None


class AuditContext(models.InvariantModel):
    """Immutable execution state threaded sequentially across audit gates."""

    request: AuditRequest
    policy: ScopePolicy
    scoped_files: tuple[str, ...] = ()
    changed_files: tuple[str, ...] = ()
    all_python_files: tuple[str, ...] = ()
    prior_statuses: tuple[tuple[str, str], ...] = ()

    def status_of(self, tool: str, default: str) -> str:
        """Return the recorded status for tool or default if absent."""
        return dict(self.prior_statuses).get(tool, default)

    def with_status(self, tool: str, status: str) -> AuditContext:
        """Return a copy recording tool's terminal status."""
        return self.model_copy(
            update={'prior_statuses': (*self.prior_statuses, (tool, status))}
        )


class GateOutcome(models.InvariantModel):
    """Canonical result envelope returned by every GatePort adapter."""

    tool: str = Field(min_length=1)
    status: models.GateStatus | Literal['skipped']
    summary: dict[str, Any] = Field(default_factory=dict)
    findings: tuple[models.AuditFinding, ...] = ()

    def tool_payload(self) -> dict[str, Any]:
        """Return the serialized tools[tool] summary dictionary."""
        return {'status': self.status, **self.summary}

    def finding_dicts(self) -> list[dict[str, str]]:
        """Return JSON-serializable finding dictionaries."""
        return [item.model_dump(mode='json') for item in self.findings]


@runtime_checkable
class GatePort(Protocol):
    """Protocol implemented by every discoverable audit gate plugin."""

    name: str
    phase: GatePhase
    order: int
    pass_statuses: tuple[str, ...]

    @property
    def default_enabled(self) -> bool:
        """Return whether the gate runs by default without --only-tools."""

    @property
    def enforce_attr(self) -> str:
        """Return argparse namespace attribute name for enforcing the gate."""

    @property
    def enforce_flag(self) -> str:
        """Return CLI flag name derived from the gate's canonical name."""

    def accepts_status(self, status: str) -> bool:
        """Return whether status counts as passing when enforced."""

    def run(self, ctx: AuditContext) -> io.IOResult[GateOutcome, str]:
        """Execute the gate against ctx and return a typed GateOutcome."""


class BaseGate:
    """Convention-driven base deriving CLI flag and defaults from name."""

    name: str = ''
    phase: GatePhase = 'static'
    order: int = 100
    pass_statuses: tuple[str, ...] = ('pass',)

    @property
    def default_enabled(self) -> bool:
        """Enable static and contract phases by default; opt in deep gates."""
        return self.phase != 'deep'

    @property
    def enforce_attr(self) -> str:
        """Derive argparse destination attribute from gate name."""
        return f"enforce_{self.name.replace('-', '_')}"

    @property
    def enforce_flag(self) -> str:
        """Derive CLI --enforce-<name> flag from gate name."""
        return f'--enforce-{self.name}'

    def accepts_status(self, status: str) -> bool:
        """Check whether status is accepted under pass_statuses."""
        return status in self.pass_statuses


def parse_scope_policy(raw: dict[str, Any]) -> result.Result[ScopePolicy, str]:
    """Validate raw scope-policy JSON into a frozen ScopePolicy model."""
    return (
        models.parse_invariant_model(ScopePolicy, raw)
        .alt(str)
        .map(ScopePolicy.model_validate)
    )


def build_outcome(
    tool: str,
    status: str,
    findings: list[dict[str, str]],
    summary: dict[str, Any] | None = None,
) -> GateOutcome:
    """Construct a validated GateOutcome from raw gate outputs."""
    return GateOutcome.model_validate(
        {
            'tool': tool,
            'status': status,
            'summary': summary or {},
            'findings': tuple(
                models.AuditFinding.model_validate(item) for item in findings
            ),
        }
    )


def run_audit_joint(
    request: AuditRequest,
    operation: interfaces.OperationPort[AuditRequest, int],
) -> io.IOResult[int, str]:
    """Execute an AuditRequest OperationPort through the interface joint."""
    ctx = models.TraceContext(
        trace_id=f'audit-{request.head_rev[:12]}',
        span_name='cli.audit',
        operation='audit',
    )
    return interfaces.run_through_joint(
        ctx, request, operation, interfaces.default_hooks()
    )
