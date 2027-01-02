"""Frozen Pydantic BaseModel invariants shared across all weierstrass
interfaces."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from returns.result import Result, safe

MedalName = Literal['PLATINUM', 'GOLD', 'SILVER', 'BRONZE', 'SLOP']
LogLevel = Literal['DEBUG', 'INFO', 'WARNING', 'ERROR']
GateStatus = Literal['pass', 'fail', 'partial', 'no-eligible', 'skipped-local']


class InvariantModel(BaseModel):
    """Base contract for every domain value crossing an interface seam."""

    model_config = ConfigDict(frozen=True, extra='forbid')


class LayerBoundary(InvariantModel):
    """Declarative import restriction protecting lower architectural layers."""

    module_prefix: str = Field(min_length=1)
    forbidden_imports: tuple[str, ...] = ()


class CharterSpec(InvariantModel):
    """Declarative problem statement, non-goals, and structural invariants."""

    project_name: str = Field(min_length=1)
    problem_statement: str = Field(min_length=1)
    non_goals: tuple[str, ...] = Field(min_length=1)
    maintainer: str = Field(min_length=1)
    target_medal: Literal['PLATINUM'] = 'PLATINUM'
    allowed_source_roots: tuple[str, ...]
    protected_paths: tuple[str, ...]
    layer_boundaries: tuple[LayerBoundary, ...] = ()
    max_changed_files: int = Field(ge=1, le=200)
    required_openspec: str = ''
    generated_candidate_paths: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable dictionary representation."""
        return self.model_dump(mode='json')


class LatticeVerdict(InvariantModel):
    """Validated Topos 16-element Heyting lattice classification."""

    mask: int = Field(ge=0, le=15)
    verdict: str = Field(min_length=1)
    medal: MedalName


class TraceContext(InvariantModel):
    """Correlation envelope passed through cross-sectional interface joints."""

    trace_id: str = Field(min_length=1)
    span_name: str = Field(min_length=1)
    operation: str = Field(min_length=1)
    actor: str = Field(default='agent', min_length=1)


class LogEvent(InvariantModel):
    """Structured log entry emitted via LoggerPort."""

    level: LogLevel
    event: str = Field(min_length=1)
    trace_id: str = Field(min_length=1)
    detail: str = ''


class ControlDecision(InvariantModel):
    """Policy authorization outcome returned by ControlPort."""

    allowed: bool
    control_name: str = Field(min_length=1)
    reason: str = Field(min_length=1)


class VerificationOutcome(InvariantModel):
    """Result returned by VerificationPort at an interface joint."""

    gate: str = Field(min_length=1)
    status: GateStatus
    findings: tuple[str, ...] = ()


class ScaffoldRequest(InvariantModel):
    """Validated input envelope for stamping out a community repository."""

    target_dir: Path
    project_name: str = Field(min_length=1)
    problem_statement: str = Field(min_length=1)
    non_goals: tuple[str, ...] = ()
    maintainer: str = Field(min_length=1)
    template_root: Path
    init_git: bool = True


class MintSummary(InvariantModel):
    """Deterministic digest summary produced by mint_repository_baselines."""

    crosshair_inventory_sha256: str
    uv_lock_sha256: str
    complexity_source_digest: str
    topos_medal: str
    topos_verdict: str


class AsymptoticBound(InvariantModel):
    """Symbolic time and space complexity contract validated by Lean 4."""

    method_id: str = Field(min_length=1)
    time: str = Field(min_length=1)
    space: str = Field(min_length=1)
    time_threshold: str = Field(min_length=1)
    space_threshold: str = Field(min_length=1)
    rationale: str = Field(min_length=1)


class AuditFinding(InvariantModel):
    """Canonical finding emitted by built-in wst audit gates."""

    tool: str = Field(min_length=1)
    path: str = Field(min_length=1)
    message: str = Field(min_length=1)


class CrossHairSeal(InvariantModel):
    """Protected SHA-256 seal for .weierstrass/crosshair-contracts.json."""

    schema_version: str = Field(min_length=1)
    inventory_sha256: str = Field(min_length=64, max_length=64)


@safe
def parse_invariant_model(
    model_cls: type[BaseModel], payload: dict[str, Any]
) -> BaseModel:
    """Validate raw mapping data against a Pydantic model without raising."""
    return model_cls.model_validate(payload)


def validate_asymptotic_bound(
    payload: dict[str, Any],
) -> Result[AsymptoticBound, str]:
    """Validate a symbolic asymptotic bound dictionary as a Result."""
    return (
        parse_invariant_model(AsymptoticBound, payload)
        .alt(str)
        .map(AsymptoticBound.model_validate)
    )
