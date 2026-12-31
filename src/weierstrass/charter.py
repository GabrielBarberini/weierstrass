"""Functional validation and defaults for community project invariant
charters."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from returns import io, result

from .models import CharterSpec, LayerBoundary

__all__ = [
    'CharterSpec',
    'DEFAULT_GENERATED_CANDIDATE_PATHS',
    'DEFAULT_PROTECTED_PATHS',
    'LayerBoundary',
    'build_default_charter',
    'load_charter',
    'validate_charter_dict',
]

DEFAULT_PROTECTED_PATHS = (
    '.github/workflows/',
    '.github/codeql/',
    '.github/workflows/scripts/',
    '.prodsec.yml',
    '.topos.toml',
    '.mcp.json',
    '.agents/',
    'AGENTS.md',
    'Dockerfile.semgrep',
    'Dockerfile.test',
    'proofs/',
)
DEFAULT_GENERATED_CANDIDATE_PATHS = (
    '.github/workflows/scripts/assets/agent-verification/complexity-baseline.json',
    '.github/workflows/scripts/assets/agent-verification/asymptotic-complexity-baseline.json',
)
_REQUIRED_TEXT_KEYS = (
    'project_name',
    'problem_statement',
    'maintainer',
    'required_openspec',
)


@io.impure_safe
def _read_json_dict(path: Path) -> dict[str, Any]:
    parsed: Any = json.loads(path.read_text(encoding='utf-8'))
    return parsed if isinstance(parsed, dict) else {}


def build_default_charter(
    project_name: str,
    slug: str,
    problem_statement: str,
    non_goals: list[str],
    maintainer: str,
) -> CharterSpec:
    """Construct a strict default CharterSpec targeting Topos PLATINUM."""
    protected = (
        *DEFAULT_PROTECTED_PATHS,
        f'src/{slug}/models.py',
        f'src/{slug}/interfaces.py',
    )
    return CharterSpec(
        project_name=project_name,
        problem_statement=problem_statement,
        non_goals=tuple(non_goals),
        maintainer=maintainer,
        target_medal='PLATINUM',
        allowed_source_roots=(f'src/{slug}',),
        protected_paths=protected,
        layer_boundaries=(),
        max_changed_files=200,
        required_openspec='',
        generated_candidate_paths=DEFAULT_GENERATED_CANDIDATE_PATHS,
    )


def _normalize_charter_input(data: dict[str, Any]) -> dict[str, Any]:
    normalized = dict(data)
    for key in _REQUIRED_TEXT_KEYS:
        val = normalized.get(key)
        if isinstance(val, str):
            normalized[key] = val.strip()
    if 'generated_candidate_paths' not in normalized:
        normalized['generated_candidate_paths'] = list(
            DEFAULT_GENERATED_CANDIDATE_PATHS
        )
    return normalized


@result.safe
def _validate_model(payload: dict[str, Any]) -> CharterSpec:
    return CharterSpec.model_validate(payload)


def _format_errors(exc: Exception) -> list[str]:
    if isinstance(exc, ValidationError):
        return [
            f"{'.'.join(str(part) for part in err['loc'])}: {err['msg']}"
            for err in exc.errors()
        ]
    return [str(exc)]


def validate_charter_dict(
    data: dict[str, Any],
) -> result.Result[CharterSpec, list[str]]:
    """Validate a parsed charter JSON dict as a frozen Pydantic CharterSpec."""
    return _validate_model(_normalize_charter_input(data)).alt(_format_errors)


def _validate_for_io(data: dict[str, Any]) -> result.Result[CharterSpec, str]:
    return validate_charter_dict(data).alt('; '.join)


def load_charter(path: Path) -> io.IOResult[CharterSpec, str]:
    """Load and validate an invariant-charter.json file as an IOResult."""
    return _read_json_dict(path).alt(str).bind_result(_validate_for_io)
