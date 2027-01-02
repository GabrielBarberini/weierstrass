"""Project file templates for community repositories scaffolded by
weierstrass."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import charter


def read_json_dict(path: Path) -> dict[str, Any]:
    """Read a JSON object from path, returning an empty dict if shape
    differs."""
    parsed: Any = json.loads(path.read_text(encoding='utf-8'))
    return parsed if isinstance(parsed, dict) else {}


def render_json(payload: dict[str, Any]) -> str:
    """Serialize a JSON document deterministically with sorted keys."""
    return json.dumps(payload, indent=2, sort_keys=True) + '\n'


def render_pyproject(project_name: str, slug: str, problem: str) -> str:
    """Render pyproject.toml enforcing returns, pydantic, and both mypy
    plugins."""
    return (
        "[build-system]\n"
        'requires = ["setuptools>=75.0"]\n'
        'build-backend = "setuptools.build_meta"\n\n'
        "[project]\n"
        f'name = "{project_name}"\n'
        'version = "0.1.0"\n'
        f'description = "{problem}"\n'
        'requires-python = ">=3.12"\n'
        'dependencies = ["returns>=0.31,<1", "pydantic>=2.10,<3"]\n\n'
        "[tool.setuptools.packages.find]\n"
        'where = ["src"]\n\n'
        "[tool.black]\n"
        "line-length = 79\n"
        "include = '\\.py$'\n"
        "skip-string-normalization = true\n"
        'target-version = ["py312"]\n\n'
        "[tool.ruff]\n"
        "line-length = 79\n"
        "indent-width = 4\n"
        'target-version = "py312"\n\n'
        "[tool.ruff.format]\n"
        'quote-style = "single"\n'
        'indent-style = "space"\n'
        "skip-magic-trailing-comma = false\n"
        'line-ending = "auto"\n\n'
        "[tool.ruff.lint]\n"
        'select = ["E", "F", "I", "UP", "B", "S", "Q"]\n\n'
        "[tool.ruff.lint.flake8-quotes]\n"
        'inline-quotes = "single"\n'
        'docstring-quotes = "double"\n'
        'multiline-quotes = "double"\n\n'
        "[tool.ruff.lint.per-file-ignores]\n"
        '"__init__.py" = ["F401"]\n'
        '"tests/**" = ["S101", "S108", "S603", "S607"]\n\n'
        "[tool.pylint.main]\n"
        'source-roots = ["src"]\n\n'
        "[tool.pylint.format]\n"
        "max-line-length = 79\n\n"
        "[tool.pylint.messages_control]\n"
        "disable = [\n"
        '    "use-dict-literal",\n'
        '    "abstract-method",\n'
        '    "missing-function-docstring",\n'
        '    "missing-module-docstring",\n'
        '    "missing-class-docstring",\n'
        '    "cyclic-import",\n'
        '    "duplicate-code",\n'
        '    "import-outside-toplevel",\n'
        '    "invalid-name",\n'
        '    "too-few-public-methods",\n'
        '    "too-many-public-methods",\n'
        '    "too-many-instance-attributes",\n'
        '    "no-value-for-parameter",\n'
        '    "too-many-positional-arguments",\n'
        '    "too-many-arguments",\n'
        '    "too-many-locals",\n'
        '    "line-too-long",\n'
        '    "logging-fstring-interpolation",\n'
        '    "protected-access",\n'
        '    "pointless-string-statement",\n'
        '    "unused-argument",\n'
        '    "unused-variable",\n'
        '    "unspecified-encoding",\n'
        '    "no-member",\n'
        '    "attribute-defined-outside-init",\n'
        '    "arguments-differ",\n'
        '    "redefined-outer-name",\n'
        '    "pointless-statement",\n'
        '    "no-self-argument",\n'
        '    "broad-exception-caught",\n'
        '    "unnecessary-lambda",\n'
        '    "dangerous-default-value",\n'
        "]\n\n"
        "[tool.mypy]\n"
        'python_version = "3.12"\n'
        "strict = true\n"
        f'packages = ["{slug}"]\n'
        'plugins = [\n'
        '    "returns.contrib.mypy.returns_plugin",\n'
        '    "pydantic.mypy",\n'
        ']\n\n'
        "[tool.pydantic-mypy]\n"
        "init_forbid_extra = true\n"
        "init_typed = true\n"
        "warn_required_dynamic_aliases = true\n\n"
        "[tool.pytest.ini_options]\n"
        'testpaths = ["tests"]\n'
        "addopts = \"-q --strict-markers -m 'not live and not deployed'\"\n"
        "markers = [\n"
        '    "unit: in-memory unit behavior without assembly or '
        'process boundaries",\n'
        '    "component: focused component or narrow integration boundary",\n'
        '    "system: broadly assembled application entered through '
        'a supported surface",\n'
        '    "end_to_end: complete owned journey from entry point '
        'to terminal outcome",\n'
        '    "behavior: technical behavior proof for developers",\n'
        '    "conformance: compatibility, schema, protocol, or '
        'artifact contract proof",\n'
        '    "acceptance: stakeholder-facing example or requirement proof",\n'
        '    "hermetic: default isolated mode with no uncontrolled '
        'external dependencies",\n'
        '    "deployed: runs against a deployed instance using '
        'configured endpoints",\n'
        '    "live: calls real remote dependencies; requires '
        'explicit opt-in",\n'
        '    "filesystem: accesses local filesystem semantics or paths",\n'
        '    "subprocess: executes child processes",\n'
        '    "git: operates on real Git repositories",\n'
        '    "socket: uses local loopback sockets",\n'
        '    "lean: invokes the Lean 4 symbolic proof kernel",\n'
        '    "quarantine: temporarily quarantined test excluded '
        'from blocking lanes",\n'
        "]\n\n"
        "[tool.coverage.run]\n"
        'branch = true\n'
        f'source = ["{slug}"]\n'
    )


def render_uv_lock(project_name: str, base_lock_text: str) -> str:
    """Derive uv.lock preserving locked registry hashes while renaming the root
    package."""
    if 'name = "weierstrass"' in base_lock_text:
        return base_lock_text.replace(
            'name = "weierstrass"', f'name = "{project_name}"', 1
        )
    return (
        'version = 1\n'
        'requires-python = ">=3.12"\n\n'
        '[[package]]\n'
        f'name = "{project_name}"\n'
        'version = "0.1.0"\n'
        'source = { editable = "." }\n'
    )


def render_starter_init(project_name: str, problem: str) -> str:
    """Render package __init__.py for a scaffolded community project."""
    return (
        f'"""{project_name}: {problem}"""\n\n'
        'from __future__ import annotations\n\n'
        '__version__ = "0.1.0"\n'
        '__all__ = ["__version__"]\n'
    )


def render_starter_models(project_name: str) -> str:
    """Render frozen Pydantic BaseModel invariant root for a scaffolded
    project."""
    return (
        f'"""Frozen Pydantic BaseModel invariants for {project_name}."""\n\n'
        'from __future__ import annotations\n\n'
        'from typing import Literal\n\n'
        'from pydantic import BaseModel, ConfigDict, Field\n'
        'from returns.result import Result, safe\n\n\n'
        'class InvariantModel(BaseModel):\n'
        '    """Base contract for values crossing interface seams."""\n\n'
        '    model_config = ConfigDict(frozen=True, extra="forbid")\n\n\n'
        'class DomainLabel(InvariantModel):\n'
        '    """Validated non-empty label value object."""\n\n'
        '    text: str = Field(min_length=1)\n\n\n'
        'class VerificationOutcome(InvariantModel):\n'
        '    """Result envelope produced by VerificationPort."""\n\n'
        '    gate: str = Field(min_length=1)\n'
        '    status: Literal["pass", "fail"]\n\n\n'
        '@safe\n'
        'def parse_domain_label(raw: str) -> DomainLabel:\n'
        '    """Construct a DomainLabel without raising exceptions."""\n'
        '    return DomainLabel(text=raw.strip())\n\n\n'
        'def validate_label(raw: str) -> Result[DomainLabel, str]:\n'
        '    """Return Success(DomainLabel) or Failure(reason)."""\n'
        '    return parse_domain_label(raw).alt(str)\n'
    )


def render_starter_interfaces(project_name: str) -> str:
    """Render fixed-joint Protocol interfaces for cross-sectional concerns."""
    return (
        f'"""Fixed-joint Protocol interfaces for {project_name}."""\n\n'
        'from __future__ import annotations\n\n'
        'from pathlib import Path\n'
        'from typing import Protocol\n\n'
        'from returns.io import IOResult\n\n'
        'from .models import InvariantModel, VerificationOutcome\n\n\n'
        'class LanguageAdapter(Protocol):\n'
        '    """Language discovery and per-file verification contract."""\n\n'
        '    language: str\n\n'
        '    def discover_files(\n'
        '        self, repo_root: Path\n'
        '    ) -> IOResult[list[str], str]:\n'
        '        """Discover source files handled by this adapter."""\n\n\n'
        'class VerificationPort(Protocol):\n'
        '    """Cross-sectional invariant verification seam."""\n\n'
        '    def verify(\n'
        '        self, subject: InvariantModel\n'
        '    ) -> IOResult[VerificationOutcome, str]:\n'
        '        """Validate a payload entering a joint."""\n\n\n'
        'class LoggerPort(Protocol):\n'
        '    """Cross-sectional structured logging seam."""\n\n'
        '    def emit(self, event: str, detail: str) -> IOResult[None, str]:\n'
        '        """Emit a structured event."""\n\n\n'
        'class TracerPort(Protocol):\n'
        '    """Cross-sectional tracing seam."""\n\n'
        '    def record_span(\n'
        '        self, name: str, status: str\n'
        '    ) -> IOResult[None, str]:\n'
        '        """Record a span lifecycle transition."""\n\n\n'
        'class ControlPort(Protocol):\n'
        '    """Cross-sectional policy and authorization seam."""\n\n'
        '    def authorize(\n'
        '        self, subject: InvariantModel\n'
        '    ) -> IOResult[bool, str]:\n'
        '        """Return whether execution is permitted."""\n'
    )


def render_starter_invariants(project_name: str) -> str:
    """Render a pure PLATINUM-rated starter module using dry-python/returns and
    CrossHair."""
    return (
        f'"""Core domain invariants for {project_name}."""\n\n'
        'from __future__ import annotations\n\n'
        'from returns.result import Failure, Result, Success\n\n\n'
        'def is_non_empty_label(text: str) -> bool:\n'
        '    """Return True when a label has non-whitespace content.\n\n'
        '    post: __return__ == bool(text.strip())\n'
        '    """\n'
        '    return bool(text.strip())\n\n\n'
        'def parse_non_empty_label(text: str) -> Result[str, str]:\n'
        '    """Validate and trim a label without raising."""\n'
        '    cleaned = text.strip()\n'
        '    if cleaned:\n'
        '        return Success(cleaned)\n'
        '    return Failure("label must not be empty")\n\n\n'
        'def clamp_score(value: int, low: int, high: int) -> int:\n'
        '    """Clamp an integer score inclusively between low and high.\n\n'
        '    pre: low <= high\n'
        '    post: low <= __return__ <= high\n'
        '    """\n'
        '    if value < low:\n'
        '        return low\n'
        '    if value > high:\n'
        '        return high\n'
        '    return value\n'
    )


def render_starter_test(slug: str) -> str:
    """Render a unittest starter test covering returns containers and pure
    contracts."""
    return (
        f'"""Starter invariant tests for {slug}."""\n\n'
        'from __future__ import annotations\n\n'
        'import unittest\n\n'
        'import pytest\n'
        'from returns.result import Failure, Success\n\n'
        f'from {slug} import invariants, models\n\n'
        'pytestmark = pytest.mark.behavior\n\n\n'
        'class StarterInvariantsTest(unittest.TestCase):\n'
        '    """Verify starter invariants, Result, and Pydantic models."""\n\n'
        '    def test_label_check(self) -> None:\n'
        '        """Accept non-empty labels; reject whitespace."""\n'
        '        self.assertTrue(invariants.is_non_empty_label("alpha"))\n'
        '        self.assertFalse(invariants.is_non_empty_label("   "))\n'
        '        self.assertEqual(\n'
        '            invariants.parse_non_empty_label(" a "), Success("a")\n'
        '        )\n'
        '        self.assertIsInstance(\n'
        '            invariants.parse_non_empty_label("  "), Failure\n'
        '        )\n'
        '        self.assertIsInstance(\n'
        '            models.validate_label("ok"), Success\n'
        '        )\n\n'
        '    def test_clamp_score(self) -> None:\n'
        '        """Clamp scores inclusively within bounds."""\n'
        '        self.assertEqual(invariants.clamp_score(-1, 0, 10), 0)\n'
        '        self.assertEqual(invariants.clamp_score(5, 0, 10), 5)\n'
        '        self.assertEqual(invariants.clamp_score(12, 0, 10), 10)\n'
    )


def render_starter_asymptotic(
    source_revision: str,
    source_digest: str,
    methods: dict[str, Any],
    base_segments: dict[str, Any],
) -> dict[str, Any]:
    """Build Lean-verifiable symbolic time/space bounds for starter + copied
    verifier methods."""
    segments: dict[str, dict[str, str]] = {}
    for key in sorted(methods):
        if key in base_segments:
            segments[key] = dict(base_segments[key])
        elif 'label' in key:
            segments[key] = {
                'rationale': (
                    'Single linear trim/validation pass over label string.'
                ),
                'space': 'ON',
                'space_threshold': 'ON',
                'time': 'ON',
                'time_threshold': 'ON',
            }
        else:
            segments[key] = {
                'rationale': (
                    'Constant-time scalar comparison or protocol stub.'
                ),
                'space': 'O1',
                'space_threshold': 'O1',
                'time': 'O1',
                'time_threshold': 'O1',
            }
    return {
        'default_thresholds': {'space': 'ON2', 'time': 'ON2'},
        'proof_kernel': 'proofs/TimeSpace/Asymptotic.lean',
        'schema_version': '1.0.0',
        'segments': segments,
        'source_digest': source_digest,
        'source_revision': source_revision,
    }


def render_starter_charter(
    project_name: str,
    slug: str,
    problem_statement: str,
    non_goals: list[str],
    maintainer: str,
) -> str:
    """Serialize the default invariant-charter.json for a new project."""
    spec = charter.build_default_charter(
        project_name, slug, problem_statement, non_goals, maintainer
    )
    return render_json(spec.to_dict())


def render_readme(project_name: str, problem: str) -> str:
    """Render a laconic README.md for a scaffolded community repository."""
    return (
        f'# {project_name}\n\n'
        f'{problem}\n\n'
        'Built with `weierstrass`: trusted-base ratchets, Topos `PLATINUM`, '
        '`dry-python/returns`, Pydantic invariants, '
        'Lean 4 symbolic bounds.\n\n'
        '## Verify\n\n'
        '```bash\n'
        'PYTHONPATH=src python3 -m pytest\n'
        'wst audit --repo-root . --base-rev HEAD --head-rev HEAD \\\n'
        '  --enforce-dependency-admission --enforce-complexity \\\n'
        '  --enforce-topos --enforce-invariants --enforce-functional \\\n'
        '  --enforce-interfaces --enforce-asymptotic --enforce-crosshair\n'
        '```\n\n'
        'Architecture: [docs/architecture.md](docs/architecture.md) · '
        'Rules: [AGENTS.md](AGENTS.md) · '
        'Review: [.agents/skills/code-review/SKILL.md]'
        '(.agents/skills/code-review/SKILL.md) · '
        'Interfaces: [.agents/skills/interface-driven-development/SKILL.md]'
        '(.agents/skills/interface-driven-development/SKILL.md) · '
        'Testing: [.agents/skills/testing/SKILL.md]'
        '(.agents/skills/testing/SKILL.md) · '
        'Laconic: [.agents/skills/laconic/SKILL.md]'
        '(.agents/skills/laconic/SKILL.md)\n'
    )
