"""
Interface-driven development gate enforcing Pydantic BaseModel invariants and
Ports.
"""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path
from typing import Any

from . import evidence

_REQUIRED_PLUGIN = 'pydantic.mypy'
_PYPROJECT_FILE = 'pyproject.toml'
_DEFAULT_PORTS = (
    'LanguageAdapter',
    'VerificationPort',
    'LoggerPort',
    'TracerPort',
    'ControlPort',
)


def _has_pydantic_dep(deps: list[str]) -> bool:
    for raw in deps:
        if raw == 'pydantic' or raw.startswith(
            ('pydantic>', 'pydantic=', 'pydantic[', 'pydantic<')
        ):
            return True
    return False


def _check_pyproject(
    repo_root: Path, require_plugin: bool
) -> list[dict[str, str]]:
    pyproject_path = repo_root / _PYPROJECT_FILE
    if not pyproject_path.is_file():
        return [
            evidence.make_finding(
                'interfaces',
                _PYPROJECT_FILE,
                'missing pyproject.toml',
                repo_root,
            )
        ]
    try:
        data = tomllib.loads(pyproject_path.read_text(encoding='utf-8'))
    except tomllib.TOMLDecodeError as exc:
        return [
            evidence.make_finding(
                'interfaces', _PYPROJECT_FILE, str(exc), repo_root
            )
        ]
    findings: list[dict[str, str]] = []
    deps = [
        str(d).lower() for d in data.get('project', {}).get('dependencies', [])
    ]
    if not _has_pydantic_dep(deps):
        findings.append(
            evidence.make_finding(
                'interfaces',
                _PYPROJECT_FILE,
                'dependencies must include pydantic',
                repo_root,
            )
        )
    plugins = [
        str(p) for p in data.get('tool', {}).get('mypy', {}).get('plugins', [])
    ]
    if require_plugin and _REQUIRED_PLUGIN not in plugins:
        findings.append(
            evidence.make_finding(
                'interfaces',
                _PYPROJECT_FILE,
                f'mypy plugins must include {_REQUIRED_PLUGIN}',
                repo_root,
            )
        )
    return findings


def _is_dataclass_decorator(dec: ast.expr) -> bool:
    target = dec.func if isinstance(dec, ast.Call) else dec
    if isinstance(target, ast.Name):
        return target.id == 'dataclass'
    if isinstance(target, ast.Attribute):
        return target.attr == 'dataclass'
    return False


def _inherits_name(cls: ast.ClassDef, target: str) -> bool:
    for base in cls.bases:
        if isinstance(base, ast.Name) and base.id == target:
            return True
        if isinstance(base, ast.Attribute) and base.attr == target:
            return True
    return False


def _extract_config_flags(call: ast.Call) -> dict[str, object]:
    flags: dict[str, object] = {}
    for kw in call.keywords:
        if kw.arg in ('frozen', 'extra') and isinstance(
            kw.value, ast.Constant
        ):
            flags[kw.arg] = kw.value.value
    return flags


def _is_frozen_extra_forbid(cls: ast.ClassDef) -> bool:
    for stmt in cls.body:
        if not isinstance(stmt, ast.Assign):
            continue
        names = [t.id for t in stmt.targets if isinstance(t, ast.Name)]
        if 'model_config' not in names or not isinstance(stmt.value, ast.Call):
            continue
        flags = _extract_config_flags(stmt.value)
        return flags.get('frozen') is True and flags.get('extra') == 'forbid'
    return False


def _check_class_node(
    repo_root: Path, rel: str, node: ast.ClassDef
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if any(_is_dataclass_decorator(d) for d in node.decorator_list):
        findings.append(
            evidence.make_finding(
                'interfaces',
                rel,
                f'dataclass {node.name} forbidden; use InvariantModel',
                repo_root,
            )
        )
    if _inherits_name(node, 'BaseModel') and not _is_frozen_extra_forbid(node):
        findings.append(
            evidence.make_finding(
                'interfaces',
                rel,
                f'BaseModel {node.name} must set '
                "ConfigDict(frozen=True, extra='forbid')",
                repo_root,
            )
        )
    return findings


def _check_file_invariants(repo_root: Path, rel: str) -> list[dict[str, str]]:
    path = repo_root / rel
    if not path.is_file():
        return []
    try:
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=rel)
    except SyntaxError as exc:
        return [
            evidence.make_finding(
                'interfaces', rel, f'syntax error: {exc}', repo_root
            )
        ]
    findings: list[dict[str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == 'dataclasses':
            if any(alias.name == 'dataclass' for alias in node.names):
                findings.append(
                    evidence.make_finding(
                        'interfaces',
                        rel,
                        'dataclasses.dataclass import forbidden; '
                        'use Pydantic InvariantModel',
                        repo_root,
                    )
                )
        elif isinstance(node, ast.ClassDef):
            findings.extend(_check_class_node(repo_root, rel, node))
    return findings


def _check_models_module(
    repo_root: Path, model_files: list[str]
) -> list[dict[str, str]]:
    if not model_files:
        return [
            evidence.make_finding(
                'interfaces',
                'src',
                'missing models.py defining Pydantic InvariantModel',
                repo_root,
            )
        ]
    rel = model_files[0]
    tree = ast.parse(
        (repo_root / rel).read_text(encoding='utf-8'), filename=rel
    )
    for node in tree.body:
        if (
            isinstance(node, ast.ClassDef)
            and node.name == 'InvariantModel'
            and _inherits_name(node, 'BaseModel')
            and _is_frozen_extra_forbid(node)
        ):
            return []
    return [
        evidence.make_finding(
            'interfaces',
            rel,
            'InvariantModel must inherit BaseModel with '
            "frozen=True and extra='forbid'",
            repo_root,
        )
    ]


def _check_interfaces_module(
    repo_root: Path, iface_files: list[str], required_ports: list[str]
) -> list[dict[str, str]]:
    if not iface_files:
        return [
            evidence.make_finding(
                'interfaces',
                'src',
                'missing interfaces.py defining Protocol ports',
                repo_root,
            )
        ]
    rel = iface_files[0]
    tree = ast.parse(
        (repo_root / rel).read_text(encoding='utf-8'), filename=rel
    )
    protocols = {
        node.name
        for node in tree.body
        if isinstance(node, ast.ClassDef) and _inherits_name(node, 'Protocol')
    }
    return [
        evidence.make_finding(
            'interfaces',
            rel,
            f'missing required Protocol port: {port}',
            repo_root,
        )
        for port in required_ports
        if port not in protocols
    ]


def verify_interface_driven(
    repo_root: Path,
    src_files: list[str],
    policy: dict[str, Any],
) -> tuple[str, list[dict[str, str]]]:
    """Enforce Pydantic BaseModel invariants, no dataclasses, and disclosed
    Protocol ports."""
    require_plugin = bool(policy.get('require_pydantic_mypy_plugin', True))
    required_ports = [
        str(p) for p in policy.get('required_ports', list(_DEFAULT_PORTS))
    ]
    findings = _check_pyproject(repo_root, require_plugin)
    for rel in sorted(src_files):
        findings.extend(_check_file_invariants(repo_root, rel))
    if src_files:
        model_files = sorted(p for p in src_files if p.endswith('/models.py'))
        iface_files = sorted(
            p for p in src_files if p.endswith('/interfaces.py')
        )
        findings.extend(_check_models_module(repo_root, model_files))
        findings.extend(
            _check_interfaces_module(repo_root, iface_files, required_ports)
        )
    return ('pass' if not findings else 'fail'), findings
