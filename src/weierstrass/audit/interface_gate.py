"""Interface-driven development gate enforcing Pydantic BaseModel
invariants."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence, paradigm_common

_REQUIRED_PLUGIN = 'pydantic.mypy'
_DEP_SPEC = (
    'pydantic',
    ('pydantic>', 'pydantic=', 'pydantic[', 'pydantic<'),
    'dependencies must include pydantic',
)
_DEFAULT_PORTS = (
    'LanguageAdapter',
    'VerificationPort',
    'LoggerPort',
    'TracerPort',
    'ControlPort',
)

_parse_python = paradigm_common.parse_python


def _check_pyproject(
    repo_root: Path, require_plugin: bool
) -> io.IOResult[list[dict[str, str]], str]:
    return paradigm_common.check_pyproject_contract(
        repo_root, 'interfaces', _DEP_SPEC, _REQUIRED_PLUGIN, require_plugin
    )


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


def _check_file_bytes(
    repo_root: Path, rel: str, raw: bytes
) -> list[dict[str, str]]:
    parsed = _parse_python(raw, rel)
    if isinstance(parsed, result.Failure):
        return [
            evidence.make_finding(
                'interfaces',
                rel,
                f'syntax error: {parsed.failure()}',
                repo_root,
            )
        ]
    findings: list[dict[str, str]] = []
    for node in ast.walk(parsed.unwrap()):
        if (
            isinstance(node, ast.ImportFrom)
            and node.module == 'dataclasses'
            and any(alias.name == 'dataclass' for alias in node.names)
        ):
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


def _check_file_invariants(
    repo_root: Path, rel: str
) -> io.IOResult[list[dict[str, str]], str]:
    path = repo_root / rel
    if not path.is_file():
        return io.IOSuccess([])
    return evidence.read_bytes_io(path).map(
        lambda raw: _check_file_bytes(repo_root, rel, raw)
    )


def _check_models_module(
    repo_root: Path, model_files: list[str]
) -> io.IOResult[list[dict[str, str]], str]:
    if not model_files:
        return io.IOSuccess(
            [
                evidence.make_finding(
                    'interfaces',
                    'src',
                    'missing models.py defining Pydantic InvariantModel',
                    repo_root,
                )
            ]
        )
    rel = model_files[0]
    return evidence.read_bytes_io(repo_root / rel).map(
        lambda raw: _inspect_models_ast(repo_root, rel, raw)
    )


def _inspect_models_ast(
    repo_root: Path, rel: str, raw: bytes
) -> list[dict[str, str]]:
    parsed = _parse_python(raw, rel)
    if isinstance(parsed, result.Success):
        for node in parsed.unwrap().body:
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
) -> io.IOResult[list[dict[str, str]], str]:
    if not iface_files:
        return io.IOSuccess(
            [
                evidence.make_finding(
                    'interfaces',
                    'src',
                    'missing interfaces.py defining Protocol ports',
                    repo_root,
                )
            ]
        )
    rel = iface_files[0]
    return evidence.read_bytes_io(repo_root / rel).map(
        lambda raw: _inspect_interfaces_ast(
            repo_root, rel, raw, required_ports
        )
    )


def _inspect_interfaces_ast(
    repo_root: Path, rel: str, raw: bytes, required_ports: list[str]
) -> list[dict[str, str]]:
    parsed = _parse_python(raw, rel)
    protocols = (
        {
            node.name
            for node in parsed.unwrap().body
            if isinstance(node, ast.ClassDef)
            and _inherits_name(node, 'Protocol')
        }
        if isinstance(parsed, result.Success)
        else set()
    )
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


def _finalize_interface_check(
    repo_root: Path,
    src_files: list[str],
    required_ports: list[str],
    findings: list[dict[str, str]],
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    if not src_files:
        return io.IOSuccess(('pass' if not findings else 'fail', findings))
    model_files = sorted(p for p in src_files if p.endswith('/models.py'))
    iface_files = sorted(p for p in src_files if p.endswith('/interfaces.py'))
    return _check_models_module(repo_root, model_files).bind(
        lambda m_f: _check_interfaces_module(
            repo_root, iface_files, required_ports
        ).map(
            lambda i_f: (
                'pass' if not (findings + m_f + i_f) else 'fail',
                findings + m_f + i_f,
            )
        )
    )


def _scan_interface_files(
    repo_root: Path,
    src_files: list[str],
    required_ports: list[str],
    base_findings: list[dict[str, str]],
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    findings = list(base_findings)

    def _step(rel: str) -> io.IOResult[None, str]:
        return _check_file_invariants(repo_root, rel).map(findings.extend)

    return paradigm_common.fold_io_items(sorted(src_files), _step).bind(
        lambda _: _finalize_interface_check(
            repo_root, src_files, required_ports, findings
        )
    )


def verify_interface_driven(
    repo_root: Path,
    src_files: list[str],
    policy: dict[str, Any],
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Enforce Pydantic BaseModel invariants, no dataclasses, and Ports."""
    require_plugin = bool(policy.get('require_pydantic_mypy_plugin', True))
    required_ports = [
        str(p) for p in policy.get('required_ports', list(_DEFAULT_PORTS))
    ]
    return _check_pyproject(repo_root, require_plugin).bind(
        lambda base_findings: _scan_interface_files(
            repo_root, src_files, required_ports, base_findings
        )
    )
