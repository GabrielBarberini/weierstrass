"""Functional Python paradigm gate enforcing dry-python/returns invariants in
src/."""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path
from typing import Any

from . import evidence

_REQUIRED_PLUGIN = 'returns.contrib.mypy.returns_plugin'
_PYPROJECT_FILE = 'pyproject.toml'


def _is_io_boundary(rel_path: str, suffixes: list[str]) -> bool:
    norm = rel_path.replace('\\', '/')
    return any(norm.endswith(suf) for suf in suffixes)


def _uses_returns(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(
            a.name == 'returns' or a.name.startswith('returns.')
            for a in node.names
        ):
            return True
        if (
            isinstance(node, ast.ImportFrom)
            and node.module
            and (
                node.module == 'returns' or node.module.startswith('returns.')
            )
        ):
            return True
    return False


def _has_unsafe_perform_io(tree: ast.Module) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id == 'unsafe_perform_io':
            return True
        if isinstance(node, ast.ImportFrom) and any(
            alias.name == 'unsafe_perform_io' for alias in node.names
        ):
            return True
    return False


def _check_ast_node(
    repo_root: Path, rel: str, node: ast.AST
) -> list[dict[str, str]]:
    if isinstance(node, ast.Raise):
        return [
            evidence.make_finding(
                'functional',
                rel,
                'raw raise forbidden; return Result/IOResult/Maybe',
                repo_root,
            )
        ]
    if isinstance(node, ast.Try | ast.TryStar):
        return [
            evidence.make_finding(
                'functional',
                rel,
                'raw try/except forbidden; use @safe/@impure_safe',
                repo_root,
            )
        ]
    if isinstance(node, ast.Global | ast.Nonlocal):
        return [
            evidence.make_finding(
                'functional',
                rel,
                'global/nonlocal state mutation forbidden',
                repo_root,
            )
        ]
    if (
        isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
        and node.returns is None
    ):
        return [
            evidence.make_finding(
                'functional',
                rel,
                f'missing return type annotation on {node.name}',
                repo_root,
            )
        ]
    return []


def _check_pyproject(
    repo_root: Path, require_plugin: bool
) -> list[dict[str, str]]:
    pyproject_path = repo_root / _PYPROJECT_FILE
    if not pyproject_path.is_file():
        return [
            evidence.make_finding(
                'functional',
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
                'functional', _PYPROJECT_FILE, str(exc), repo_root
            )
        ]
    findings: list[dict[str, str]] = []
    deps = [
        str(d).lower() for d in data.get('project', {}).get('dependencies', [])
    ]
    if not any(
        d == 'returns'
        or d.startswith(
            ('returns>', 'returns=', 'returns[', 'returns<', 'returns~')
        )
        for d in deps
    ):
        findings.append(
            evidence.make_finding(
                'functional',
                _PYPROJECT_FILE,
                'dependencies must include dry-python returns',
                repo_root,
            )
        )
    plugins = [
        str(p) for p in data.get('tool', {}).get('mypy', {}).get('plugins', [])
    ]
    if require_plugin and _REQUIRED_PLUGIN not in plugins:
        findings.append(
            evidence.make_finding(
                'functional',
                _PYPROJECT_FILE,
                f'mypy plugins must include {_REQUIRED_PLUGIN}',
                repo_root,
            )
        )
    return findings


def _check_single_file(
    repo_root: Path, rel: str, boundary_suffixes: list[str]
) -> tuple[bool, list[dict[str, str]]]:
    path = repo_root / rel
    if not path.is_file():
        return False, []
    try:
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=rel)
    except SyntaxError as exc:
        return False, [
            evidence.make_finding(
                'functional', rel, f'syntax error: {exc}', repo_root
            )
        ]
    findings: list[dict[str, str]] = []
    for node in ast.walk(tree):
        findings.extend(_check_ast_node(repo_root, rel, node))
    if not _is_io_boundary(rel, boundary_suffixes) and _has_unsafe_perform_io(
        tree
    ):
        findings.append(
            evidence.make_finding(
                'functional',
                rel,
                'unsafe_perform_io restricted to declared IO boundary modules',
                repo_root,
            )
        )
    return _uses_returns(tree), findings


def verify_functional_paradigm(
    repo_root: Path,
    src_files: list[str],
    policy: dict[str, Any],
) -> tuple[str, list[dict[str, str]]]:
    """Enforce dry-python/returns functional invariants across all src/ Python
    files."""
    suffixes = [
        str(s) for s in policy.get('io_boundary_suffixes', ['/cli.py'])
    ]
    require_plugin = bool(policy.get('require_returns_mypy_plugin', True))
    findings = _check_pyproject(repo_root, require_plugin)
    any_returns_import = False
    for rel in sorted(src_files):
        uses_ret, file_findings = _check_single_file(repo_root, rel, suffixes)
        any_returns_import = any_returns_import or uses_ret
        findings.extend(file_findings)
    if src_files and not any_returns_import:
        findings.append(
            evidence.make_finding(
                'functional',
                'src',
                'src/ must import dry-python returns',
                repo_root,
            )
        )
    return ('pass' if not findings else 'fail'), findings
