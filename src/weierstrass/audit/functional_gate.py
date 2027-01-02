"""Functional Python gate enforcing dry-python/returns invariants in src/."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence, paradigm_common

_REQUIRED_PLUGIN = 'returns.contrib.mypy.returns_plugin'
_DEP_SPEC = (
    'returns',
    ('returns>', 'returns=', 'returns[', 'returns<', 'returns~'),
    'dependencies must include dry-python returns',
)

_parse_python = paradigm_common.parse_python


def _is_io_boundary(rel_path: str, suffixes: list[str]) -> bool:
    norm = rel_path.replace('\\', '/')
    return any(norm.endswith(suf) for suf in suffixes)


def _is_returns_name(name: str) -> bool:
    return name == 'returns' or name.startswith('returns.')


def _is_returns_import(node: ast.AST) -> bool:
    if isinstance(node, ast.Import):
        return any(_is_returns_name(alias.name) for alias in node.names)
    if isinstance(node, ast.ImportFrom) and node.module:
        return _is_returns_name(node.module)
    return False


def _uses_returns(tree: ast.Module) -> bool:
    return any(_is_returns_import(node) for node in ast.walk(tree))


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
) -> io.IOResult[list[dict[str, str]], str]:
    return paradigm_common.check_pyproject_contract(
        repo_root, 'functional', _DEP_SPEC, _REQUIRED_PLUGIN, require_plugin
    )


def _check_single_file(
    repo_root: Path, rel: str, boundary_suffixes: list[str]
) -> io.IOResult[tuple[bool, list[dict[str, str]]], str]:
    path = repo_root / rel
    if not path.is_file():
        return io.IOSuccess((False, []))
    return evidence.read_bytes_io(path).map(
        lambda raw: _check_source_bytes(repo_root, rel, raw, boundary_suffixes)
    )


def _check_source_bytes(
    repo_root: Path, rel: str, raw: bytes, boundary_suffixes: list[str]
) -> tuple[bool, list[dict[str, str]]]:
    parsed = _parse_python(raw, rel)
    if isinstance(parsed, result.Failure):
        return False, [
            evidence.make_finding(
                'functional',
                rel,
                f'syntax error: {parsed.failure()}',
                repo_root,
            )
        ]
    tree = parsed.unwrap()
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


def _scan_functional_files(
    repo_root: Path,
    src_files: list[str],
    suffixes: list[str],
    base_findings: list[dict[str, str]],
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    findings = list(base_findings)
    flags = {'uses_returns': False}

    def _step(rel: str) -> io.IOResult[None, str]:
        return _check_single_file(repo_root, rel, suffixes).map(
            lambda pair: _accumulate_functional(pair, findings, flags)
        )

    return paradigm_common.fold_io_items(sorted(src_files), _step).map(
        lambda _: _finalize_functional(
            repo_root, src_files, findings, flags['uses_returns']
        )
    )


def verify_functional_paradigm(
    repo_root: Path,
    src_files: list[str],
    policy: dict[str, Any],
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Enforce dry-python/returns invariants across all src/ Python files."""
    suffixes = [
        str(s) for s in policy.get('io_boundary_suffixes', ['/cli.py'])
    ]
    require_plugin = bool(policy.get('require_returns_mypy_plugin', True))
    return _check_pyproject(repo_root, require_plugin).bind(
        lambda base_findings: _scan_functional_files(
            repo_root, src_files, suffixes, base_findings
        )
    )


def _accumulate_functional(
    pair: tuple[bool, list[dict[str, str]]],
    findings: list[dict[str, str]],
    flags: dict[str, bool],
) -> None:
    uses_ret, file_findings = pair
    flags['uses_returns'] = flags['uses_returns'] or uses_ret
    findings.extend(file_findings)


def _finalize_functional(
    repo_root: Path,
    src_files: list[str],
    findings: list[dict[str, str]],
    any_returns_import: bool,
) -> tuple[str, list[dict[str, str]]]:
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
