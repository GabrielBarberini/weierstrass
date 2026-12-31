"""Functional Python gate enforcing dry-python/returns invariants in src/."""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence

_REQUIRED_PLUGIN = 'returns.contrib.mypy.returns_plugin'
_PYPROJECT_FILE = 'pyproject.toml'


@result.safe
def _parse_toml(raw: bytes) -> dict[str, Any]:
    return tomllib.loads(raw.decode('utf-8'))


@result.safe
def _parse_python(raw: bytes, rel: str) -> ast.Module:
    return ast.parse(raw.decode('utf-8'), filename=rel)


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
) -> io.IOResult[list[dict[str, str]], str]:
    pyproject_path = repo_root / _PYPROJECT_FILE
    if not pyproject_path.is_file():
        return io.IOSuccess(
            [
                evidence.make_finding(
                    'functional',
                    _PYPROJECT_FILE,
                    'missing pyproject.toml',
                    repo_root,
                )
            ]
        )
    return evidence.read_bytes_io(pyproject_path).map(
        lambda raw: _check_pyproject_bytes(repo_root, raw, require_plugin)
    )


def _check_pyproject_bytes(
    repo_root: Path, raw: bytes, require_plugin: bool
) -> list[dict[str, str]]:
    parsed = _parse_toml(raw)
    if isinstance(parsed, result.Failure):
        return [
            evidence.make_finding(
                'functional',
                _PYPROJECT_FILE,
                str(parsed.failure()),
                repo_root,
            )
        ]
    data = parsed.unwrap()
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

    def _scan_files(
        base_findings: list[dict[str, str]],
    ) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
        findings = list(base_findings)
        flags = {'uses_returns': False}

        def _step(rel: str) -> io.IOResult[None, str]:
            return _check_single_file(repo_root, rel, suffixes).map(
                lambda pair: _accumulate_functional(pair, findings, flags)
            )

        acc: io.IOResult[None, str] = io.IOSuccess(None)
        for rel in sorted(src_files):

            def _next(_prev: None, r: str = rel) -> io.IOResult[None, str]:
                return _step(r)

            acc = acc.bind(_next)
        return acc.map(
            lambda _: _finalize_functional(
                repo_root, src_files, findings, flags['uses_returns']
            )
        )

    return _check_pyproject(repo_root, require_plugin).bind(_scan_files)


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
