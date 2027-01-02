"""Shared pyproject, AST parsing, and sequential IOResult fold helpers."""

from __future__ import annotations

import ast
import tomllib
from collections import abc
from pathlib import Path
from typing import Any, TypeVar

from returns import io, result

from . import evidence

_PYPROJECT_FILE = 'pyproject.toml'
_T = TypeVar('_T')


@result.safe
def _safe_parse_toml(raw: bytes) -> dict[str, Any]:
    return tomllib.loads(raw.decode('utf-8'))


def parse_toml(raw: bytes) -> result.Result[dict[str, Any], str]:
    """Decode UTF-8 TOML bytes inside a Result container."""
    return _safe_parse_toml(raw).alt(str)


@result.safe
def parse_python(raw: bytes, rel: str) -> ast.Module:
    """Parse UTF-8 Python source bytes inside a Result container."""
    return ast.parse(raw.decode('utf-8'), filename=rel)


def _has_dependency(
    deps: list[str], dep_name: str, prefixes: tuple[str, ...]
) -> bool:
    return any(raw == dep_name or raw.startswith(prefixes) for raw in deps)


def _check_pyproject_bytes(
    repo_root: Path,
    raw: bytes,
    tool: str,
    dep_spec: tuple[str, tuple[str, ...], str],
    plugin: str,
    require_plugin: bool,
) -> list[dict[str, str]]:
    parsed = parse_toml(raw)
    if isinstance(parsed, result.Failure):
        return [
            evidence.make_finding(
                tool, _PYPROJECT_FILE, str(parsed.failure()), repo_root
            )
        ]
    data = parsed.unwrap()
    findings: list[dict[str, str]] = []
    dep_name, prefixes, dep_message = dep_spec
    deps = [
        str(d).lower() for d in data.get('project', {}).get('dependencies', [])
    ]
    if not _has_dependency(deps, dep_name, prefixes):
        findings.append(
            evidence.make_finding(
                tool, _PYPROJECT_FILE, dep_message, repo_root
            )
        )
    plugins = [
        str(p) for p in data.get('tool', {}).get('mypy', {}).get('plugins', [])
    ]
    if require_plugin and plugin not in plugins:
        findings.append(
            evidence.make_finding(
                tool,
                _PYPROJECT_FILE,
                f'mypy plugins must include {plugin}',
                repo_root,
            )
        )
    return findings


def check_pyproject_contract(
    repo_root: Path,
    tool: str,
    dep_spec: tuple[str, tuple[str, ...], str],
    plugin: str,
    require_plugin: bool,
) -> io.IOResult[list[dict[str, str]], str]:
    """Validate dependency and mypy plugin declarations in pyproject.toml."""
    pyproject_path = repo_root / _PYPROJECT_FILE
    if not pyproject_path.is_file():
        return io.IOSuccess(
            [
                evidence.make_finding(
                    tool, _PYPROJECT_FILE, 'missing pyproject.toml', repo_root
                )
            ]
        )
    return evidence.read_bytes_io(pyproject_path).map(
        lambda raw: _check_pyproject_bytes(
            repo_root, raw, tool, dep_spec, plugin, require_plugin
        )
    )


def fold_io_items(
    items: abc.Iterable[_T],
    step: abc.Callable[[_T], io.IOResult[None, str]],
) -> io.IOResult[None, str]:
    """Run an IOResult step sequentially over items with fail-fast bind."""
    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for item in items:

        def _next(_prev: None, current: _T = item) -> io.IOResult[None, str]:
            return step(current)

        acc = acc.bind(_next)
    return acc
