"""Dispatch helpers for offline dependency, Semgrep, and complexity gates."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from returns import io

from . import (
    ASSET_DIR,
    complexity_gate,
    dependency_gate,
    evidence,
    git_base,
    semgrep_gate,
)


def load_asset(
    repo_root: Path, base_rev: str, name: str, fallback: bool = True
) -> io.IOResult[bytes, str]:
    """Fetch a policy or baseline blob from base_rev under .weierstrass/."""
    return git_base.fetch_base_blob(
        repo_root,
        base_rev,
        f'{ASSET_DIR}/{name}',
        allow_working_tree_fallback=fallback,
    ).map(lambda pair: pair[0])


def _run_dep(
    repo_root: Path, base_rev: str
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    return load_asset(
        repo_root, base_rev, 'dependency-lock-manifest.json'
    ).bind(
        lambda manifest: dependency_gate.verify_dependency_admission(
            repo_root, manifest
        )
    )


def _run_semgrep(
    repo_root: Path, scoped_files: list[str], enforce: bool
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    rules_dir = repo_root / ASSET_DIR / 'semgrep-rules'
    return semgrep_gate.verify_semgrep(
        repo_root, scoped_files, rules_dir, enforce=enforce
    )


def _run_complexity(
    repo_root: Path,
    base_rev: str,
    head_rev: str,
    scoped_files: list[str],
    policy: dict[str, Any],
    statuses: tuple[str, str],
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    cand_path = repo_root / ASSET_DIR / 'complexity-baseline.json'
    cand_io = (
        evidence.read_bytes_io(cand_path)
        if cand_path.is_file()
        else io.IOSuccess(b'{}')
    )
    limits = policy.get('limits', {'cyclomatic': 10, 'cognitive': 15})
    return load_asset(repo_root, base_rev, 'complexity-baseline.json').bind(
        lambda base_bytes: cand_io.bind(
            lambda cand_bytes: complexity_gate.verify_complexity(
                repo_root,
                base_rev,
                head_rev,
                base_bytes,
                cand_bytes,
                scoped_files,
                limits,
                statuses[0],
                statuses[1],
            )
        )
    )


def run_static_gates(
    repo_root: Path,
    base_rev: str,
    head_rev: str,
    scoped_files: list[str],
    policy: dict[str, Any],
    selected: set[str],
    enforce_flags: dict[str, bool],
) -> io.IOResult[tuple[dict[str, Any], list[dict[str, str]]], str]:
    """Run requested dependency, Semgrep, and complexity gates."""
    tools: dict[str, Any] = {}
    findings: list[dict[str, str]] = []
    statuses = {'dep': 'pass', 'sem': 'no-eligible'}

    def _record_dep(res: tuple[str, list[dict[str, str]]]) -> None:
        statuses['dep'] = res[0]
        tools['dependency-admission'] = {'status': res[0]}
        findings.extend(res[1])

    def _record_sem(res: tuple[str, list[dict[str, str]]]) -> None:
        statuses['sem'] = res[0]
        tools['semgrep'] = {'status': res[0]}
        findings.extend(res[1])

    def _record_cmp(res: tuple[str, list[dict[str, str]]]) -> None:
        tools['complexity'] = {'status': res[0]}
        findings.extend(res[1])

    acc: io.IOResult[None, str] = io.IOSuccess(None)
    if 'dependency-admission' in selected:
        acc = acc.bind(
            lambda _: _run_dep(repo_root, base_rev).map(_record_dep)
        )
    if 'semgrep' in selected:
        acc = acc.bind(
            lambda _: _run_semgrep(
                repo_root, scoped_files, enforce_flags.get('semgrep', False)
            ).map(_record_sem)
        )
    if 'complexity' in selected:
        acc = acc.bind(
            lambda _: _run_complexity(
                repo_root,
                base_rev,
                head_rev,
                scoped_files,
                policy,
                (statuses['dep'], statuses['sem']),
            ).map(_record_cmp)
        )
    return acc.map(lambda _: (tools, findings))
