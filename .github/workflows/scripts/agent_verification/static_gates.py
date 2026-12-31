"""Dispatch helpers for offline static verification gates."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import (
    charter_gate,
    complexity_gate,
    dependency_gate,
    functional_gate,
    git_base,
    semgrep_gate,
    topos_gate,
)

_ASSET_ROOT = '.github/workflows/scripts/assets/agent-verification'


def _load_asset(
    repo_root: Path, base_rev: str, name: str, fallback: bool = True
) -> bytes:
    raw, _ = git_base.fetch_base_blob(
        repo_root,
        base_rev,
        f'{_ASSET_ROOT}/{name}',
        allow_working_tree_fallback=fallback,
    )
    return raw


def _try_load_asset(repo_root: Path, base_rev: str, name: str) -> bytes | None:
    try:
        return _load_asset(repo_root, base_rev, name, fallback=True)
    except git_base.TrustedBaseError:
        return None


def _run_dep(
    repo_root: Path, base_rev: str
) -> tuple[str, list[dict[str, str]]]:
    manifest = _load_asset(
        repo_root, base_rev, 'dependency-lock-manifest.json'
    )
    return dependency_gate.verify_dependency_admission(repo_root, manifest)


def _run_semgrep(
    repo_root: Path, scoped_files: list[str], enforce: bool
) -> tuple[str, list[dict[str, str]]]:
    rules_dir = repo_root / _ASSET_ROOT / 'semgrep-rules'
    return semgrep_gate.verify_semgrep(
        repo_root, scoped_files, rules_dir, enforce=enforce
    )


def _run_complexity(
    repo_root: Path,
    base_rev: str,
    head_rev: str,
    scoped_files: list[str],
    policy: dict[str, Any],
    dep_status: str,
    semgrep_status: str,
) -> tuple[str, list[dict[str, str]]]:
    base_bytes = _load_asset(repo_root, base_rev, 'complexity-baseline.json')
    cand_path = repo_root / _ASSET_ROOT / 'complexity-baseline.json'
    cand_bytes = cand_path.read_bytes() if cand_path.is_file() else b'{}'
    limits = policy.get('limits', {'cyclomatic': 10, 'cognitive': 15})
    return complexity_gate.verify_complexity(
        repo_root,
        base_rev,
        head_rev,
        base_bytes,
        cand_bytes,
        scoped_files,
        limits,
        dep_status,
        semgrep_status,
    )


def _run_topos(
    repo_root: Path,
    base_rev: str,
    scoped_files: list[str],
    all_py: list[str],
    policy: dict[str, Any],
) -> tuple[str, list[dict[str, str]], dict[str, Any]]:
    base_bytes = _try_load_asset(repo_root, base_rev, 'topos-baseline.json')
    topos_policy = policy.get('topos', {})
    status, findings, report = topos_gate.verify_topos_ratchet(
        repo_root, scoped_files, all_py, base_bytes, topos_policy, base_rev
    )
    summary = {
        'status': status,
        'verdict': report['project_verdict'],
        'medal': report['project_medal'],
        'file_count': report['file_count'],
        'bipartite_coverage': report.get('bipartite_coverage', {}),
    }
    return status, findings, summary


def _run_functional(
    repo_root: Path, all_py: list[str], policy: dict[str, Any]
) -> tuple[str, list[dict[str, str]]]:
    src_files = [p for p in all_py if p.startswith('src/')]
    return functional_gate.verify_functional_paradigm(
        repo_root, src_files, policy.get('functional', {})
    )


def run_static_gates(
    repo_root: Path,
    base_rev: str,
    head_rev: str,
    scoped_files: list[str],
    all_py: list[str],
    selected: set[str],
    enforce_flags: dict[str, bool],
    changed_files: list[str] | None = None,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Run requested offline static gates and return (tools_map, findings)."""
    policy = json.loads(
        _load_asset(repo_root, base_rev, 'scope-policy.json').decode('utf-8')
    )
    tools: dict[str, Any] = {}
    findings: list[dict[str, str]] = []
    dep_status, sem_status = 'pass', 'no-eligible'
    if 'dependency-admission' in selected:
        dep_status, f_dep = _run_dep(repo_root, base_rev)
        tools['dependency-admission'] = {'status': dep_status}
        findings.extend(f_dep)
    if 'semgrep' in selected:
        sem_status, f_sem = _run_semgrep(
            repo_root, scoped_files, enforce_flags.get('semgrep', False)
        )
        tools['semgrep'] = {'status': sem_status}
        findings.extend(f_sem)
    if 'complexity' in selected:
        c_status, f_cmp = _run_complexity(
            repo_root,
            base_rev,
            head_rev,
            scoped_files,
            policy,
            dep_status,
            sem_status,
        )
        tools['complexity'] = {'status': c_status}
        findings.extend(f_cmp)
    if 'topos' in selected:
        _, f_top, summary = _run_topos(
            repo_root, base_rev, scoped_files, all_py, policy
        )
        tools['topos'] = summary
        findings.extend(f_top)
    if 'invariants' in selected:
        charter_bytes = _load_asset(
            repo_root, base_rev, 'invariant-charter.json'
        )
        diff_target = scoped_files if changed_files is None else changed_files
        i_status, f_inv = charter_gate.verify_invariant_charter(
            repo_root,
            charter_bytes,
            diff_target,
            all_py,
            enforce_flags.get('allow_protected_edits', False),
        )
        tools['invariants'] = {'status': i_status}
        findings.extend(f_inv)
    if 'functional' in selected:
        fn_status, f_fn = _run_functional(repo_root, all_py, policy)
        tools['functional'] = {'status': fn_status}
        findings.extend(f_fn)
    return tools, findings
