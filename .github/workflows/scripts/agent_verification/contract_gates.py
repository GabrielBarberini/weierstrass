"""Dispatch helpers for interface-driven and Lean 4 asymptotic contract
gates."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import asymptotic_gate, complexity_gate, git_base, interface_gate

_ASSET_ROOT = '.github/workflows/scripts/assets/agent-verification'


def _try_load_asset(repo_root: Path, base_rev: str, name: str) -> bytes | None:
    try:
        raw, _ = git_base.fetch_base_blob(
            repo_root,
            base_rev,
            f'{_ASSET_ROOT}/{name}',
            allow_working_tree_fallback=True,
        )
        return raw
    except git_base.TrustedBaseError:
        return None


def _run_asymptotic(
    repo_root: Path,
    base_rev: str,
    policy: dict[str, Any],
    require_lean: bool,
) -> tuple[str, list[dict[str, str]], dict[str, Any]]:
    base_bytes = _try_load_asset(
        repo_root, base_rev, 'asymptotic-complexity-baseline.json'
    )
    cand_path = repo_root / _ASSET_ROOT / 'asymptotic-complexity-baseline.json'
    cand_bytes = cand_path.read_bytes() if cand_path.is_file() else b'{}'
    head_methods = complexity_gate._collect_all_scores(
        repo_root, rev=None, roots=complexity_gate.DEFAULT_ROOTS
    )
    head_digest = git_base.compute_python_tree_digest(repo_root, rev=None)
    kernel_rel = str(
        policy.get('asymptotic', {}).get(
            'proof_kernel_path', 'proofs/TimeSpace/Asymptotic.lean'
        )
    )
    return asymptotic_gate.verify_asymptotic_complexity(
        repo_root,
        base_bytes,
        cand_bytes,
        head_methods,
        head_digest,
        kernel_rel,
        require_lean,
    )


def run_contract_gates(
    repo_root: Path,
    base_rev: str,
    all_py: list[str],
    policy: dict[str, Any],
    selected: set[str],
    require_lean: bool,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Run requested interface-driven and Lean 4 asymptotic verification
    gates."""
    tools: dict[str, Any] = {}
    findings: list[dict[str, str]] = []
    if 'interfaces' in selected:
        src_files = [p for p in all_py if p.startswith('src/')]
        if_status, f_if = interface_gate.verify_interface_driven(
            repo_root, src_files, policy.get('interfaces', {})
        )
        tools['interfaces'] = {'status': if_status}
        findings.extend(f_if)
    if 'asymptotic' in selected:
        a_status, f_as, a_meta = _run_asymptotic(
            repo_root, base_rev, policy, require_lean
        )
        tools['asymptotic'] = {'status': a_status, **a_meta}
        findings.extend(f_as)
    return tools, findings
