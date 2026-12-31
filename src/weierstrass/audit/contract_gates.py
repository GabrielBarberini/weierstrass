"""Dispatch helpers for structural, charter, functional, and proof gates."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from returns import io

from . import (
    ASSET_DIR,
    asymptotic_gate,
    charter_gate,
    complexity_gate,
    functional_gate,
    git_base,
    interface_gate,
    topos_gate,
)


def _none_bytes(_err: str) -> io.IOResult[bytes | None, str]:
    return io.IOSuccess(None)


def _try_load_asset(
    repo_root: Path, base_rev: str, name: str
) -> io.IOResult[bytes | None, str]:
    fetched: io.IOResult[bytes | None, str] = git_base.fetch_base_blob(
        repo_root,
        base_rev,
        f'{ASSET_DIR}/{name}',
        allow_working_tree_fallback=True,
    ).map(lambda pair: pair[0])
    return fetched.lash(_none_bytes)


def _run_topos(
    repo_root: Path,
    base_rev: str,
    scoped_files: list[str],
    all_py: list[str],
    policy: dict[str, Any],
) -> io.IOResult[tuple[dict[str, Any], list[dict[str, str]]], str]:
    return _try_load_asset(repo_root, base_rev, 'topos-baseline.json').bind(
        lambda base_bytes: topos_gate.verify_topos_ratchet(
            repo_root,
            scoped_files,
            all_py,
            base_bytes,
            policy.get('topos', {}),
            base_rev,
        ).map(
            lambda res: (
                {
                    'status': res[0],
                    'verdict': res[2]['project_verdict'],
                    'medal': res[2]['project_medal'],
                    'file_count': res[2]['file_count'],
                    'bipartite_coverage': res[2].get('bipartite_coverage', {}),
                },
                res[1],
            )
        )
    )


def _run_asymptotic(
    repo_root: Path,
    base_rev: str,
    policy: dict[str, Any],
    require_lean: bool,
) -> io.IOResult[tuple[str, list[dict[str, str]], dict[str, Any]], str]:
    cand_path = repo_root / ASSET_DIR / 'asymptotic-complexity-baseline.json'
    cand_bytes = cand_path.read_bytes() if cand_path.is_file() else b'{}'
    kernel_rel = str(
        policy.get('asymptotic', {}).get(
            'proof_kernel_path', 'proofs/TimeSpace/Asymptotic.lean'
        )
    )
    return _try_load_asset(
        repo_root, base_rev, 'asymptotic-complexity-baseline.json'
    ).bind(
        lambda base_bytes: complexity_gate.collect_all_scores(
            repo_root, rev=None
        ).bind(
            lambda head_methods: git_base.compute_python_tree_digest(
                repo_root, rev=None
            ).bind(
                lambda head_digest: (
                    asymptotic_gate.verify_asymptotic_complexity(
                        repo_root,
                        base_bytes,
                        cand_bytes,
                        head_methods,
                        head_digest,
                        kernel_rel,
                        require_lean,
                    )
                )
            )
        )
    )


def run_contract_gates(
    repo_root: Path,
    base_rev: str,
    scoped_files: list[str],
    all_py: list[str],
    policy: dict[str, Any],
    selected: set[str],
    enforce_flags: dict[str, bool],
    changed_files: list[str] | None = None,
) -> io.IOResult[tuple[dict[str, Any], list[dict[str, str]]], str]:
    """Run requested Topos, charter, functional, interface, and Lean gates."""
    tools: dict[str, Any] = {}
    findings: list[dict[str, str]] = []
    src_files = [p for p in all_py if p.startswith('src/')]
    acc: io.IOResult[None, str] = io.IOSuccess(None)
    if 'topos' in selected:
        acc = acc.bind(
            lambda _: _run_topos(
                repo_root, base_rev, scoped_files, all_py, policy
            ).map(lambda res: _rec(tools, findings, 'topos', res[0], res[1]))
        )
    if 'invariants' in selected:
        diff_target = scoped_files if changed_files is None else changed_files
        acc = acc.bind(
            lambda _: git_base.fetch_base_blob(
                repo_root,
                base_rev,
                f'{ASSET_DIR}/invariant-charter.json',
                allow_working_tree_fallback=True,
            ).bind(
                lambda pair: charter_gate.verify_invariant_charter(
                    repo_root,
                    pair[0],
                    diff_target,
                    all_py,
                    enforce_flags.get('allow_protected_edits', False),
                ).map(
                    lambda res: _rec(
                        tools,
                        findings,
                        'invariants',
                        {'status': res[0]},
                        res[1],
                    )
                )
            )
        )
    if 'functional' in selected:
        acc = acc.bind(
            lambda _: functional_gate.verify_functional_paradigm(
                repo_root, src_files, policy.get('functional', {})
            ).map(
                lambda res: _rec(
                    tools, findings, 'functional', {'status': res[0]}, res[1]
                )
            )
        )
    if 'interfaces' in selected:
        acc = acc.bind(
            lambda _: interface_gate.verify_interface_driven(
                repo_root, src_files, policy.get('interfaces', {})
            ).map(
                lambda res: _rec(
                    tools, findings, 'interfaces', {'status': res[0]}, res[1]
                )
            )
        )
    if 'asymptotic' in selected:
        acc = acc.bind(
            lambda _: _run_asymptotic(
                repo_root,
                base_rev,
                policy,
                enforce_flags.get('require_lean', False),
            ).map(
                lambda res: _rec(
                    tools,
                    findings,
                    'asymptotic',
                    {'status': res[0], **res[2]},
                    res[1],
                )
            )
        )
    return acc.map(lambda _: (tools, findings))


def _rec(
    tools: dict[str, Any],
    findings: list[dict[str, str]],
    name: str,
    summary: dict[str, Any],
    gate_findings: list[dict[str, str]],
) -> None:
    tools[name] = summary
    findings.extend(gate_findings)
