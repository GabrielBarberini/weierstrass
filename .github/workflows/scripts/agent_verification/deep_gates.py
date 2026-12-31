"""Dispatch helpers for CrossHair symbolic and Sonar deep gates."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from . import crosshair_gate, evidence, git_base, sonar_gate

_ASSET_ROOT = '.github/workflows/scripts/assets/agent-verification'


def _load_asset(repo_root: Path, base_rev: str, name: str) -> bytes:
    raw, _ = git_base.fetch_base_blob(
        repo_root,
        base_rev,
        f'{_ASSET_ROOT}/{name}',
        allow_working_tree_fallback=True,
    )
    return raw


def run_deep_gates(
    repo_root: Path,
    base_rev: str,
    selected: set[str],
    sonar_issues_path: Path | None = None,
    sonar_candidate_path: Path | None = None,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Run requested CrossHair and Sonar gates and return (tools_map,
    findings)."""
    tools: dict[str, Any] = {}
    findings: list[dict[str, str]] = []
    if 'crosshair' in selected:
        contracts_bytes = _load_asset(
            repo_root, base_rev, 'crosshair-contracts.json'
        )
        status, f_ch = crosshair_gate.verify_crosshair(
            repo_root, contracts_bytes
        )
        tools['crosshair'] = {'status': status}
        findings.extend(f_ch)
    if 'sonar' in selected:
        floor_bytes = _load_asset(repo_root, base_rev, 'sonar-baseline.json')
        disp_bytes = _load_asset(
            repo_root, base_rev, 'sonar-dispositions.json'
        )
        ev_bytes = _load_asset(
            repo_root, base_rev, 'sonar-disposition-evidence-files.txt'
        )
        issues = None
        if sonar_issues_path is not None and sonar_issues_path.is_file():
            safe_issues = evidence.resolve_safe_path(
                sonar_issues_path, (repo_root,)
            )
            issues = json.loads(safe_issues.read_text(encoding='utf-8')).get(
                'issues', []
            )
        status, f_sn = sonar_gate.verify_sonar(
            repo_root,
            floor_bytes,
            disp_bytes,
            ev_bytes,
            issues,
            sonar_candidate_path,
        )
        tools['sonar'] = {'status': status}
        findings.extend(f_sn)
    return tools, findings
