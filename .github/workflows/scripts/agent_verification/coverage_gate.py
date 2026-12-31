"""Branch coverage comparison gate enforcing approved-linux-complete-branch."""

from __future__ import annotations

import json
from pathlib import Path

from .evidence import make_finding, resolve_safe_path

_COVERAGE_EXPORT = '.coverage-out/coverage.json'


def compare_branch_coverage(
    repo_root: Path,
    baseline_bytes: bytes,
    export_bytes: bytes,
) -> tuple[str, list[dict[str, str]]]:
    """
    Compare exported branch coverage JSON against the PR-base complete-branch
    floor.
    """
    try:
        baseline = json.loads(baseline_bytes.decode('utf-8'))
        export = json.loads(export_bytes.decode('utf-8'))
    except ValueError as exc:
        return 'fail', [
            make_finding(
                'branch-coverage', _COVERAGE_EXPORT, str(exc), repo_root
            )
        ]
    if baseline.get('policy_mode') != 'approved-linux-complete-branch':
        return 'fail', [
            make_finding(
                'branch-coverage',
                'branch-coverage-baseline.json',
                f"unexpected policy_mode: {baseline.get('policy_mode')}",
                repo_root,
            )
        ]
    totals = export.get('totals')
    if not isinstance(totals, dict):
        return 'fail', [
            make_finding(
                'branch-coverage',
                _COVERAGE_EXPORT,
                'missing totals object',
                repo_root,
            )
        ]
    num_branches = totals.get('num_branches')
    covered_branches = totals.get('covered_branches')
    if (
        not isinstance(num_branches, int)
        or not isinstance(covered_branches, int)
        or num_branches <= 0
    ):
        return 'fail', [
            make_finding(
                'branch-coverage',
                _COVERAGE_EXPORT,
                'invalid or zero measured branches',
                repo_root,
            )
        ]
    if covered_branches != num_branches:
        return 'fail', [
            make_finding(
                'branch-coverage',
                _COVERAGE_EXPORT,
                'incomplete branch coverage: '
                f'{covered_branches}/{num_branches}',
                repo_root,
            )
        ]
    return 'pass', []


def compare_branch_coverage_files(
    repo_root: Path, baseline_path: Path, export_path: Path
) -> tuple[str, list[dict[str, str]]]:
    """Read baseline and export files from disk and enforce complete branch
    coverage."""
    try:
        safe_base = resolve_safe_path(baseline_path, (repo_root,))
        safe_exp = resolve_safe_path(export_path, (repo_root,))
        base_bytes = safe_base.read_bytes()
        exp_bytes = safe_exp.read_bytes()
    except (OSError, ValueError) as exc:
        return 'fail', [
            make_finding(
                'branch-coverage', str(export_path), str(exc), repo_root
            )
        ]
    return compare_branch_coverage(repo_root, base_bytes, exp_bytes)
