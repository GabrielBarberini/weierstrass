"""Branch coverage gate enforcing approved-linux-complete-branch."""

from __future__ import annotations

from pathlib import Path

from returns import io, result

from . import evidence

_COVERAGE_EXPORT = '.coverage-out/coverage.json'


def compare_branch_coverage(
    repo_root: Path,
    baseline_bytes: bytes,
    export_bytes: bytes,
) -> tuple[str, list[dict[str, str]]]:
    """Compare exported branch coverage JSON against the PR-base floor."""
    parsed = evidence.parse_json_bytes(baseline_bytes).bind(
        lambda baseline: evidence.parse_json_bytes(export_bytes).map(
            lambda export: (baseline, export)
        )
    )
    if isinstance(parsed, result.Failure):
        return 'fail', [
            evidence.make_finding(
                'branch-coverage',
                _COVERAGE_EXPORT,
                str(parsed.failure()),
                repo_root,
            )
        ]
    baseline, export = parsed.unwrap()
    if baseline.get('policy_mode') != 'approved-linux-complete-branch':
        return 'fail', [
            evidence.make_finding(
                'branch-coverage',
                'branch-coverage-baseline.json',
                f"unexpected policy_mode: {baseline.get('policy_mode')}",
                repo_root,
            )
        ]
    totals = export.get('totals')
    if not isinstance(totals, dict):
        return 'fail', [
            evidence.make_finding(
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
            evidence.make_finding(
                'branch-coverage',
                _COVERAGE_EXPORT,
                'invalid or zero measured branches',
                repo_root,
            )
        ]
    if covered_branches != num_branches:
        return 'fail', [
            evidence.make_finding(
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
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Read baseline and export files and enforce complete branch coverage."""
    res = io.IOResult.from_result(
        evidence.resolve_safe_path(baseline_path, (repo_root,))
    ).bind(
        lambda safe_base: io.IOResult.from_result(
            evidence.resolve_safe_path(export_path, (repo_root,))
        ).bind(
            lambda safe_exp: evidence.read_bytes_io(safe_base).bind(
                lambda b_raw: evidence.read_bytes_io(safe_exp).map(
                    lambda e_raw: compare_branch_coverage(
                        repo_root, b_raw, e_raw
                    )
                )
            )
        )
    )
    return res.lash(
        lambda err: io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'branch-coverage', str(export_path), err, repo_root
                    )
                ],
            )
        )
    )
