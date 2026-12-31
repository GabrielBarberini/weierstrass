"""Pure IOResult-returning command handlers invoked by weierstrass.cli."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from returns import io

from . import (
    codeql_binder,
    codeql_enforcer,
    coverage_gate,
    runner,
    sonarcloud_client,
    topos_gate,
)


def run_audit_cmd(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Execute wst audit and return (exit_code, empty_stdout)."""
    return runner.run_audit(args).map(lambda rc: (rc, ''))


def run_topos_cmd(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Evaluate Topos 4-pillar Heyting medals over src/."""
    target = Path(args.path).resolve()
    base = target / 'src'
    py_files = (
        sorted(
            p.relative_to(target).as_posix()
            for p in sorted(base.rglob('*.py'))
            if '__pycache__' not in p.parts
        )
        if base.exists()
        else []
    )
    return topos_gate.evaluate_repository_topos(target, py_files).map(
        lambda report: _format_topos(report, bool(args.json))
    )


def _format_topos(report: dict[str, object], as_json: bool) -> tuple[int, str]:
    rc = 0 if report['project_medal'] == 'PLATINUM' else 1
    if as_json:
        return rc, json.dumps(report, indent=2, sort_keys=True)
    lines = [
        f"Project: {report['project_medal']} "
        f"({report['project_verdict']}) over {report['file_count']} files"
    ]
    files = report['files']
    if isinstance(files, dict):
        for rel, entry in files.items():
            lines.append(f"  {entry['medal']:8s} {entry['verdict']:28s} {rel}")
    return rc, '\n'.join(lines)


def run_coverage_cmd(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Compare exported branch coverage JSON against the PR-base floor."""
    return coverage_gate.compare_branch_coverage_files(
        Path(args.repo_root).resolve(),
        Path(args.baseline),
        Path(args.export),
    ).map(
        lambda res: (
            0 if res[0] == 'pass' else 1,
            json.dumps({'status': res[0], 'findings': res[1]}, sort_keys=True),
        )
    )


def run_codeql_bind_cmd(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Bind %SRCROOT% provenance in CodeQL SARIF output."""
    return codeql_binder.bind_sarif_files(
        Path(args.sarif),
        Path(args.resolve_json),
        Path(args.checkout_root),
        Path(args.output),
    ).map(lambda _: (0, ''))


def run_codeql_enforce_cmd(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Classify CodeQL SARIF findings against the closed fixture manifest."""
    return codeql_enforcer.enforce_codeql_files(
        Path(args.repo_root),
        args.sarif,
        args.policy,
        args.output,
        bool(args.analysis_failed),
    ).map(lambda audit: (1 if audit['blocking'] else 0, ''))


def run_sonar_fetch_cmd(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Poll SonarCloud for commit analysis and write open issues JSON."""
    return sonarcloud_client.export_sonarcloud_issues(
        args.project_key,
        args.commit_sha,
        Path(args.output),
        branch=args.branch,
        pull_request=args.pull_request,
        timeout_seconds=args.timeout_seconds,
        poll_interval=args.poll_interval,
    ).map(
        lambda payload: (
            0,
            json.dumps(
                {
                    'project_key': payload['project_key'],
                    'commit_sha': payload['commit_sha'],
                    'issue_count': len(payload['issues']),
                },
                sort_keys=True,
            ),
        )
    )
