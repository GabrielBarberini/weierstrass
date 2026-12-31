"""Auxiliary CodeQL and SonarCloud CLI handlers returning IOResult."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from returns import io

from . import codeql_binder, codeql_enforcer, sonarcloud_client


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
