#!/usr/bin/env python3
"""CLI wrapper exporting live SonarCloud open issues for a commit or pull
request."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description='Export SonarCloud issues JSON.'
    )
    parser.add_argument('--project-key', required=True)
    parser.add_argument('--commit-sha', required=True)
    parser.add_argument('--branch', default=None)
    parser.add_argument('--pull-request', default=None)
    parser.add_argument('--output', required=True)
    parser.add_argument('--timeout-seconds', type=int, default=180)
    parser.add_argument('--poll-interval', type=int, default=10)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Wait for commit analysis and write SonarCloud issues JSON."""
    from agent_verification import sonarcloud_client

    args = _parse_args(argv)
    try:
        payload = sonarcloud_client.export_sonarcloud_issues(
            args.project_key,
            args.commit_sha,
            Path(args.output),
            branch=args.branch,
            pull_request=args.pull_request,
            timeout_seconds=args.timeout_seconds,
            poll_interval=args.poll_interval,
        )
    except (sonarcloud_client.SonarCloudError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    summary = {
        'project_key': payload['project_key'],
        'commit_sha': payload['commit_sha'],
        'issue_count': len(payload['issues']),
    }
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
