#!/usr/bin/env python3
"""CLI wrapper comparing branch coverage export against PR-base complete-branch
floor."""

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
        description='Compare branch coverage export.'
    )
    parser.add_argument('--repo-root', default='.')
    parser.add_argument(
        '--baseline',
        default='.github/workflows/scripts/assets/agent-verification/branch-coverage-baseline.json',
    )
    parser.add_argument('--export', default='.coverage-out/coverage.json')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Compare coverage JSON and print findings on failure."""
    from agent_verification import coverage_gate

    args = _parse_args(argv)
    status, findings = coverage_gate.compare_branch_coverage_files(
        Path(args.repo_root).resolve(), Path(args.baseline), Path(args.export)
    )
    print(json.dumps({'status': status, 'findings': findings}, sort_keys=True))
    return 0 if status == 'pass' else 1


if __name__ == '__main__':
    raise SystemExit(main())
