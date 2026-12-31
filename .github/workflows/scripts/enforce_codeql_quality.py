#!/usr/bin/env python3
"""CLI wrapper enforcing CodeQL SARIF classifications against closed fixture
policy."""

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
        description='Enforce CodeQL quality audit.'
    )
    parser.add_argument('--repo-root', default='.')
    parser.add_argument('--sarif', required=True)
    parser.add_argument(
        '--policy', default='.github/codeql/fixture-dispositions.json'
    )
    parser.add_argument('--output', required=True)
    parser.add_argument('--analysis-failed', action='store_true')
    return parser.parse_args(argv)


def _read_optional_safe(raw: str, root: Path) -> bytes | None:
    from agent_verification import evidence

    try:
        safe = evidence.resolve_safe_path(Path(raw), (root,))
    except ValueError:
        return None
    return safe.read_bytes() if safe.is_file() else None


def main(argv: list[str] | None = None) -> int:
    """Emit CodeQL audit JSON and exit non-zero when invalid or blocking."""
    from agent_verification import codeql_enforcer, evidence

    args = _parse_args(argv)
    repo_root = evidence.resolve_safe_path(Path(args.repo_root))
    sarif_bytes = _read_optional_safe(args.sarif, repo_root)
    policy_bytes = _read_optional_safe(args.policy, repo_root)
    audit = codeql_enforcer.enforce_codeql_quality(
        repo_root, sarif_bytes, policy_bytes, args.analysis_failed
    )
    out_path = evidence.resolve_safe_path(Path(args.output), (repo_root,))
    out_path.write_text(
        json.dumps(audit, indent=2, sort_keys=True) + '\n', encoding='utf-8'
    )
    return 1 if audit['blocking'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
