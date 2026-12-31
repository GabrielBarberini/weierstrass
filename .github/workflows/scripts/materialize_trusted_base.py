#!/usr/bin/env python3
"""Materialize verification scripts, policies, and baselines from the PR
base."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description='Materialize trusted-base assets.'
    )
    parser.add_argument('--repo-root', default='.')
    parser.add_argument('--base-rev', required=True)
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('paths', nargs='+')
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Fetch each requested path from base_rev and write it under out_dir."""
    from agent_verification import git_base

    args = _parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    out_dir = Path(args.out_dir).resolve()
    for rel_path in args.paths:
        blob, _ = git_base.fetch_base_blob(
            repo_root,
            args.base_rev,
            rel_path,
            allow_working_tree_fallback=True,
        )
        dest = out_dir / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(blob)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
