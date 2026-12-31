#!/usr/bin/env python3
"""CLI wrapper binding %SRCROOT% provenance in CodeQL SARIF output."""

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
        description='Bind CodeQL %SRCROOT% provenance.'
    )
    parser.add_argument('--sarif', required=True)
    parser.add_argument('--resolve-json', required=True)
    parser.add_argument('--checkout-root', default='.')
    parser.add_argument('--output', required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Bind sourceLocationPrefix provenance into SARIF output."""
    from agent_verification import codeql_binder, evidence

    args = _parse_args(argv)
    checkout_root = evidence.resolve_safe_path(Path(args.checkout_root))
    sarif_path = evidence.resolve_safe_path(Path(args.sarif), (checkout_root,))
    resolve_path = evidence.resolve_safe_path(
        Path(args.resolve_json), (checkout_root,)
    )
    out_path = evidence.resolve_safe_path(Path(args.output), (checkout_root,))
    sarif = json.loads(sarif_path.read_text(encoding='utf-8'))
    meta = json.loads(resolve_path.read_text(encoding='utf-8'))
    bound = codeql_binder.bind_sarif_source_root(
        sarif, meta, str(checkout_root)
    )
    out_path.write_text(
        json.dumps(bound, indent=2, sort_keys=True) + '\n', encoding='utf-8'
    )
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
