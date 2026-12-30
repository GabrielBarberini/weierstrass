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

from agent_verification import codeql_binder  # noqa: E402


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Bind CodeQL %SRCROOT% provenance.")
    parser.add_argument("--sarif", required=True)
    parser.add_argument("--resolve-json", required=True)
    parser.add_argument("--checkout-root", default=".")
    parser.add_argument("--output", required=True)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """Bind sourceLocationPrefix provenance into SARIF output."""
    args = _parse_args(argv)
    sarif = json.loads(Path(args.sarif).read_text(encoding="utf-8"))
    meta = json.loads(Path(args.resolve_json).read_text(encoding="utf-8"))
    bound = codeql_binder.bind_sarif_source_root(sarif, meta, args.checkout_root)
    Path(args.output).write_text(
        json.dumps(bound, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
