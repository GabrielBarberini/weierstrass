#!/usr/bin/env python3
"""Entry point for trusted-base agent verification."""

from __future__ import annotations

import sys
from pathlib import Path

_SCRIPT_DIR = str(Path(__file__).resolve().parent)
if _SCRIPT_DIR not in sys.path:
    sys.path.insert(0, _SCRIPT_DIR)

from agent_verification import runner  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    """Delegate CLI execution to agent_verification.runner.run_cli."""
    return runner.run_cli(argv)


if __name__ == "__main__":
    raise SystemExit(main())
