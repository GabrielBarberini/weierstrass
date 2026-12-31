"""Expose contract src root when WEIERSTRASS_CONTRACT_ROOT is configured."""

from __future__ import annotations

import os
import sys
from pathlib import Path

_CONTRACT_ROOT = os.environ.get('WEIERSTRASS_CONTRACT_ROOT', '')
if _CONTRACT_ROOT:
    _SRC = Path(_CONTRACT_ROOT) / 'src'
    if _SRC.is_dir() and str(_SRC) not in sys.path:
        sys.path.insert(0, str(_SRC))
