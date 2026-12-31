"""Expose verification scripts for component integration contracts."""

from __future__ import annotations

import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[4]
_CONTRACT_ROOT = Path(os.environ.get('WEIERSTRASS_CONTRACT_ROOT', str(_ROOT)))
_SCRIPTS = _CONTRACT_ROOT / '.github' / 'workflows' / 'scripts'
if str(_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS))
