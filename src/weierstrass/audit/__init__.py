"""Built-in trusted-base verification engine for weierstrass."""

from __future__ import annotations

SCHEMA_VERSION = '1.0.0'
POLICY_VERSION = '1.0.0'
ASSET_DIR = '.weierstrass'
DEFAULT_ROOTS: tuple[str, ...] = ('src',)

__all__ = ['ASSET_DIR', 'DEFAULT_ROOTS', 'POLICY_VERSION', 'SCHEMA_VERSION']
