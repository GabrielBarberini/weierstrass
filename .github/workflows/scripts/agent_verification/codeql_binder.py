"""CodeQL %SRCROOT% provenance binder for SARIF producer output."""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any


class ProvenanceError(ValueError):
    """Raised when CodeQL database sourceLocationPrefix provenance is
    invalid."""


def _canonical_uri(checkout_root: str) -> str:
    real_root = os.path.realpath(checkout_root)
    uri = Path(real_root).as_uri()
    return uri if uri.endswith('/') else uri + '/'


def bind_sarif_source_root(
    sarif: dict[str, Any],
    resolve_metadata: dict[str, Any],
    checkout_root: str,
) -> dict[str, Any]:
    """Fill absent originalUriBaseIds.%SRCROOT% after verifying canonical
    provenance."""
    if not isinstance(sarif, dict) or not isinstance(sarif.get('runs'), list):
        raise ProvenanceError('malformed SARIF: missing runs list')
    prefix = resolve_metadata.get('sourceLocationPrefix')
    if not isinstance(prefix, str) or not prefix:
        raise ProvenanceError(
            'missing sourceLocationPrefix in resolve database metadata'
        )
    expected_root = os.path.realpath(checkout_root)
    if os.path.realpath(prefix) != expected_root:
        raise ProvenanceError(
            f'sourceLocationPrefix {prefix!r} '
            f'does not match checkout {expected_root!r}'
        )
    root_uri = _canonical_uri(expected_root)
    bound = copy.deepcopy(sarif)
    for run in bound['runs']:
        if not isinstance(run, dict):
            raise ProvenanceError('malformed SARIF run entry')
        if (
            'originalUriBaseIds' not in run
            or run['originalUriBaseIds'] is None
        ):
            run['originalUriBaseIds'] = {'%SRCROOT%': {'uri': root_uri}}
    return bound
