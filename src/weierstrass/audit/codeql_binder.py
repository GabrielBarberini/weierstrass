"""CodeQL %SRCROOT% provenance binder for SARIF producer output."""

from __future__ import annotations

import copy
import os
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence


def _canonical_uri(checkout_root: str) -> str:
    real_root = os.path.realpath(checkout_root)
    uri = Path(real_root).as_uri()
    return uri if uri.endswith('/') else uri + '/'


def bind_sarif_source_root(
    sarif: dict[str, Any],
    resolve_metadata: dict[str, Any],
    checkout_root: str,
) -> result.Result[dict[str, Any], str]:
    """Fill absent originalUriBaseIds.%SRCROOT% after verifying provenance."""
    if not isinstance(sarif, dict) or not isinstance(sarif.get('runs'), list):
        return result.Failure('malformed SARIF: missing runs list')
    prefix = resolve_metadata.get('sourceLocationPrefix')
    if not isinstance(prefix, str) or not prefix:
        return result.Failure(
            'missing sourceLocationPrefix in resolve database metadata'
        )
    expected_root = os.path.realpath(checkout_root)
    if os.path.realpath(prefix) != expected_root:
        return result.Failure(
            f'sourceLocationPrefix {prefix!r} '
            f'does not match checkout {expected_root!r}'
        )
    root_uri = _canonical_uri(expected_root)
    bound = copy.deepcopy(sarif)
    for run in bound['runs']:
        if not isinstance(run, dict):
            return result.Failure('malformed SARIF run entry')
        if (
            'originalUriBaseIds' not in run
            or run['originalUriBaseIds'] is None
        ):
            run['originalUriBaseIds'] = {'%SRCROOT%': {'uri': root_uri}}
    return result.Success(bound)


def bind_sarif_files(
    sarif_path: Path,
    resolve_path: Path,
    checkout_root: Path,
    output_path: Path,
) -> io.IOResult[dict[str, Any], str]:
    """Load SARIF and resolve metadata, bind %SRCROOT%, and write JSON."""
    return io.IOResult.from_result(
        evidence.resolve_safe_path(checkout_root)
    ).bind(
        lambda safe_root: _bind_under_root(
            safe_root, sarif_path, resolve_path, output_path
        )
    )


def _bind_under_root(
    safe_root: Path, sarif_path: Path, resolve_path: Path, output_path: Path
) -> io.IOResult[dict[str, Any], str]:
    return io.IOResult.from_result(
        evidence.resolve_safe_path(sarif_path, (safe_root,))
    ).bind(
        lambda s_p: io.IOResult.from_result(
            evidence.resolve_safe_path(resolve_path, (safe_root,))
        ).bind(
            lambda r_p: io.IOResult.from_result(
                evidence.resolve_safe_path(output_path, (safe_root,))
            ).bind(
                lambda o_p: evidence.read_bytes_io(s_p).bind(
                    lambda s_raw: evidence.read_bytes_io(r_p).bind(
                        lambda r_raw: _transform_and_write(
                            safe_root, s_raw, r_raw, o_p
                        )
                    )
                )
            )
        )
    )


def _transform_and_write(
    safe_root: Path, s_raw: bytes, r_raw: bytes, out_path: Path
) -> io.IOResult[dict[str, Any], str]:
    bound_res = evidence.parse_json_bytes(s_raw).bind(
        lambda sarif: evidence.parse_json_bytes(r_raw).bind(
            lambda meta: bind_sarif_source_root(sarif, meta, str(safe_root))
        )
    )
    return io.IOResult.from_result(bound_res).bind(
        lambda bound: evidence.write_atomic_json(out_path, bound).map(
            lambda _: bound
        )
    )
