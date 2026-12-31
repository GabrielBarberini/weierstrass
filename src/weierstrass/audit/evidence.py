"""Deterministic evidence serialization, redaction, and safe IO helpers."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from returns import io, result

from .. import models
from . import POLICY_VERSION, SCHEMA_VERSION

MAX_COMPACT_JSON_BYTES = 2_000_000
_SECRET_PATTERNS = (
    re.compile(r'gh[pousr]_\w{20,}', re.ASCII),
    re.compile(r'sk-[A-Za-z0-9_-]{20,}'),
    re.compile(r'AKIA[0-9A-Z]{16}'),
    re.compile(r'(?i)bearer\s+[a-z0-9._~+/=-]{16,}'),
)


def normalize_rel_path(path: str | Path, repo_root: Path) -> str:
    """Convert a path into a forward-slash repo-relative string."""
    raw = str(path).replace('\\', '/')
    root_str = str(repo_root.resolve()).replace('\\', '/').rstrip('/')
    raw_root = str(repo_root).replace('\\', '/').rstrip('/')
    for prefix in (root_str, raw_root):
        if prefix and raw.startswith(prefix + '/'):
            raw = raw[len(prefix) + 1 :]
    while raw.startswith('./'):
        raw = raw[2:]
    return raw or '.'


def redact_text(text: str, repo_root: Path) -> str:
    """Strip absolute repo prefixes and redact common credential shapes."""
    cleaned = text.replace('\\', '/')
    for prefix in (str(repo_root.resolve()), str(repo_root)):
        norm = prefix.replace('\\', '/').rstrip('/')
        if norm:
            cleaned = cleaned.replace(norm + '/', '').replace(norm, '<repo>')
    for pattern in _SECRET_PATTERNS:
        cleaned = pattern.sub('<redacted>', cleaned)
    return cleaned


def make_finding(
    tool: str, path: str, message: str, repo_root: Path
) -> dict[str, str]:
    """Build a canonical finding dict validated by models.AuditFinding."""
    norm_path = normalize_rel_path(path, repo_root) or '.'
    safe_msg = redact_text(message, repo_root) or tool
    finding = models.AuditFinding(tool=tool, path=norm_path, message=safe_msg)
    return finding.model_dump(mode='json')


@result.safe
def _safe_parse_json_bytes(raw: bytes) -> Any:
    return json.loads(raw.decode('utf-8'))


def parse_json_bytes(raw: bytes) -> result.Result[Any, str]:
    """Decode UTF-8 JSON bytes inside a Result container."""
    return _safe_parse_json_bytes(raw).alt(str)


@io.impure_safe
def _safe_read_bytes(path: Path) -> bytes:
    return path.read_bytes()


def read_bytes_io(path: Path) -> io.IOResult[bytes, str]:
    """Read raw bytes from a file inside an IOResult container."""
    return _safe_read_bytes(path).alt(str)


def dump_compact_json(
    payload: Any, max_bytes: int = MAX_COMPACT_JSON_BYTES
) -> result.Result[bytes, str]:
    """Serialize payload as compact sorted-key UTF-8 JSON with one newline."""
    encoded = (
        json.dumps(payload, sort_keys=True, separators=(',', ':')) + '\n'
    ).encode('utf-8')
    if len(encoded) >= max_bytes:
        return result.Failure(
            'compact JSON payload exceeds budget '
            f'({len(encoded)} >= {max_bytes})'
        )
    return result.Success(encoded)


def resolve_safe_path(
    path: Path, extra_roots: tuple[Path, ...] = ()
) -> result.Result[Path, str]:
    """Resolve path and verify containment within cwd, tempdir, or
    extra_roots."""
    resolved = path.resolve()
    allowed = (
        Path.cwd().resolve(),
        Path(tempfile.gettempdir()).resolve(),
        *(root.resolve() for root in extra_roots),
    )
    if any(resolved.is_relative_to(root) for root in allowed):
        return result.Success(resolved)
    return result.Failure(f'path escapes allowed roots: {path}')


def _encode_json_bytes(
    payload: Any, compact: bool
) -> result.Result[bytes, str]:
    if compact:
        return dump_compact_json(payload)
    encoded = (json.dumps(payload, indent=2, sort_keys=True) + '\n').encode(
        'utf-8'
    )
    return result.Success(encoded)


@io.impure_safe
def _write_temp_and_replace(safe_path: Path, data: bytes) -> None:
    safe_path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix='.tmp-', suffix='.json', dir=str(safe_path.parent)
    )
    with os.fdopen(fd, 'wb') as handle:
        handle.write(data)
    os.replace(tmp_name, safe_path)


def write_atomic_json(
    path: Path, payload: Any, compact: bool = False
) -> io.IOResult[None, str]:
    """Atomically write JSON via a sibling temporary file and os.replace."""
    return io.IOResult.from_result(resolve_safe_path(path)).bind(
        lambda safe_path: io.IOResult.from_result(
            _encode_json_bytes(payload, compact)
        ).bind(lambda data: _write_temp_and_replace(safe_path, data).alt(str))
    )


def build_verification_report(
    base_revision: str,
    head_revision: str,
    findings: list[dict[str, str]],
    scope: dict[str, Any],
    tools: dict[str, Any],
    action: str,
) -> dict[str, Any]:
    """Construct the canonical agent-verification.json evidence document."""
    sorted_findings = sorted(
        findings,
        key=lambda item: (item['tool'], item['path'], item['message']),
    )
    return {
        'schema_version': SCHEMA_VERSION,
        'policy_version': POLICY_VERSION,
        'base_revision': base_revision,
        'head_revision': head_revision,
        'findings': sorted_findings,
        'scope': scope,
        'tools': tools,
        'action': action,
    }
