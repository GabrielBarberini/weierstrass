"""Deterministic evidence serialization and redaction helpers."""

from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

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
    """Build a canonical finding dict with exact {tool, path, message} keys."""
    return {
        'tool': tool,
        'path': normalize_rel_path(path, repo_root),
        'message': redact_text(message, repo_root),
    }


def dump_compact_json(
    payload: Any, max_bytes: int = MAX_COMPACT_JSON_BYTES
) -> bytes:
    """Serialize payload as compact sorted-key UTF-8 JSON with one final
    newline."""
    encoded = (
        json.dumps(payload, sort_keys=True, separators=(',', ':')) + '\n'
    ).encode('utf-8')
    if len(encoded) >= max_bytes:
        raise ValueError(
            'compact JSON payload exceeds budget '
            f'({len(encoded)} >= {max_bytes})'
        )
    return encoded


def resolve_safe_path(path: Path, extra_roots: tuple[Path, ...] = ()) -> Path:
    """Resolve path and verify containment within cwd, tempdir, or
    extra_roots."""
    resolved = path.resolve()
    allowed = (
        Path.cwd().resolve(),
        Path(tempfile.gettempdir()).resolve(),
        *(root.resolve() for root in extra_roots),
    )
    if any(resolved.is_relative_to(root) for root in allowed):
        return resolved
    raise ValueError(f'path escapes allowed roots: {path}')


def write_atomic_json(path: Path, payload: Any, compact: bool = False) -> None:
    """Atomically write JSON via a sibling temporary file and os.replace."""
    safe_path = resolve_safe_path(path)
    safe_path.parent.mkdir(parents=True, exist_ok=True)
    if compact:
        data = dump_compact_json(payload)
    else:
        data = (json.dumps(payload, indent=2, sort_keys=True) + '\n').encode(
            'utf-8'
        )
    fd, tmp_name = tempfile.mkstemp(
        prefix='.tmp-', suffix='.json', dir=str(safe_path.parent)
    )
    try:
        with os.fdopen(fd, 'wb') as handle:
            handle.write(data)
        os.replace(tmp_name, safe_path)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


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
