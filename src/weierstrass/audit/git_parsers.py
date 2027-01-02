"""Pure Git output parsers, tree walkers, and digest helpers."""

from __future__ import annotations

import hashlib
import os
from collections import abc
from pathlib import Path

from returns import result


def is_bad_git_root(exe: str, args: list[str]) -> bool:
    """Return True when git -C receives an option-like directory argument."""
    return (
        exe == 'git'
        and len(args) >= 3
        and args[1] == '-C'
        and args[2].startswith('-')
    )


def parse_ls_tree_line(
    raw: bytes, rel_path: str
) -> result.Result[tuple[str, str, str], str]:
    """Parse one NUL-terminated git ls-tree record into (mode, type, oid)."""
    text = raw.rstrip(b'\x00').decode('utf-8', errors='replace')
    if '\t' not in text:
        return result.Failure(f'malformed ls-tree entry for {rel_path}')
    header, _ = text.split('\t', 1)
    parts = header.split()
    if len(parts) != 3:
        return result.Failure(f'unexpected ls-tree header for {rel_path}')
    return result.Success((parts[0], parts[1], parts[2]))


def decode_nul_paths(
    returncode: int, stdout: bytes, stderr: bytes, label: str
) -> result.Result[list[str], str]:
    """Decode NUL-separated git path output or format failure detail."""
    if returncode != 0:
        detail = stderr.decode('utf-8', errors='replace').strip()
        return result.Failure(f'{label}: {detail}')
    return result.Success(
        sorted(p.decode('utf-8') for p in stdout.split(b'\x00') if p)
    )


def _dir_python_files(
    repo_root: Path, dirpath: str, filenames: list[str]
) -> list[str]:
    base = Path(dirpath)
    return [
        (base / name).relative_to(repo_root).as_posix()
        for name in sorted(filenames)
        if name.endswith('.py')
    ]


def _walk_root_python_files(repo_root: Path, root: str) -> list[str]:
    base = repo_root / root
    if not base.exists():
        return []
    found: list[str] = []
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d != '__pycache__')
        found.extend(_dir_python_files(repo_root, dirpath, filenames))
    return found


def iter_working_python_files(
    repo_root: Path, roots: abc.Iterable[str]
) -> list[str]:
    """Collect sorted repo-relative working-tree Python files under roots."""
    found: list[str] = []
    for root in roots:
        found.extend(_walk_root_python_files(repo_root, root))
    return sorted(set(found))


def _parse_tree_entry(raw: bytes) -> tuple[str, str] | None:
    if not raw:
        return None
    header, path_bytes = raw.decode('utf-8').split('\t', 1)
    if not path_bytes.endswith('.py'):
        return None
    _, obj_type, oid = header.split()
    return (path_bytes, oid) if obj_type == 'blob' else None


def parse_rev_tree_pairs(stdout: bytes) -> list[tuple[str, str]]:
    """Extract sorted (rel_path, oid) Python blob pairs from git ls-tree."""
    pairs = [
        entry
        for raw in stdout.split(b'\x00')
        if (entry := _parse_tree_entry(raw)) is not None
    ]
    return sorted(pairs)


def update_digest(digest: hashlib._Hash, rel: str, data: bytes) -> None:
    """Mix one repo-relative file path and its SHA-256 into digest."""
    digest.update(f'{rel}:{hashlib.sha256(data).hexdigest()}\n'.encode())
