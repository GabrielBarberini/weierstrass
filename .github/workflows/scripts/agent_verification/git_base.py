"""Fail-closed Git helpers for trusted-base verification."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path

_ALLOWED_EXES = frozenset({'git', 'docker', 'lean', 'topos', 'crosshair'})
_REV_RE = re.compile(r'^[A-Za-z0-9._/@^{}~-]+$')


class TrustedBaseError(RuntimeError):
    """Raised when trusted-base Git inspection cannot complete safely."""


def _validate_command_args(args: list[str]) -> list[str]:
    """
    Validate subprocess executable allowlist and reject NUL or option-like git
    -C paths.
    """
    if not args:
        raise TrustedBaseError('refusing empty subprocess command')
    exe = Path(args[0]).name
    if exe not in _ALLOWED_EXES and not exe.startswith('python'):
        raise TrustedBaseError(f'disallowed subprocess executable: {exe}')
    if any('\x00' in item for item in args):
        raise TrustedBaseError('refusing NUL byte in subprocess arguments')
    if (
        exe == 'git'
        and len(args) >= 3
        and args[1] == '-C'
        and args[2].startswith('-')
    ):
        raise TrustedBaseError(f'refusing option-like git root: {args[2]}')
    return list(args)


def _validate_git_rev(rev: str) -> str:
    """Reject option-like or malformed Git revision expressions."""
    if not rev or rev.startswith('-') or not _REV_RE.fullmatch(rev):
        raise TrustedBaseError(f'invalid git revision: {rev}')
    return rev


def run_command(
    args: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    """Execute a subprocess command strictly without a shell."""
    safe_args = _validate_command_args(args)
    work_dir = str(cwd) if cwd is not None else None
    return subprocess.run(
        safe_args,
        cwd=work_dir,
        env=env,
        check=False,
        capture_output=True,
        shell=False,
    )


def run_git(
    repo_root: Path, args: list[str]
) -> subprocess.CompletedProcess[bytes]:
    """Run git against repo_root without invoking a shell."""
    safe_root = str(repo_root.resolve())
    cmd = ['git', '-C', safe_root, *args]
    try:
        return run_command(cmd)
    except OSError as exc:
        raise TrustedBaseError(f'failed to execute git: {exc}') from exc


def _parse_ls_tree_line(raw: bytes, rel_path: str) -> tuple[str, str, str]:
    """Parse a single NUL-terminated git ls-tree -z entry."""
    text = raw.rstrip(b'\x00').decode('utf-8', errors='replace')
    if '\t' not in text:
        raise TrustedBaseError(f'malformed ls-tree entry for {rel_path}')
    header, _ = text.split('\t', 1)
    parts = header.split()
    if len(parts) != 3:
        raise TrustedBaseError(f'unexpected ls-tree header for {rel_path}')
    return parts[0], parts[1], parts[2]


def _read_regular_file(path: Path, rel_path: str) -> bytes:
    """Read a symlink-free regular working-tree file."""
    if path.is_symlink():
        raise TrustedBaseError(f'refusing symlink at {rel_path}')
    if not path.is_file():
        raise TrustedBaseError(f'missing regular file at {rel_path}')
    return path.read_bytes()


def fetch_base_blob(
    repo_root: Path,
    base_rev: str,
    rel_path: str,
    allow_working_tree_fallback: bool = True,
) -> tuple[bytes, str]:
    """Fetch a blob from base_rev via git ls-tree and git show."""
    safe_rev = _validate_git_rev(base_rev)
    ls_res = run_git(repo_root, ['ls-tree', '-z', safe_rev, '--', rel_path])
    if ls_res.returncode != 0:
        detail = ls_res.stderr.decode('utf-8', errors='replace').strip()
        raise TrustedBaseError(f'git ls-tree failed for {rel_path}: {detail}')
    if not ls_res.stdout:
        if not allow_working_tree_fallback:
            raise TrustedBaseError(f'missing base object for {rel_path}')
        return (
            _read_regular_file(repo_root / rel_path, rel_path),
            'working-tree-fallback',
        )
    mode, obj_type, oid = _parse_ls_tree_line(ls_res.stdout, rel_path)
    if obj_type != 'blob' or mode not in ('100644', '100755'):
        raise TrustedBaseError(
            f'base entry is not a regular blob for {rel_path}: '
            f'{mode} {obj_type}'
        )
    show_res = run_git(repo_root, ['show', oid])
    if show_res.returncode != 0:
        detail = show_res.stderr.decode('utf-8', errors='replace').strip()
        raise TrustedBaseError(f'git show failed for {rel_path}: {detail}')
    return show_res.stdout, 'trusted-base'


def list_changed_files(
    repo_root: Path, base_rev: str, head_rev: str
) -> list[str]:
    """Return sorted repo-relative paths changed between base_rev and
    head_rev."""
    if base_rev == head_rev:
        return []
    res = run_git(
        repo_root,
        [
            'diff',
            '-z',
            '--name-only',
            '--diff-filter=ACMRD',
            _validate_git_rev(base_rev),
            _validate_git_rev(head_rev),
        ],
    )
    if res.returncode != 0:
        detail = res.stderr.decode('utf-8', errors='replace').strip()
        raise TrustedBaseError(f'git diff listing failed: {detail}')
    return sorted(p.decode('utf-8') for p in res.stdout.split(b'\x00') if p)


def list_changed_python_files(
    repo_root: Path, base_rev: str, head_rev: str
) -> list[str]:
    """Return sorted repo-relative Python files changed between base_rev and
    head_rev."""
    if base_rev == head_rev:
        res = run_git(repo_root, ['ls-files', '-z', '--', '*.py'])
    else:
        res = run_git(
            repo_root,
            [
                'diff',
                '-z',
                '--name-only',
                '--diff-filter=ACMR',
                _validate_git_rev(base_rev),
                _validate_git_rev(head_rev),
            ],
        )
    if res.returncode != 0:
        detail = res.stderr.decode('utf-8', errors='replace').strip()
        raise TrustedBaseError(f'git file listing failed: {detail}')
    entries = [p.decode('utf-8') for p in res.stdout.split(b'\x00') if p]
    return sorted(p for p in entries if p.endswith('.py'))


def _iter_working_python_files(
    repo_root: Path, roots: Iterable[str]
) -> list[str]:
    """Collect sorted repo-relative .py files under roots from working tree."""
    found: list[str] = []
    for root in roots:
        base = repo_root / root
        if not base.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d != '__pycache__')
            for name in sorted(filenames):
                if name.endswith('.py'):
                    full = Path(dirpath) / name
                    found.append(full.relative_to(repo_root).as_posix())
    return sorted(set(found))


def _iter_rev_python_files(
    repo_root: Path, rev: str, roots: Iterable[str]
) -> list[tuple[str, str]]:
    """Collect sorted (rel_path, oid) for .py blobs under roots at rev."""
    res = run_git(
        repo_root,
        ['ls-tree', '-r', '-z', _validate_git_rev(rev), '--', *roots],
    )
    if res.returncode != 0:
        detail = res.stderr.decode('utf-8', errors='replace').strip()
        raise TrustedBaseError(f'git ls-tree -r failed at {rev}: {detail}')
    pairs: list[tuple[str, str]] = []
    for raw in res.stdout.split(b'\x00'):
        if not raw:
            continue
        header, path_bytes = raw.decode('utf-8').split('\t', 1)
        if path_bytes.endswith('.py'):
            _, obj_type, oid = header.split()
            if obj_type == 'blob':
                pairs.append((path_bytes, oid))
    return sorted(pairs)


def compute_python_tree_digest(
    repo_root: Path,
    rev: str | None = None,
    roots: tuple[str, ...] = ('src', '.github/workflows/scripts'),
) -> str:
    """Compute a deterministic SHA-256 over sorted (rel_path, sha256(bytes))
    entries."""
    digest = hashlib.sha256()
    if rev is None:
        for rel in _iter_working_python_files(repo_root, roots):
            file_hash = hashlib.sha256(
                _read_regular_file(repo_root / rel, rel)
            ).hexdigest()
            digest.update(f'{rel}:{file_hash}\n'.encode())
        return digest.hexdigest()
    for rel, oid in _iter_rev_python_files(repo_root, rev, roots):
        show_res = run_git(repo_root, ['show', oid])
        if show_res.returncode != 0:
            raise TrustedBaseError(f'git show failed for {rel} at {rev}')
        file_hash = hashlib.sha256(show_res.stdout).hexdigest()
        digest.update(f'{rel}:{file_hash}\n'.encode())
    return digest.hexdigest()


def get_head_and_index_file_state(
    repo_root: Path, rel_path: str
) -> dict[str, str]:
    """Inspect HEAD blob, index entry, and working-tree regular file state."""
    ls_head = run_git(repo_root, ['ls-tree', '-z', 'HEAD', '--', rel_path])
    if ls_head.returncode != 0 or not ls_head.stdout:
        raise TrustedBaseError(f'HEAD blob unavailable for {rel_path}')
    head_mode, head_type, head_oid = _parse_ls_tree_line(
        ls_head.stdout, rel_path
    )
    if head_type != 'blob':
        raise TrustedBaseError(f'HEAD entry is not a blob for {rel_path}')
    head_blob = run_git(repo_root, ['show', head_oid])
    if head_blob.returncode != 0:
        raise TrustedBaseError(f'cannot read HEAD blob for {rel_path}')
    idx_res = run_git(repo_root, ['ls-files', '--stage', '-z', '--', rel_path])
    if idx_res.returncode != 0 or not idx_res.stdout:
        raise TrustedBaseError(f'index entry unavailable for {rel_path}')
    idx_meta = (
        idx_res.stdout.rstrip(b'\x00')
        .decode('utf-8')
        .split('\t', 1)[0]
        .split()
    )
    if len(idx_meta) != 3:
        raise TrustedBaseError(f'malformed index entry for {rel_path}')
    work_bytes = _read_regular_file(repo_root / rel_path, rel_path)
    return {
        'head_mode': head_mode,
        'head_oid': head_oid,
        'head_sha256': hashlib.sha256(head_blob.stdout).hexdigest(),
        'index_mode': idx_meta[0],
        'index_oid': idx_meta[1],
        'working_sha256': hashlib.sha256(work_bytes).hexdigest(),
    }
