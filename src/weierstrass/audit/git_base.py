"""Fail-closed Git helpers for trusted-base verification."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from collections.abc import Iterable
from pathlib import Path

from returns import io, result

from . import DEFAULT_ROOTS

_ALLOWED_EXES = frozenset({'git', 'docker', 'lean', 'topos', 'crosshair'})
_REV_RE = re.compile(r'^[A-Za-z0-9._/@^{}~-]+$')


def _validate_command_args(args: list[str]) -> result.Result[list[str], str]:
    """Validate subprocess executable allowlist and reject NUL or bad -C."""
    if not args:
        return result.Failure('refusing empty subprocess command')
    exe = Path(args[0]).name
    if exe not in _ALLOWED_EXES and not exe.startswith('python'):
        return result.Failure(f'disallowed subprocess executable: {exe}')
    if any('\x00' in item for item in args):
        return result.Failure('refusing NUL byte in subprocess arguments')
    if (
        exe == 'git'
        and len(args) >= 3
        and args[1] == '-C'
        and args[2].startswith('-')
    ):
        return result.Failure(f'refusing option-like git root: {args[2]}')
    return result.Success(list(args))


def _validate_git_rev(rev: str) -> result.Result[str, str]:
    """Reject option-like or malformed Git revision expressions."""
    if not rev or rev.startswith('-') or not _REV_RE.fullmatch(rev):
        return result.Failure(f'invalid git revision: {rev}')
    return result.Success(rev)


@io.impure_safe
def _exec_subprocess(
    safe_args: list[str], work_dir: str | None, env: dict[str, str] | None
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        safe_args,
        cwd=work_dir,
        env=env,
        check=False,
        capture_output=True,
        shell=False,
    )


def run_command(
    args: list[str],
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
) -> io.IOResult[subprocess.CompletedProcess[bytes], str]:
    """Execute a subprocess command strictly without a shell."""
    work_dir = str(cwd) if cwd is not None else None
    return io.IOResult.from_result(_validate_command_args(args)).bind(
        lambda safe_args: _exec_subprocess(safe_args, work_dir, env).alt(str)
    )


def run_git(
    repo_root: Path, args: list[str]
) -> io.IOResult[subprocess.CompletedProcess[bytes], str]:
    """Run git against repo_root without invoking a shell."""
    cmd = ['git', '-C', str(repo_root.resolve()), *args]
    return run_command(cmd).alt(lambda err: f'failed to execute git: {err}')


def _parse_ls_tree_line(
    raw: bytes, rel_path: str
) -> result.Result[tuple[str, str, str], str]:
    text = raw.rstrip(b'\x00').decode('utf-8', errors='replace')
    if '\t' not in text:
        return result.Failure(f'malformed ls-tree entry for {rel_path}')
    header, _ = text.split('\t', 1)
    parts = header.split()
    if len(parts) != 3:
        return result.Failure(f'unexpected ls-tree header for {rel_path}')
    return result.Success((parts[0], parts[1], parts[2]))


@io.impure_safe
def _read_bytes(path: Path) -> bytes:
    return path.read_bytes()


def _read_regular_file(path: Path, rel_path: str) -> io.IOResult[bytes, str]:
    if path.is_symlink():
        return io.IOFailure(f'refusing symlink at {rel_path}')
    if not path.is_file():
        return io.IOFailure(f'missing regular file at {rel_path}')
    return _read_bytes(path).alt(str)


def _show_base_blob(
    repo_root: Path, rel_path: str, ls_out: bytes
) -> io.IOResult[tuple[bytes, str], str]:
    def _load(
        meta: tuple[str, str, str],
    ) -> io.IOResult[tuple[bytes, str], str]:
        mode, obj_type, oid = meta
        if obj_type != 'blob' or mode not in ('100644', '100755'):
            return io.IOFailure(
                f'base entry is not a regular blob for {rel_path}: '
                f'{mode} {obj_type}'
            )
        return run_git(repo_root, ['show', oid]).bind(
            lambda res: (
                io.IOSuccess((res.stdout, 'trusted-base'))
                if res.returncode == 0
                else io.IOFailure(
                    f'git show failed for {rel_path}: '
                    f"{res.stderr.decode('utf-8', errors='replace').strip()}"
                )
            )
        )

    return io.IOResult.from_result(_parse_ls_tree_line(ls_out, rel_path)).bind(
        _load
    )


def fetch_base_blob(
    repo_root: Path,
    base_rev: str,
    rel_path: str,
    allow_working_tree_fallback: bool = True,
) -> io.IOResult[tuple[bytes, str], str]:
    """Fetch a blob from base_rev via git ls-tree and git show."""

    def _on_ls(
        ls_res: subprocess.CompletedProcess[bytes],
    ) -> io.IOResult[tuple[bytes, str], str]:
        if ls_res.returncode != 0:
            detail = ls_res.stderr.decode('utf-8', errors='replace').strip()
            return io.IOFailure(f'git ls-tree failed for {rel_path}: {detail}')
        if not ls_res.stdout:
            if not allow_working_tree_fallback:
                return io.IOFailure(f'missing base object for {rel_path}')
            return _read_regular_file(repo_root / rel_path, rel_path).map(
                lambda data: (data, 'working-tree-fallback')
            )
        return _show_base_blob(repo_root, rel_path, ls_res.stdout)

    return io.IOResult.from_result(_validate_git_rev(base_rev)).bind(
        lambda safe_rev: run_git(
            repo_root, ['ls-tree', '-z', safe_rev, '--', rel_path]
        ).bind(_on_ls)
    )


def _decode_nul_paths(
    res: subprocess.CompletedProcess[bytes], label: str
) -> result.Result[list[str], str]:
    if res.returncode != 0:
        detail = res.stderr.decode('utf-8', errors='replace').strip()
        return result.Failure(f'{label}: {detail}')
    return result.Success(
        sorted(p.decode('utf-8') for p in res.stdout.split(b'\x00') if p)
    )


def list_changed_files(
    repo_root: Path, base_rev: str, head_rev: str
) -> io.IOResult[list[str], str]:
    """Return sorted repo-relative paths changed between base_rev and
    head_rev."""
    if base_rev == head_rev:
        return io.IOSuccess([])
    return io.IOResult.from_result(_validate_git_rev(base_rev)).bind(
        lambda b_rev: io.IOResult.from_result(
            _validate_git_rev(head_rev)
        ).bind(
            lambda h_rev: run_git(
                repo_root,
                [
                    'diff',
                    '-z',
                    '--name-only',
                    '--diff-filter=ACMRD',
                    b_rev,
                    h_rev,
                ],
            ).bind_result(
                lambda res: _decode_nul_paths(res, 'git diff listing failed')
            )
        )
    )


def list_changed_python_files(
    repo_root: Path, base_rev: str, head_rev: str
) -> io.IOResult[list[str], str]:
    """Return sorted repo-relative Python files changed between revisions."""
    if base_rev == head_rev:
        return run_git(
            repo_root, ['ls-files', '-z', '--', '*.py']
        ).bind_result(
            lambda res: _decode_nul_paths(res, 'git file listing failed').map(
                lambda items: [p for p in items if p.endswith('.py')]
            )
        )
    return io.IOResult.from_result(_validate_git_rev(base_rev)).bind(
        lambda b_rev: io.IOResult.from_result(
            _validate_git_rev(head_rev)
        ).bind(
            lambda h_rev: run_git(
                repo_root,
                [
                    'diff',
                    '-z',
                    '--name-only',
                    '--diff-filter=ACMR',
                    b_rev,
                    h_rev,
                ],
            ).bind_result(
                lambda res: _decode_nul_paths(
                    res, 'git file listing failed'
                ).map(lambda items: [p for p in items if p.endswith('.py')])
            )
        )
    )


def _iter_working_python_files(
    repo_root: Path, roots: Iterable[str]
) -> list[str]:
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


def _parse_rev_tree_pairs(stdout: bytes) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for raw in stdout.split(b'\x00'):
        if not raw:
            continue
        header, path_bytes = raw.decode('utf-8').split('\t', 1)
        if path_bytes.endswith('.py'):
            _, obj_type, oid = header.split()
            if obj_type == 'blob':
                pairs.append((path_bytes, oid))
    return sorted(pairs)


def _iter_rev_python_files(
    repo_root: Path, rev: str, roots: Iterable[str]
) -> io.IOResult[list[tuple[str, str]], str]:
    return io.IOResult.from_result(_validate_git_rev(rev)).bind(
        lambda safe_rev: run_git(
            repo_root, ['ls-tree', '-r', '-z', safe_rev, '--', *roots]
        ).bind_result(
            lambda res: (
                result.Success(_parse_rev_tree_pairs(res.stdout))
                if res.returncode == 0
                else result.Failure(
                    f'git ls-tree -r failed at {safe_rev}: '
                    f"{res.stderr.decode('utf-8', errors='replace').strip()}"
                )
            )
        )
    )


def _update_digest(digest: hashlib._Hash, rel: str, data: bytes) -> None:
    digest.update(f'{rel}:{hashlib.sha256(data).hexdigest()}\n'.encode())


def _digest_working_tree(
    repo_root: Path, roots: tuple[str, ...]
) -> io.IOResult[str, str]:
    digest = hashlib.sha256()
    files = _iter_working_python_files(repo_root, roots)

    def _step(rel: str) -> io.IOResult[None, str]:
        return _read_regular_file(repo_root / rel, rel).map(
            lambda data: _update_digest(digest, rel, data)
        )

    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for rel in files:

        def _next(_prev: None, r: str = rel) -> io.IOResult[None, str]:
            return _step(r)

        acc = acc.bind(_next)
    return acc.map(lambda _: digest.hexdigest())


def _digest_rev_tree(
    repo_root: Path, rev: str, roots: tuple[str, ...]
) -> io.IOResult[str, str]:
    def _hash_pairs(pairs: list[tuple[str, str]]) -> io.IOResult[str, str]:
        digest = hashlib.sha256()

        def _handle_blob(
            rel: str, res: subprocess.CompletedProcess[bytes]
        ) -> io.IOResult[None, str]:
            if res.returncode != 0:
                return io.IOFailure(f'git show failed for {rel} at {rev}')
            _update_digest(digest, rel, res.stdout)
            return io.IOSuccess(None)

        def _step(rel: str, oid: str) -> io.IOResult[None, str]:
            return run_git(repo_root, ['show', oid]).bind(
                lambda res: _handle_blob(rel, res)
            )

        acc: io.IOResult[None, str] = io.IOSuccess(None)
        for rel, oid in pairs:

            def _next(
                _prev: None, r: str = rel, o: str = oid
            ) -> io.IOResult[None, str]:
                return _step(r, o)

            acc = acc.bind(_next)
        return acc.map(lambda _: digest.hexdigest())

    return _iter_rev_python_files(repo_root, rev, roots).bind(_hash_pairs)


def compute_python_tree_digest(
    repo_root: Path,
    rev: str | None = None,
    roots: tuple[str, ...] = DEFAULT_ROOTS,
) -> io.IOResult[str, str]:
    """Compute deterministic SHA-256 over sorted (rel_path, sha256(bytes))."""
    if rev is None:
        return _digest_working_tree(repo_root, roots)
    return _digest_rev_tree(repo_root, rev, roots)


def _read_index_meta(
    repo_root: Path, rel_path: str
) -> io.IOResult[tuple[str, str], str]:
    def _parse(
        idx_res: subprocess.CompletedProcess[bytes],
    ) -> result.Result[tuple[str, str], str]:
        if idx_res.returncode != 0 or not idx_res.stdout:
            return result.Failure(f'index entry unavailable for {rel_path}')
        idx_meta = (
            idx_res.stdout.rstrip(b'\x00')
            .decode('utf-8')
            .split('\t', 1)[0]
            .split()
        )
        if len(idx_meta) != 3:
            return result.Failure(f'malformed index entry for {rel_path}')
        return result.Success((idx_meta[0], idx_meta[1]))

    return run_git(
        repo_root, ['ls-files', '--stage', '-z', '--', rel_path]
    ).bind_result(_parse)


def _load_head_blob(
    repo_root: Path, rel_path: str, meta: tuple[str, str, str]
) -> io.IOResult[tuple[str, str, bytes], str]:
    if meta[1] != 'blob':
        return io.IOFailure(f'HEAD entry is not a blob for {rel_path}')

    def _on_blob(
        blob: subprocess.CompletedProcess[bytes],
    ) -> io.IOResult[tuple[str, str, bytes], str]:
        if blob.returncode != 0:
            return io.IOFailure(f'cannot read HEAD blob for {rel_path}')
        return io.IOSuccess((meta[0], meta[2], blob.stdout))

    return run_git(repo_root, ['show', meta[2]]).bind(_on_blob)


def _read_head_state(
    repo_root: Path, rel_path: str
) -> io.IOResult[tuple[str, str, bytes], str]:
    def _after_ls(
        ls_head: subprocess.CompletedProcess[bytes],
    ) -> io.IOResult[tuple[str, str, bytes], str]:
        if ls_head.returncode != 0 or not ls_head.stdout:
            return io.IOFailure(f'HEAD blob unavailable for {rel_path}')
        return io.IOResult.from_result(
            _parse_ls_tree_line(ls_head.stdout, rel_path)
        ).bind(lambda meta: _load_head_blob(repo_root, rel_path, meta))

    return run_git(repo_root, ['ls-tree', '-z', 'HEAD', '--', rel_path]).bind(
        _after_ls
    )


def get_head_and_index_file_state(
    repo_root: Path, rel_path: str
) -> io.IOResult[dict[str, str], str]:
    """Inspect HEAD blob, index entry, and working-tree regular file state."""
    return _read_head_state(repo_root, rel_path).bind(
        lambda head: _read_index_meta(repo_root, rel_path).bind(
            lambda idx: _read_regular_file(repo_root / rel_path, rel_path).map(
                lambda work: {
                    'head_mode': head[0],
                    'head_oid': head[1],
                    'head_sha256': hashlib.sha256(head[2]).hexdigest(),
                    'index_mode': idx[0],
                    'index_oid': idx[1],
                    'working_sha256': hashlib.sha256(work).hexdigest(),
                }
            )
        )
    )
