"""Lean 4 kernel discovery, compilation, and manifest execution helpers."""

from __future__ import annotations

import os
import shutil
import tempfile
from collections import abc
from pathlib import Path

from returns import io

from . import asymptotic_expr, git_base

LeanRunner = abc.Callable[[Path, str, str], io.IOResult[tuple[bool, str], str]]


def find_lean_binary() -> str | None:
    """Locate the Lean 4 kernel binary via LEAN_BIN, PATH, or user install."""
    env_bin = os.environ.get('LEAN_BIN', '').strip()
    if env_bin and Path(env_bin).is_file():
        return env_bin
    on_path = shutil.which('lean')
    if on_path:
        return on_path
    local_bin = Path.home() / '.local/bin/lean'
    return str(local_bin) if local_bin.is_file() else None


def _interpret_lean_result(code: int, raw: bytes) -> tuple[bool, str]:
    out = raw.decode('utf-8', errors='replace').strip()
    if code != 0 or asymptotic_expr.has_forbidden_kernel_tokens(out, False):
        return False, f'Lean proof verification failed: {out}'
    return True, 'ok'


def _exec_lean_verify(
    lean_bin: str, tmp_dir: Path, manifest: Path, lib_stdout: bytes
) -> io.IOResult[tuple[bool, str], str]:
    libdir = lib_stdout.decode('utf-8', errors='replace').strip()
    lean_path = f'{tmp_dir}{os.pathsep}{libdir}' if libdir else str(tmp_dir)
    env = {**os.environ, 'LEAN_PATH': lean_path}
    return git_base.run_command(
        [lean_bin, str(manifest)], cwd=tmp_dir, env=env
    ).map(
        lambda proc: _interpret_lean_result(
            proc.returncode, proc.stderr + proc.stdout
        )
    )


def _run_lean_manifest(
    lean_bin: str, tmp_dir: Path, manifest_text: str
) -> io.IOResult[tuple[bool, str], str]:
    manifest = tmp_dir / 'VerifyManifest.lean'
    manifest.write_text(manifest_text, encoding='utf-8')
    return git_base.run_command([lean_bin, '--print-libdir']).bind(
        lambda lib_proc: _exec_lean_verify(
            lean_bin, tmp_dir, manifest, lib_proc.stdout
        )
    )


def _compile_and_check_lean(
    lean_bin: str, repo_root: Path, kernel_rel: str, manifest_text: str
) -> io.IOResult[tuple[bool, str], str]:
    kernel_path = repo_root / kernel_rel
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        pkg_dir = tmp_dir / 'TimeSpace'
        pkg_dir.mkdir(parents=True)
        olean = pkg_dir / 'Asymptotic.olean'
        build_res = git_base.run_command(
            [lean_bin, '-o', str(olean), str(kernel_path)], cwd=repo_root
        )
        return build_res.bind(
            lambda proc: (
                io.IOSuccess(
                    (
                        False,
                        'Lean kernel compile failed: '
                        + (proc.stderr + proc.stdout)
                        .decode('utf-8', errors='replace')
                        .strip(),
                    )
                )
                if proc.returncode != 0
                else _run_lean_manifest(lean_bin, tmp_dir, manifest_text)
            )
        )


def default_lean_runner(
    repo_root: Path, kernel_rel: str, manifest_text: str
) -> io.IOResult[tuple[bool, str], str]:
    """Compile TimeSpace.Asymptotic and verify manifest_text with Lean 4."""
    lean_bin = find_lean_binary()
    if lean_bin is None:
        return io.IOSuccess((False, 'lean kernel binary not found'))
    return _compile_and_check_lean(
        lean_bin, repo_root, kernel_rel, manifest_text
    )
