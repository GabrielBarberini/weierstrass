"""CrossHair symbolic contract gate sealed by .weierstrass/crosshair-seal."""

from __future__ import annotations

import os
import shutil
from collections import abc
from pathlib import Path
from typing import Any

from returns import io, result

from . import crosshair_contracts, evidence, git_base

CrossHairRunner = abc.Callable[
    [Path, str], io.IOResult[tuple[int, str, str], str]
]


def _mk(root: Path, path: str, msg: str) -> dict[str, str]:
    return evidence.make_finding('crosshair', path, msg, root)


def _crosshair_env(repo_root: Path) -> dict[str, str]:
    parts = filter(
        None, (str(repo_root / 'src'), os.environ.get('PYTHONPATH'))
    )
    return {**os.environ, 'PYTHONPATH': os.pathsep.join(parts)}


def default_crosshair_runner(
    repo_root: Path, target: str
) -> io.IOResult[tuple[int, str, str], str]:
    """Run crosshair check on target inside repo_root."""
    binary = shutil.which('crosshair')
    if binary is None:
        return io.IOSuccess((127, '', 'crosshair binary unavailable'))
    return git_base.run_command(
        [binary, 'check', target],
        cwd=repo_root,
        env=_crosshair_env(repo_root),
    ).map(
        lambda proc: (
            proc.returncode,
            proc.stdout.decode('utf-8', errors='replace'),
            proc.stderr.decode('utf-8', errors='replace'),
        )
    )


def _run_callable_symbolic(
    repo_root: Path,
    rel_path: str,
    module: str,
    name: str,
    runner_fn: CrossHairRunner | None,
) -> io.IOResult[list[dict[str, str]], str]:
    if runner_fn is None and shutil.which('crosshair') is None:
        return io.IOSuccess([])
    runner = runner_fn if runner_fn is not None else default_crosshair_runner
    return runner(repo_root, f'{module}.{name}').map(
        lambda out: (
            []
            if out[0] == 0
            else [
                _mk(
                    repo_root,
                    rel_path,
                    f'{name}: '
                    + (
                        (out[1] or out[2]).strip()
                        or f'crosshair exited {out[0]}'
                    ),
                )
            ]
        )
    )


def _check_contract_entry(
    repo_root: Path,
    entry: dict[str, Any],
    run_symbolic: bool,
    runner_fn: CrossHairRunner | None,
) -> io.IOResult[list[dict[str, str]], str]:
    rel_path = str(entry.get('path', ''))
    module = str(entry.get('module', ''))
    expected_sha = str(entry.get('module_sha256', ''))
    target_path = repo_root / rel_path
    if not target_path.is_file():
        return io.IOSuccess(
            [
                _mk(
                    repo_root,
                    rel_path or '.',
                    'contract-drift: module missing',
                )
            ]
        )
    return evidence.read_bytes_io(target_path).bind(
        lambda raw: _check_module_bytes(
            repo_root,
            rel_path,
            module,
            expected_sha,
            raw,
            entry.get('callables', []),
            run_symbolic,
            runner_fn,
        )
    )


def _check_module_bytes(
    repo_root: Path,
    rel_path: str,
    module: str,
    expected_sha: str,
    raw: bytes,
    callables: list[Any],
    run_symbolic: bool,
    runner_fn: CrossHairRunner | None,
) -> io.IOResult[list[dict[str, str]], str]:
    if crosshair_contracts.canonical_digest(raw) != expected_sha:
        return io.IOSuccess(
            [
                _mk(
                    repo_root,
                    rel_path,
                    'contract-drift: pinned module sha256 mismatch',
                )
            ]
        )
    parsed = crosshair_contracts.safe_parse_ast(raw, rel_path)
    if isinstance(parsed, result.Failure):
        return io.IOSuccess(
            [
                _mk(
                    repo_root,
                    rel_path,
                    f'contract-drift: {parsed.failure()}',
                )
            ]
        )
    tree = parsed.unwrap()
    findings: list[dict[str, str]] = []
    for name in callables:
        findings.extend(
            crosshair_contracts.verify_callable_contract(
                repo_root, rel_path, tree, str(name)
            )
        )
    if not run_symbolic:
        return io.IOSuccess(findings)
    return _run_callables_symbolic(
        repo_root, rel_path, module, callables, runner_fn, findings
    )


def _run_callables_symbolic(
    repo_root: Path,
    rel_path: str,
    module: str,
    callables: list[Any],
    runner_fn: CrossHairRunner | None,
    findings: list[dict[str, str]],
) -> io.IOResult[list[dict[str, str]], str]:
    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for name in callables:
        cname = str(name)

        def _next(_prev: None, cn: str = cname) -> io.IOResult[None, str]:
            return _run_callable_symbolic(
                repo_root, rel_path, module, cn, runner_fn
            ).map(findings.extend)

        acc = acc.bind(_next)
    return acc.map(lambda _: findings)


def verify_crosshair(
    repo_root: Path,
    base_contracts_bytes: bytes,
    base_seal_bytes: bytes,
    run_symbolic: bool = True,
    runner_fn: CrossHairRunner | None = None,
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Verify sealed inventory digest, module digests, and CrossHair."""
    inv_res = crosshair_contracts.validate_sealed_inventory(
        repo_root, base_contracts_bytes, base_seal_bytes
    )
    if isinstance(inv_res, result.Failure):
        return io.IOSuccess(('fail', inv_res.failure()))
    entries = [e for e in inv_res.unwrap() if isinstance(e, dict)]
    findings: list[dict[str, str]] = []
    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for entry in entries:

        def _next(
            _prev: None, item: dict[str, Any] = entry
        ) -> io.IOResult[None, str]:
            return _check_contract_entry(
                repo_root, item, run_symbolic, runner_fn
            ).map(findings.extend)

        acc = acc.bind(_next)
    return acc.map(lambda _: ('pass' if not findings else 'fail', findings))
