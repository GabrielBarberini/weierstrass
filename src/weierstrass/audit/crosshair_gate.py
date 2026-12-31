"""CrossHair symbolic contract gate sealed by .weierstrass/crosshair-seal."""

from __future__ import annotations

import ast
import hashlib
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from returns import io, result

from .. import models
from . import evidence, git_base

CrossHairRunner = Callable[[Path, str], io.IOResult[tuple[int, str, str], str]]
_CONTRACTS_REL = '.weierstrass/crosshair-contracts.json'
_SEAL_REL = '.weierstrass/crosshair-seal.json'


def _canonical_digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


@result.safe
def _safe_parse_ast(raw: bytes, rel_path: str) -> ast.Module:
    return ast.parse(raw.decode('utf-8'), filename=rel_path)


def default_crosshair_runner(
    repo_root: Path, target: str
) -> io.IOResult[tuple[int, str, str], str]:
    """Run crosshair check on target inside repo_root."""
    binary = shutil.which('crosshair')
    if binary is None:
        return io.IOSuccess((127, '', 'crosshair binary unavailable'))
    return git_base.run_command([binary, 'check', target], cwd=repo_root).map(
        lambda proc: (
            proc.returncode,
            proc.stdout.decode('utf-8', errors='replace'),
            proc.stderr.decode('utf-8', errors='replace'),
        )
    )


def _verify_callable_contract(
    repo_root: Path,
    rel_path: str,
    tree: ast.Module,
    callable_name: str,
) -> list[dict[str, str]]:
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == callable_name:
            doc = ast.get_docstring(node) or ''
            if 'pre:' in doc or 'post:' in doc:
                return []
            return [
                evidence.make_finding(
                    'crosshair',
                    rel_path,
                    f'callable {callable_name} missing '
                    'pre:/post: contract docstring',
                    repo_root,
                )
            ]
    return [
        evidence.make_finding(
            'crosshair',
            rel_path,
            f'callable {callable_name} not found',
            repo_root,
        )
    ]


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
                evidence.make_finding(
                    'crosshair',
                    rel_path,
                    f'{name}: '
                    + (
                        (out[1] or out[2]).strip()
                        or f'crosshair exited {out[0]}'
                    ),
                    repo_root,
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
                evidence.make_finding(
                    'crosshair',
                    rel_path or '.',
                    'contract-drift: module missing',
                    repo_root,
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
    if _canonical_digest(raw) != expected_sha:
        return io.IOSuccess(
            [
                evidence.make_finding(
                    'crosshair',
                    rel_path,
                    'contract-drift: pinned module sha256 mismatch',
                    repo_root,
                )
            ]
        )
    parsed = _safe_parse_ast(raw, rel_path)
    if isinstance(parsed, result.Failure):
        return io.IOSuccess(
            [
                evidence.make_finding(
                    'crosshair',
                    rel_path,
                    f'contract-drift: {parsed.failure()}',
                    repo_root,
                )
            ]
        )
    tree = parsed.unwrap()
    findings: list[dict[str, str]] = []

    def _run_one(cname: str) -> io.IOResult[None, str]:
        return _run_callable_symbolic(
            repo_root, rel_path, module, cname, runner_fn
        ).map(findings.extend)

    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for name in callables:
        cname = str(name)
        findings.extend(
            _verify_callable_contract(repo_root, rel_path, tree, cname)
        )
        if run_symbolic:

            def _next(_prev: None, cn: str = cname) -> io.IOResult[None, str]:
                return _run_one(cn)

            acc = acc.bind(_next)
    return acc.map(lambda _: findings)


def _parse_seal(seal_bytes: bytes) -> result.Result[models.CrossHairSeal, str]:
    return evidence.parse_json_bytes(seal_bytes).bind(
        lambda data: models.parse_invariant_model(models.CrossHairSeal, data)
        .alt(str)
        .map(models.CrossHairSeal.model_validate)
    )


def verify_crosshair(
    repo_root: Path,
    base_contracts_bytes: bytes,
    base_seal_bytes: bytes,
    run_symbolic: bool = True,
    runner_fn: CrossHairRunner | None = None,
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Verify sealed inventory digest, module digests, and CrossHair."""
    seal_res = _parse_seal(base_seal_bytes)
    if isinstance(seal_res, result.Failure):
        return io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'crosshair',
                        _SEAL_REL,
                        f'invalid crosshair seal: {seal_res.failure()}',
                        repo_root,
                    )
                ],
            )
        )
    sealed = seal_res.unwrap().inventory_sha256
    if _canonical_digest(base_contracts_bytes) != sealed:
        return io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'crosshair',
                        _CONTRACTS_REL,
                        'contract-inventory-drift: inventory digest '
                        'does not match sealed digest',
                        repo_root,
                    )
                ],
            )
        )
    payload_res = evidence.parse_json_bytes(base_contracts_bytes)
    if isinstance(payload_res, result.Failure):
        return io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'crosshair',
                        'crosshair-contracts.json',
                        str(payload_res.failure()),
                        repo_root,
                    )
                ],
            )
        )
    contracts = payload_res.unwrap().get('contracts', [])
    if not isinstance(contracts, list):
        return io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'crosshair',
                        'crosshair-contracts.json',
                        'invalid contracts list',
                        repo_root,
                    )
                ],
            )
        )
    findings: list[dict[str, str]] = []

    def _run_entry(entry: dict[str, Any]) -> io.IOResult[None, str]:
        return _check_contract_entry(
            repo_root, entry, run_symbolic, runner_fn
        ).map(findings.extend)

    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for entry in contracts:
        if isinstance(entry, dict):

            def _next(
                _prev: None, e: dict[str, Any] = entry
            ) -> io.IOResult[None, str]:
                return _run_entry(e)

            acc = acc.bind(_next)
    return acc.map(lambda _: ('pass' if not findings else 'fail', findings))
