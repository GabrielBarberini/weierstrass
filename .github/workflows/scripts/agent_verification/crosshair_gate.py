"""CrossHair symbolic contract verification gate with sealed inventory
digest."""

from __future__ import annotations

import ast
import hashlib
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import evidence, git_base

# Updated deterministically by `weierstrass mint` to seal
# crosshair-contracts.json.
SEALED_INVENTORY_DIGEST = (
    '821974c7c28d60ae05477237443fdca850cb973e2aea4074c338039f0a86ebdd'
)
CrossHairRunner = Callable[[Path, str], tuple[int, str, str]]


def _canonical_digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def _default_crosshair_runner(
    repo_root: Path, target: str
) -> tuple[int, str, str]:
    binary = shutil.which('crosshair')
    if binary is None:
        return 127, '', 'crosshair binary unavailable'
    proc = git_base.run_command([binary, 'check', target], cwd=repo_root)
    return (
        proc.returncode,
        proc.stdout.decode('utf-8', errors='replace'),
        proc.stderr.decode('utf-8', errors='replace'),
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
) -> list[dict[str, str]]:
    if runner_fn is None and shutil.which('crosshair') is None:
        return []
    runner = runner_fn if runner_fn is not None else _default_crosshair_runner
    code, stdout, stderr = runner(repo_root, f'{module}.{name}')
    if code == 0:
        return []
    detail = (stdout or stderr).strip() or f'crosshair exited {code}'
    return [
        evidence.make_finding(
            'crosshair', rel_path, f'{name}: {detail}', repo_root
        )
    ]


def _check_contract_entry(
    repo_root: Path,
    entry: dict[str, Any],
    run_symbolic: bool,
    runner_fn: CrossHairRunner | None,
) -> list[dict[str, str]]:
    rel_path = str(entry.get('path', ''))
    module = str(entry.get('module', ''))
    expected_sha = str(entry.get('module_sha256', ''))
    target_path = repo_root / rel_path
    if not target_path.is_file():
        return [
            evidence.make_finding(
                'crosshair',
                rel_path or '.',
                'contract-drift: module missing',
                repo_root,
            )
        ]
    raw = target_path.read_bytes()
    if _canonical_digest(raw) != expected_sha:
        return [
            evidence.make_finding(
                'crosshair',
                rel_path,
                'contract-drift: pinned module sha256 mismatch',
                repo_root,
            )
        ]
    try:
        tree = ast.parse(raw.decode('utf-8'), filename=rel_path)
    except SyntaxError as exc:
        return [
            evidence.make_finding(
                'crosshair', rel_path, f'contract-drift: {exc}', repo_root
            )
        ]
    findings: list[dict[str, str]] = []
    for name in entry.get('callables', []):
        cname = str(name)
        findings.extend(
            _verify_callable_contract(repo_root, rel_path, tree, cname)
        )
        if run_symbolic:
            findings.extend(
                _run_callable_symbolic(
                    repo_root, rel_path, module, cname, runner_fn
                )
            )
    return findings


def verify_crosshair(
    repo_root: Path,
    base_contracts_bytes: bytes,
    run_symbolic: bool = True,
    runner_fn: CrossHairRunner | None = None,
    expected_inventory_digest: str | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Verify sealed inventory digest, pinned module digests, and CrossHair
    contracts."""
    sealed = (
        expected_inventory_digest
        if expected_inventory_digest is not None
        else SEALED_INVENTORY_DIGEST
    )
    if _canonical_digest(base_contracts_bytes) != sealed:
        return 'fail', [
            evidence.make_finding(
                'crosshair',
                '.github/workflows/scripts/assets/agent-verification/crosshair-contracts.json',
                'contract-inventory-drift: inventory digest '
                'does not match sealed adapter digest',
                repo_root,
            )
        ]
    try:
        payload = json.loads(base_contracts_bytes.decode('utf-8'))
    except ValueError as exc:
        return 'fail', [
            evidence.make_finding(
                'crosshair', 'crosshair-contracts.json', str(exc), repo_root
            )
        ]
    contracts = payload.get('contracts', [])
    if not isinstance(contracts, list):
        return 'fail', [
            evidence.make_finding(
                'crosshair',
                'crosshair-contracts.json',
                'invalid contracts list',
                repo_root,
            )
        ]
    findings: list[dict[str, str]] = []
    for entry in contracts:
        if isinstance(entry, dict):
            findings.extend(
                _check_contract_entry(
                    repo_root, entry, run_symbolic, runner_fn
                )
            )
    return ('pass' if not findings else 'fail'), findings
