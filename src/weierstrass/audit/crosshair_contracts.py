"""Pure seal validation and AST contract docstring checks for CrossHair."""

from __future__ import annotations

import ast
import hashlib
from pathlib import Path
from typing import Any

from returns import result

from .. import models
from . import evidence

CONTRACTS_REL = '.weierstrass/crosshair-contracts.json'
SEAL_REL = '.weierstrass/crosshair-seal.json'


def canonical_digest(raw: bytes) -> str:
    """Return lowercase SHA-256 hex digest for raw bytes."""
    return hashlib.sha256(raw).hexdigest()


@result.safe
def safe_parse_ast(raw: bytes, rel_path: str) -> ast.Module:
    """Parse UTF-8 Python module bytes into an AST inside Result."""
    return ast.parse(raw.decode('utf-8'), filename=rel_path)


def parse_seal(seal_bytes: bytes) -> result.Result[models.CrossHairSeal, str]:
    """Parse and validate crosshair-seal.json into a frozen CrossHairSeal."""
    return evidence.parse_json_bytes(seal_bytes).bind(
        lambda data: models.parse_invariant_model(models.CrossHairSeal, data)
        .alt(str)
        .map(models.CrossHairSeal.model_validate)
    )


def _find_function_def(
    tree: ast.Module, callable_name: str
) -> ast.FunctionDef | None:
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name == callable_name:
            return node
    return None


def verify_callable_contract(
    repo_root: Path,
    rel_path: str,
    tree: ast.Module,
    callable_name: str,
) -> list[dict[str, str]]:
    """Verify callable_name exists and declares a pre: or post: contract."""
    node = _find_function_def(tree, callable_name)
    if node is None:
        return [
            evidence.make_finding(
                'crosshair',
                rel_path,
                f'callable {callable_name} not found',
                repo_root,
            )
        ]
    doc = ast.get_docstring(node) or ''
    if 'pre:' in doc or 'post:' in doc:
        return []
    return [
        evidence.make_finding(
            'crosshair',
            rel_path,
            f'callable {callable_name} missing pre:/post: contract docstring',
            repo_root,
        )
    ]


def validate_sealed_inventory(
    repo_root: Path,
    base_contracts_bytes: bytes,
    base_seal_bytes: bytes,
) -> result.Result[list[Any], list[dict[str, str]]]:
    """Verify seal JSON, inventory SHA-256, and contracts list shape."""
    seal_res = parse_seal(base_seal_bytes)
    if isinstance(seal_res, result.Failure):
        return result.Failure(
            [
                evidence.make_finding(
                    'crosshair',
                    SEAL_REL,
                    f'invalid crosshair seal: {seal_res.failure()}',
                    repo_root,
                )
            ]
        )
    sealed = seal_res.unwrap().inventory_sha256
    if canonical_digest(base_contracts_bytes) != sealed:
        return result.Failure(
            [
                evidence.make_finding(
                    'crosshair',
                    CONTRACTS_REL,
                    'contract-inventory-drift: inventory digest '
                    'does not match sealed digest',
                    repo_root,
                )
            ]
        )
    payload_res = evidence.parse_json_bytes(base_contracts_bytes)
    if isinstance(payload_res, result.Failure):
        return result.Failure(
            [
                evidence.make_finding(
                    'crosshair',
                    'crosshair-contracts.json',
                    str(payload_res.failure()),
                    repo_root,
                )
            ]
        )
    contracts = payload_res.unwrap().get('contracts', [])
    if not isinstance(contracts, list):
        return result.Failure(
            [
                evidence.make_finding(
                    'crosshair',
                    'crosshair-contracts.json',
                    'invalid contracts list',
                    repo_root,
                )
            ]
        )
    return result.Success(contracts)
