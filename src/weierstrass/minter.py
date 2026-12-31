"""Deterministic baseline minter and .weierstrass/ CrossHair sealer."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from returns.io import IOResult, impure_safe

from .audit import ASSET_DIR, complexity_gate, evidence, topos_gate
from .models import MintSummary


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _update_crosshair_inventory(repo_root: Path, seal_crosshair: bool) -> str:
    contracts_path = repo_root / ASSET_DIR / 'crosshair-contracts.json'
    if not contracts_path.is_file():
        return ''
    data = json.loads(contracts_path.read_text(encoding='utf-8'))
    for entry in data.get('contracts', []):
        target = repo_root / str(entry.get('path', ''))
        if target.is_file():
            entry['module_sha256'] = _sha256_file(target)
    encoded = (json.dumps(data, indent=2, sort_keys=True) + '\n').encode(
        'utf-8'
    )
    contracts_path.write_bytes(encoded)
    digest = hashlib.sha256(encoded).hexdigest()
    if seal_crosshair:
        seal_path = repo_root / ASSET_DIR / 'crosshair-seal.json'
        seal_bytes = (
            json.dumps(
                {'inventory_sha256': digest, 'schema_version': '1.0.0'},
                indent=2,
                sort_keys=True,
            )
            + '\n'
        ).encode('utf-8')
        seal_path.write_bytes(seal_bytes)
    return digest


def _list_python_sources(repo_root: Path) -> list[str]:
    base = repo_root / 'src'
    if not base.exists():
        return []
    return sorted(
        {
            p.relative_to(repo_root).as_posix()
            for p in sorted(base.rglob('*.py'))
            if '__pycache__' not in p.parts
        }
    )


@impure_safe
def _prepare_manifest_and_seal(
    root: Path, source_revision: str, seal_crosshair: bool
) -> tuple[str, str]:
    crosshair_digest = _update_crosshair_inventory(
        root, seal_crosshair=seal_crosshair
    )
    manifest = {
        'schema_version': '1.0.0',
        'source_revision': source_revision,
        'python_version': '3.12.16',
        'pyproject_sha256': _sha256_file(root / 'pyproject.toml'),
        'uv_lock_sha256': _sha256_file(root / 'uv.lock'),
        'compiler': 'uv',
    }
    encoded = (json.dumps(manifest, indent=2, sort_keys=True) + '\n').encode(
        'utf-8'
    )
    (root / ASSET_DIR / 'dependency-lock-manifest.json').write_bytes(encoded)
    return crosshair_digest, str(manifest['uv_lock_sha256'])


def _sync_asymptotic_baseline(
    repo_root: Path, source_revision: str, complexity: dict[str, Any]
) -> IOResult[None, str]:
    asym_path = repo_root / ASSET_DIR / 'asymptotic-complexity-baseline.json'
    if not asym_path.is_file():
        return IOResult.from_value(None)
    data = json.loads(asym_path.read_text(encoding='utf-8'))
    methods = set(complexity.get('methods', {}).keys())
    segments = data.get('segments', {})
    data['source_revision'] = source_revision
    data['source_digest'] = complexity['source_digest']
    data['segments'] = {
        k: segments[k] for k in sorted(segments) if k in methods
    }
    return evidence.write_atomic_json(asym_path, data)


def _write_minted_outputs(
    root: Path,
    source_revision: str,
    digests: tuple[str, str],
    complexity: dict[str, Any],
    topos_report: dict[str, Any],
) -> IOResult[MintSummary, str]:
    topos_report['source_revision'] = source_revision
    comp_path = root / ASSET_DIR / 'complexity-baseline.json'
    topos_path = root / ASSET_DIR / 'topos-baseline.json'
    return evidence.write_atomic_json(
        comp_path, complexity, compact=True
    ).bind(
        lambda _: _sync_asymptotic_baseline(
            root, source_revision, complexity
        ).bind(
            lambda _: evidence.write_atomic_json(topos_path, topos_report).map(
                lambda _: MintSummary(
                    crosshair_inventory_sha256=digests[0],
                    uv_lock_sha256=digests[1],
                    complexity_source_digest=str(complexity['source_digest']),
                    topos_medal=str(topos_report['project_medal']),
                    topos_verdict=str(topos_report['project_verdict']),
                )
            )
        )
    )


def mint_repository_baselines(
    repo_root: Path,
    source_revision: str,
    seal_crosshair: bool = True,
) -> IOResult[MintSummary, str]:
    """Mint dependency manifest, CrossHair seal, complexity, and Topos."""
    root = repo_root.resolve()
    py_files = _list_python_sources(root)
    return (
        _prepare_manifest_and_seal(root, source_revision, seal_crosshair)
        .alt(str)
        .bind(
            lambda digests: complexity_gate.generate_complexity_baseline(
                root, source_revision
            ).bind(
                lambda complexity: topos_gate.evaluate_repository_topos(
                    root, py_files
                ).bind(
                    lambda report: _write_minted_outputs(
                        root, source_revision, digests, complexity, report
                    )
                )
            )
        )
    )
