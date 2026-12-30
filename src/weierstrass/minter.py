"""Deterministic baseline minter and CrossHair inventory sealer."""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from returns.io import IOResult, impure_safe

from .models import MintSummary

_ASSET_REL = ".github/workflows/scripts/assets/agent-verification"
_SEAL_PREFIX = 'SEALED_INVENTORY_DIGEST = "'


def _load_verifier_modules(repo_root: Path) -> tuple[Any, Any, Any]:
    scripts_dir = str((repo_root / ".github/workflows/scripts").resolve())
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    from agent_verification import (  # type: ignore[import-not-found]
        complexity_gate,
        evidence,
        topos_gate,
    )

    return complexity_gate, evidence, topos_gate


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _update_crosshair_inventory(repo_root: Path, seal_crosshair: bool) -> str:
    contracts_path = repo_root / _ASSET_REL / "crosshair-contracts.json"
    if not contracts_path.is_file():
        return ""
    data = json.loads(contracts_path.read_text(encoding="utf-8"))
    for entry in data.get("contracts", []):
        target = repo_root / str(entry.get("path", ""))
        if target.is_file():
            entry["module_sha256"] = _sha256_file(target)
    encoded = (json.dumps(data, indent=2, sort_keys=True) + "\n").encode("utf-8")
    contracts_path.write_bytes(encoded)
    digest = hashlib.sha256(encoded).hexdigest()
    gate_path = repo_root / ".github/workflows/scripts/agent_verification/crosshair_gate.py"
    if seal_crosshair and gate_path.is_file():
        text = gate_path.read_text(encoding="utf-8")
        lines = [
            f'{_SEAL_PREFIX}{digest}"' if line.startswith(_SEAL_PREFIX) else line
            for line in text.splitlines()
        ]
        trailing = "\n" if text.endswith("\n") else ""
        gate_path.write_text("\n".join(lines) + trailing, encoding="utf-8")
    return digest


def _list_python_sources(repo_root: Path) -> list[str]:
    found: list[str] = []
    for root in ("src", ".github/workflows/scripts"):
        base = repo_root / root
        if not base.exists():
            continue
        for py_path in sorted(base.rglob("*.py")):
            if "__pycache__" not in py_path.parts:
                found.append(py_path.relative_to(repo_root).as_posix())
    return sorted(set(found))


def _write_dependency_manifest(repo_root: Path, evidence: Any, source_revision: str) -> str:
    manifest = {
        "schema_version": "1.0.0",
        "source_revision": source_revision,
        "python_version": "3.12.16",
        "pyproject_sha256": _sha256_file(repo_root / "pyproject.toml"),
        "uv_lock_sha256": _sha256_file(repo_root / "uv.lock"),
        "compiler": "uv",
    }
    dest = repo_root / _ASSET_REL / "dependency-lock-manifest.json"
    evidence.write_atomic_json(dest, manifest)
    return str(manifest["uv_lock_sha256"])


def _sync_asymptotic_baseline(
    repo_root: Path,
    evidence: Any,
    source_revision: str,
    complexity: dict[str, Any],
) -> None:
    asym_path = repo_root / _ASSET_REL / "asymptotic-complexity-baseline.json"
    if not asym_path.is_file():
        return
    data = json.loads(asym_path.read_text(encoding="utf-8"))
    methods = set(complexity.get("methods", {}).keys())
    segments = data.get("segments", {})
    kept = {key: segments[key] for key in sorted(segments) if key in methods}
    data["source_revision"] = source_revision
    data["source_digest"] = complexity["source_digest"]
    data["segments"] = kept
    evidence.write_atomic_json(asym_path, data)


@impure_safe
def _mint_impure(repo_root: Path, source_revision: str, seal_crosshair: bool) -> MintSummary:
    root = repo_root.resolve()
    complexity_gate, evidence, topos_gate = _load_verifier_modules(root)
    crosshair_digest = _update_crosshair_inventory(root, seal_crosshair=seal_crosshair)
    lock_hash = _write_dependency_manifest(root, evidence, source_revision)
    complexity = complexity_gate.generate_complexity_baseline(root, source_revision)
    comp_path = root / _ASSET_REL / "complexity-baseline.json"
    evidence.write_atomic_json(comp_path, complexity, compact=True)
    _sync_asymptotic_baseline(root, evidence, source_revision, complexity)
    py_files = _list_python_sources(root)
    topos_report = topos_gate.evaluate_repository_topos(root, py_files)
    topos_report["source_revision"] = source_revision
    topos_path = root / _ASSET_REL / "topos-baseline.json"
    evidence.write_atomic_json(topos_path, topos_report)
    return MintSummary(
        crosshair_inventory_sha256=crosshair_digest,
        uv_lock_sha256=lock_hash,
        complexity_source_digest=str(complexity["source_digest"]),
        topos_medal=str(topos_report["project_medal"]),
        topos_verdict=str(topos_report["project_verdict"]),
    )


def mint_repository_baselines(
    repo_root: Path,
    source_revision: str,
    seal_crosshair: bool = True,
) -> IOResult[MintSummary, str]:
    """Mint dependency manifest, sealed CrossHair inventory, complexity, and Topos baselines."""
    return _mint_impure(repo_root, source_revision, seal_crosshair).alt(str)
