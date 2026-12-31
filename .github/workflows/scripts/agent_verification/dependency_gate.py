"""Dependency admission gate for locked registry artifacts and manifests."""

from __future__ import annotations

import hashlib
import json
import re
import tomllib
from pathlib import Path
from typing import Any

from .evidence import make_finding

_DIRECT_REF_RE = re.compile(
    r'@\s*(?:https?|file|git\+|hg\+|svn\+|bzr\+)://|@\s*git\+', re.I
)
_FORBIDDEN_SOURCES = ('git', 'url', 'path', 'directory')
_PYPROJECT_FILE = 'pyproject.toml'
_LOCK_FILE = 'uv.lock'


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _check_manifest_hashes(
    repo_root: Path,
    manifest: dict[str, Any],
    pyproject_bytes: bytes,
    lock_bytes: bytes,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if manifest.get('pyproject_sha256') != _sha256_hex(pyproject_bytes):
        findings.append(
            make_finding(
                'dependency-admission',
                _PYPROJECT_FILE,
                'pyproject hash mismatch',
                repo_root,
            )
        )
    if manifest.get('uv_lock_sha256') != _sha256_hex(lock_bytes):
        findings.append(
            make_finding(
                'dependency-admission',
                _LOCK_FILE,
                'uv.lock hash mismatch',
                repo_root,
            )
        )
    return findings


def _collect_mapping_groups(
    mapping: Any, strings_only: bool = False
) -> list[str]:
    if not isinstance(mapping, dict):
        return []
    found: list[str] = []
    for group in mapping.values():
        if not isinstance(group, list):
            continue
        for item in group:
            if not strings_only or isinstance(item, str):
                found.append(str(item))
    return found


def _iter_declared_requirements(pyproject: dict[str, Any]) -> list[str]:
    reqs: list[str] = []
    build_sys = pyproject.get('build-system', {})
    if isinstance(build_sys, dict):
        reqs.extend(str(r) for r in build_sys.get('requires', []))
    project = pyproject.get('project', {})
    if isinstance(project, dict):
        reqs.extend(str(r) for r in project.get('dependencies', []))
        reqs.extend(
            _collect_mapping_groups(project.get('optional-dependencies'))
        )
    reqs.extend(
        _collect_mapping_groups(
            pyproject.get('dependency-groups'), strings_only=True
        )
    )
    return reqs


def _check_pyproject_requirements(
    repo_root: Path, pyproject: dict[str, Any]
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for req in _iter_declared_requirements(pyproject):
        if _DIRECT_REF_RE.search(req):
            findings.append(
                make_finding(
                    'dependency-admission',
                    _PYPROJECT_FILE,
                    f'forbidden direct/VCS requirement: {req}',
                    repo_root,
                )
            )
    return findings


def _has_valid_sha256(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    value = entry.get('hash')
    return (
        isinstance(value, str)
        and value.startswith('sha256:')
        and len(value) == 71
    )


def _check_lock_package(
    repo_root: Path, pkg: dict[str, Any]
) -> list[dict[str, str]]:
    name = str(pkg.get('name', '<unknown>'))
    source = pkg.get('source', {})
    if not isinstance(source, dict):
        return [
            make_finding(
                'dependency-admission',
                _LOCK_FILE,
                f'invalid source for {name}',
                repo_root,
            )
        ]
    if source.get('editable') == '.' and len(source) == 1:
        return []
    if 'editable' in source:
        return [
            make_finding(
                'dependency-admission',
                _LOCK_FILE,
                f'non-root editable package: {name}',
                repo_root,
            )
        ]
    for bad_key in _FORBIDDEN_SOURCES:
        if bad_key in source:
            return [
                make_finding(
                    'dependency-admission',
                    _LOCK_FILE,
                    f'forbidden {bad_key} dependency source: {name}',
                    repo_root,
                )
            ]
    return _check_registry_hashes(repo_root, name, pkg)


def _check_registry_hashes(
    repo_root: Path, name: str, pkg: dict[str, Any]
) -> list[dict[str, str]]:
    sdist = pkg.get('sdist')
    wheels = pkg.get('wheels', [])
    has_artifact = False
    if sdist is not None:
        has_artifact = True
        if not _has_valid_sha256(sdist):
            return [
                make_finding(
                    'dependency-admission',
                    _LOCK_FILE,
                    f'missing sdist sha256: {name}',
                    repo_root,
                )
            ]
    if isinstance(wheels, list) and wheels:
        has_artifact = True
        if not all(_has_valid_sha256(wheel) for wheel in wheels):
            return [
                make_finding(
                    'dependency-admission',
                    _LOCK_FILE,
                    f'missing wheel sha256: {name}',
                    repo_root,
                )
            ]
    if not has_artifact:
        return [
            make_finding(
                'dependency-admission',
                'uv.lock',
                f'no registry artifacts hashed: {name}',
                repo_root,
            )
        ]
    return []


def verify_dependency_admission(
    repo_root: Path, manifest_bytes: bytes
) -> tuple[str, list[dict[str, str]]]:
    """Verify pyproject.toml and uv.lock match the trusted manifest and lock
    policy."""
    try:
        manifest = json.loads(manifest_bytes.decode('utf-8'))
        pyproject_bytes = (repo_root / _PYPROJECT_FILE).read_bytes()
        lock_bytes = (repo_root / _LOCK_FILE).read_bytes()
        pyproject = tomllib.loads(pyproject_bytes.decode('utf-8'))
        lock_data = tomllib.loads(lock_bytes.decode('utf-8'))
    except (OSError, ValueError) as exc:
        return 'fail', [
            make_finding(
                'dependency-admission', _LOCK_FILE, str(exc), repo_root
            )
        ]

    findings = _check_manifest_hashes(
        repo_root, manifest, pyproject_bytes, lock_bytes
    )
    findings.extend(_check_pyproject_requirements(repo_root, pyproject))
    packages = lock_data.get('package', [])
    if not isinstance(packages, list):
        findings.append(
            make_finding(
                'dependency-admission',
                _LOCK_FILE,
                'uv.lock package table invalid',
                repo_root,
            )
        )
        return 'fail', findings
    for pkg in packages:
        if isinstance(pkg, dict):
            findings.extend(_check_lock_package(repo_root, pkg))
    return ('pass' if not findings else 'fail'), findings
