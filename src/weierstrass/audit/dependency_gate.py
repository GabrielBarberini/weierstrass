"""Dependency admission gate for locked registry artifacts and manifests."""

from __future__ import annotations

import hashlib
import re
import tomllib
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence

_DIRECT_REF_RE = re.compile(
    r'@\s*(?:https?|file|git\+|hg\+|svn\+|bzr\+)://|@\s*git\+', re.I
)
_FORBIDDEN_SOURCES = ('git', 'url', 'path', 'directory')
_PYPROJECT_FILE = 'pyproject.toml'
_LOCK_FILE = 'uv.lock'


@result.safe
def _safe_parse_toml_bytes(raw: bytes) -> dict[str, Any]:
    return tomllib.loads(raw.decode('utf-8'))


def _parse_toml_bytes(raw: bytes) -> result.Result[dict[str, Any], str]:
    return _safe_parse_toml_bytes(raw).alt(str)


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
            evidence.make_finding(
                'dependency-admission',
                _PYPROJECT_FILE,
                'pyproject hash mismatch',
                repo_root,
            )
        )
    if manifest.get('uv_lock_sha256') != _sha256_hex(lock_bytes):
        findings.append(
            evidence.make_finding(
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
    return [
        evidence.make_finding(
            'dependency-admission',
            _PYPROJECT_FILE,
            f'forbidden direct/VCS requirement: {req}',
            repo_root,
        )
        for req in _iter_declared_requirements(pyproject)
        if _DIRECT_REF_RE.search(req)
    ]


def _has_valid_sha256(entry: Any) -> bool:
    if not isinstance(entry, dict):
        return False
    value = entry.get('hash')
    return (
        isinstance(value, str)
        and value.startswith('sha256:')
        and len(value) == 71
    )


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
                evidence.make_finding(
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
                evidence.make_finding(
                    'dependency-admission',
                    _LOCK_FILE,
                    f'missing wheel sha256: {name}',
                    repo_root,
                )
            ]
    if not has_artifact:
        return [
            evidence.make_finding(
                'dependency-admission',
                _LOCK_FILE,
                f'no registry artifacts hashed: {name}',
                repo_root,
            )
        ]
    return []


def _check_lock_package(
    repo_root: Path, pkg: dict[str, Any]
) -> list[dict[str, str]]:
    name = str(pkg.get('name', '<unknown>'))
    source = pkg.get('source', {})
    if not isinstance(source, dict):
        return [
            evidence.make_finding(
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
            evidence.make_finding(
                'dependency-admission',
                _LOCK_FILE,
                f'non-root editable package: {name}',
                repo_root,
            )
        ]
    for bad_key in _FORBIDDEN_SOURCES:
        if bad_key in source:
            return [
                evidence.make_finding(
                    'dependency-admission',
                    _LOCK_FILE,
                    f'forbidden {bad_key} dependency source: {name}',
                    repo_root,
                )
            ]
    return _check_registry_hashes(repo_root, name, pkg)


def _evaluate_parsed(
    repo_root: Path,
    manifest: dict[str, Any],
    pyproject: dict[str, Any],
    lock_data: dict[str, Any],
    pyproject_bytes: bytes,
    lock_bytes: bytes,
) -> tuple[str, list[dict[str, str]]]:
    findings = _check_manifest_hashes(
        repo_root, manifest, pyproject_bytes, lock_bytes
    )
    findings.extend(_check_pyproject_requirements(repo_root, pyproject))
    packages = lock_data.get('package', [])
    if not isinstance(packages, list):
        findings.append(
            evidence.make_finding(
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


def verify_dependency_admission_bytes(
    repo_root: Path,
    manifest_bytes: bytes,
    pyproject_bytes: bytes,
    lock_bytes: bytes,
) -> tuple[str, list[dict[str, str]]]:
    """Verify manifest, pyproject.toml, and uv.lock bytes deterministically."""
    parsed = evidence.parse_json_bytes(manifest_bytes).bind(
        lambda manifest: _parse_toml_bytes(pyproject_bytes).bind(
            lambda pyproject: _parse_toml_bytes(lock_bytes).map(
                lambda lock_data: _evaluate_parsed(
                    repo_root,
                    manifest,
                    pyproject,
                    lock_data,
                    pyproject_bytes,
                    lock_bytes,
                )
            )
        )
    )
    if isinstance(parsed, result.Success):
        outcome: tuple[str, list[dict[str, str]]] = parsed.unwrap()
        return outcome
    err = str(parsed.failure())
    return 'fail', [
        evidence.make_finding(
            'dependency-admission', _LOCK_FILE, err, repo_root
        )
    ]


def verify_dependency_admission(
    repo_root: Path, manifest_bytes: bytes
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Read pyproject.toml and uv.lock from repo_root and enforce policy."""
    read_res = evidence.read_bytes_io(repo_root / _PYPROJECT_FILE).bind(
        lambda py_bytes: evidence.read_bytes_io(repo_root / _LOCK_FILE).map(
            lambda lock_bytes: verify_dependency_admission_bytes(
                repo_root, manifest_bytes, py_bytes, lock_bytes
            )
        )
    )
    return read_res.lash(
        lambda err: io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'dependency-admission', _LOCK_FILE, err, repo_root
                    )
                ],
            )
        )
    )
