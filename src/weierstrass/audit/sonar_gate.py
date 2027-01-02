"""Sonar floor comparison and Disposition Schema v2 validation."""

from __future__ import annotations

import collections
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence

_DISPOSITIONS_FILE = 'sonar-dispositions.json'
_ALLOWED_EVIDENCE_KINDS = frozenset(
    {
        'code_path',
        'symbol',
        'pytest_node',
        'framework_contract',
        'tracked_decision',
    }
)


def _count_identities(
    issues: list[dict[str, Any]],
) -> dict[tuple[str, str], int]:
    counter: collections.Counter[tuple[str, str]] = collections.Counter()
    for issue in issues:
        path = str(issue.get('path', '')).replace('\\', '/')
        msg = str(issue.get('message', ''))
        counter[(path, msg)] += int(issue.get('count', 1))
    return dict(sorted(counter.items()))


def _build_candidate_payload(
    counted: dict[tuple[str, str], int],
) -> dict[str, Any]:
    return {
        'schema_version': 2,
        'issues': [
            {'path': path, 'message': msg, 'count': count}
            for (path, msg), count in sorted(counted.items())
        ],
    }


def _mk(root: Path, path: str, msg: str) -> dict[str, str]:
    return evidence.make_finding('sonar', path, msg, root)


def _validate_path_evidence(
    repo_root: Path, ref: str, allowed_files: set[str]
) -> list[dict[str, str]]:
    rel = ref.split('#', 1)[0]
    if (repo_root / rel).exists() and (
        not allowed_files or rel in allowed_files
    ):
        return []
    return [
        _mk(repo_root, rel, f'disposition evidence file unavailable: {ref}')
    ]


def _validate_non_path_evidence(
    repo_root: Path, kind: str, ref: str, identity_path: str
) -> list[dict[str, str]]:
    if kind == 'pytest_node' and '::' not in ref:
        return [
            _mk(
                repo_root,
                identity_path,
                f'invalid pytest_node evidence: {ref}',
            )
        ]
    if kind == 'symbol' and '.' not in ref and ':' not in ref:
        return [
            _mk(repo_root, identity_path, f'invalid symbol evidence: {ref}')
        ]
    return []


def _validate_evidence_item(
    repo_root: Path,
    ev: dict[str, Any],
    allowed_files: set[str],
    identity_path: str,
) -> list[dict[str, str]]:
    kind = str(ev.get('kind', ''))
    ref = str(ev.get('ref', ''))
    if kind not in _ALLOWED_EVIDENCE_KINDS or not ref:
        return [
            _mk(
                repo_root,
                identity_path,
                f'invalid disposition evidence: {kind}',
            )
        ]
    if kind in ('code_path', 'framework_contract', 'tracked_decision'):
        return _validate_path_evidence(repo_root, ref, allowed_files)
    return _validate_non_path_evidence(repo_root, kind, ref, identity_path)


def _validate_disposition_evidence(
    repo_root: Path,
    entry: dict[str, Any],
    key: tuple[str, str],
    allowed_files: set[str],
) -> list[dict[str, str]]:
    ev_list = entry.get('evidence', [])
    if not isinstance(ev_list, list) or not ev_list:
        return [
            _mk(
                repo_root,
                key[0],
                f'disposition missing typed evidence for {key[1]}',
            )
        ]
    findings: list[dict[str, str]] = []
    for ev in ev_list:
        if isinstance(ev, dict):
            findings.extend(
                _validate_evidence_item(repo_root, ev, allowed_files, key[0])
            )
    return findings


def _validate_single_disposition(
    repo_root: Path,
    entry: dict[str, Any],
    floor_counted: dict[tuple[str, str], int],
    allowed_files: set[str],
) -> list[dict[str, str]]:
    key = (
        str(entry.get('path', '')).replace('\\', '/'),
        str(entry.get('message', '')),
    )
    if key not in floor_counted:
        return [
            _mk(
                repo_root,
                key[0] or _DISPOSITIONS_FILE,
                f'stale-sonar-disposition: {key[1]}',
            )
        ]
    findings: list[dict[str, str]] = []
    if int(entry.get('count', -1)) != floor_counted[key]:
        findings.append(
            _mk(repo_root, key[0], f'disposition count mismatch for {key[1]}')
        )
    findings.extend(
        _validate_disposition_evidence(repo_root, entry, key, allowed_files)
    )
    return findings


def _validate_dispositions(
    repo_root: Path,
    floor_counted: dict[tuple[str, str], int],
    dispositions_data: dict[str, Any],
    allowed_files: set[str],
) -> list[dict[str, str]]:
    if dispositions_data.get('schema_version') != 2:
        return [
            evidence.make_finding(
                'sonar',
                _DISPOSITIONS_FILE,
                'disposition schema_version must be 2',
                repo_root,
            )
        ]
    entries = dispositions_data.get('dispositions', [])
    if not isinstance(entries, list):
        return [
            evidence.make_finding(
                'sonar',
                _DISPOSITIONS_FILE,
                'dispositions must be a list',
                repo_root,
            )
        ]
    findings: list[dict[str, str]] = []
    for entry in entries:
        findings.extend(
            _validate_single_disposition(
                repo_root, entry, floor_counted, allowed_files
            )
        )
    return findings


def _parse_allowed_evidence_files(evidence_files_bytes: bytes) -> set[str]:
    lines = evidence_files_bytes.decode('utf-8', errors='replace').splitlines()
    return {
        line.strip()
        for line in lines
        if line.strip() and not line.strip().startswith('#')
    }


def _check_floor_regressions(
    repo_root: Path,
    floor_counted: dict[tuple[str, str], int],
    current_counted: dict[tuple[str, str], int],
) -> list[dict[str, str]]:
    return [
        evidence.make_finding(
            'sonar',
            key[0],
            f'issue count {count} exceeds floor '
            f'{floor_counted.get(key, 0)}: {key[1]}',
            repo_root,
        )
        for key, count in current_counted.items()
        if count > floor_counted.get(key, 0)
    ]


def verify_sonar(
    repo_root: Path,
    base_floor_bytes: bytes,
    base_dispositions_bytes: bytes,
    evidence_files_bytes: bytes,
    current_issues: list[dict[str, Any]] | None,
    candidate_output_path: Path | None = None,
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Compare counted Sonar issues against the PR-base floor and v2."""
    parsed = evidence.parse_json_bytes(base_floor_bytes).bind(
        lambda floor: evidence.parse_json_bytes(base_dispositions_bytes).map(
            lambda disp: (floor, disp)
        )
    )
    if isinstance(parsed, result.Failure):
        return io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'sonar',
                        'sonar-baseline.json',
                        str(parsed.failure()),
                        repo_root,
                    )
                ],
            )
        )
    floor_data, disp_data = parsed.unwrap()
    allowed_files = _parse_allowed_evidence_files(evidence_files_bytes)
    floor_counted = _count_identities(floor_data.get('issues', []))
    findings = _validate_dispositions(
        repo_root, floor_counted, disp_data, allowed_files
    )
    if current_issues is None:
        return io.IOSuccess(('skipped' if not findings else 'fail', findings))
    current_counted = _count_identities(current_issues)
    findings.extend(
        _check_floor_regressions(repo_root, floor_counted, current_counted)
    )
    outcome = ('pass' if not findings else 'fail', findings)
    if candidate_output_path is None:
        return io.IOSuccess(outcome)
    return evidence.write_atomic_json(
        candidate_output_path, _build_candidate_payload(current_counted)
    ).map(lambda _: outcome)
