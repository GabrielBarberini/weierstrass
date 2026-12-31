"""CodeQL SARIF classification enforcer with closed fixture-manifest
validation."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlparse

from . import git_base

MAX_ANALYSIS_ERRORS = 50
_FIXTURE_KEYS = frozenset(
    {
        'rule',
        'path',
        'line',
        'max_occurrences',
        'sha256',
        'reviewer',
        'permission_contract_reason',
        'openspec_ref',
        'review_thread_url',
    }
)


def _validate_manifest(
    policy_bytes: bytes | None,
) -> tuple[list[dict[str, Any]], str, list[str]]:
    if policy_bytes is None:
        return [], '', []
    digest = hashlib.sha256(policy_bytes).hexdigest()
    try:
        data = json.loads(policy_bytes.decode('utf-8'))
    except ValueError as exc:
        return [], digest, [f'malformed fixture policy JSON: {exc}']
    if not isinstance(data, dict) or set(data.keys()) != {
        'schema_version',
        'fixtures',
    }:
        return (
            [],
            digest,
            [
                'fixture policy must contain exact keys '
                '{schema_version, fixtures}'
            ],
        )
    fixtures = data['fixtures']
    if not isinstance(fixtures, list):
        return [], digest, ["fixture policy 'fixtures' must be a list"]
    errors = [_check_fixture_entry(entry) for entry in fixtures]
    return fixtures, digest, [err for err in errors if err]


def _check_fixture_entry(entry: Any) -> str:
    if not isinstance(entry, dict) or set(entry.keys()) != _FIXTURE_KEYS:
        return 'fixture entry does not match closed manifest schema'
    if entry.get('max_occurrences') != 1:
        return f"fixture {entry.get('path')} max_occurrences must equal 1"
    if not isinstance(entry.get('line'), int) or entry['line'] <= 0:
        return f"fixture {entry.get('path')} line must be positive integer"
    sha = entry.get('sha256', '')
    if not isinstance(sha, str) or len(sha) != 64:
        return f"fixture {entry.get('path')} sha256 must be 64 hex chars"
    return ''


def _collect_run_errors(run: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    for inv in run.get('invocations', []):
        if inv.get('executionSuccessful') is False:
            errs.append('SARIF invocation executionSuccessful=false')
        for note in inv.get('toolExecutionNotifications', []):
            if note.get('level') == 'error':
                errs.append(
                    str(note.get('message', {}).get('text', 'tool error'))
                )
    return errs


def _run_root_matches_repo(run: dict[str, Any], repo_root: Path) -> bool:
    base_ids = run.get('originalUriBaseIds')
    if not isinstance(base_ids, dict) or '%SRCROOT%' not in base_ids:
        return False
    uri = base_ids['%SRCROOT%'].get('uri', '')
    parsed = urlparse(uri)
    if parsed.scheme != 'file':
        return False
    return os.path.realpath(unquote(parsed.path)) == os.path.realpath(
        str(repo_root)
    )


def _extract_result_location(
    result: dict[str, Any],
) -> tuple[str, str, int] | None:
    rule = result.get('ruleId')
    locs = result.get('locations', [])
    if not isinstance(rule, str) or not locs:
        return None
    phys = locs[0].get('physicalLocation', {})
    uri = phys.get('artifactLocation', {}).get('uri', '')
    line = phys.get('region', {}).get('startLine')
    if not isinstance(uri, str) or not isinstance(line, int):
        return None
    return rule, uri.lstrip('./'), line


def _fixture_state_matches(
    repo_root: Path, rel_path: str, expected_sha: str
) -> bool:
    try:
        state = git_base.get_head_and_index_file_state(repo_root, rel_path)
    except git_base.TrustedBaseError:
        return False
    ok_hash = (
        state['working_sha256'] == expected_sha
        and state['head_sha256'] == expected_sha
    )
    ok_idx = (
        state['index_mode'] == '100644'
        and state['index_oid'] == state['head_oid']
    )
    return ok_hash and ok_idx


def _matches_exact_fixture(
    repo_root: Path,
    run: dict[str, Any],
    rule: str,
    rel_path: str,
    line: int,
    occ_count: int,
    fixtures: list[dict[str, Any]],
) -> str | None:
    if occ_count > 1 or not _run_root_matches_repo(run, repo_root):
        return None
    target = (rule, rel_path, line)
    for entry in fixtures:
        if (entry['rule'], entry['path'], entry['line']) != target:
            continue
        if _fixture_state_matches(repo_root, rel_path, entry['sha256']):
            return 'approved-fixture'
    return None


def _classify_run_results(
    repo_root: Path,
    run: dict[str, Any],
    fixtures: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    errors: list[str],
) -> tuple[int, int]:
    results = run.get('results')
    if not isinstance(results, list):
        errors.append('SARIF run missing results list')
        return 0, 0
    counts: dict[tuple[str, str, int], int] = {}
    extracted = []
    for res in results:
        loc = _extract_result_location(res)
        if loc is None:
            errors.append('incomplete SARIF result location')
            continue
        counts[loc] = counts.get(loc, 0) + 1
        extracted.append(loc)
    approved = 0
    blocked = 0
    for rule, rel_path, line in extracted:
        cls = _matches_exact_fixture(
            repo_root,
            run,
            rule,
            rel_path,
            line,
            counts[(rule, rel_path, line)],
            fixtures,
        )
        label = cls if cls else 'blocking'
        if cls:
            approved += 1
        else:
            blocked += 1
        findings.append(
            {
                'rule': rule,
                'path': rel_path,
                'line': line,
                'classification': label,
            }
        )
    return approved, blocked


def enforce_codeql_quality(
    repo_root: Path,
    sarif_bytes: bytes | None,
    policy_bytes: bytes | None,
    analysis_failed: bool = False,
) -> dict[str, Any]:
    """Classify all CodeQL SARIF findings and produce a bounded JSON audit."""
    fixtures, policy_digest, analysis_errors = _validate_manifest(policy_bytes)
    if analysis_failed:
        analysis_errors.append('CodeQL analysis step reported failure')
    findings: list[dict[str, Any]] = []
    approved = 0
    blocked = 0
    try:
        sarif = (
            json.loads(sarif_bytes.decode('utf-8'))
            if sarif_bytes is not None
            else None
        )
    except ValueError as exc:
        sarif = None
        analysis_errors.append(f'malformed SARIF JSON: {exc}')
    if not isinstance(sarif, dict) or not isinstance(sarif.get('runs'), list):
        analysis_errors.append('missing or incomplete SARIF runs')
    else:
        for run in sarif['runs']:
            analysis_errors.extend(_collect_run_errors(run))
            r_app, r_blk = _classify_run_results(
                repo_root, run, fixtures, findings, analysis_errors
            )
            approved += r_app
            blocked += r_blk
    bounded_errors = analysis_errors[:MAX_ANALYSIS_ERRORS]
    valid = len(bounded_errors) == 0
    blocking = (not valid) or blocked > 0
    return {
        'valid': valid,
        'blocking': blocking,
        'policy_digest': policy_digest,
        'counts': {
            'total': len(findings),
            'approved_fixture': approved,
            'blocking': blocked,
        },
        'findings': sorted(
            findings, key=lambda f: (f['path'], f['line'], f['rule'])
        ),
        'analysis_errors': bounded_errors,
    }
