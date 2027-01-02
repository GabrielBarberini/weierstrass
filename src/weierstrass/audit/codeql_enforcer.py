"""CodeQL SARIF classification enforcer with closed fixture validation."""

from __future__ import annotations

import hashlib
import os
import urllib.parse
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence, git_base

MAX_ANALYSIS_ERRORS = 50
_Obj = dict[str, Any]
_Loc = tuple[str, str, int]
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


def _check_fixture_fields(entry: _Obj) -> str:
    if entry.get('max_occurrences') != 1:
        return f"fixture {entry.get('path')} max_occurrences must equal 1"
    if not isinstance(entry.get('line'), int) or entry['line'] <= 0:
        return f"fixture {entry.get('path')} line must be positive integer"
    sha = entry.get('sha256', '')
    if not isinstance(sha, str) or len(sha) != 64:
        return f"fixture {entry.get('path')} sha256 must be 64 hex chars"
    return ''


def _check_fixture_entry(entry: Any) -> str:
    if not isinstance(entry, dict) or set(entry.keys()) != _FIXTURE_KEYS:
        return 'fixture entry does not match closed manifest schema'
    return _check_fixture_fields(entry)


def _validate_manifest(
    policy_bytes: bytes | None,
) -> tuple[list[_Obj], str, list[str]]:
    if policy_bytes is None:
        return [], '', []
    digest = hashlib.sha256(policy_bytes).hexdigest()
    parsed = evidence.parse_json_bytes(policy_bytes)
    if isinstance(parsed, result.Failure):
        return (
            [],
            digest,
            [f'malformed fixture policy JSON: {parsed.failure()}'],
        )
    data = parsed.unwrap()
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


def _collect_notification_errors(inv: _Obj) -> list[str]:
    errs: list[str] = []
    if inv.get('executionSuccessful') is False:
        errs.append('SARIF invocation executionSuccessful=false')
    for note in inv.get('toolExecutionNotifications', []):
        if note.get('level') == 'error':
            errs.append(str(note.get('message', {}).get('text', 'tool error')))
    return errs


def _collect_run_errors(run: _Obj) -> list[str]:
    errs: list[str] = []
    for inv in run.get('invocations', []):
        errs.extend(_collect_notification_errors(inv))
    return errs


def _run_root_matches_repo(run: _Obj, repo_root: Path) -> bool:
    base_ids = run.get('originalUriBaseIds')
    if not isinstance(base_ids, dict) or '%SRCROOT%' not in base_ids:
        return False
    uri = base_ids['%SRCROOT%'].get('uri', '')
    parsed = urllib.parse.urlparse(uri)
    if parsed.scheme != 'file':
        return False
    return os.path.realpath(
        urllib.parse.unquote(parsed.path)
    ) == os.path.realpath(str(repo_root))


def _extract_result_location(res_item: _Obj) -> _Loc | None:
    rule = res_item.get('ruleId')
    locs = res_item.get('locations', [])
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
) -> io.IOResult[bool, str]:
    def _verify_state(state: dict[str, str]) -> bool:
        ok_hash = (
            state['working_sha256'] == expected_sha
            and state['head_sha256'] == expected_sha
        )
        ok_idx = (
            state['index_mode'] == '100644'
            and state['index_oid'] == state['head_oid']
        )
        return ok_hash and ok_idx

    return (
        git_base.get_head_and_index_file_state(repo_root, rel_path)
        .map(_verify_state)
        .lash(lambda _: io.IOSuccess(False))
    )


def _matches_exact_fixture(
    repo_root: Path,
    run: _Obj,
    loc: _Loc,
    occ_count: int,
    fixtures: list[_Obj],
) -> io.IOResult[str | None, str]:
    if occ_count > 1 or not _run_root_matches_repo(run, repo_root):
        return io.IOSuccess(None)
    rule, rel_path, line = loc
    candidates = [
        entry
        for entry in fixtures
        if (entry['rule'], entry['path'], entry['line'])
        == (rule, rel_path, line)
    ]
    if not candidates:
        return io.IOSuccess(None)
    return _fixture_state_matches(
        repo_root, rel_path, candidates[0]['sha256']
    ).map(lambda ok: 'approved-fixture' if ok else None)


def _classify_run_results(
    repo_root: Path,
    run: _Obj,
    fixtures: list[_Obj],
    findings: list[_Obj],
    errors: list[str],
) -> io.IOResult[tuple[int, int], str]:
    results = run.get('results')
    if not isinstance(results, list):
        errors.append('SARIF run missing results list')
        return io.IOSuccess((0, 0))
    counts: dict[_Loc, int] = {}
    extracted: list[_Loc] = []
    for res_item in results:
        loc = _extract_result_location(res_item)
        if loc is None:
            errors.append('incomplete SARIF result location')
            continue
        counts[loc] = counts.get(loc, 0) + 1
        extracted.append(loc)
    tallies = {'approved': 0, 'blocked': 0}

    def _step(loc: _Loc) -> io.IOResult[None, str]:
        return _matches_exact_fixture(
            repo_root, run, loc, counts[loc], fixtures
        ).map(lambda cls: _record_cls(cls, loc, findings, tallies))

    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for loc in extracted:

        def _next(_prev: None, lc: _Loc = loc) -> io.IOResult[None, str]:
            return _step(lc)

        acc = acc.bind(_next)
    return acc.map(lambda _: (tallies['approved'], tallies['blocked']))


def _record_cls(
    cls: str | None,
    loc: _Loc,
    findings: list[_Obj],
    tallies: dict[str, int],
) -> None:
    if cls:
        tallies['approved'] += 1
        label = cls
    else:
        tallies['blocked'] += 1
        label = 'blocking'
    findings.append(
        {
            'rule': loc[0],
            'path': loc[1],
            'line': loc[2],
            'classification': label,
        }
    )


def _parse_sarif_runs(
    sarif_bytes: bytes | None, errs: list[str]
) -> list[_Obj] | None:
    msg = 'missing or incomplete SARIF runs'
    if sarif_bytes is None:
        errs.append(msg)
        return None
    parsed = evidence.parse_json_bytes(sarif_bytes)
    if isinstance(parsed, result.Failure):
        errs.extend([f'malformed SARIF JSON: {parsed.failure()}', msg])
        return None
    sarif = parsed.unwrap()
    if not isinstance(sarif, dict) or not isinstance(sarif.get('runs'), list):
        errs.append(msg)
        return None
    runs: list[_Obj] = sarif['runs']
    return runs


def enforce_codeql_quality(
    repo_root: Path,
    sarif_bytes: bytes | None,
    policy_bytes: bytes | None,
    analysis_failed: bool = False,
) -> io.IOResult[_Obj, str]:
    """Classify all CodeQL SARIF findings into a bounded JSON audit."""
    fixtures, policy_digest, analysis_errors = _validate_manifest(policy_bytes)
    if analysis_failed:
        analysis_errors.append('CodeQL analysis step reported failure')
    findings: list[_Obj] = []
    tallies = {'approved': 0, 'blocked': 0}
    runs = _parse_sarif_runs(sarif_bytes, analysis_errors)
    if runs is None:
        return io.IOSuccess(
            _build_audit(policy_digest, findings, tallies, analysis_errors)
        )

    def _step(run: _Obj) -> io.IOResult[None, str]:
        return _classify_run_results(
            repo_root, run, fixtures, findings, analysis_errors
        ).map(lambda counts: _add_tallies(tallies, counts))

    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for run in runs:
        analysis_errors.extend(_collect_run_errors(run))

        def _next(_prev: None, r: _Obj = run) -> io.IOResult[None, str]:
            return _step(r)

        acc = acc.bind(_next)
    return acc.map(
        lambda _: _build_audit(
            policy_digest, findings, tallies, analysis_errors
        )
    )


def _add_tallies(tallies: dict[str, int], counts: tuple[int, int]) -> None:
    tallies['approved'] += counts[0]
    tallies['blocked'] += counts[1]


def _build_audit(
    policy_digest: str,
    findings: list[_Obj],
    tallies: dict[str, int],
    analysis_errors: list[str],
) -> _Obj:
    bounded_errors = analysis_errors[:MAX_ANALYSIS_ERRORS]
    valid = len(bounded_errors) == 0
    blocking = (not valid) or tallies['blocked'] > 0
    return {
        'valid': valid,
        'blocking': blocking,
        'policy_digest': policy_digest,
        'counts': {
            'total': len(findings),
            'approved_fixture': tallies['approved'],
            'blocking': tallies['blocked'],
        },
        'findings': sorted(
            findings, key=lambda f: (f['path'], f['line'], f['rule'])
        ),
        'analysis_errors': bounded_errors,
    }


def _read_optional_safe(
    raw: str, root: Path
) -> io.IOResult[bytes | None, str]:
    safe_res = evidence.resolve_safe_path(Path(raw), (root,))
    if isinstance(safe_res, result.Failure):
        return io.IOSuccess(None)
    safe = safe_res.unwrap()
    if not safe.is_file():
        return io.IOSuccess(None)
    return evidence.read_bytes_io(safe).map(lambda data: data)


def enforce_codeql_files(
    repo_root: Path,
    sarif_path: str,
    policy_path: str,
    output_path: str,
    analysis_failed: bool = False,
) -> io.IOResult[dict[str, Any], str]:
    """Read SARIF and policy files, write audit JSON, and return report."""
    return io.IOResult.from_result(evidence.resolve_safe_path(repo_root)).bind(
        lambda safe_root: _read_optional_safe(sarif_path, safe_root).bind(
            lambda s_bytes: _read_optional_safe(policy_path, safe_root).bind(
                lambda p_bytes: enforce_codeql_quality(
                    safe_root, s_bytes, p_bytes, analysis_failed
                ).bind(
                    lambda audit: io.IOResult.from_result(
                        evidence.resolve_safe_path(
                            Path(output_path), (safe_root,)
                        )
                    ).bind(
                        lambda out_p: evidence.write_atomic_json(
                            out_p, audit
                        ).map(lambda _: audit)
                    )
                )
            )
        )
    )
