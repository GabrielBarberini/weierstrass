"""SonarCloud REST API client for public OSS floor verification."""

from __future__ import annotations

import re
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence, sonar_http

_PROJECT_KEY_RE = re.compile(r'^[A-Za-z0-9._:-]{1,200}$')
_SHA_RE = re.compile(r'^[0-9a-fA-F]{40}$')
_BRANCH_RE = re.compile(r'^[A-Za-z0-9._/-]{1,200}$')
_PR_RE = re.compile(r'^\d+$', re.ASCII)
_PAGE_SIZE = 500
_MAX_PAGES = 20

_Obj = dict[str, Any]
_NoneIO = io.IOResult[None, str]
_RowsIO = io.IOResult[list[_Obj], str]
SonarFetcher = Callable[[str], io.IOResult[_Obj, str]]


def _validate_project_key(project_key: str) -> result.Result[str, str]:
    if not _PROJECT_KEY_RE.fullmatch(project_key):
        return result.Failure(
            f'invalid SonarCloud project key: {project_key!r}'
        )
    return result.Success(project_key)


def _validate_commit_sha(commit_sha: str) -> result.Result[str, str]:
    if not _SHA_RE.fullmatch(commit_sha):
        return result.Failure(f'invalid commit SHA: {commit_sha!r}')
    return result.Success(commit_sha.lower())


def _validate_scope(
    branch: str | None, pull_request: str | None
) -> result.Result[tuple[str, str], str]:
    if bool(branch) == bool(pull_request):
        return result.Failure('provide exactly one of branch or pull_request')
    if pull_request is not None:
        if not _PR_RE.fullmatch(pull_request):
            return result.Failure(
                f'invalid pull request number: {pull_request!r}'
            )
        return result.Success(('pullRequest', pull_request))
    if not branch or not _BRANCH_RE.fullmatch(branch):
        return result.Failure(f'invalid branch name: {branch!r}')
    return result.Success(('branch', branch))


default_https_get = sonar_http.default_https_get


def _matches_commit(
    entries: list[Any], key_field: str, expected_key: str, commit_sha: str
) -> bool:
    for item in entries:
        if (
            not isinstance(item, dict)
            or str(item.get(key_field, '')) != expected_key
        ):
            continue
        commit = item.get('commit')
        if (
            isinstance(commit, dict)
            and str(commit.get('sha', '')).lower() == commit_sha
        ):
            return True
    return False


def wait_for_analysis(
    project_key: str,
    commit_sha: str,
    *,
    branch: str | None = None,
    pull_request: str | None = None,
    timeout_seconds: int = 180,
    poll_interval: int = 10,
    fetcher: SonarFetcher = default_https_get,
    sleeper: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> io.IOResult[None, str]:
    """Poll SonarCloud until analysis matches commit_sha or times out."""
    validated = _validate_project_key(project_key).bind(
        lambda proj: _validate_commit_sha(commit_sha).bind(
            lambda sha: _validate_scope(branch, pull_request).map(
                lambda scope: (proj, sha, scope[0], scope[1])
            )
        )
    )
    return io.IOResult.from_result(validated).bind(
        lambda params: _poll_loop(
            params, timeout_seconds, poll_interval, fetcher, sleeper, clock
        )
    )


def _has_matching_entry(
    payload: _Obj,
    list_field: str,
    key_field: str,
    scope_val: str,
    sha: str,
) -> bool:
    entries = payload.get(list_field, [])
    return isinstance(entries, list) and _matches_commit(
        entries, key_field, scope_val, sha
    )


def _poll_loop(
    params: tuple[str, str, str, str],
    timeout_seconds: int,
    poll_interval: int,
    fetcher: SonarFetcher,
    sleeper: Callable[[float], None],
    clock: Callable[[], float],
) -> _NoneIO:
    proj, sha, scope_key, scope_val = params
    is_pr = scope_key == 'pullRequest'
    endpoint = (
        '/api/project_pull_requests/list'
        if is_pr
        else '/api/project_branches/list'
    )
    list_field = 'pullRequests' if is_pr else 'branches'
    key_field = 'key' if is_pr else 'name'
    query = urllib.parse.urlencode({'project': proj})
    deadline = clock() + max(0, timeout_seconds)

    def _step(payload: _Obj) -> _NoneIO:
        if _has_matching_entry(payload, list_field, key_field, scope_val, sha):
            return io.IOSuccess(None)
        if clock() >= deadline:
            return io.IOFailure(
                'timed out waiting for SonarCloud analysis of '
                f'{scope_key}={scope_val} at {sha}'
            )
        sleeper(max(1, poll_interval))
        return fetcher(f'{endpoint}?{query}').bind(_step)

    return fetcher(f'{endpoint}?{query}').bind(_step)


def _extract_issue_rows(raw_issues: list[Any]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for item in raw_issues:
        if not isinstance(item, dict):
            continue
        component = str(item.get('component', ''))
        rel_path = component.split(':', 1)[-1]
        rule = str(item.get('rule', ''))
        msg = str(item.get('message', ''))
        identity = f'{rule}: {msg}' if rule else msg
        rows.append({'path': rel_path, 'message': identity, 'count': 1})
    return rows


def fetch_open_issues(
    project_key: str,
    *,
    branch: str | None = None,
    pull_request: str | None = None,
    fetcher: SonarFetcher = default_https_get,
) -> io.IOResult[list[dict[str, Any]], str]:
    """Fetch all OPEN or CONFIRMED SonarCloud issues for a branch or PR."""
    validated = _validate_project_key(project_key).bind(
        lambda proj: _validate_scope(branch, pull_request).map(
            lambda scope: (proj, scope[0], scope[1])
        )
    )
    return io.IOResult.from_result(validated).bind(
        lambda params: _fetch_pages(params, fetcher, 1, [])
    )


def _should_stop_paging(
    raw_issues: list[Any], payload: _Obj, page: int, count: int
) -> bool:
    paging = payload.get('paging', {})
    total = (
        int(paging.get('total', count)) if isinstance(paging, dict) else count
    )
    return not raw_issues or page * _PAGE_SIZE >= total or page >= _MAX_PAGES


def _fetch_pages(
    params: tuple[str, str, str],
    fetcher: SonarFetcher,
    page: int,
    acc: list[_Obj],
) -> _RowsIO:
    proj, scope_key, scope_val = params
    query = urllib.parse.urlencode(
        {
            'componentKeys': proj,
            scope_key: scope_val,
            'issueStatuses': 'OPEN,CONFIRMED',
            'ps': _PAGE_SIZE,
            'p': page,
        }
    )

    def _on_page(payload: _Obj) -> _RowsIO:
        raw_issues = payload.get('issues', [])
        if not isinstance(raw_issues, list):
            return io.IOFailure('SonarCloud issues field must be a list')
        combined = acc + _extract_issue_rows(raw_issues)
        if _should_stop_paging(raw_issues, payload, page, len(combined)):
            return io.IOSuccess(combined)
        return _fetch_pages(params, fetcher, page + 1, combined)

    return fetcher(f'/api/issues/search?{query}').bind(_on_page)


def export_sonarcloud_issues(
    project_key: str,
    commit_sha: str,
    output_path: Path,
    *,
    branch: str | None = None,
    pull_request: str | None = None,
    timeout_seconds: int = 180,
    poll_interval: int = 10,
    fetcher: SonarFetcher = default_https_get,
    sleeper: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> io.IOResult[dict[str, Any], str]:
    """Wait for SonarCloud commit analysis and write issues JSON atomically."""
    return wait_for_analysis(
        project_key,
        commit_sha,
        branch=branch,
        pull_request=pull_request,
        timeout_seconds=timeout_seconds,
        poll_interval=poll_interval,
        fetcher=fetcher,
        sleeper=sleeper,
        clock=clock,
    ).bind(
        lambda _: fetch_open_issues(
            project_key,
            branch=branch,
            pull_request=pull_request,
            fetcher=fetcher,
        ).bind(
            lambda issues: _write_issues_payload(
                project_key, commit_sha.lower(), issues, output_path
            )
        )
    )


def _write_issues_payload(
    proj: str, sha: str, issues: list[dict[str, Any]], output_path: Path
) -> io.IOResult[dict[str, Any], str]:
    payload: dict[str, Any] = {
        'schema_version': 2,
        'project_key': proj,
        'commit_sha': sha,
        'issues': issues,
    }
    return evidence.write_atomic_json(output_path, payload).map(
        lambda _: payload
    )
