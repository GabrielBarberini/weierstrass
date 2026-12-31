"""Pure-stdlib SonarCloud REST API client for public OSS floor verification."""

from __future__ import annotations

import http.client
import json
import re
import time
import urllib.parse
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import evidence

_SONAR_HOST = 'sonarcloud.io'
_PROJECT_KEY_RE = re.compile(r'^[A-Za-z0-9._:-]{1,200}$')
_SHA_RE = re.compile(r'^[0-9a-fA-F]{40}$')
_BRANCH_RE = re.compile(r'^[A-Za-z0-9._/-]{1,200}$')
_PR_RE = re.compile(r'^\d+$', re.ASCII)
_PAGE_SIZE = 500
_MAX_PAGES = 20


class SonarCloudError(RuntimeError):
    """Raised when SonarCloud analysis polling or issue export fails."""


def _validate_project_key(project_key: str) -> str:
    if not _PROJECT_KEY_RE.fullmatch(project_key):
        raise SonarCloudError(
            f'invalid SonarCloud project key: {project_key!r}'
        )
    return project_key


def _validate_commit_sha(commit_sha: str) -> str:
    if not _SHA_RE.fullmatch(commit_sha):
        raise SonarCloudError(f'invalid commit SHA: {commit_sha!r}')
    return commit_sha.lower()


def _validate_scope(
    branch: str | None, pull_request: str | None
) -> tuple[str, str]:
    if bool(branch) == bool(pull_request):
        raise SonarCloudError('provide exactly one of branch or pull_request')
    if pull_request is not None:
        if not _PR_RE.fullmatch(pull_request):
            raise SonarCloudError(
                f'invalid pull request number: {pull_request!r}'
            )
        return 'pullRequest', pull_request
    if not branch or not _BRANCH_RE.fullmatch(branch):
        raise SonarCloudError(f'invalid branch name: {branch!r}')
    return 'branch', branch


def _default_https_get(api_path: str) -> dict[str, Any]:
    conn = http.client.HTTPSConnection(_SONAR_HOST, timeout=30)
    try:
        conn.request('GET', api_path, headers={'Accept': 'application/json'})
        resp = conn.getresponse()
        body = resp.read().decode('utf-8', errors='replace')
        if resp.status != 200:
            raise SonarCloudError(
                f'SonarCloud API HTTP {resp.status} for {api_path}'
            )
        parsed = json.loads(body)
        if not isinstance(parsed, dict):
            raise SonarCloudError(
                f'unexpected SonarCloud response shape for {api_path}'
            )
        return parsed
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise SonarCloudError(f'SonarCloud request failed: {exc}') from exc
    finally:
        conn.close()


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
    fetcher: Callable[[str], dict[str, Any]] = _default_https_get,
    sleeper: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Poll SonarCloud until analysis matches commit_sha or timeout expires."""
    proj = _validate_project_key(project_key)
    sha = _validate_commit_sha(commit_sha)
    scope_key, scope_val = _validate_scope(branch, pull_request)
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
    while True:
        payload = fetcher(f'{endpoint}?{query}')
        entries = payload.get(list_field, [])
        if isinstance(entries, list) and _matches_commit(
            entries, key_field, scope_val, sha
        ):
            return
        if clock() >= deadline:
            raise SonarCloudError(
                'timed out waiting for SonarCloud analysis of '
                f'{scope_key}={scope_val} at {sha}'
            )
        sleeper(max(1, poll_interval))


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
    fetcher: Callable[[str], dict[str, Any]] = _default_https_get,
) -> list[dict[str, Any]]:
    """Fetch all OPEN or CONFIRMED SonarCloud issues for a branch or PR."""
    proj = _validate_project_key(project_key)
    scope_key, scope_val = _validate_scope(branch, pull_request)
    issues: list[dict[str, Any]] = []
    for page in range(1, _MAX_PAGES + 1):
        params = urllib.parse.urlencode(
            {
                'componentKeys': proj,
                scope_key: scope_val,
                'issueStatuses': 'OPEN,CONFIRMED',
                'ps': _PAGE_SIZE,
                'p': page,
            }
        )
        payload = fetcher(f'/api/issues/search?{params}')
        raw_issues = payload.get('issues', [])
        if not isinstance(raw_issues, list):
            raise SonarCloudError('SonarCloud issues field must be a list')
        issues.extend(_extract_issue_rows(raw_issues))
        paging = payload.get('paging', {})
        total = (
            int(paging.get('total', len(issues)))
            if isinstance(paging, dict)
            else len(issues)
        )
        if not raw_issues or page * _PAGE_SIZE >= total:
            break
    return issues


def export_sonarcloud_issues(
    project_key: str,
    commit_sha: str,
    output_path: Path,
    *,
    branch: str | None = None,
    pull_request: str | None = None,
    timeout_seconds: int = 180,
    poll_interval: int = 10,
    fetcher: Callable[[str], dict[str, Any]] = _default_https_get,
    sleeper: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> dict[str, Any]:
    """Wait for SonarCloud commit analysis and write issues JSON atomically."""
    proj = _validate_project_key(project_key)
    sha = _validate_commit_sha(commit_sha)
    wait_for_analysis(
        proj,
        sha,
        branch=branch,
        pull_request=pull_request,
        timeout_seconds=timeout_seconds,
        poll_interval=poll_interval,
        fetcher=fetcher,
        sleeper=sleeper,
        clock=clock,
    )
    issues = fetch_open_issues(
        proj, branch=branch, pull_request=pull_request, fetcher=fetcher
    )
    payload: dict[str, Any] = {
        'schema_version': 2,
        'project_key': proj,
        'commit_sha': sha,
        'issues': issues,
    }
    evidence.write_atomic_json(output_path, payload)
    return payload
