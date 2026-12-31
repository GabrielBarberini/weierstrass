"""Unit tests for SonarCloud client, safe path containment, and command/rev
guards."""

from __future__ import annotations

import json
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

import pytest
from returns.io import IOFailure, IOResult, IOSuccess
from returns.result import Failure, Success
from returns.unsafe import unsafe_perform_io

from weierstrass import cli
from weierstrass.audit import evidence, git_base, sonarcloud_client

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]

_SHA = 'a' * 40


class SonarCloudAndGuardsTest(unittest.TestCase):
    """Verify SonarCloud polling/export, path traversal guards, and git arg
    guards."""

    def test_resolve_safe_path_rejects_escape(self) -> None:
        """Accept paths inside cwd/temp/extra roots and reject escaping
        paths."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            inside = root / 'nested/file.json'
            self.assertEqual(
                evidence.resolve_safe_path(inside, (root,)), Success(inside)
            )
            self.assertIsInstance(
                evidence.resolve_safe_path(Path('/etc/passwd')), Failure
            )

    def test_git_base_rejects_disallowed_exe_and_option_revs(self) -> None:
        """Block non-allowlisted executables, NUL bytes, option roots, and bad
        revisions."""
        self.assertEqual(git_base._validate_git_rev('HEAD'), Success('HEAD'))
        self.assertEqual(git_base._validate_git_rev(_SHA), Success(_SHA))
        for bad_rev in ('', '--exec=id', 'bad rev', '-n'):
            self.assertIsInstance(git_base._validate_git_rev(bad_rev), Failure)
        for bad_args in (
            [],
            ['sh', '-c', 'echo hi'],
            ['git', '-C', '--upload-pack=x', 'status'],
            ['git', 'status\x00bad'],
        ):
            self.assertIsInstance(
                git_base._validate_command_args(bad_args), Failure
            )

    def test_sonarcloud_validation_errors(self) -> None:
        """Reject malformed keys, SHAs, scopes, and non-list API payloads."""
        self.assertIsInstance(
            sonarcloud_client._validate_project_key('bad key!'), Failure
        )
        self.assertIsInstance(
            sonarcloud_client._validate_commit_sha('not-a-sha'), Failure
        )
        self.assertIsInstance(
            sonarcloud_client._validate_scope('main', '12'), Failure
        )
        self.assertIsInstance(
            sonarcloud_client._validate_scope(None, 'abc'), Failure
        )
        self.assertIsInstance(
            sonarcloud_client._validate_scope('bad branch', None), Failure
        )

    def test_wait_fetch_and_export_branch_and_pr(self) -> None:
        """Poll until commit matches, paginate issues, and write schema v2 JSON
        atomically."""
        calls: list[str] = []
        now = [0.0]

        def fake_fetcher(url: str) -> IOResult[dict[str, Any], str]:
            calls.append(url)
            if 'project_branches/list' in url:
                sha = _SHA if len(calls) >= 2 else 'b' * 40
                return IOSuccess(
                    {'branches': [{'name': 'main', 'commit': {'sha': sha}}]}
                )
            if 'project_pull_requests/list' in url:
                return IOSuccess(
                    {'pullRequests': [{'key': '7', 'commit': {'sha': _SHA}}]}
                )
            if 'p=1' in url:
                return IOSuccess(
                    {
                        'issues': [
                            {
                                'component': 'org_repo:src/a.py',
                                'rule': 'python:S1',
                                'message': 'bad',
                            }
                        ],
                        'paging': {'total': 501},
                    }
                )
            return IOSuccess(
                {
                    'issues': [
                        {
                            'component': 'org_repo:src/b.py',
                            'rule': '',
                            'message': 'raw',
                        }
                    ],
                    'paging': {'total': 501},
                }
            )

        def fake_sleep(seconds: float) -> None:
            now[0] += seconds

        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'sonar-issues.json'
            payload = unsafe_perform_io(
                sonarcloud_client.export_sonarcloud_issues(
                    'org_repo',
                    _SHA,
                    out,
                    branch='main',
                    timeout_seconds=30,
                    poll_interval=1,
                    fetcher=fake_fetcher,
                    sleeper=fake_sleep,
                    clock=lambda: now[0],
                ).unwrap()
            )
            self.assertEqual(len(payload['issues']), 2)
            self.assertEqual(payload['issues'][0]['message'], 'python:S1: bad')
            written = json.loads(out.read_text(encoding='utf-8'))
            self.assertEqual(written['schema_version'], 2)
            self.assertEqual(written['commit_sha'], _SHA)

            self.assertIsInstance(
                sonarcloud_client.wait_for_analysis(
                    'org_repo',
                    _SHA,
                    pull_request='7',
                    timeout_seconds=5,
                    poll_interval=1,
                    fetcher=fake_fetcher,
                    sleeper=fake_sleep,
                    clock=lambda: 0.0,
                ),
                IOSuccess,
            )

    def test_timeout_and_cli_wrapper(self) -> None:
        """Fail closed on timeout and exercise wst sonar-fetch CLI
        success/error."""
        self.assertIsInstance(
            sonarcloud_client.wait_for_analysis(
                'org_repo',
                _SHA,
                branch='main',
                timeout_seconds=0,
                fetcher=lambda _url: IOSuccess({'branches': []}),
                clock=lambda: 0.0,
            ),
            IOFailure,
        )
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / 'cli-sonar.json'
            fake_payload = {
                'project_key': 'org_repo',
                'commit_sha': _SHA,
                'issues': [],
            }
            with unittest.mock.patch.object(
                sonarcloud_client,
                'export_sonarcloud_issues',
                return_value=IOSuccess(fake_payload),
            ):
                rc_ok = cli.main(
                    [
                        'sonar-fetch',
                        '--project-key',
                        'org_repo',
                        '--commit-sha',
                        _SHA,
                        '--branch',
                        'main',
                        '--output',
                        str(out),
                    ]
                )
            self.assertEqual(rc_ok, 0)
            rc_bad = cli.main(
                [
                    'sonar-fetch',
                    '--project-key',
                    'bad key!',
                    '--commit-sha',
                    _SHA,
                    '--branch',
                    'main',
                    '--output',
                    str(out),
                ]
            )
            self.assertEqual(rc_bad, 1)
