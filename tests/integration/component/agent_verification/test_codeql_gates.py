"""Component tests for CodeQL %SRCROOT% provenance binding and fixture
enforcement."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path
from typing import Any

import pytest
from returns.io import IOSuccess
from returns.result import Failure
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import (
    codeql_binder,
    codeql_enforcer,
    external_commands,
)

pytestmark = [
    pytest.mark.conformance,
    pytest.mark.filesystem,
    pytest.mark.subprocess,
    pytest.mark.git,
]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(
        ['git', '-C', str(repo), *args],
        check=True,
        capture_output=True,
        shell=False,
    )


def _sarif_with_finding(
    uri: str, root_uri: str | None = None, count: int = 1
) -> dict[str, Any]:
    run: dict[str, Any] = {
        'results': [
            {
                'ruleId': 'py/perm-fixture',
                'locations': [
                    {
                        'physicalLocation': {
                            'artifactLocation': {'uri': uri},
                            'region': {'startLine': 1},
                        }
                    }
                ],
            }
            for _ in range(count)
        ]
    }
    if root_uri is not None:
        run['originalUriBaseIds'] = {'%SRCROOT%': {'uri': root_uri}}
    return {'version': '2.1.0', 'runs': [run]}


def _enforce(
    root: Path,
    sarif: bytes | None,
    policy: bytes | None,
    analysis_failed: bool = False,
) -> dict[str, Any]:
    return unsafe_perform_io(
        codeql_enforcer.enforce_codeql_quality(
            root, sarif, policy, analysis_failed=analysis_failed
        ).unwrap()
    )


class CodeqlGatesTest(unittest.TestCase):
    """Verify binder provenance checks and exact fixture manifest
    enforcement."""

    def test_binder_fills_absent_root_and_preserves_existing(self) -> None:
        """Bind absent %SRCROOT% metadata while preserving explicit root
        claims."""
        with tempfile.TemporaryDirectory() as tmp:
            root = os.path.realpath(tmp)
            sarif = _sarif_with_finding('src/a.py')
            bound = codeql_binder.bind_sarif_source_root(
                sarif, {'sourceLocationPrefix': root}, root
            ).unwrap()
            self.assertIn('%SRCROOT%', bound['runs'][0]['originalUriBaseIds'])

            existing = _sarif_with_finding(
                'src/a.py', root_uri='file:///other/'
            )
            kept = codeql_binder.bind_sarif_source_root(
                existing, {'sourceLocationPrefix': root}, root
            ).unwrap()
            self.assertEqual(
                kept['runs'][0]['originalUriBaseIds']['%SRCROOT%']['uri'],
                'file:///other/',
            )

            self.assertIsInstance(
                codeql_binder.bind_sarif_source_root(
                    sarif, {'sourceLocationPrefix': '/wrong'}, root
                ),
                Failure,
            )

    def test_fixture_approval_requires_exact_hash_and_single_hit(
        self,
    ) -> None:
        """Approve only exact single-occurrence symlink-free fixtures matching
        HEAD and index."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src').mkdir()
            mod = root / 'src/perm.py'
            content = b'X = 1\n'
            mod.write_bytes(content)
            digest = hashlib.sha256(content).hexdigest()
            _git(root, 'init', '-b', 'main')
            _git(root, 'config', 'user.name', 't')
            _git(root, 'config', 'user.email', 't@example.invalid')
            _git(root, 'add', '.')
            _git(root, 'commit', '-m', 'init')

            policy = json.dumps(
                {
                    'schema_version': 1,
                    'fixtures': [
                        {
                            'rule': 'py/perm-fixture',
                            'path': 'src/perm.py',
                            'line': 1,
                            'max_occurrences': 1,
                            'sha256': digest,
                            'reviewer': 'security-maintainer',
                            'permission_contract_reason': (
                                'reviewed escalation fixture'
                            ),
                            'openspec_ref': 'docs/architecture.md',
                            'review_thread_url': 'https://example.invalid/pr/1',
                        }
                    ],
                }
            ).encode()
            root_uri = Path(os.path.realpath(tmp)).as_uri() + '/'
            sarif = json.dumps(
                _sarif_with_finding('src/perm.py', root_uri=root_uri)
            ).encode()

            audit_ok = _enforce(root, sarif, policy)
            self.assertTrue(audit_ok['valid'])
            self.assertFalse(audit_ok['blocking'])
            self.assertEqual(audit_ok['counts']['approved_fixture'], 1)

            self.assertTrue(_enforce(root, sarif, None)['blocking'])

            audit_err = _enforce(root, sarif, policy, analysis_failed=True)
            self.assertFalse(audit_err['valid'])
            self.assertTrue(audit_err['blocking'])

            dup_sarif = json.dumps(
                _sarif_with_finding('src/perm.py', root_uri=root_uri, count=2)
            ).encode()
            self.assertTrue(_enforce(root, dup_sarif, policy)['blocking'])

            mod.write_bytes(b'X = 2\n')
            self.assertTrue(_enforce(root, sarif, policy)['blocking'])

            mod.unlink()
            other = root / 'src/other.py'
            other.write_bytes(content)
            mod.symlink_to(other)
            self.assertTrue(_enforce(root, sarif, policy)['blocking'])

            bad_policy = json.dumps(
                {'schema_version': 1, 'fixtures': [], 'extra': True}
            ).encode()
            audit_bad = _enforce(root, sarif, bad_policy)
            self.assertFalse(audit_bad['valid'])
            self.assertTrue(audit_bad['blocking'])

    def test_file_helpers_and_external_commands(self) -> None:
        """Exercise file-based CodeQL wrappers and external CLI handlers."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            real_root = os.path.realpath(tmp)
            sarif_in = root / 'in.sarif'
            resolve_json = root / 'resolve.json'
            bound_out = root / 'bound.sarif'
            audit_out = root / 'audit.json'
            sarif_in.write_text(
                json.dumps(_sarif_with_finding('src/a.py')), encoding='utf-8'
            )
            resolve_json.write_text(
                json.dumps({'sourceLocationPrefix': real_root}),
                encoding='utf-8',
            )
            unsafe_perform_io(
                codeql_binder.bind_sarif_files(
                    sarif_in, resolve_json, root, bound_out
                ).unwrap()
            )
            self.assertTrue(bound_out.is_file())
            bind_args = argparse.Namespace(
                sarif=str(sarif_in),
                resolve_json=str(resolve_json),
                checkout_root=str(root),
                output=str(bound_out),
            )
            self.assertEqual(
                unsafe_perform_io(
                    external_commands.run_codeql_bind_cmd(bind_args).unwrap()
                ),
                (0, ''),
            )
            enforced = unsafe_perform_io(
                codeql_enforcer.enforce_codeql_files(
                    root,
                    str(bound_out),
                    str(root / 'missing-policy.json'),
                    str(audit_out),
                    False,
                ).unwrap()
            )
            self.assertTrue(enforced['blocking'])
            enf_args = argparse.Namespace(
                repo_root=str(root),
                sarif=str(bound_out),
                policy=str(root / 'missing-policy.json'),
                output=str(audit_out),
                analysis_failed=False,
            )
            self.assertEqual(
                unsafe_perform_io(
                    external_commands.run_codeql_enforce_cmd(enf_args).unwrap()
                )[0],
                1,
            )
            sonar_args = argparse.Namespace(
                project_key='org_proj',
                commit_sha='a' * 40,
                output=str(root / 'issues.json'),
                branch='main',
                pull_request=None,
                timeout_seconds=10,
                poll_interval=1,
            )
            payload = {
                'project_key': 'org_proj',
                'commit_sha': 'a' * 40,
                'issues': [],
            }
            with unittest.mock.patch(
                'weierstrass.audit.sonarcloud_client.export_sonarcloud_issues',
                return_value=IOSuccess(payload),
            ):
                rc, text = unsafe_perform_io(
                    external_commands.run_sonar_fetch_cmd(sonar_args).unwrap()
                )
            self.assertEqual(rc, 0)
            self.assertEqual(json.loads(text)['issue_count'], 0)
