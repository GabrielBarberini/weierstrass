"""Component tests for CodeQL %SRCROOT% provenance binding and fixture
enforcement."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

import pytest
from agent_verification import codeql_binder, codeql_enforcer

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
) -> dict:
    run: dict = {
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
            )
            self.assertIn('%SRCROOT%', bound['runs'][0]['originalUriBaseIds'])

            existing = _sarif_with_finding(
                'src/a.py', root_uri='file:///other/'
            )
            kept = codeql_binder.bind_sarif_source_root(
                existing, {'sourceLocationPrefix': root}, root
            )
            self.assertEqual(
                kept['runs'][0]['originalUriBaseIds']['%SRCROOT%']['uri'],
                'file:///other/',
            )

            with self.assertRaises(codeql_binder.ProvenanceError):
                codeql_binder.bind_sarif_source_root(
                    sarif, {'sourceLocationPrefix': '/wrong'}, root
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
                            'openspec_ref': (
                                'docs/openspec/0001-weierstrass-charter.md'
                            ),
                            'review_thread_url': 'https://example.invalid/pr/1',
                        }
                    ],
                }
            ).encode()
            root_uri = Path(os.path.realpath(tmp)).as_uri() + '/'
            sarif = json.dumps(
                _sarif_with_finding('src/perm.py', root_uri=root_uri)
            ).encode()

            audit_ok = codeql_enforcer.enforce_codeql_quality(
                root, sarif, policy
            )
            self.assertTrue(audit_ok['valid'])
            self.assertFalse(audit_ok['blocking'])
            self.assertEqual(audit_ok['counts']['approved_fixture'], 1)

            audit_missing = codeql_enforcer.enforce_codeql_quality(
                root, sarif, None
            )
            self.assertTrue(audit_missing['blocking'])

            audit_err = codeql_enforcer.enforce_codeql_quality(
                root, sarif, policy, analysis_failed=True
            )
            self.assertFalse(audit_err['valid'])
            self.assertTrue(audit_err['blocking'])

            dup_sarif = json.dumps(
                _sarif_with_finding('src/perm.py', root_uri=root_uri, count=2)
            ).encode()
            self.assertTrue(
                codeql_enforcer.enforce_codeql_quality(
                    root, dup_sarif, policy
                )['blocking']
            )

            mod.write_bytes(b'X = 2\n')
            self.assertTrue(
                codeql_enforcer.enforce_codeql_quality(root, sarif, policy)[
                    'blocking'
                ]
            )

            mod.unlink()
            other = root / 'src/other.py'
            other.write_bytes(content)
            mod.symlink_to(other)
            self.assertTrue(
                codeql_enforcer.enforce_codeql_quality(root, sarif, policy)[
                    'blocking'
                ]
            )

            bad_policy = json.dumps(
                {'schema_version': 1, 'fixtures': [], 'extra': True}
            ).encode()
            audit_bad = codeql_enforcer.enforce_codeql_quality(
                root, sarif, bad_policy
            )
            self.assertFalse(audit_bad['valid'])
            self.assertTrue(audit_bad['blocking'])
