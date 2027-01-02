"""Unit tests for dependency admission gate."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import dependency_gate

pytestmark = [pytest.mark.conformance, pytest.mark.filesystem]

_GOOD_SHA = 'sha256:' + ('a' * 64)


def _make_manifest(repo: Path) -> bytes:
    payload = {
        'pyproject_sha256': hashlib.sha256(
            (repo / 'pyproject.toml').read_bytes()
        ).hexdigest(),
        'uv_lock_sha256': hashlib.sha256(
            (repo / 'uv.lock').read_bytes()
        ).hexdigest(),
    }
    return json.dumps(payload).encode('utf-8')


class DependencyAdmissionTest(unittest.TestCase):
    """Verify locked registry hashes, root editable exception, and
    rejections."""

    def _write_repo(self, root: Path, pyproject: str, lock: str) -> bytes:
        (root / 'pyproject.toml').write_text(pyproject, encoding='utf-8')
        (root / 'uv.lock').write_text(lock, encoding='utf-8')
        return _make_manifest(root)

    def test_valid_registry_and_root_editable(self) -> None:
        pyproject = (
            '[project]\nname = "demo"\ndependencies = ["requests>=2.31,<3"]\n'
        )
        lock = (
            'version = 1\n[[package]]\nname = "demo"\n'
            'source = { editable = "." }\n\n'
            '[[package]]\nname = "requests"\n'
            f'sdist = {{ hash = "{_GOOD_SHA}" }}\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            manifest = self._write_repo(root, pyproject, lock)
            status, findings = unsafe_perform_io(
                dependency_gate.verify_dependency_admission(
                    root, manifest
                ).unwrap()
            )
            self.assertEqual(status, 'pass')
            self.assertEqual(findings, [])

    def test_rejects_missing_hash_vcs_direct_url_and_non_root_editable(
        self,
    ) -> None:
        cases = [
            (
                '[project]\nname = "d"\n',
                '[[package]]\nname = "x"\nwheels = [{ url = "u" }]\n',
            ),
            (
                '[project]\nname = "d"\n',
                '[[package]]\nname = "x"\nsource = { git = "https://x/y" }\n',
            ),
            (
                '[project]\nname = "d"\n',
                '[[package]]\nname = "x"\n'
                'source = { url = "https://x/y.whl" }\n',
            ),
            (
                '[project]\nname = "d"\n',
                '[[package]]\nname = "x"\nsource = { path = "../x" }\n',
            ),
            (
                '[project]\nname = "d"\n',
                '[[package]]\nname = "x"\nsource = { editable = "../x" }\n',
            ),
            (
                '[project]\nname = "d"\ndependencies = ["x @ https://x/y.whl"]\n',
                'version = 1\n',
            ),
        ]
        for pyproject, lock in cases:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                manifest = self._write_repo(root, pyproject, lock)
                status, findings = unsafe_perform_io(
                    dependency_gate.verify_dependency_admission(
                        root, manifest
                    ).unwrap()
                )
                self.assertEqual(status, 'fail', f'expected fail for {lock!r}')
                self.assertTrue(findings)

    def test_rejects_manifest_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self._write_repo(root, '[project]\nname = "d"\n', 'version = 1\n')
            bad_manifest = json.dumps(
                {'pyproject_sha256': '0' * 64, 'uv_lock_sha256': '0' * 64}
            ).encode('utf-8')
            status, findings = unsafe_perform_io(
                dependency_gate.verify_dependency_admission(
                    root, bad_manifest
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            self.assertEqual(len(findings), 2)
