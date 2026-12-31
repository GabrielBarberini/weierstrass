"""Fetch-capacity contract test for >1 MiB native Git base complexity
inventories."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import pytest
from agent_verification import evidence, git_base

pytestmark = [
    pytest.mark.conformance,
    pytest.mark.filesystem,
    pytest.mark.subprocess,
    pytest.mark.git,
]


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ['git', '-C', str(repo), *args],
        check=True,
        capture_output=True,
        shell=False,
    )
    return proc.stdout.decode('utf-8').strip()


class BaselineFetchCapacityTest(unittest.TestCase):
    """
    Verify native git ls-tree + git show handles >1,000,000 and <2,000,000 byte
    blobs.
    """

    def test_large_inventory_fetch_fallback_and_fail_closed(self) -> None:
        methods = {
            f'src/pkg/mod_{i:04d}.py::fn_{i:04d}': {
                'cognitive': 1,
                'cyclomatic': 1,
            }
            for i in range(16_000)
        }
        payload = {'schema_version': '1.0.0', 'methods': methods}
        raw = evidence.dump_compact_json(payload)
        self.assertGreater(len(raw), 1_000_000)
        self.assertLess(len(raw), 2_000_000)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rel = (
                '.github/workflows/scripts/assets/agent-verification/'
                'complexity-baseline.json'
            )
            target = root / rel
            target.parent.mkdir(parents=True)
            target.write_bytes(raw)
            _git(root, 'init', '-b', 'main')
            _git(root, 'config', 'user.name', 't')
            _git(root, 'config', 'user.email', 't@example.invalid')
            _git(root, 'add', '.')
            _git(root, 'commit', '-m', 'large inventory')
            base_rev = _git(root, 'rev-parse', 'HEAD')

            # Mutate working tree to prove fetch reads from trusted base
            # revision
            target.write_bytes(b'{"tampered":true}\n')
            fetched, source = git_base.fetch_base_blob(root, base_rev, rel)
            self.assertEqual(source, 'trusted-base')
            self.assertEqual(len(fetched), len(raw))
            self.assertEqual(
                json.loads(fetched.decode('utf-8'))['methods'][
                    'src/pkg/mod_0000.py::fn_0000'
                ]['cyclomatic'],
                1,
            )

            # Missing path uses working-tree fallback when enabled
            extra = root / 'first-landing.json'
            extra.write_bytes(b'{}\n')
            fb_bytes, fb_source = git_base.fetch_base_blob(
                root, base_rev, 'first-landing.json'
            )
            self.assertEqual(fb_source, 'working-tree-fallback')
            self.assertEqual(fb_bytes, b'{}\n')

            # Invalid base revision fails closed
            with self.assertRaises(git_base.TrustedBaseError):
                git_base.fetch_base_blob(root, 'deadbeef' * 5, rel)

    def test_compact_json_rejects_over_2mb(self) -> None:
        oversized = {'blob': 'x' * 2_000_001}
        with self.assertRaises(ValueError):
            evidence.dump_compact_json(oversized)
