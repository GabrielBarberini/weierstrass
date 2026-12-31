"""
Unit tests for deterministic evidence serialization, redaction, and JSON size
budgets.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import pytest
from returns.result import Failure

from weierstrass.audit import evidence

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


class EvidenceTest(unittest.TestCase):
    """Verify exact finding schema, secret redaction, and compact JSON size
    budget."""

    def test_finding_schema_and_secret_redaction(self) -> None:
        """Emit exact tool/path/message keys with redacted secret tokens."""
        root = Path('/tmp/demo-repo')
        finding = evidence.make_finding(
            'semgrep',
            '/tmp/demo-repo/src/app.py',
            'leaked ghp_123456789012345678901234567890 '
            'and Bearer abcdefghijklmnopqrstuvwxyz',
            root,
        )
        self.assertEqual(set(finding.keys()), {'tool', 'path', 'message'})
        self.assertEqual(finding['path'], 'src/app.py')
        self.assertNotIn('ghp_', finding['message'])
        self.assertNotIn('abcdef', finding['message'])
        self.assertEqual(finding['message'].count('<redacted>'), 2)

    def test_compact_json_budget(self) -> None:
        """Serialize sorted compact JSON with one trailing newline and enforce
        max_bytes."""
        raw = evidence.dump_compact_json({'b': 1, 'a': 2}).unwrap()
        self.assertEqual(raw, b'{"a":2,"b":1}\n')
        self.assertIsInstance(
            evidence.dump_compact_json({'pad': 'x' * 200}, max_bytes=100),
            Failure,
        )
