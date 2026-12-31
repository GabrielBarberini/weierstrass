"""
Component tests for audit runner failure evidence emission and independent exit
codes.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import runner

pytestmark = [
    pytest.mark.conformance,
    pytest.mark.filesystem,
    pytest.mark.subprocess,
    pytest.mark.git,
]


class RunnerFlagsTest(unittest.TestCase):
    """
    Verify runner.run_audit always writes evidence JSON and returns blocking
    exit codes.
    """

    def test_runner_writes_report_even_on_failure_and_independent_exit(
        self,
    ) -> None:
        """Emit complete deterministic evidence JSON even when an enforced gate
        fails."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out_path = root / 'agent-verification.json'
            subprocess.run(
                ['git', '-C', str(root), 'init', '-b', 'main'],
                check=True,
                capture_output=True,
            )
            args = runner.build_parser().parse_args(
                [
                    '--repo-root',
                    str(root),
                    '--base-rev',
                    'HEAD',
                    '--head-rev',
                    'HEAD',
                    '--enforce-dependency-admission',
                    '--output',
                    str(out_path),
                ]
            )
            code = unsafe_perform_io(runner.run_audit(args).unwrap())
            self.assertEqual(code, 1)
            self.assertTrue(out_path.is_file())
            report = json.loads(out_path.read_text(encoding='utf-8'))
            self.assertEqual(
                set(report.keys()),
                {
                    'schema_version',
                    'policy_version',
                    'base_revision',
                    'head_revision',
                    'findings',
                    'scope',
                    'tools',
                    'action',
                },
            )
            self.assertEqual(report['action'], 'block')
