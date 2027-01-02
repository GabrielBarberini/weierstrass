"""Unit tests for approved-linux-complete-branch coverage gate."""

from __future__ import annotations

import json
import unittest
from pathlib import Path

import pytest

from weierstrass.audit import coverage_gate

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


class CoverageGateTest(unittest.TestCase):
    """Verify complete-branch requirement and fail-closed validation."""

    def test_complete_branch_passes_even_when_branch_count_changes(
        self,
    ) -> None:
        base = json.dumps(
            {
                'policy_mode': 'approved-linux-complete-branch',
                'num_branches': 10,
                'covered_branches': 10,
            }
        ).encode()
        exp = json.dumps(
            {'totals': {'num_branches': 14, 'covered_branches': 14}}
        ).encode()
        status, findings = coverage_gate.compare_branch_coverage(
            Path('.'), base, exp
        )
        self.assertEqual((status, findings), ('pass', []))

    def test_incomplete_zero_and_wrong_mode_fail(self) -> None:
        base = json.dumps(
            {'policy_mode': 'approved-linux-complete-branch'}
        ).encode()
        for exp in (
            {'totals': {'num_branches': 10, 'covered_branches': 9}},
            {'totals': {'num_branches': 0, 'covered_branches': 0}},
            {'missing': True},
        ):
            status, _ = coverage_gate.compare_branch_coverage(
                Path('.'), base, json.dumps(exp).encode()
            )
            self.assertEqual(status, 'fail')
        bad_base = json.dumps({'policy_mode': 'partial'}).encode()
        good_exp = json.dumps(
            {'totals': {'num_branches': 5, 'covered_branches': 5}}
        ).encode()
        status, _ = coverage_gate.compare_branch_coverage(
            Path('.'), bad_base, good_exp
        )
        self.assertEqual(status, 'fail')
