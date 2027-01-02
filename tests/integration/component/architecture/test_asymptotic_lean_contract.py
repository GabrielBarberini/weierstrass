"""Integration contract tests executing the real Lean 4.16.0 kernel."""

from __future__ import annotations

import json
import os
import unittest
from pathlib import Path

import pytest
from returns.result import Failure
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import (
    DEFAULT_ROOTS,
    asymptotic_gate,
    complexity_gate,
    git_base,
)

pytestmark = [
    pytest.mark.conformance,
    pytest.mark.filesystem,
    pytest.mark.lean,
]

_REPO_ROOT = Path(__file__).resolve().parents[4]
_ASSET_DIR = _REPO_ROOT / '.weierstrass'
_KERNEL_REL = 'proofs/TimeSpace/Asymptotic.lean'


class AsymptoticLeanContractTest(unittest.TestCase):
    """
    Prove repository symbolic complexity contracts compile cleanly under Lean
    4.
    """

    def _require_lean_or_skip(self) -> None:
        if asymptotic_gate.find_lean_binary() is None:
            if os.environ.get('WEIERSTRASS_REQUIRE_LEAN') == '1':
                self.fail(
                    'WEIERSTRASS_REQUIRE_LEAN=1 '
                    'but Lean 4 binary is unavailable'
                )
            self.skipTest('Lean 4 binary not installed locally')

    def test_repo_asymptotic_baseline_verified_by_lean_kernel(self) -> None:
        self._require_lean_or_skip()
        self.assertIsNone(
            unsafe_perform_io(
                asymptotic_gate.check_kernel_clean(
                    _REPO_ROOT, _KERNEL_REL
                ).unwrap()
            )
        )
        cand_bytes = (
            _ASSET_DIR / 'asymptotic-complexity-baseline.json'
        ).read_bytes()
        head_methods = unsafe_perform_io(
            complexity_gate.collect_all_scores(
                _REPO_ROOT, rev=None, roots=DEFAULT_ROOTS
            ).unwrap()
        )
        head_digest = unsafe_perform_io(
            git_base.compute_python_tree_digest(_REPO_ROOT, rev=None).unwrap()
        )
        status, findings, meta = unsafe_perform_io(
            asymptotic_gate.verify_asymptotic_complexity(
                _REPO_ROOT,
                cand_bytes,
                cand_bytes,
                head_methods,
                head_digest,
                kernel_rel=_KERNEL_REL,
                require_lean=True,
            ).unwrap()
        )
        self.assertEqual(status, 'pass', findings)
        self.assertEqual(findings, [])
        self.assertTrue(meta['lean_verified'])
        self.assertEqual(meta['segment_count'], len(head_methods))

    def test_lean_kernel_rejects_invalid_syntax_breach_and_regression(
        self,
    ) -> None:
        self._require_lean_or_skip()
        self.assertIsInstance(
            asymptotic_gate.parse_complexity_expr('O(magic)'), Failure
        )

        breach_manifest = (
            'import TimeSpace.Asymptotic\n'
            'open TimeSpace.Asymptotic\n'
            'theorem bad_breach : '
            'allSegmentsOk [(OExp, O1, ONLogN, O1)] = true := rfl\n'
        )
        ok_breach, _ = unsafe_perform_io(
            asymptotic_gate.default_lean_runner(
                _REPO_ROOT, _KERNEL_REL, breach_manifest
            ).unwrap()
        )
        self.assertFalse(ok_breach)

        regress_manifest = (
            'import TimeSpace.Asymptotic\n'
            'open TimeSpace.Asymptotic\n'
            'theorem bad_regress : '
            'allRatchetsOk [(ON, ON2, O1, O1)] = true := rfl\n'
        )
        ok_regress, _ = unsafe_perform_io(
            asymptotic_gate.default_lean_runner(
                _REPO_ROOT, _KERNEL_REL, regress_manifest
            ).unwrap()
        )
        self.assertFalse(ok_regress)

        data = json.loads(
            (_ASSET_DIR / 'asymptotic-complexity-baseline.json').read_text(
                encoding='utf-8'
            )
        )
        self.assertEqual(data['proof_kernel'], _KERNEL_REL)
