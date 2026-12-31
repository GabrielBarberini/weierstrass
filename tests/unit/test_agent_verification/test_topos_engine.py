"""Unit tests for Topos 4 pillars, 16-element Heyting lattice, drift, and
bipartite coverage."""

from __future__ import annotations

import ast
import math
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.unsafe import unsafe_perform_io

from weierstrass import lattice
from weierstrass.audit import topos_ast, topos_gate, topos_graph

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


class ToposEngineTest(unittest.TestCase):
    """Verify exact Topos formulas, Heyting axioms, medals, and relational
    metrics."""

    def test_scd_formula_flat_and_nested(self) -> None:
        flat_fn = ast.parse(
            'def f(x):\n    y = 1 if x else 2\n    return y and x\n'
        ).body[0]
        assert isinstance(flat_fn, ast.FunctionDef)
        self.assertEqual(topos_ast.compute_function_scd(flat_fn), 0.0)

        nested_fn = ast.parse(
            'def g(items):\n'
            '    for x in items:\n'
            '        if x > 0:\n'
            '            if x < 10:\n'
            '                return x\n'
            '    return 0\n'
        ).body[0]
        assert isinstance(nested_fn, ast.FunctionDef)
        expected = round(1 * math.log1p(1) + 2 * math.log1p(1), 6)
        self.assertEqual(topos_ast.compute_function_scd(nested_fn), expected)

    def test_entropy_bands(self) -> None:
        """Accept balanced AST entropy and reject overly repetitive or overly
        random code."""
        repetitive = 'x = 1\n' * 80
        self.assertLess(topos_ast.compute_ast_entropy(repetitive), 0.2)
        _, ok_rep = lattice.score_simple(
            1, topos_ast.compute_ast_entropy(repetitive)
        )
        self.assertFalse(ok_rep)
        _, ok_mid = lattice.score_simple(4, 0.50)
        self.assertTrue(ok_mid)
        _, ok_high = lattice.score_simple(1, 0.92)
        self.assertFalse(ok_high)

    def test_composable_and_secure_metrics(self) -> None:
        self.assertTrue(lattice.score_composable(10)[1])
        self.assertFalse(lattice.score_composable(11)[1])
        bad_sec = 'import os\ndef f():\n    x = input()\n    os.system(x)\n'
        cpg = topos_graph.extract_cpg_security_metrics(bad_sec)
        self.assertGreaterEqual(cpg['dangerous_calls'], 1)
        self.assertGreaterEqual(cpg['taint_flows'], 1)
        self.assertFalse(
            lattice.score_secure(cpg['dangerous_calls'], cpg['taint_flows'])[1]
        )

    def test_all_16_heyting_verdicts_and_adjunction(self) -> None:
        medals = {}
        for mask in range(16):
            verdict = lattice.VERDICT_NAMES[mask]
            medal = lattice.MEDAL_BY_COUNT[mask.bit_count()]
            medals[mask] = medal
            if mask == 0xF:
                self.assertEqual((verdict, medal), ('IDEAL', 'PLATINUM'))
            elif mask == 0:
                self.assertEqual((verdict, medal), ('SLOP', 'SLOP'))
        self.assertEqual(sum(1 for m in medals.values() if m == 'GOLD'), 4)
        self.assertEqual(sum(1 for m in medals.values() if m == 'SILVER'), 6)
        self.assertEqual(sum(1 for m in medals.values() if m == 'BRONZE'), 4)
        for a in range(16):
            for b in range(16):
                for c in range(16):
                    lhs = (lattice.heyting_meet(a, b) & ~c) == 0
                    rhs = (a & ~lattice.heyting_implies(b, c)) == 0
                    self.assertEqual(lhs, rhs)

    def test_drift_bipartite_and_repo_eval(self) -> None:
        src_a = (
            '"""Sample module for structural evaluation."""\n\n'
            'def alpha(x: int) -> int:\n'
            '    """Increment an integer by one."""\n'
            '    value = x + 1\n'
            '    return value\n\n'
            'def beta(x: int) -> int:\n'
            '    """Increment an integer by two."""\n'
            '    value = x + 2\n'
            '    return value\n'
        )
        src_b = src_a.replace('value = x + 1', 'value = x + 3')
        self.assertEqual(topos_ast.compute_uast_drift(src_a, src_a), 0.0)
        self.assertLessEqual(topos_ast.compute_uast_drift(src_a, src_b), 0.5)
        cov = topos_ast.compute_bipartite_coverage(
            {'src/m.py': 'def alpha():\n    pass\ndef beta():\n    pass\n'},
            {'tests/t.py': 'def test_it():\n    alpha()\n'},
        )
        self.assertEqual(cov['coverage_ratio'], 0.5)
        self.assertEqual(cov['uncovered'], ['src/m.py::beta'])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src').mkdir()
            (root / 'src/clean.py').write_text(src_a, encoding='utf-8')
            report = unsafe_perform_io(
                topos_gate.evaluate_repository_topos(
                    root, ['src/clean.py']
                ).unwrap()
            )
            self.assertEqual(report['project_medal'], 'PLATINUM')
            self.assertEqual(report['project_verdict'], 'IDEAL')
