"""Unit tests for weierstrass.lattice and weierstrass.adapters."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import pytest
from returns.io import IOFailure, IOSuccess
from returns.maybe import Nothing, Some
from returns.result import Failure, Success

from weierstrass import __main__ as cli_main
from weierstrass import adapters, lattice

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


class LatticeAndAdaptersTest(unittest.TestCase):
    """Verify public Heyting lattice helpers, Result parsing, and immutable
    adapter registry."""

    def test_lattice_masks_and_medals(self) -> None:
        self.assertTrue(callable(cli_main.main))
        self.assertEqual(lattice.mask_from_flags(True, True, True, True), 15)
        self.assertEqual(lattice.classify_mask(15), ('IDEAL', 'PLATINUM'))
        self.assertEqual(lattice.classify_mask(0), ('SLOP', 'SLOP'))
        self.assertEqual(
            lattice.classify_mask(0b0101), ('SIMPLE_SECURE', 'SILVER')
        )
        self.assertEqual(
            lattice.classify_mask(0b1110),
            ('COMPOSABLE_SECURE_NAVIGABLE', 'GOLD'),
        )
        self.assertEqual(lattice.heyting_meet(0b1110, 0b1011), 0b1010)
        self.assertEqual(lattice.heyting_join(0b0101, 0b1010), 0b1111)
        self.assertEqual(lattice.heyting_implies(0b1111, 0b0011), 0b0011)
        self.assertEqual(lattice.parse_mask(15), Success(15))
        self.assertIsInstance(lattice.parse_mask(16), Failure)
        self.assertEqual(
            lattice.classify_mask_safe(15), Success(('IDEAL', 'PLATINUM'))
        )
        self.assertIsInstance(lattice.classify_mask_safe(-1), Failure)
        self.assertEqual(
            lattice.classify_pillars(True, True, True, True),
            (15, 'IDEAL', 'PLATINUM'),
        )
        self.assertEqual(
            lattice.classify_pillars(True, False, True, False),
            (5, 'SIMPLE_SECURE', 'SILVER'),
        )
        self.assertEqual(
            lattice.project_verdict([]), (15, 'IDEAL', 'PLATINUM')
        )
        self.assertEqual(
            lattice.project_verdict([0b1111, 0b1011]),
            (0b1011, 'SIMPLE_COMPOSABLE_NAVIGABLE', 'GOLD'),
        )

    def test_default_python_adapter_registry(self) -> None:
        empty_reg = adapters.AdapterRegistry()
        self.assertEqual(empty_reg.supported_languages(), [])
        reg = adapters.default_registry()
        self.assertEqual(reg.supported_languages(), ['python'])
        maybe_adapter = reg.get('python')
        self.assertIsInstance(maybe_adapter, Some)
        py_adapter = maybe_adapter.unwrap()
        self.assertEqual(reg.get('cobol'), Nothing)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src/__pycache__').mkdir(parents=True)
            (root / 'src/a.py').write_text('X = 1\n', encoding='utf-8')
            (root / 'src/__pycache__/cached.py').write_text(
                'Y = 2\n', encoding='utf-8'
            )
            (root / 'src/bad_utf8.py').write_bytes(b'\xff\xfe')
            discovered = py_adapter.discover_files(root)
            self.assertEqual(
                discovered, IOSuccess(['src/a.py', 'src/bad_utf8.py'])
            )
            self.assertEqual(
                py_adapter.verify_file('src/a.py', root), IOSuccess('src/a.py')
            )
            self.assertIsInstance(
                py_adapter.verify_file('src/bad_utf8.py', root), IOFailure
            )
            self.assertIsInstance(
                py_adapter.verify_file('src/missing.py', root), IOFailure
            )
