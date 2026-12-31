"""Unit tests for Pydantic CharterSpec defaults, validation, and loading."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.io import IOFailure, IOSuccess
from returns.result import Failure, Success
from returns.unsafe import unsafe_perform_io

from weierstrass import charter

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


class CharterTest(unittest.TestCase):
    """Verify CharterSpec defaults, strict validation errors, and IOResult
    loading."""

    def test_charter_build_validate_and_load(self) -> None:
        """Validate well-formed charters, reject invalid inputs, and handle
        non-dict JSON."""
        spec = charter.build_default_charter(
            'demo', 'demo', 'Solve X', ['No UI'], 'maint'
        )
        ok = charter.validate_charter_dict(spec.to_dict())
        self.assertIsInstance(ok, Success)
        self.assertIn(
            '.github/workflows/scripts/assets/agent-verification/complexity-baseline.json',
            spec.generated_candidate_paths,
        )
        self.assertIn('.agents/', spec.protected_paths)
        self.assertIn('proofs/', spec.protected_paths)
        self.assertIn('src/demo/models.py', spec.protected_paths)
        self.assertIn('src/demo/interfaces.py', spec.protected_paths)
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'invariant-charter.json'
            payload = spec.to_dict()
            payload.pop('generated_candidate_paths')
            path.write_text(json.dumps(payload), encoding='utf-8')
            loaded = charter.load_charter(path)
            self.assertIsInstance(loaded, IOSuccess)
            loaded_spec = unsafe_perform_io(loaded.unwrap())
            self.assertEqual(loaded_spec.project_name, 'demo')
            self.assertTrue(loaded_spec.generated_candidate_paths)

            bad_dict = spec.to_dict()
            bad_dict['project_name'] = '   '
            bad_dict['non_goals'] = []
            bad_dict['target_medal'] = 'GOLD'
            bad_dict['max_changed_files'] = 999
            bad_res = charter.validate_charter_dict(bad_dict)
            self.assertIsInstance(bad_res, Failure)
            self.assertGreaterEqual(len(bad_res.failure()), 4)
            self.assertEqual(
                charter._format_errors(ValueError('boom')), ['boom']
            )
            bad_path = Path(tmp) / 'bad-charter.json'
            bad_path.write_text(json.dumps(bad_dict), encoding='utf-8')
            self.assertIsInstance(charter.load_charter(bad_path), IOFailure)

            non_dict_path = Path(tmp) / 'list-charter.json'
            non_dict_path.write_text('[]', encoding='utf-8')
            self.assertIsInstance(
                charter.load_charter(non_dict_path), IOFailure
            )
