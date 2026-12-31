"""Unit tests for containerized Semgrep gate."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.io import IOResult, IOSuccess
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import semgrep_gate

pytestmark = [pytest.mark.conformance, pytest.mark.filesystem]


class SemgrepGateTest(unittest.TestCase):
    """
    Verify no-eligible, pass, finding failure, and malformed JSON fail-closed
    behavior.
    """

    def test_no_eligible_when_no_python_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            status, findings = unsafe_perform_io(
                semgrep_gate.verify_semgrep(
                    Path(tmp), ['README.md'], Path(tmp)
                ).unwrap()
            )
            self.assertEqual(status, 'no-eligible')
            self.assertEqual(findings, [])

    def test_pass_fail_and_malformed_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'a.py').write_text('x = 1\n', encoding='utf-8')

            def ok_runner(
                _r: Path, _f: list[str], _d: Path
            ) -> IOResult[tuple[int, str, str], str]:
                return IOSuccess(
                    (0, json.dumps({'results': [], 'errors': []}), '')
                )

            status, findings = unsafe_perform_io(
                semgrep_gate.verify_semgrep(
                    root, ['a.py'], root, runner_fn=ok_runner
                ).unwrap()
            )
            self.assertEqual((status, findings), ('pass', []))

            hit = {
                'results': [
                    {
                        'check_id': 'rule.x',
                        'path': 'a.py',
                        'extra': {'message': 'bad'},
                    }
                ],
                'errors': [],
            }

            def bad_runner(
                _r: Path, _f: list[str], _d: Path
            ) -> IOResult[tuple[int, str, str], str]:
                return IOSuccess((1, json.dumps(hit), ''))

            status, findings = unsafe_perform_io(
                semgrep_gate.verify_semgrep(
                    root, ['a.py'], root, runner_fn=bad_runner
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            self.assertIn('rule.x', findings[0]['message'])

            def corrupt_runner(
                _r: Path, _f: list[str], _d: Path
            ) -> IOResult[tuple[int, str, str], str]:
                return IOSuccess((0, '{not-json', ''))

            status, _ = unsafe_perform_io(
                semgrep_gate.verify_semgrep(
                    root, ['a.py'], root, runner_fn=corrupt_runner
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
