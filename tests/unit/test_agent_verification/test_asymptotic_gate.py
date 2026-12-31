"""Unit tests for symbolic time/space parsing, kernel hygiene, and ratchet
rules."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import pytest
from agent_verification import asymptotic_gate

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


def _payload(
    digest: str,
    segments: dict[str, dict[str, str]],
    default_time: str = 'ON2',
    default_space: str = 'ON2',
) -> bytes:
    return json.dumps(
        {
            'schema_version': '1.0.0',
            'source_revision': '0' * 40,
            'source_digest': digest,
            'proof_kernel': 'proofs/TimeSpace/Asymptotic.lean',
            'default_thresholds': {
                'time': default_time,
                'space': default_space,
            },
            'segments': segments,
        }
    ).encode('utf-8')


class AsymptoticGateTest(unittest.TestCase):
    """Cover expression parser, kernel hygiene, 1-to-1 sync, thresholds, and
    ratchets."""

    def test_expression_parser_valid_and_invalid(self) -> None:
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr('O1')[1], (0, 0, 0)
        )
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr('poly 4')[1], (0, 4, 0)
        )
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr('(OAdd O1 ON)')[1], (0, 1, 0)
        )
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr('(OMul ON OlogN)')[1],
            (0, 1, 1),
        )
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr('(OMax ONLogN OExp)')[1],
            (1, 1, 0),
        )
        self.assertTrue(asymptotic_gate.rank_le((0, 1, 0), (0, 1, 1)))
        for bad in (
            '',
            123,
            'O1; sorry',
            '(O1',
            'O1 O1',
            'poly 99',
            'poly x',
            'O(magic)',
            'unknown',
            'OAdd O1',
        ):
            with self.assertRaises(ValueError, msg=repr(bad)):
                asymptotic_gate.parse_complexity_expr(bad)

    def test_kernel_hygiene_allows_comments_and_blocks_sorry_axiom(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kernel = root / 'proofs/TimeSpace/Asymptotic.lean'
            self.assertIsNotNone(
                asymptotic_gate.check_kernel_clean(
                    root, 'proofs/TimeSpace/Asymptotic.lean'
                )
            )
            kernel.parent.mkdir(parents=True)
            kernel.write_text(
                '/- zero sorry, zero axiom -/\n-- no sorry\ndef x := 1\n'
            )
            self.assertIsNone(
                asymptotic_gate.check_kernel_clean(
                    root, 'proofs/TimeSpace/Asymptotic.lean'
                )
            )
            kernel.write_text('theorem bad : True := by sorry\n')
            self.assertIsNotNone(
                asymptotic_gate.check_kernel_clean(
                    root, 'proofs/TimeSpace/Asymptotic.lean'
                )
            )

    def test_gate_enforces_keys_thresholds_ratchets_and_lean_runner(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kernel = root / 'proofs/TimeSpace/Asymptotic.lean'
            kernel.parent.mkdir(parents=True)
            kernel.write_text('def ok := 1\n', encoding='utf-8')
            seg = {
                'time': 'ON',
                'space': 'O1',
                'time_threshold': 'ON',
                'space_threshold': 'O1',
                'rationale': 'single loop',
            }
            head_methods = {'src/a.py::f': {'cyclomatic': 1, 'cognitive': 0}}
            base = _payload('d1', {'src/a.py::f': seg})
            status, findings, meta = (
                asymptotic_gate.verify_asymptotic_complexity(
                    root,
                    base,
                    base,
                    head_methods,
                    'd1',
                    lean_runner=lambda *_: (True, 'ok'),
                )
            )
            self.assertEqual(
                (status, findings, meta['lean_verified']), ('pass', [], True)
            )

            fail_status, fail_findings, _ = (
                asymptotic_gate.verify_asymptotic_complexity(
                    root,
                    base,
                    base,
                    head_methods,
                    'd1',
                    lean_runner=lambda *_: (False, 'rfl failed'),
                )
            )
            self.assertEqual(fail_status, 'fail')
            self.assertIn('rfl failed', fail_findings[0]['message'])

            regressed = _payload(
                'd1',
                {
                    'src/a.py::f': {
                        'time': 'ON2',
                        'space': 'ON',
                        'time_threshold': 'ON2',
                        'space_threshold': 'ON',
                        'rationale': 'worse',
                    }
                },
            )
            status, findings, _ = asymptotic_gate.verify_asymptotic_complexity(
                root,
                base,
                regressed,
                head_methods,
                'd1',
                lean_runner=lambda *_: (True, 'ok'),
            )
            self.assertEqual(status, 'fail')
            msgs = ' | '.join(f['message'] for f in findings)
            self.assertIn('time regression', msgs)
            self.assertIn('space regression', msgs)

            missing = _payload('d1', {'src/a.py::stale': seg})
            status, findings, _ = asymptotic_gate.verify_asymptotic_complexity(
                root,
                base,
                missing,
                head_methods,
                'd2',
                lean_runner=lambda *_: (True, 'ok'),
            )
            self.assertEqual(status, 'fail')
            msgs = ' | '.join(f['message'] for f in findings)
            self.assertIn('source_digest', msgs)
            self.assertIn('missing symbolic', msgs)
            self.assertIn('stale symbolic', msgs)

            weak_def = _payload('d1', {'src/a.py::f': seg}, default_time='ON3')
            self.assertEqual(
                asymptotic_gate.verify_asymptotic_complexity(
                    root,
                    base,
                    weak_def,
                    head_methods,
                    'd1',
                    lean_runner=lambda *_: (True, 'ok'),
                )[0],
                'fail',
            )

            with (
                unittest.mock.patch.dict(
                    os.environ, {'WEIERSTRASS_REQUIRE_LEAN': '0'}
                ),
                unittest.mock.patch.object(
                    asymptotic_gate, 'find_lean_binary', return_value=None
                ),
            ):
                self.assertEqual(
                    asymptotic_gate.verify_asymptotic_complexity(
                        root, base, base, head_methods, 'd1', require_lean=True
                    )[0],
                    'fail',
                )
                ok_no_lean, _, meta_no_lean = (
                    asymptotic_gate.verify_asymptotic_complexity(
                        root,
                        base,
                        base,
                        head_methods,
                        'd1',
                        require_lean=False,
                    )
                )
                self.assertEqual(
                    (ok_no_lean, meta_no_lean['lean_verified']),
                    ('pass', False),
                )
