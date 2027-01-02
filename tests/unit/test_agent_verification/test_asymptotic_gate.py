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
from returns.io import IOSuccess
from returns.result import Failure
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import asymptotic_expr, asymptotic_gate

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


def _verify(
    *args: object, **kwargs: object
) -> tuple[str, list[dict[str, str]], dict[str, object]]:
    res = asymptotic_gate.verify_asymptotic_complexity(*args, **kwargs)  # type: ignore[arg-type]
    return unsafe_perform_io(res.unwrap())


class AsymptoticGateTest(unittest.TestCase):
    """Cover expression parser, kernel hygiene, 1-to-1 sync, thresholds, and
    ratchets."""

    def test_expression_parser_valid_and_invalid(self) -> None:
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr('O1').unwrap()[1], (0, 0, 0)
        )
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr('poly 4').unwrap()[1],
            (0, 4, 0),
        )
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr('(OAdd O1 ON)').unwrap()[1],
            (0, 1, 0),
        )
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr('(OMul ON OlogN)').unwrap()[
                1
            ],
            (0, 1, 1),
        )
        self.assertEqual(
            asymptotic_gate.parse_complexity_expr(
                '(OMax ONLogN OExp)'
            ).unwrap()[1],
            (1, 1, 0),
        )
        self.assertTrue(asymptotic_gate.rank_le((0, 1, 0), (0, 1, 1)))
        self.assertTrue(
            asymptotic_expr.has_forbidden_kernel_tokens(
                'theorem : sorry', True
            )
        )
        self.assertFalse(
            asymptotic_expr.has_forbidden_kernel_tokens('-- sorry\n', True)
        )
        pair_res = asymptotic_expr.parse_default_pair(
            {'default_thresholds': {'time': 'ON', 'space': 'O1'}}, None
        )
        self.assertEqual(pair_res.unwrap()[0][0], 'ON')
        four_res = asymptotic_expr.parse_four_exprs(
            {
                'time': 'O1',
                'space': 'O1',
                'time_threshold': 'ON',
                'space_threshold': 'ON',
            }
        )
        self.assertEqual(four_res.unwrap()[2][0], 'ON')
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
            self.assertIsInstance(
                asymptotic_gate.parse_complexity_expr(bad),
                Failure,
                msg=repr(bad),
            )

    def test_kernel_hygiene_allows_comments_and_blocks_sorry_axiom(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kernel = root / 'proofs/TimeSpace/Asymptotic.lean'
            self.assertIsNotNone(
                unsafe_perform_io(
                    asymptotic_gate.check_kernel_clean(
                        root, 'proofs/TimeSpace/Asymptotic.lean'
                    ).unwrap()
                )
            )
            kernel.parent.mkdir(parents=True)
            kernel.write_text(
                '/- zero sorry, zero axiom -/\n-- no sorry\ndef x := 1\n',
                encoding='utf-8',
            )
            self.assertIsNone(
                unsafe_perform_io(
                    asymptotic_gate.check_kernel_clean(
                        root, 'proofs/TimeSpace/Asymptotic.lean'
                    ).unwrap()
                )
            )
            kernel.write_text(
                'theorem bad : True := by sorry\n', encoding='utf-8'
            )
            self.assertIsNotNone(
                unsafe_perform_io(
                    asymptotic_gate.check_kernel_clean(
                        root, 'proofs/TimeSpace/Asymptotic.lean'
                    ).unwrap()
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
            status, findings, meta = _verify(
                root,
                base,
                base,
                head_methods,
                'd1',
                lean_runner=lambda *_: IOSuccess((True, 'ok')),
            )
            self.assertEqual(
                (status, findings, meta['lean_verified']), ('pass', [], True)
            )

            fail_status, fail_findings, _ = _verify(
                root,
                base,
                base,
                head_methods,
                'd1',
                lean_runner=lambda *_: IOSuccess((False, 'rfl failed')),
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
            status, findings, _ = _verify(
                root,
                base,
                regressed,
                head_methods,
                'd1',
                lean_runner=lambda *_: IOSuccess((True, 'ok')),
            )
            self.assertEqual(status, 'fail')
            msgs = ' | '.join(f['message'] for f in findings)
            self.assertIn('time regression', msgs)
            self.assertIn('space regression', msgs)

            missing = _payload('d1', {'src/a.py::stale': seg})
            status, findings, _ = _verify(
                root,
                base,
                missing,
                head_methods,
                'd2',
                lean_runner=lambda *_: IOSuccess((True, 'ok')),
            )
            self.assertEqual(status, 'fail')
            msgs = ' | '.join(f['message'] for f in findings)
            self.assertIn('source_digest', msgs)
            self.assertIn('missing symbolic', msgs)
            self.assertIn('stale symbolic', msgs)

            weak_def = _payload('d1', {'src/a.py::f': seg}, default_time='ON3')
            self.assertEqual(
                _verify(
                    root,
                    base,
                    weak_def,
                    head_methods,
                    'd1',
                    lean_runner=lambda *_: IOSuccess((True, 'ok')),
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
                    _verify(
                        root, base, base, head_methods, 'd1', require_lean=True
                    )[0],
                    'fail',
                )
                ok_no_lean, _, meta_no_lean = _verify(
                    root,
                    base,
                    base,
                    head_methods,
                    'd1',
                    require_lean=False,
                )
                self.assertEqual(
                    (ok_no_lean, meta_no_lean['lean_verified']),
                    ('pass', False),
                )
