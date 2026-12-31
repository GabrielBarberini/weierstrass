"""Unit tests for CrossHair sealed inventory and module digest verification."""

from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.io import IOResult, IOSuccess
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import crosshair_gate

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


def _seal_bytes(digest: str) -> bytes:
    return json.dumps(
        {'schema_version': '1.0.0', 'inventory_sha256': digest}
    ).encode('utf-8')


class CrossHairGateTest(unittest.TestCase):
    """Verify sealed inventory digest, module drift, and counterexample
    failure."""

    def _setup(self, root: Path) -> tuple[Path, bytes, bytes]:
        mod = root / 'src/mod.py'
        mod.parent.mkdir(parents=True)
        mod.write_text(
            'def inc(x: int) -> int:\n'
            '    """post: __return__ > x"""\n'
            '    return x + 1\n',
            encoding='utf-8',
        )
        raw_mod = mod.read_bytes()
        payload = {
            'schema_version': '1.0.0',
            'contracts': [
                {
                    'module': 'mod',
                    'path': 'src/mod.py',
                    'module_sha256': hashlib.sha256(raw_mod).hexdigest(),
                    'callables': ['inc'],
                }
            ],
        }
        raw_inv = json.dumps(payload).encode('utf-8')
        inv_digest = hashlib.sha256(raw_inv).hexdigest()
        return mod, raw_inv, _seal_bytes(inv_digest)

    def test_pass_inventory_drift_module_drift_and_counterexample(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mod, raw_inv, seal = self._setup(root)

            def ok_runner(
                _r: Path, _t: str
            ) -> IOResult[tuple[int, str, str], str]:
                return IOSuccess((0, 'ok', ''))

            status, findings = unsafe_perform_io(
                crosshair_gate.verify_crosshair(
                    root, raw_inv, seal, run_symbolic=True, runner_fn=ok_runner
                ).unwrap()
            )
            self.assertEqual((status, findings), ('pass', []))

            status, findings = unsafe_perform_io(
                crosshair_gate.verify_crosshair(
                    root, raw_inv, _seal_bytes('f' * 64), run_symbolic=False
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            self.assertIn('contract-inventory-drift', findings[0]['message'])

            def bad_runner(
                _r: Path, _t: str
            ) -> IOResult[tuple[int, str, str], str]:
                return IOSuccess((1, 'counterexample: x=0', ''))

            status, findings = unsafe_perform_io(
                crosshair_gate.verify_crosshair(
                    root,
                    raw_inv,
                    seal,
                    run_symbolic=True,
                    runner_fn=bad_runner,
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            self.assertIn('counterexample', findings[0]['message'])

            mod.write_text(
                'def inc(x: int) -> int:\n'
                '    """post: __return__ > x"""\n'
                '    return x + 2\n',
                encoding='utf-8',
            )
            status, findings = unsafe_perform_io(
                crosshair_gate.verify_crosshair(
                    root, raw_inv, seal, run_symbolic=False
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            self.assertIn('contract-drift', findings[0]['message'])
