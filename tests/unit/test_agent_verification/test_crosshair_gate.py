"""Unit tests for CrossHair sealed inventory and module digest verification."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path

import pytest
from returns.io import IOResult, IOSuccess
from returns.result import Failure, Success
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import crosshair_contracts, crosshair_gate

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

    def test_crosshair_contracts_and_runner_pythonpath(self) -> None:
        """Cover public contract helpers and PYTHONPATH injection."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(
                crosshair_contracts.canonical_digest(b'abc'),
                hashlib.sha256(b'abc').hexdigest(),
            )
            self.assertEqual(
                crosshair_contracts.parse_seal(_seal_bytes('a' * 64))
                .unwrap()
                .inventory_sha256,
                'a' * 64,
            )
            self.assertIsInstance(
                crosshair_contracts.safe_parse_ast(b'x = 1\n', 'x.py'), Success
            )
            self.assertIsInstance(
                crosshair_contracts.safe_parse_ast(b'def (:\n', 'b.py'),
                Failure,
            )
            _, raw_inv, seal = self._setup(root)
            inv = crosshair_contracts.validate_sealed_inventory(
                root, raw_inv, seal
            )
            self.assertEqual(len(inv.unwrap()), 1)
            fake_proc = types.SimpleNamespace(
                returncode=0, stdout=b'ok', stderr=b''
            )
            seen_envs: list[dict[str, str]] = []

            def _capture_cmd(
                _args: list[str],
                cwd: Path | None = None,
                env: dict[str, str] | None = None,
            ) -> IOResult[types.SimpleNamespace, str]:
                _ = cwd
                assert env is not None
                seen_envs.append(env)
                return IOSuccess(fake_proc)

            py_path_key = 'PYTHONPATH'
            with (
                unittest.mock.patch(
                    'weierstrass.audit.crosshair_gate.shutil.which',
                    return_value='/usr/bin/crosshair',
                ),
                unittest.mock.patch(
                    'weierstrass.audit.git_base.run_command',
                    side_effect=_capture_cmd,
                ),
            ):
                with unittest.mock.patch.dict(os.environ, {}, clear=True):
                    res1 = unsafe_perform_io(
                        crosshair_gate.default_crosshair_runner(
                            root, 'mod.fn'
                        ).unwrap()
                    )
                with unittest.mock.patch.dict(
                    os.environ, {py_path_key: '/opt/extra'}, clear=True
                ):
                    res2 = unsafe_perform_io(
                        crosshair_gate.default_crosshair_runner(
                            root, 'mod.fn'
                        ).unwrap()
                    )
            self.assertEqual((res1[0], res2[0]), (0, 0))
            expected_src = str(root / 'src')
            self.assertEqual(seen_envs[0][py_path_key], expected_src)
            self.assertEqual(
                seen_envs[1][py_path_key],
                f'{expected_src}{os.pathsep}/opt/extra',
            )
