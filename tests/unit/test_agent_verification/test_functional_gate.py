"""Unit tests for the dry-python/returns functional paradigm gate."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import pytest
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import functional_gate

pytestmark = [pytest.mark.conformance, pytest.mark.filesystem]

_GOOD_PYPROJECT = (
    '[project]\nname = "demo"\ndependencies = ["returns>=0.31,<1"]\n'
    '[tool.mypy]\nplugins = ["returns.contrib.mypy.returns_plugin"]\n'
)
_GOOD_MODULE = (
    'from returns.result import Failure, Result, Success\n\n'
    'def inc(x: int) -> Result[int, str]:\n'
    '    if x < 0:\n'
    '        return Failure("negative")\n'
    '    return Success(x + 1)\n'
)


class FunctionalGateTest(unittest.TestCase):
    """Verify AST and pyproject enforcement of dry-python/returns
    invariants."""

    def test_clean_returns_repo_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'pyproject.toml').write_text(
                _GOOD_PYPROJECT, encoding='utf-8'
            )
            (root / 'src/demo').mkdir(parents=True)
            (root / 'src/demo/core.py').write_text(
                _GOOD_MODULE, encoding='utf-8'
            )
            (root / 'src/demo/cli.py').write_text(
                'from returns.unsafe import unsafe_perform_io\n'
                'def main() -> int:\n'
                '    _ = unsafe_perform_io\n'
                '    return 0\n',
                encoding='utf-8',
            )
            status, findings = unsafe_perform_io(
                functional_gate.verify_functional_paradigm(
                    root, ['src/demo/core.py', 'src/demo/cli.py'], {}
                ).unwrap()
            )
            self.assertEqual((status, findings), ('pass', []))

    def test_blocks_raise_try_global_missing_return_and_unsafe_io(
        self,
    ) -> None:
        bad_src = (
            'from returns.unsafe import unsafe_perform_io\n'
            'def f(x: int):\n'
            '    global STATE\n'
            '    try:\n'
            '        raise ValueError("no")\n'
            '    except ValueError:\n'
            '        return unsafe_perform_io\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'pyproject.toml').write_text(
                '[project]\nname = "d"\n', encoding='utf-8'
            )
            (root / 'src/demo').mkdir(parents=True)
            (root / 'src/demo/bad.py').write_text(bad_src, encoding='utf-8')
            status, findings = unsafe_perform_io(
                functional_gate.verify_functional_paradigm(
                    root, ['src/demo/bad.py'], {}
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            joined = ' | '.join(f['message'] for f in findings)
            self.assertIn('raw raise forbidden', joined)
            self.assertIn('raw try/except forbidden', joined)
            self.assertIn('global/nonlocal', joined)
            self.assertIn('missing return type', joined)
            self.assertIn('unsafe_perform_io restricted', joined)
            self.assertIn('dry-python returns', joined)
            self.assertIn('returns.contrib.mypy.returns_plugin', joined)

    def test_blocks_missing_returns_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'pyproject.toml').write_text(
                _GOOD_PYPROJECT, encoding='utf-8'
            )
            (root / 'src/demo').mkdir(parents=True)
            (root / 'src/demo/plain.py').write_text(
                'def ok() -> int:\n    return 1\n', encoding='utf-8'
            )
            status, findings = unsafe_perform_io(
                functional_gate.verify_functional_paradigm(
                    root, ['src/demo/plain.py'], {}
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            self.assertTrue(
                any('must import' in f['message'] for f in findings)
            )
