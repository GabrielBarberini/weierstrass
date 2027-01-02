"""Unit tests for the interface-driven Pydantic BaseModel verifier gate."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import pytest
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import interface_gate

pytestmark = [pytest.mark.conformance, pytest.mark.filesystem]

_VALID_PYPROJECT = (
    '[project]\nname = "demo"\ndependencies = ["pydantic>=2.10,<3"]\n'
    '[tool.mypy]\nplugins = ["pydantic.mypy"]\n'
)
_VALID_MODELS = (
    'from pydantic import BaseModel, ConfigDict\n'
    'class InvariantModel(BaseModel):\n'
    '    model_config = ConfigDict(frozen=True, extra="forbid")\n'
)
_VALID_IFACES = (
    'from typing import Protocol\n'
    'class LanguageAdapter(Protocol): ...\n'
    'class VerificationPort(Protocol): ...\n'
    'class LoggerPort(Protocol): ...\n'
    'class TracerPort(Protocol): ...\n'
    'class ControlPort(Protocol): ...\n'
)


class InterfaceGateTest(unittest.TestCase):
    """Verify interface_gate rejects dataclasses, mutable models, and missing
    ports."""

    def _seed(
        self, root: Path, pyproject: str = _VALID_PYPROJECT
    ) -> list[str]:
        (root / 'pyproject.toml').write_text(pyproject, encoding='utf-8')
        pkg = root / 'src/demo'
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / 'models.py').write_text(_VALID_MODELS, encoding='utf-8')
        (pkg / 'interfaces.py').write_text(_VALID_IFACES, encoding='utf-8')
        return ['src/demo/models.py', 'src/demo/interfaces.py']

    def test_valid_interface_driven_package_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = self._seed(root)
            status, findings = unsafe_perform_io(
                interface_gate.verify_interface_driven(
                    root, files, {}
                ).unwrap()
            )
            self.assertEqual(status, 'pass')
            self.assertEqual(findings, [])

    def test_pyproject_failures(self) -> None:
        """Reject missing, malformed, or incomplete pyproject.toml pydantic
        configuration."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            status, _ = unsafe_perform_io(
                interface_gate.verify_interface_driven(root, [], {}).unwrap()
            )
            self.assertEqual(status, 'fail')
            (root / 'pyproject.toml').write_text('[invalid', encoding='utf-8')
            self.assertEqual(
                unsafe_perform_io(
                    interface_gate.verify_interface_driven(
                        root, [], {}
                    ).unwrap()
                )[0],
                'fail',
            )
            (root / 'pyproject.toml').write_text(
                '[project]\nname = "demo"\ndependencies = []\n',
                encoding='utf-8',
            )
            status, findings = unsafe_perform_io(
                interface_gate.verify_interface_driven(root, [], {}).unwrap()
            )
            self.assertEqual(status, 'fail')
            self.assertEqual(len(findings), 2)

    def test_rejects_dataclass_and_mutable_basemodel(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            files = self._seed(root)
            bad = (
                'from dataclasses import dataclass\n'
                'from pydantic import BaseModel\n'
                '@dataclass(frozen=True)\n'
                'class BadDc:\n    x: int\n'
                'class BadModel(BaseModel):\n    y: int\n'
            )
            (root / 'src/demo/bad.py').write_text(bad, encoding='utf-8')
            status, findings = unsafe_perform_io(
                interface_gate.verify_interface_driven(
                    root, [*files, 'src/demo/bad.py'], {}
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            msgs = ' | '.join(f['message'] for f in findings)
            self.assertIn('dataclasses.dataclass', msgs)
            self.assertIn('BadDc', msgs)
            self.assertIn('BadModel', msgs)

    def test_rejects_missing_or_incomplete_models_and_interfaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'pyproject.toml').write_text(
                _VALID_PYPROJECT, encoding='utf-8'
            )
            pkg = root / 'src/demo'
            pkg.mkdir(parents=True)
            (pkg / 'app.py').write_text('X = 1\n', encoding='utf-8')
            status, findings = unsafe_perform_io(
                interface_gate.verify_interface_driven(
                    root, ['src/demo/app.py'], {}
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            self.assertTrue(
                any('missing models.py' in f['message'] for f in findings)
            )
            self.assertTrue(
                any('missing interfaces.py' in f['message'] for f in findings)
            )

            (pkg / 'models.py').write_text(
                'class Other: ...\n', encoding='utf-8'
            )
            (pkg / 'interfaces.py').write_text(
                'from typing import Protocol\n'
                'class LanguageAdapter(Protocol): ...\n',
                encoding='utf-8',
            )
            status, findings = unsafe_perform_io(
                interface_gate.verify_interface_driven(
                    root, ['src/demo/models.py', 'src/demo/interfaces.py'], {}
                ).unwrap()
            )
            self.assertEqual(status, 'fail')
            msgs = ' | '.join(f['message'] for f in findings)
            self.assertIn('InvariantModel', msgs)
            self.assertIn('ControlPort', msgs)
