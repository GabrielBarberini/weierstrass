"""Component tests for weierstrass baseline minting and project scaffolding."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.io import IOFailure, IOSuccess
from returns.unsafe import unsafe_perform_io

from weierstrass import minter, scaffolder, templates

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]

_TEMPLATE_ROOT = Path(__file__).resolve().parents[4]


class MinterAndScaffolderTest(unittest.TestCase):
    """Verify edge cases across baseline minting and non-Git scaffolding."""

    def test_minter_and_scaffolder_edge_cases(self) -> None:
        """Handle missing contract/asymptotic assets, no-git init, and invalid
        slugs."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'minimal'
            asset_dir = root / '.weierstrass'
            shutil.copytree(_TEMPLATE_ROOT / '.weierstrass', asset_dir)
            (asset_dir / 'crosshair-contracts.json').unlink()
            (asset_dir / 'asymptotic-complexity-baseline.json').unlink()
            (root / 'pyproject.toml').write_text(
                '[project]\nname = "m"\n', encoding='utf-8'
            )
            (root / 'uv.lock').write_text('version = 1\n', encoding='utf-8')
            res = minter.mint_repository_baselines(
                root, '0' * 40, seal_crosshair=False
            )
            self.assertIsInstance(res, IOSuccess)
            self.assertEqual(
                unsafe_perform_io(res.unwrap()).crosshair_inventory_sha256, ''
            )

            (root / 'src/__pycache__').mkdir(parents=True)
            (root / 'src/__pycache__/ignored.py').write_text(
                'X = 1\n', encoding='utf-8'
            )
            (asset_dir / 'crosshair-contracts.json').write_text(
                json.dumps(
                    {
                        'contracts': [
                            {'path': 'src/missing.py', 'callables': []}
                        ]
                    }
                ),
                encoding='utf-8',
            )
            self.assertIsInstance(
                minter.mint_repository_baselines(
                    root, '0' * 40, seal_crosshair=False
                ),
                IOSuccess,
            )

            target_no_git = Path(tmp) / 'no-git-proj'
            minimal_tpl = Path(tmp) / 'min-tpl'
            shutil.copytree(
                _TEMPLATE_ROOT / '.weierstrass', minimal_tpl / '.weierstrass'
            )
            no_git_res = scaffolder.scaffold_project(
                target_no_git,
                'demo_pkg',
                'Solve Y',
                [],
                'm',
                minimal_tpl,
                init_git=False,
            )
            self.assertIsInstance(no_git_res, IOSuccess)
            self.assertFalse((target_no_git / '.git').exists())
            self.assertFalse((target_no_git / '.github').exists())
            self.assertFalse((target_no_git / '.prodsec.yml').exists())

            bad_res = scaffolder.scaffold_project(
                Path(tmp) / 'bad',
                '123-bad',
                'No',
                [],
                'm',
                minimal_tpl,
                init_git=False,
            )
            self.assertIsInstance(bad_res, IOFailure)

            joint_target = Path(tmp) / 'joint-proj'
            joint_res = scaffolder.run_scaffold_joint(
                joint_target,
                'joint_pkg',
                'Solve Z',
                ['No UI'],
                'm',
                minimal_tpl,
                init_git=False,
            )
            self.assertIsInstance(joint_res, IOSuccess)
            charter_data = templates.read_json_dict(
                joint_target / '.weierstrass/invariant-charter.json'
            )
            self.assertEqual(charter_data['project_name'], 'joint_pkg')
