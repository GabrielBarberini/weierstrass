"""System acceptance tests entered through the weierstrass CLI."""

from __future__ import annotations

import json
import shutil
import site
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import pytest

from weierstrass import cli

pytestmark = [
    pytest.mark.acceptance,
    pytest.mark.filesystem,
    pytest.mark.subprocess,
    pytest.mark.git,
    pytest.mark.lean,
]

_TEMPLATE_ROOT = Path(__file__).resolve().parents[4]


class CliWorkflowsTest(unittest.TestCase):
    """Verify assembled CLI commands and scaffolded self-verifying
    repositories."""

    def test_cli_mint_topos_verify_and_error_exits(self) -> None:
        """Exercise topos, mint, verify, and failure exits through cli.main."""
        self.assertIsInstance(cli._default_template_root(), Path)
        with tempfile.TemporaryDirectory() as tmp:
            copy_root = Path(tmp) / 'repo'
            shutil.copytree(
                _TEMPLATE_ROOT,
                copy_root,
                ignore=shutil.ignore_patterns(
                    '.git', '__pycache__', '*.pyc', '.coverage-out'
                ),
            )
            subprocess.run(
                ['git', '-C', str(copy_root), 'init', '-b', 'main'],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ['git', '-C', str(copy_root), 'config', 'user.name', 't'],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    'git',
                    '-C',
                    str(copy_root),
                    'config',
                    'user.email',
                    't@example.invalid',
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ['git', '-C', str(copy_root), 'add', '.'],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ['git', '-C', str(copy_root), 'commit', '-m', 'init'],
                check=True,
                capture_output=True,
            )
            out_json = Path(tmp) / 'cli-verify.json'
            self.assertEqual(cli.main(['topos', str(copy_root), '--json']), 0)
            self.assertEqual(
                cli.main(
                    [
                        'mint',
                        '--repo-root',
                        str(copy_root),
                        '--no-seal-crosshair',
                    ]
                ),
                0,
            )
            self.assertEqual(cli.main(['topos', str(copy_root)]), 0)
            self.assertEqual(
                cli.main(
                    [
                        'verify',
                        '--repo-root',
                        str(copy_root),
                        '--output',
                        str(out_json),
                    ]
                ),
                0,
            )
            shutil.rmtree(copy_root / 'src')
            self.assertEqual(cli.main(['topos', str(copy_root)]), 0)
            report = json.loads(out_json.read_text(encoding='utf-8'))
            self.assertEqual(report['action'], 'pass')
            self.assertEqual(report['tools']['topos']['medal'], 'PLATINUM')
            self.assertEqual(report['tools']['functional']['status'], 'pass')

            self.assertEqual(
                cli.main(
                    [
                        'init',
                        str(Path(tmp) / 'bad-init'),
                        '--name',
                        '123-bad',
                        '--goal',
                        'No',
                        '--no-git',
                    ]
                ),
                1,
            )
            self.assertEqual(
                cli.main(['mint', '--repo-root', str(Path(tmp) / 'missing')]),
                1,
            )

    def test_init_produces_verified_platinum_repository(self) -> None:
        """Stamp out a project carrying all skills, guards, tests, and passing
        ratchets."""
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'community-solver'
            rc = cli.main(
                [
                    'init',
                    str(target),
                    '--name',
                    'community-solver',
                    '--goal',
                    'Solve scheduling constraints deterministically',
                    '--non-goal',
                    'No web UI',
                    '--template-root',
                    str(_TEMPLATE_ROOT),
                ]
            )
            self.assertEqual(rc, 0)
            for rel in (
                '.agents/skills/code-review/SKILL.md',
                '.agents/skills/interface-driven-development/SKILL.md',
                '.agents/skills/testing/SKILL.md',
                '.agents/skills/laconic/SKILL.md',
                'src/community_solver/models.py',
                'src/community_solver/interfaces.py',
                'proofs/TimeSpace/Asymptotic.lean',
                'tests/conftest.py',
                'tests/support/architecture.py',
                '.github/workflows/scripts/assets/agent-verification/'
                'asymptotic-complexity-baseline.json',
            ):
                self.assertTrue(
                    (target / rel).is_file(), f'missing scaffolded file: {rel}'
                )
            self.assertFalse((target / 'docs/adrs').exists())
            self.assertFalse((target / 'docs/openspec').exists())

            site_pkgs = site.getsitepackages()[0]
            test_proc = subprocess.run(
                [sys.executable, '-m', 'pytest', '-q'],
                cwd=str(target),
                env={
                    'PYTHONPATH': f'src:{site_pkgs}',
                    'PATH': '/usr/bin:/bin',
                },
                check=False,
                capture_output=True,
                shell=False,
            )
            self.assertEqual(
                test_proc.returncode,
                0,
                test_proc.stderr.decode('utf-8', errors='replace'),
            )

            out_json = Path(tmp) / 'verify.json'
            verify_proc = subprocess.run(
                [
                    sys.executable,
                    '.github/workflows/scripts/verify_agent.py',
                    '--repo-root',
                    str(target),
                    '--base-rev',
                    'HEAD',
                    '--head-rev',
                    'HEAD',
                    '--enforce-dependency-admission',
                    '--enforce-complexity',
                    '--enforce-topos',
                    '--enforce-invariants',
                    '--enforce-functional',
                    '--enforce-interfaces',
                    '--enforce-asymptotic',
                    '--enforce-crosshair',
                    '--output',
                    str(out_json),
                ],
                cwd=str(target),
                check=False,
                capture_output=True,
                shell=False,
            )
            self.assertEqual(
                verify_proc.returncode,
                0,
                verify_proc.stderr.decode('utf-8', errors='replace'),
            )
            report = json.loads(out_json.read_text(encoding='utf-8'))
            self.assertEqual(report['action'], 'pass', report['findings'])
            self.assertEqual(report['tools']['topos']['medal'], 'PLATINUM')
            self.assertEqual(report['tools']['topos']['verdict'], 'IDEAL')
            self.assertEqual(report['tools']['functional']['status'], 'pass')
            self.assertEqual(report['tools']['interfaces']['status'], 'pass')
            self.assertEqual(report['tools']['asymptotic']['status'], 'pass')

    def test_init_bare_defaults_and_template_root_resolution(self) -> None:
        """Resolve bundled vs checkout templates and support bare wst init."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pkg_bundled = root / 'venv/site-packages/weierstrass'
            (pkg_bundled / '_template/.github').mkdir(parents=True)
            self.assertEqual(
                cli._resolve_template_root(pkg_bundled),
                pkg_bundled / '_template',
            )
            pkg_checkout = root / 'repo/src/weierstrass'
            pkg_checkout.mkdir(parents=True)
            self.assertEqual(
                cli._resolve_template_root(pkg_checkout),
                root / 'repo',
            )

            bare_target = root / 'bare_app'
            rc = cli.main(['init', str(bare_target)])
            self.assertEqual(rc, 0)
            for rel in (
                '.github/workflows/ci.yml',
                'proofs/TimeSpace/Asymptotic.lean',
                '.agents/skills/code-review/SKILL.md',
                'uv.lock',
                'src/bare_app/models.py',
            ):
                self.assertTrue(
                    (bare_target / rel).is_file(),
                    f'missing scaffolded file: {rel}',
                )

            out_json = root / 'bare-verify.json'
            verify_proc = subprocess.run(
                [
                    sys.executable,
                    '.github/workflows/scripts/verify_agent.py',
                    '--repo-root',
                    str(bare_target),
                    '--base-rev',
                    'HEAD',
                    '--head-rev',
                    'HEAD',
                    '--enforce-dependency-admission',
                    '--enforce-complexity',
                    '--enforce-topos',
                    '--enforce-invariants',
                    '--enforce-functional',
                    '--enforce-interfaces',
                    '--enforce-asymptotic',
                    '--enforce-crosshair',
                    '--output',
                    str(out_json),
                ],
                cwd=str(bare_target),
                check=False,
                capture_output=True,
                shell=False,
            )
            self.assertEqual(
                verify_proc.returncode,
                0,
                verify_proc.stderr.decode('utf-8', errors='replace'),
            )
            report = json.loads(out_json.read_text(encoding='utf-8'))
            self.assertEqual(report['action'], 'pass', report['findings'])
            self.assertEqual(report['tools']['topos']['medal'], 'PLATINUM')
            self.assertEqual(report['tools']['topos']['verdict'], 'IDEAL')
