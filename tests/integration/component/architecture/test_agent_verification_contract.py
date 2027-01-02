"""Architecture contract tests for CI workflow, toolchain pins, and minted
baselines."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

import pytest

pytestmark = [pytest.mark.conformance, pytest.mark.filesystem]

_REPO_ROOT = Path(__file__).resolve().parents[4]
_ASSET_DIR = _REPO_ROOT / '.weierstrass'


class AgentVerificationContractTest(unittest.TestCase):
    """Enforce workflow triggers, permissions, flags, CodeQL isolation, and
    manifest sync."""

    def test_ci_workflow_contract(self) -> None:
        """Enforce CI triggers, read permissions, flags, CodeQL isolation, and
        wst invocation."""
        wf = (_REPO_ROOT / '.github/workflows/ci.yml').read_text(
            encoding='utf-8'
        )
        self.assertIn('pull_request:', wf)
        self.assertIn('push:', wf)
        self.assertIn('permissions:\n  contents: read', wf)
        for flag in (
            '--enforce-dependency-admission',
            '--enforce-complexity',
            '--enforce-semgrep',
            '--enforce-topos',
            '--enforce-invariants',
            '--enforce-functional',
            '--enforce-interfaces',
            '--enforce-asymptotic',
            '--enforce-crosshair',
            '--enforce-sonar',
        ):
            self.assertIn(flag, wf)
        self.assertIn('lean-asymptotic-proofs:', wf)
        self.assertIn('sonar-audit:', wf)
        self.assertNotIn('ENABLE_SONAR_GATE', wf)
        self.assertIn('/tmp/trusted-venv/bin/wst sonar-fetch', wf)
        self.assertIn('--sonar-issues', wf)
        self.assertNotIn('docs.krv.ai/topos/install.sh', wf)
        self.assertIn('sha256sum -c', wf)
        self.assertIn("--proto '=https' --tlsv1.2", wf)
        self.assertIn('--only-binary :all:', wf)
        self.assertEqual(wf.count('upload: never'), 2)
        self.assertEqual(wf.count('if: ${{ !cancelled() }}'), 2)
        self.assertIn('/tmp/trusted-venv/bin/wst codeql-bind', wf)
        self.assertIn('/tmp/trusted-venv/bin/wst codeql-enforce', wf)
        self.assertIn('/tmp/trusted-venv/bin/wst audit', wf)
        self.assertIn('/tmp/trusted-venv/bin/wst coverage', wf)
        self.assertIn('flake8', wf)
        self.assertIn('pylint', wf)
        self.assertIn('codecov/codecov-action@', wf)
        self.assertIn('CODECOV_TOKEN', wf)
        self.assertIn('git archive', wf)
        self.assertFalse((_REPO_ROOT / '.github/workflows/scripts').exists())

    def test_toolchain_matches_dockerfile_and_mcp(self) -> None:
        toolchain = json.loads(
            (_ASSET_DIR / 'toolchain.json').read_text(encoding='utf-8')
        )
        self.assertEqual(toolchain['weierstrass'], '0.3.0')
        df_semgrep = (_REPO_ROOT / 'Dockerfile.semgrep').read_text(
            encoding='utf-8'
        )
        self.assertIn(toolchain['python_base_image'], df_semgrep)
        self.assertIn(f"semgrep=={toolchain['semgrep']}", df_semgrep)
        self.assertIn('USER appuser', df_semgrep)
        self.assertIn('--only-binary :all:', df_semgrep)
        self.assertNotIn('ENTRYPOINT ["semgrep"]', df_semgrep)
        df_test = (_REPO_ROOT / 'Dockerfile.test').read_text(encoding='utf-8')
        self.assertIn('site-packages', df_test)
        self.assertIn('coverage.xml', df_test)
        self.assertTrue((_REPO_ROOT / 'codecov.yml').is_file())
        self.assertIn('USER appuser', df_test)
        self.assertIn('--only-binary :all:', df_test)
        self.assertNotIn('COPY . .', df_test)
        self.assertIn('COPY .weierstrass ./.weierstrass', df_test)
        self.assertNotIn('PYTHONPATH=/contract/.github/workflows', df_test)
        mcp = json.loads(
            (_REPO_ROOT / '.mcp.json').read_text(encoding='utf-8')
        )
        self.assertIn(
            f"topos-mcp=={toolchain['topos_mcp']}",
            mcp['mcpServers']['topos']['args'],
        )
        pyproject_text = (_REPO_ROOT / 'pyproject.toml').read_text(
            encoding='utf-8'
        )
        self.assertIn('returns.contrib.mypy.returns_plugin', pyproject_text)
        self.assertIn('pydantic.mypy', pyproject_text)
        self.assertIn('line-length = 79', pyproject_text)
        self.assertIn('skip-string-normalization = true', pyproject_text)
        self.assertIn('quote-style = "single"', pyproject_text)
        self.assertIn('--strict-markers', pyproject_text)
        self.assertIn('not live and not deployed', pyproject_text)
        self.assertTrue(
            (_REPO_ROOT / '.agents/skills/code-review/SKILL.md').is_file()
        )
        self.assertTrue(
            (
                _REPO_ROOT
                / '.agents/skills/interface-driven-development/SKILL.md'
            ).is_file()
        )
        self.assertTrue(
            (_REPO_ROOT / '.agents/skills/testing/SKILL.md').is_file()
        )
        self.assertTrue(
            (_REPO_ROOT / '.agents/skills/laconic/SKILL.md').is_file()
        )
        self.assertTrue(
            (_REPO_ROOT / '.agents/skills/no-negative-enum/SKILL.md').is_file()
        )
        self.assertTrue(
            (
                _REPO_ROOT / '.agents/skills/no-negative-enum/scripts/check.py'
            ).is_file()
        )
        self.assertFalse((_REPO_ROOT / '.agents/code-review.md').exists())
        self.assertFalse(
            (_REPO_ROOT / '.agents/interface-driven-development.md').exists()
        )
        self.assertTrue(
            (_REPO_ROOT / 'proofs/TimeSpace/Asymptotic.lean').is_file()
        )
        self.assertTrue((_REPO_ROOT / 'docs/architecture.md').is_file())

    def test_manifest_and_complexity_baseline_sync(self) -> None:
        manifest = json.loads(
            (_ASSET_DIR / 'dependency-lock-manifest.json').read_text(
                encoding='utf-8'
            )
        )
        py_sha = hashlib.sha256(
            (_REPO_ROOT / 'pyproject.toml').read_bytes()
        ).hexdigest()
        lock_sha = hashlib.sha256(
            (_REPO_ROOT / 'uv.lock').read_bytes()
        ).hexdigest()
        self.assertEqual(manifest['pyproject_sha256'], py_sha)
        self.assertEqual(manifest['uv_lock_sha256'], lock_sha)
        comp_path = _ASSET_DIR / 'complexity-baseline.json'
        comp_raw = comp_path.read_bytes()
        self.assertTrue(comp_raw.endswith(b'\n'))
        self.assertLess(len(comp_raw), 2_000_000)
        self.assertEqual(comp_raw.count(b'\n'), 1)
        comp_data = json.loads(comp_raw.decode('utf-8'))
        asym_data = json.loads(
            (_ASSET_DIR / 'asymptotic-complexity-baseline.json').read_text(
                encoding='utf-8'
            )
        )
        self.assertEqual(
            asym_data['source_digest'], comp_data['source_digest']
        )
        self.assertEqual(
            set(asym_data['segments'].keys()), set(comp_data['methods'].keys())
        )

    def test_license_and_zero_gitnexus_contract(self) -> None:
        """
        Enforce MIT license presence and zero GitNexus references across CI and
        build files.
        """
        license_path = _REPO_ROOT / 'LICENSE'
        self.assertTrue(license_path.is_file())
        self.assertIn('MIT License', license_path.read_text(encoding='utf-8'))
        checked_paths = [
            _REPO_ROOT / '.github/workflows/ci.yml',
            _REPO_ROOT / 'pyproject.toml',
            _REPO_ROOT / 'uv.lock',
            _REPO_ROOT / '.mcp.json',
            _REPO_ROOT / 'Dockerfile.semgrep',
            _REPO_ROOT / 'Dockerfile.test',
            _REPO_ROOT / '.gitignore',
            _REPO_ROOT / '.dockerignore',
            *sorted((_REPO_ROOT / 'src').rglob('*.py')),
        ]
        for path in checked_paths:
            text = path.read_text(encoding='utf-8').lower()
            self.assertNotIn(
                'gitnexus', text, f'unexpected gitnexus reference in {path}'
            )
        wf = (_REPO_ROOT / '.github/workflows/ci.yml').read_text(
            encoding='utf-8'
        )
        self.assertIn('--no-composable', wf)
        self.assertIn('--enforce-topos', wf)

    def test_pypi_packaging_and_publish_workflow_contract(self) -> None:
        """Enforce Hatchling bundling, omission of .github/.prodsec.yml, and
        Trusted Publishing."""
        pyproject_text = (_REPO_ROOT / 'pyproject.toml').read_text(
            encoding='utf-8'
        )
        self.assertIn('version = "0.3.0"', pyproject_text)
        self.assertIn('hatchling', pyproject_text)
        self.assertIn('wst = "weierstrass.cli:main"', pyproject_text)
        self.assertIn('omit = ["*/weierstrass/_template/*"]', pyproject_text)
        self.assertIn('".weierstrass"', pyproject_text)
        self.assertNotIn(
            '".github" = "weierstrass/_template/.github"', pyproject_text
        )
        self.assertNotIn('".prodsec.yml" = ', pyproject_text)
        publish_path = _REPO_ROOT / '.github/workflows/publish.yml'
        self.assertTrue(publish_path.is_file())
        pub_wf = publish_path.read_text(encoding='utf-8')
        self.assertIn('permissions:\n  contents: read', pub_wf)
        self.assertIn('id-token: write', pub_wf)
        self.assertIn('pypa/gh-action-pypi-publish@', pub_wf)
        self.assertIn('twine check --strict', pub_wf)
        self.assertIn('wst init', pub_wf)
        self.assertIn('! -e /tmp/smoke-proj/.github', pub_wf)
        self.assertIn('! -e /tmp/smoke-proj/.prodsec.yml', pub_wf)

    def test_pages_workflow_contract(self) -> None:
        """Enforce GitHub Pages workflow permissions and packaging split."""
        pages_path = _REPO_ROOT / '.github/workflows/pages.yml'
        self.assertTrue(pages_path.is_file())
        pages_wf = pages_path.read_text(encoding='utf-8')
        for expected in (
            'permissions:\n  contents: read',
            'pages: write',
            'id-token: write',
            'actions/configure-pages@',
            'actions/upload-pages-artifact@',
            'actions/deploy-pages@',
            'path: site',
        ):
            self.assertIn(expected, pages_wf)
        pyproject_text = (_REPO_ROOT / 'pyproject.toml').read_text(
            encoding='utf-8'
        )
        self.assertNotIn('"/site"', pyproject_text)
        self.assertNotIn('"site" = ', pyproject_text)

    def test_dependabot_and_security_policy_contract(self) -> None:
        """Enforce Dependabot config, SECURITY.md, charter, and Dockerfile."""
        dep_path = _REPO_ROOT / '.github/dependabot.yml'
        self.assertTrue(dep_path.is_file())
        dep_text = dep_path.read_text(encoding='utf-8')
        for expected in (
            'version: 2',
            'package-ecosystem: "uv"',
            'package-ecosystem: "github-actions"',
            'package-ecosystem: "docker"',
        ):
            self.assertIn(expected, dep_text)
        sec_path = _REPO_ROOT / 'SECURITY.md'
        self.assertTrue(sec_path.is_file())
        sec_text = sec_path.read_text(encoding='utf-8')
        self.assertIn('0.3.x', sec_text)
        self.assertIn(
            'https://github.com/GabrielBarberini/weierstrass/'
            'security/advisories/new',
            sec_text,
        )
        charter = json.loads(
            (_ASSET_DIR / 'invariant-charter.json').read_text(encoding='utf-8')
        )
        self.assertIn('.github/dependabot.yml', charter['protected_paths'])
        self.assertIn('SECURITY.md', charter['protected_paths'])
        df_test = (_REPO_ROOT / 'Dockerfile.test').read_text(encoding='utf-8')
        self.assertIn('SECURITY.md', df_test)
        policy = json.loads(
            (_ASSET_DIR / 'scope-policy.json').read_text(encoding='utf-8')
        )
        self.assertEqual(policy['topos']['entropy_target'], 0.5)
        readme = (_REPO_ROOT / 'README.md').read_text(encoding='utf-8')
        self.assertIn('| Kolmogorov |', readme)

    def test_no_negative_enum_docs_contract(self) -> None:
        """Enforce no-negative-enum checker across project-authored docs."""
        checker_path = (
            _REPO_ROOT / '.agents/skills/no-negative-enum/scripts/check.py'
        )
        spec = importlib.util.spec_from_file_location(
            'no_negative_enum_check', checker_path
        )
        assert spec is not None
        assert spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertEqual(mod.self_test(), 0)
        docs = [
            _REPO_ROOT / 'README.md',
            _REPO_ROOT / 'AGENTS.md',
            _REPO_ROOT / 'CONTRIBUTING.md',
            _REPO_ROOT / 'SECURITY.md',
            _REPO_ROOT / 'tests/README.md',
            _REPO_ROOT / '.github/PULL_REQUEST_TEMPLATE.md',
            *sorted((_REPO_ROOT / 'docs').glob('*.md')),
            _REPO_ROOT / '.agents/skills/code-review/SKILL.md',
            _REPO_ROOT
            / '.agents/skills/interface-driven-development/SKILL.md',
        ]
        for doc in docs:
            hits = mod.check_text(doc.read_text(encoding='utf-8'))
            self.assertEqual(hits, [], f'{doc}: {hits}')
        arch = (_REPO_ROOT / 'docs/architecture.md').read_text(
            encoding='utf-8'
        )
        for banned in (
            'What It Does Not',
            'leaking CI scripts',
            'excluded from PyPI',
        ):
            self.assertNotIn(banned, arch)
        security = (_REPO_ROOT / 'SECURITY.md').read_text(encoding='utf-8')
        self.assertNotIn('Out of scope', security)
