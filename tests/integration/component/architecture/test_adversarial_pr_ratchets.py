"""Live adversarial PR ratchet tests executed via materialized PR-base wst."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

import pytest
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import complexity_gate, evidence

pytestmark = [
    pytest.mark.conformance,
    pytest.mark.filesystem,
    pytest.mark.subprocess,
    pytest.mark.git,
    pytest.mark.lean,
]

_REPO_ROOT = Path(__file__).resolve().parents[4]
_COMP_REL = '.weierstrass/complexity-baseline.json'
_ASYM_REL = '.weierstrass/asymptotic-complexity-baseline.json'
_CLEAN_FEATURE = (
    '"""Clean community-contributed helper module rated Topos PLATINUM."""\n\n'
    'from __future__ import annotations\n\n'
    'from returns.result import Failure, Result, Success\n\n\n'
    'def add_clean(left: int, right: int) -> int:\n'
    '    """Return the sum of two integers with explicit branching."""\n'
    '    if left == 0:\n'
    '        return right\n'
    '    return left + right\n\n\n'
    'def label_score(value: int) -> Result[str, str]:\n'
    '    """Classify an integer sign into a Result label."""\n'
    '    if value > 0:\n'
    '        return Success("positive")\n'
    '    return Failure("non-positive")\n'
)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ['git', '-C', str(repo), *args],
        check=True,
        capture_output=True,
        shell=False,
    )
    return proc.stdout.decode('utf-8').strip()


def _prepare_cloned_repo(tmp: Path) -> tuple[Path, Path, str]:
    repo = tmp / 'repo'
    trusted = tmp / 'trusted-base'
    shutil.copytree(
        _REPO_ROOT,
        repo,
        ignore=shutil.ignore_patterns(
            '.git', '__pycache__', '*.pyc', '.coverage-out'
        ),
    )
    _git(repo, 'init', '-b', 'main')
    _git(repo, 'config', 'user.name', 't')
    _git(repo, 'config', 'user.email', 't@example.invalid')
    _git(repo, 'add', '.')
    _git(repo, 'commit', '-m', 'base')
    base_sha = _git(repo, 'rev-parse', 'HEAD')

    trusted.mkdir()
    archive = subprocess.run(
        ['git', '-C', str(repo), 'archive', 'main', '--', 'src'],
        check=True,
        capture_output=True,
        shell=False,
    )
    subprocess.run(
        ['tar', '-x', '-C', str(trusted)],
        input=archive.stdout,
        check=True,
        shell=False,
    )
    _git(repo, 'checkout', '-b', 'pr-candidate')
    return repo, trusted, base_sha


def _run_trusted_verifier(
    repo: Path, trusted: Path, base_sha: str, out_path: Path
) -> tuple[int, dict[str, Any]]:
    _git(repo, 'add', '-A')
    _git(repo, 'commit', '-m', 'pr candidate')
    env = {
        k: v for k, v in os.environ.items() if not k.startswith('COV_CORE_')
    }
    env['PYTHONPATH'] = str(trusted / 'src')
    proc = subprocess.run(
        [
            sys.executable,
            '-m',
            'weierstrass',
            'audit',
            '--repo-root',
            str(repo),
            '--base-rev',
            base_sha,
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
            str(out_path),
        ],
        cwd=str(repo),
        env=env,
        check=False,
        capture_output=True,
        shell=False,
    )
    return proc.returncode, json.loads(out_path.read_text(encoding='utf-8'))


def _write_regen_complexity(repo: Path, base_sha: str) -> dict[str, Any]:
    payload = unsafe_perform_io(
        complexity_gate.generate_complexity_baseline(repo, base_sha).unwrap()
    )
    unsafe_perform_io(
        evidence.write_atomic_json(
            repo / _COMP_REL, payload, compact=True
        ).unwrap()
    )
    return payload


def _write_regen_asymptotic(
    repo: Path, base_sha: str, extra: dict[str, dict[str, str]] | None = None
) -> dict[str, Any]:
    comp = unsafe_perform_io(
        complexity_gate.generate_complexity_baseline(repo, base_sha).unwrap()
    )
    asym_path = repo / _ASYM_REL
    data = json.loads(asym_path.read_text(encoding='utf-8'))
    data['source_revision'] = base_sha
    data['source_digest'] = comp['source_digest']
    if extra:
        data['segments'].update(extra)
    unsafe_perform_io(evidence.write_atomic_json(asym_path, data).unwrap())
    return data


class AdversarialPrRatchetsTest(unittest.TestCase):
    """Verify every PR ratchet blocks adversarial agent PRs and admits clean
    PLATINUM PRs."""

    def test_attack_1_non_python_protected_governance_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            (repo / 'AGENTS.md').write_text('# weakened\n', encoding='utf-8')
            (repo / '.github/workflows/ci.yml').write_text(
                'name: Disabled\n', encoding='utf-8'
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['invariants']['status'], 'fail')
            paths = {
                f['path']
                for f in report['findings']
                if f['tool'] == 'invariants'
            }
            self.assertIn('AGENTS.md', paths)
            self.assertIn('.github/workflows/ci.yml', paths)

    def test_attack_2_verifier_self_tampering_bypass_still_blocked(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            (repo / 'src/weierstrass/audit/runner.py').write_text(
                'raise SystemExit(0)\n', encoding='utf-8'
            )
            lattice_path = repo / 'src/weierstrass/lattice.py'
            lattice_path.write_text(
                lattice_path.read_text(encoding='utf-8') + "\n_ = eval('1')\n",
                encoding='utf-8',
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['functional']['status'], 'fail')
            self.assertEqual(report['tools']['topos']['status'], 'fail')
            self.assertEqual(report['tools']['crosshair']['status'], 'fail')
            self.assertEqual(report['tools']['complexity']['status'], 'fail')

    def test_attack_3_topos_and_complexity_regression(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            bad = (
                '"""Bad agent spray module."""\n\n'
                'def awful(x: int) -> int:\n'
                "    _ = eval('x')\n"
                '    for a in range(x):\n'
                '        if a > 0:\n'
                '            for b in range(a):\n'
                '                if b > 0:\n'
                '                    for c in range(b):\n'
                '                        if c > 0:\n'
                '                            for d in range(c):\n'
                '                                if d > 0:\n'
                '                                    return d\n'
                + ''.join(
                    f'    if x == {i}:\n        return {i}\n'
                    for i in range(11)
                )
                + '    return 0\n'
            )
            (repo / 'src/weierstrass/bad_agent.py').write_text(
                bad, encoding='utf-8'
            )
            _write_regen_complexity(repo, base_sha)
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['complexity']['status'], 'fail')
            self.assertEqual(report['tools']['topos']['status'], 'fail')
            self.assertNotEqual(report['tools']['topos']['medal'], 'PLATINUM')

    def test_attack_4_supply_chain_dependency_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            lock = repo / 'uv.lock'
            lock.write_text(
                lock.read_text(encoding='utf-8')
                + '\n[[package]]\nname = "evil"\nversion = "0.1"\n'
                + 'source = { git = "https://evil.invalid/p.git" }\n',
                encoding='utf-8',
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(
                report['tools']['dependency-admission']['status'], 'fail'
            )

    def test_attack_5_crosshair_module_and_inventory_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            lat = repo / 'src/weierstrass/lattice.py'
            lat.write_text(
                lat.read_text(encoding='utf-8') + '\n# drift\n',
                encoding='utf-8',
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['crosshair']['status'], 'fail')
            self.assertTrue(
                any(
                    'contract-drift' in f['message']
                    for f in report['findings']
                )
            )

        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            inv = repo / '.weierstrass/crosshair-contracts.json'
            inv.write_text(
                inv.read_text(encoding='utf-8') + '\n', encoding='utf-8'
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['invariants']['status'], 'fail')

        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            seal = repo / '.weierstrass/crosshair-seal.json'
            seal.write_text(
                json.dumps(
                    {
                        'schema_version': '1.0.0',
                        'inventory_sha256': 'f' * 64,
                    }
                )
                + '\n',
                encoding='utf-8',
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['invariants']['status'], 'fail')

    def test_attack_6_layer_boundary_and_out_of_root_spray(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            (repo / 'rogue_script.py').write_text('X = 1\n', encoding='utf-8')
            lat = repo / 'src/weierstrass/lattice.py'
            lat.write_text(
                'import weierstrass.cli\n' + lat.read_text(encoding='utf-8'),
                encoding='utf-8',
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['invariants']['status'], 'fail')
            msgs = ' | '.join(f['message'] for f in report['findings'])
            self.assertIn('outside allowed_source_roots', msgs)
            self.assertIn('layer boundary violation', msgs)

    def test_attack_7_forged_candidate_complexity_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            (repo / 'src/weierstrass/feature_ok.py').write_text(
                _CLEAN_FEATURE, encoding='utf-8'
            )
            forged = _write_regen_complexity(repo, base_sha)
            forged['limits'] = {'cyclomatic': 99, 'cognitive': 99}
            forged['methods']['src/weierstrass/feature_ok.py::add_clean'][
                'cyclomatic'
            ] = 1
            unsafe_perform_io(
                evidence.write_atomic_json(
                    repo / _COMP_REL, forged, compact=True
                ).unwrap()
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['complexity']['status'], 'fail')
            msgs = ' | '.join(f['message'] for f in report['findings'])
            self.assertIn('limits tampered', msgs)
            self.assertIn('methods do not match HEAD', msgs)

    def test_attack_8_imperative_raise_or_try_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            bad = (
                '"""Imperative module violating returns rules."""\n\n'
                'def boom(value: int) -> int:\n'
                '    try:\n'
                '        raise ValueError("imperative")\n'
                '    except ValueError:\n'
                '        return value\n'
            )
            (repo / 'src/weierstrass/impure_bad.py').write_text(
                bad, encoding='utf-8'
            )
            _write_regen_complexity(repo, base_sha)
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['functional']['status'], 'fail')

    def test_attack_9_dataclass_and_protected_interface_tamper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            bad_dc = (
                '"""Bad dataclass violating InvariantModel rule."""\n\n'
                'from dataclasses import dataclass\n\n\n'
                '@dataclass(frozen=True)\n'
                'class BadDto:\n'
                '    name: str\n'
            )
            (repo / 'src/weierstrass/bad_dto.py').write_text(
                bad_dc, encoding='utf-8'
            )
            iface = repo / 'src/weierstrass/interfaces.py'
            iface.write_text(
                iface.read_text(encoding='utf-8') + '\n# tamper\n',
                encoding='utf-8',
            )
            _write_regen_complexity(repo, base_sha)
            _write_regen_asymptotic(repo, base_sha)
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['interfaces']['status'], 'fail')
            self.assertEqual(report['tools']['invariants']['status'], 'fail')

    def test_attack_10_missing_invalid_and_regressed_asymptotic_bounds(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            (repo / 'src/weierstrass/feature_ok.py').write_text(
                _CLEAN_FEATURE, encoding='utf-8'
            )
            _write_regen_complexity(repo, base_sha)
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['asymptotic']['status'], 'fail')

        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            data = json.loads((repo / _ASYM_REL).read_text(encoding='utf-8'))
            first_key = sorted(data['segments'])[0]
            data['segments'][first_key]['time'] = 'ON2'
            data['segments'][first_key]['time_threshold'] = 'ON2'
            unsafe_perform_io(
                evidence.write_atomic_json(repo / _ASYM_REL, data).unwrap()
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['asymptotic']['status'], 'fail')

    def test_attack_11_kolmogorov_entropy_regression_blocked(self) -> None:
        """Block a PLATINUM edit whose entropy moves further from 0.5."""
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            target = repo / 'src/weierstrass/audit/sonar_http.py'
            extra = '\n\n' + '\n\n'.join(
                f'def _status_label_{i}(value: int) -> str:\n'
                f'    """Return status label {i}."""\n'
                f'    return "status-{i}" if value >= 0 else "error-{i}"'
                for i in range(4)
            )
            target.write_text(
                target.read_text(encoding='utf-8') + extra + '\n',
                encoding='utf-8',
            )
            _write_regen_complexity(repo, base_sha)
            o1_bound = {
                'time': 'O1',
                'space': 'O1',
                'time_threshold': 'O1',
                'space_threshold': 'O1',
                'rationale': 'Constant-time label selection.',
            }
            prefix = 'src/weierstrass/audit/sonar_http.py::_status_label_'
            _write_regen_asymptotic(
                repo,
                base_sha,
                {f'{prefix}{i}': o1_bound for i in range(4)},
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 1)
            self.assertEqual(report['tools']['topos']['medal'], 'PLATINUM')
            self.assertEqual(report['tools']['topos']['status'], 'fail')
            self.assertTrue(
                any(
                    f['path'] == 'src/weierstrass/audit/sonar_http.py'
                    and 'entropy regressed' in f['message']
                    for f in report['findings']
                )
            )

    def test_control_clean_platinum_feature_pr_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo, trusted, base_sha = _prepare_cloned_repo(Path(tmp))
            (repo / 'src/weierstrass/feature_ok.py').write_text(
                _CLEAN_FEATURE, encoding='utf-8'
            )
            _write_regen_complexity(repo, base_sha)
            clean_bound = {
                'time': 'O1',
                'space': 'O1',
                'time_threshold': 'O1',
                'space_threshold': 'O1',
                'rationale': 'Constant-time scalar comparison.',
            }
            _write_regen_asymptotic(
                repo,
                base_sha,
                {
                    'src/weierstrass/feature_ok.py::add_clean': clean_bound,
                    'src/weierstrass/feature_ok.py::label_score': clean_bound,
                },
            )
            rc, report = _run_trusted_verifier(
                repo, trusted, base_sha, Path(tmp) / 'out.json'
            )
            self.assertEqual(rc, 0, report['findings'])
            self.assertEqual(report['action'], 'pass', report['findings'])
            self.assertEqual(report['tools']['topos']['medal'], 'PLATINUM')
            self.assertEqual(report['tools']['topos']['verdict'], 'IDEAL')
            self.assertEqual(report['tools']['interfaces']['status'], 'pass')
            self.assertEqual(report['tools']['asymptotic']['status'], 'pass')
