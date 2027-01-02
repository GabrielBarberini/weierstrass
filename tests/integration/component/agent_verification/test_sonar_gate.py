"""Component tests for Sonar floor comparison and Disposition Schema v2."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import runner, sonar_gate

pytestmark = [
    pytest.mark.conformance,
    pytest.mark.filesystem,
    pytest.mark.subprocess,
    pytest.mark.git,
]


def _verify_sonar(*args: object) -> tuple[str, list[dict[str, str]]]:
    return unsafe_perform_io(sonar_gate.verify_sonar(*args).unwrap())  # type: ignore[arg-type]


class SonarGateTest(unittest.TestCase):
    """
    Verify floor counting, atomic candidate output, typed evidence, and stale
    cleanup.
    """

    def test_floor_candidate_output_and_new_issue_blocks(self) -> None:
        """Write candidate baseline atomically and block issues exceeding the
        floor."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src').mkdir()
            (root / 'src/a.py').write_text('x = 1\n', encoding='utf-8')
            floor = json.dumps(
                {
                    'schema_version': 2,
                    'issues': [
                        {'path': 'src/a.py', 'message': 'm1', 'count': 1}
                    ],
                }
            ).encode()
            disp = json.dumps(
                {
                    'schema_version': 2,
                    'dispositions': [
                        {
                            'path': 'src/a.py',
                            'message': 'm1',
                            'count': 1,
                            'evidence': [
                                {'kind': 'code_path', 'ref': 'src/a.py'}
                            ],
                        }
                    ],
                }
            ).encode()
            ev_files = b'src/a.py\n'
            cand = root / 'sonar-baseline-candidate.json'

            status, findings = _verify_sonar(
                root,
                floor,
                disp,
                ev_files,
                [{'path': 'src/a.py', 'message': 'm1'}],
                cand,
            )
            self.assertEqual((status, findings), ('pass', []))
            self.assertTrue(cand.is_file())
            self.assertEqual(
                json.loads(cand.read_text(encoding='utf-8'))['issues'][0][
                    'count'
                ],
                1,
            )

            status_new, _ = _verify_sonar(
                root,
                floor,
                disp,
                ev_files,
                [{'path': 'src/a.py', 'message': 'm1', 'count': 2}],
                cand,
            )
            self.assertEqual(status_new, 'fail')

    def test_stale_disposition_and_count_mismatch_fail(self) -> None:
        """Reject dispositions whose floor entry no longer exists."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            empty_floor = json.dumps(
                {'schema_version': 2, 'issues': []}
            ).encode()
            stale_disp = json.dumps(
                {
                    'schema_version': 2,
                    'dispositions': [
                        {
                            'path': 'src/a.py',
                            'message': 'old',
                            'count': 1,
                            'evidence': [],
                        }
                    ],
                }
            ).encode()
            status, findings = _verify_sonar(
                root, empty_floor, stale_disp, b'', []
            )
            self.assertEqual(status, 'fail')
            self.assertIn('stale-sonar-disposition', findings[0]['message'])

    def test_cli_sonar_gate_pass_and_block(self) -> None:
        """Run runner.run_audit with --only-tools sonar for clean and
        regressed issues."""
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            repo = tdir / 'repo'
            asset_dir = repo / '.weierstrass'
            asset_dir.mkdir(parents=True)
            (asset_dir / 'scope-policy.json').write_text(
                '{}', encoding='utf-8'
            )
            (asset_dir / 'sonar-baseline.json').write_text(
                json.dumps({'issues': [], 'schema_version': 2}),
                encoding='utf-8',
            )
            (asset_dir / 'sonar-dispositions.json').write_text(
                json.dumps({'dispositions': [], 'schema_version': 2}),
                encoding='utf-8',
            )
            (asset_dir / 'sonar-disposition-evidence-files.txt').write_text(
                '', encoding='utf-8'
            )
            subprocess.run(
                ['git', '-C', str(repo), 'init', '-b', 'main'],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ['git', '-C', str(repo), 'config', 'user.name', 't'],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                [
                    'git',
                    '-C',
                    str(repo),
                    'config',
                    'user.email',
                    't@example.invalid',
                ],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ['git', '-C', str(repo), 'add', '.'],
                check=True,
                capture_output=True,
            )
            subprocess.run(
                ['git', '-C', str(repo), 'commit', '-m', 'init'],
                check=True,
                capture_output=True,
            )

            ok_issues = tdir / 'ok.json'
            bad_issues = tdir / 'bad.json'
            cand = tdir / 'sonar-baseline-candidate.json'
            report_path = tdir / 'sonar-report.json'
            ok_issues.write_text(json.dumps({'issues': []}), encoding='utf-8')
            args_ok = runner.build_parser().parse_args(
                [
                    '--repo-root',
                    str(repo),
                    '--base-rev',
                    'HEAD',
                    '--head-rev',
                    'HEAD',
                    '--only-tools',
                    'sonar',
                    '--enforce-sonar',
                    '--sonar-issues',
                    str(ok_issues),
                    '--sonar-candidate',
                    str(cand),
                    '--output',
                    str(report_path),
                ]
            )
            rc_ok = unsafe_perform_io(runner.run_audit(args_ok).unwrap())
            self.assertEqual(rc_ok, 0)
            rep_ok = json.loads(report_path.read_text(encoding='utf-8'))
            self.assertEqual(rep_ok['action'], 'pass')
            self.assertEqual(
                json.loads(cand.read_text(encoding='utf-8')),
                {'issues': [], 'schema_version': 2},
            )

            bad_issues.write_text(
                json.dumps(
                    {
                        'issues': [
                            {
                                'path': 'src/weierstrass/cli.py',
                                'message': 'S1234',
                                'count': 1,
                            }
                        ]
                    }
                ),
                encoding='utf-8',
            )
            args_bad = runner.build_parser().parse_args(
                [
                    '--repo-root',
                    str(repo),
                    '--base-rev',
                    'HEAD',
                    '--head-rev',
                    'HEAD',
                    '--only-tools',
                    'sonar',
                    '--enforce-sonar',
                    '--sonar-issues',
                    str(bad_issues),
                    '--sonar-candidate',
                    str(cand),
                    '--output',
                    str(report_path),
                ]
            )
            rc_bad = unsafe_perform_io(runner.run_audit(args_bad).unwrap())
            self.assertEqual(rc_bad, 1)
            rep_bad = json.loads(report_path.read_text(encoding='utf-8'))
            self.assertEqual(rep_bad['action'], 'block')
            self.assertTrue(
                any(f['tool'] == 'sonar' for f in rep_bad['findings'])
            )
            self.assertEqual(
                len(json.loads(cand.read_text(encoding='utf-8'))['issues']), 1
            )
