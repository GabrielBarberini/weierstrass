"""Component tests covering git_base error branches and mocked Lean compile
paths."""

from __future__ import annotations

import argparse
import json
import subprocess
import tempfile
import unittest
import unittest.mock
from pathlib import Path

import pytest
from returns.io import IOFailure, IOSuccess
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import (
    asymptotic_gate,
    commands,
    coverage_gate,
    git_base,
)

pytestmark = [
    pytest.mark.behavior,
    pytest.mark.filesystem,
    pytest.mark.subprocess,
    pytest.mark.git,
]


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ['git', '-C', str(repo), *args],
        check=True,
        capture_output=True,
        shell=False,
    )
    return proc.stdout.decode('utf-8').strip()


class GitBaseAndLeanEdgesTest(unittest.TestCase):
    """Verify git_base fail-closed branches and Lean compile error handling."""

    def test_git_base_error_and_diff_branches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src/__pycache__').mkdir(parents=True)
            (root / 'src/a.py').write_text('X = 1\n', encoding='utf-8')
            (root / 'src/notes.txt').write_text('ignore\n', encoding='utf-8')
            (root / 'src/__pycache__/c.py').write_text(
                'Y = 2\n', encoding='utf-8'
            )
            _git(root, 'init', '-b', 'main')
            _git(root, 'config', 'user.name', 't')
            _git(root, 'config', 'user.email', 't@example.invalid')
            _git(root, 'add', 'src/a.py')
            _git(root, 'commit', '-m', 'c1')
            rev1 = _git(root, 'rev-parse', 'HEAD')
            (root / 'src/b.py').write_text('Z = 3\n', encoding='utf-8')
            _git(root, 'add', 'src/b.py')
            _git(root, 'commit', '-m', 'c2')
            rev2 = _git(root, 'rev-parse', 'HEAD')

            self.assertEqual(
                unsafe_perform_io(
                    git_base.list_changed_files(root, rev1, rev2).unwrap()
                ),
                ['src/b.py'],
            )
            self.assertEqual(
                unsafe_perform_io(
                    git_base.list_changed_python_files(
                        root, rev1, rev2
                    ).unwrap()
                ),
                ['src/b.py'],
            )
            self.assertIsInstance(
                git_base.list_changed_files(root, '0' * 40, rev2), IOFailure
            )
            self.assertIsInstance(
                git_base.fetch_base_blob(
                    root, rev1, 'missing.py', allow_working_tree_fallback=False
                ),
                IOFailure,
            )
            self.assertIsInstance(
                git_base._read_regular_file(root / 'nope.py', 'nope.py'),
                IOFailure,
            )
            sym = root / 'link.py'
            sym.symlink_to(root / 'src/a.py')
            self.assertIsInstance(
                git_base._read_regular_file(sym, 'link.py'), IOFailure
            )
            self.assertIsInstance(
                git_base._show_base_blob(
                    root,
                    'src/a.py',
                    b'120000 blob ' + b'a' * 40 + b'\tsrc/a.py',
                ),
                IOFailure,
            )
            self.assertIsInstance(
                git_base._read_index_meta(root, 'missing.py'), IOFailure
            )
            self.assertIsInstance(
                git_base._read_head_state(root, 'missing.py'), IOFailure
            )
            self.assertEqual(
                git_base._iter_working_python_files(root, ('src',)),
                ['src/a.py', 'src/b.py'],
            )
            with unittest.mock.patch(
                'weierstrass.audit.git_base.run_git',
                return_value=IOSuccess(
                    subprocess.CompletedProcess(['git'], 1, b'', b'err')
                ),
            ):
                self.assertIsInstance(
                    git_base._read_index_meta(root, 'src/a.py'), IOFailure
                )
            with unittest.mock.patch(
                'weierstrass.audit.git_base.run_git',
                return_value=IOSuccess(
                    subprocess.CompletedProcess(['git'], 0, b'bad idx\t', b'')
                ),
            ):
                self.assertIsInstance(
                    git_base._read_index_meta(root, 'src/a.py'), IOFailure
                )
            with unittest.mock.patch(
                'weierstrass.audit.git_base.run_git',
                return_value=IOSuccess(
                    subprocess.CompletedProcess(
                        ['git'],
                        0,
                        b'100644 tree ' + b'0' * 40 + b'\ta.py',
                        b'',
                    )
                ),
            ):
                self.assertIsInstance(
                    git_base._read_head_state(root, 'a.py'), IOFailure
                )
            with unittest.mock.patch(
                'weierstrass.audit.git_base.run_git',
                side_effect=[
                    IOSuccess(
                        subprocess.CompletedProcess(
                            ['git'],
                            0,
                            b'100644 blob ' + b'0' * 40 + b'\ta.py',
                            b'',
                        )
                    ),
                    IOSuccess(
                        subprocess.CompletedProcess(['git'], 1, b'', b'err')
                    ),
                ],
            ):
                self.assertIsInstance(
                    git_base._read_head_state(root, 'a.py'), IOFailure
                )
            with unittest.mock.patch(
                'weierstrass.audit.git_base.run_git',
                side_effect=[
                    IOSuccess(
                        subprocess.CompletedProcess(
                            ['git'],
                            0,
                            b'100644 blob ' + b'0' * 40 + b'\tsrc/a.py\x00',
                            b'',
                        )
                    ),
                    IOSuccess(
                        subprocess.CompletedProcess(['git'], 1, b'', b'err')
                    ),
                ],
            ):
                self.assertIsInstance(
                    git_base._digest_rev_tree(root, rev1, ('src',)), IOFailure
                )

    def test_lean_compile_and_runner_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            kernel = root / 'k.lean'
            kernel.write_text('def ok := 1\n', encoding='utf-8')
            with (
                unittest.mock.patch(
                    'weierstrass.audit.asymptotic_lean.find_lean_binary',
                    return_value='/usr/bin/lean',
                ),
                unittest.mock.patch(
                    'weierstrass.audit.git_base.run_command',
                    return_value=IOSuccess(
                        subprocess.CompletedProcess(['lean'], 1, b'', b'bad')
                    ),
                ),
            ):
                ok, detail = unsafe_perform_io(
                    asymptotic_gate.default_lean_runner(
                        root, 'k.lean', 'def m := 1'
                    ).unwrap()
                )
                self.assertFalse(ok)
                self.assertIn('compile failed', detail)
            with (
                unittest.mock.patch(
                    'weierstrass.audit.asymptotic_lean.find_lean_binary',
                    return_value='/usr/bin/lean',
                ),
                unittest.mock.patch(
                    'weierstrass.audit.git_base.run_command',
                    side_effect=[
                        IOSuccess(
                            subprocess.CompletedProcess(['lean'], 0, b'', b'')
                        ),
                        IOSuccess(
                            subprocess.CompletedProcess(
                                ['lean'], 0, b'/lib', b''
                            )
                        ),
                        IOSuccess(
                            subprocess.CompletedProcess(['lean'], 0, b'', b'')
                        ),
                    ],
                ),
            ):
                ok2, _ = unsafe_perform_io(
                    asymptotic_gate.default_lean_runner(
                        root, 'k.lean', 'def m := 1'
                    ).unwrap()
                )
                self.assertTrue(ok2)

    def test_git_commands_coverage_files_and_dispatch(self) -> None:
        """Exercise public git_base, coverage file comparison, and command
        dispatchers."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ok_rel = 'src/ok.py'
            (root / 'src').mkdir()
            (root / ok_rel).write_text(
                '"""Sample module for Topos check."""\n\n'
                'def inc(x: int) -> int:\n'
                '    """Increment value by one."""\n'
                '    result = x + 1\n'
                '    return result\n',
                encoding='utf-8',
            )
            _git(root, 'init', '-b', 'main')
            _git(root, 'config', 'user.name', 't')
            _git(root, 'config', 'user.email', 't@example.invalid')
            _git(root, 'add', ok_rel)
            _git(root, 'commit', '-m', 'init')
            proc = unsafe_perform_io(
                git_base.run_command(
                    [
                        'git',
                        '-C',
                        str(root),
                        'rev-parse',
                        '--abbrev-ref',
                        'HEAD',
                    ]
                ).unwrap()
            )
            self.assertEqual(proc.stdout.decode().strip(), 'main')
            self.assertEqual(
                unsafe_perform_io(
                    git_base.run_git(root, ['status', '--short']).unwrap()
                ).returncode,
                0,
            )
            state = unsafe_perform_io(
                git_base.get_head_and_index_file_state(root, ok_rel).unwrap()
            )
            self.assertEqual(state['head_oid'], state['index_oid'])
            base_cov = root / 'base-cov.json'
            exp_cov = root / 'export-cov.json'
            base_cov.write_text(
                json.dumps(
                    {
                        'policy_mode': 'approved-linux-complete-branch',
                        'covered_branches': 2,
                        'num_branches': 2,
                    }
                ),
                encoding='utf-8',
            )
            exp_cov.write_text(
                json.dumps(
                    {'totals': {'covered_branches': 2, 'num_branches': 2}}
                ),
                encoding='utf-8',
            )
            cov_res = unsafe_perform_io(
                coverage_gate.compare_branch_coverage_files(
                    root, base_cov, exp_cov
                ).unwrap()
            )
            self.assertEqual(cov_res, ('pass', []))
            cov_args = argparse.Namespace(
                command='coverage',
                repo_root=str(root),
                baseline=str(base_cov),
                export=str(exp_cov),
            )
            self.assertEqual(
                unsafe_perform_io(
                    commands.run_coverage_cmd(cov_args).unwrap()
                )[0],
                0,
            )
            self.assertEqual(
                unsafe_perform_io(
                    commands.dispatch_command(cov_args).unwrap()
                )[0],
                0,
            )
            topos_args = argparse.Namespace(
                command='topos', path=str(root), json=False
            )
            self.assertEqual(
                unsafe_perform_io(commands.run_topos_cmd(topos_args).unwrap())[
                    0
                ],
                0,
            )
            audit_args = argparse.Namespace(command='audit')
            with unittest.mock.patch(
                'weierstrass.audit.runner.run_audit',
                return_value=IOSuccess(0),
            ):
                self.assertEqual(
                    unsafe_perform_io(
                        commands.run_audit_cmd(audit_args).unwrap()
                    ),
                    (0, ''),
                )
