"""Unit tests for shared pyproject/AST helpers and pure Git output parsers."""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.io import IOFailure, IOSuccess
from returns.result import Failure, Success
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import git_parsers, paradigm_common

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


class ParadigmAndGitParsersTest(unittest.TestCase):
    """Verify shared TOML/AST/fold helpers and Git output parsing utilities."""

    def test_paradigm_common_parsing_contracts_and_fold(self) -> None:
        """Parse valid/invalid TOML and Python, check pyproject, and fold."""
        self.assertEqual(
            paradigm_common.parse_toml(b'[a]\nx = 1\n'),
            Success({'a': {'x': 1}}),
        )
        self.assertIsInstance(paradigm_common.parse_toml(b'['), Failure)
        self.assertIsInstance(
            paradigm_common.parse_python(b'x = 1\n', 'ok.py'), Success
        )
        self.assertIsInstance(
            paradigm_common.parse_python(b'def (:\n', 'bad.py'), Failure
        )
        seen: list[str] = []

        def _ok_step(item: str) -> IOSuccess[None, str]:
            seen.append(item)
            return IOSuccess(None)

        self.assertEqual(
            paradigm_common.fold_io_items(['a', 'b'], _ok_step),
            IOSuccess(None),
        )
        self.assertEqual(seen, ['a', 'b'])
        self.assertIsInstance(
            paradigm_common.fold_io_items(
                ['a'], lambda _x: IOFailure('stopped')
            ),
            IOFailure,
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            spec = ('returns', ('returns>',), 'missing returns')
            missing = unsafe_perform_io(
                paradigm_common.check_pyproject_contract(
                    root, 'functional', spec, 'p.plugin', True
                ).unwrap()
            )
            self.assertEqual(len(missing), 1)
            (root / 'pyproject.toml').write_text(
                '[project]\ndependencies = ["returns>=0.1"]\n'
                '[tool.mypy]\nplugins = ["p.plugin"]\n',
                encoding='utf-8',
            )
            ok = unsafe_perform_io(
                paradigm_common.check_pyproject_contract(
                    root, 'functional', spec, 'p.plugin', True
                ).unwrap()
            )
            self.assertEqual(ok, [])

    def test_git_parsers_helpers(self) -> None:
        """Validate git -C guards, NUL decoding, tree walking, and digests."""
        self.assertTrue(
            git_parsers.is_bad_git_root('git', ['git', '-C', '--exec'])
        )
        self.assertFalse(
            git_parsers.is_bad_git_root('git', ['git', '-C', 'repo'])
        )
        oid = 'a' * 40
        mod_path = 'src/mod.py'
        raw_line = f'100644 blob {oid}\t{mod_path}\x00'.encode()
        self.assertEqual(
            git_parsers.parse_ls_tree_line(raw_line, mod_path),
            Success(('100644', 'blob', oid)),
        )
        self.assertIsInstance(
            git_parsers.parse_ls_tree_line(b'bad', mod_path), Failure
        )
        self.assertEqual(
            git_parsers.decode_nul_paths(0, b'b.py\x00a.py\x00', b'', 'err'),
            Success(['a.py', 'b.py']),
        )
        self.assertIsInstance(
            git_parsers.decode_nul_paths(1, b'', b'fatal', 'err'), Failure
        )
        pairs = git_parsers.parse_rev_tree_pairs(
            f'100644 blob {oid}\tsrc/b.py\x00'
            f'100644 tree {oid}\tsrc/dir.py\x00'
            f'100644 blob {oid}\tsrc/note.txt\x00'.encode()
        )
        self.assertEqual(pairs, [('src/b.py', oid)])
        digest = hashlib.sha256()
        git_parsers.update_digest(digest, 'src/b.py', b'X = 1\n')
        self.assertEqual(len(digest.hexdigest()), 64)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src').mkdir()
            (root / mod_path).write_text('X = 1\n', encoding='utf-8')
            self.assertEqual(
                git_parsers.iter_working_python_files(root, ('src', 'nope')),
                [mod_path],
            )
