"""Component tests for local-AST complexity scoring and stale-digest remint
recovery."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import complexity_gate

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


def _init_repo(root: Path, source: str) -> str:
    src = root / 'src' / 'demo'
    src.mkdir(parents=True)
    (src / 'mod.py').write_text(source, encoding='utf-8')
    _git(root, 'init', '-b', 'main')
    _git(root, 'config', 'user.name', 't')
    _git(root, 'config', 'user.email', 't@example.invalid')
    _git(root, 'add', '.')
    _git(root, 'commit', '-m', 'init')
    return _git(root, 'rev-parse', 'HEAD')


def _gen(root: Path, rev: str) -> dict[str, object]:
    return unsafe_perform_io(
        complexity_gate.generate_complexity_baseline(root, rev).unwrap()
    )


def _verify(
    *args: object, **kwargs: object
) -> tuple[str, list[dict[str, str]]]:
    return unsafe_perform_io(
        complexity_gate.verify_complexity(*args, **kwargs).unwrap()  # type: ignore[arg-type]
    )


class ComplexityAndRemintTest(unittest.TestCase):
    """Verify score caps, frozen regressions, and stale-digest remint
    recovery."""

    def test_simple_function_passes_and_complex_fails(self) -> None:
        """Pass functions inside caps and reject functions exceeding cyclomatic
        limits."""
        simple_src = (
            'def ok(x: int) -> int:\n    return x + 1 if x > 0 else 0\n'
        )
        complex_src = (
            'def bad(x: int) -> int:\n'
            + ''.join(
                f'    if x == {i}:\n        return {i}\n' for i in range(12)
            )
            + '    return -1\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rev = _init_repo(root, simple_src)
            base = _gen(root, rev)
            raw = json.dumps(base).encode('utf-8')
            status, findings = _verify(
                root,
                rev,
                rev,
                raw,
                raw,
                ['src/demo/mod.py'],
                {'cyclomatic': 10, 'cognitive': 15},
            )
            self.assertEqual(status, 'pass')
            self.assertEqual(findings, [])

            (root / 'src/demo/mod.py').write_text(
                complex_src, encoding='utf-8'
            )
            new_cand = json.dumps(_gen(root, rev)).encode('utf-8')
            status, findings = _verify(
                root,
                rev,
                rev,
                raw,
                new_cand,
                ['src/demo/mod.py'],
                {'cyclomatic': 10, 'cognitive': 15},
            )
            self.assertEqual(status, 'fail')
            self.assertTrue(
                any('cyclomatic' in f['message'] for f in findings)
            )

    def test_stale_digest_remint_admits_partial_and_rejects_violations(
        self,
    ) -> None:
        """
        Admit partial only for matching trees and reject bad Semgrep, SHA-1, or
        drift.
        """
        src = 'def f(a: int) -> int:\n    return a * 2\n'
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            rev = _init_repo(root, src)
            stale = _gen(root, rev)
            stale['source_digest'] = 'f' * 64
            cand = _gen(root, 'a' * 40)
            status, findings = _verify(
                root,
                rev,
                rev,
                json.dumps(stale).encode(),
                json.dumps(cand).encode(),
                ['src/demo/mod.py'],
                {'cyclomatic': 10, 'cognitive': 15},
                dep_status='pass',
                semgrep_status='no-eligible',
            )
            self.assertEqual(status, 'partial')
            self.assertEqual(
                findings[0]['message'], 'complexity-baseline-unavailable'
            )

            status_bad, _ = _verify(
                root,
                rev,
                rev,
                json.dumps(stale).encode(),
                json.dumps(cand).encode(),
                ['src/demo/mod.py'],
                {'cyclomatic': 10, 'cognitive': 15},
                dep_status='pass',
                semgrep_status='fail',
            )
            self.assertEqual(status_bad, 'fail')

            cand_bad_rev = dict(cand, source_revision='not-a-sha')
            status_rev, _ = _verify(
                root,
                rev,
                rev,
                json.dumps(stale).encode(),
                json.dumps(cand_bad_rev).encode(),
                ['src/demo/mod.py'],
                {'cyclomatic': 10, 'cognitive': 15},
                dep_status='pass',
                semgrep_status='pass',
            )
            self.assertEqual(status_rev, 'fail')

            (root / 'src/demo/mod.py').write_text(
                'def f(a: int) -> int:\n    return a + 3\n', encoding='utf-8'
            )
            status_tree, _ = _verify(
                root,
                rev,
                rev,
                json.dumps(stale).encode(),
                json.dumps(cand).encode(),
                ['src/demo/mod.py'],
                {'cyclomatic': 10, 'cognitive': 15},
                dep_status='pass',
                semgrep_status='pass',
            )
            self.assertEqual(status_tree, 'fail')
