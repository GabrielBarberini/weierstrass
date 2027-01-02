"""Unit tests for community invariant charter gate."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pytest
from returns.unsafe import unsafe_perform_io

from weierstrass.audit import charter_gate

pytestmark = [pytest.mark.behavior, pytest.mark.filesystem]


class CharterGateTest(unittest.TestCase):
    """Verify protected paths, source roots, scope cap, OpenSpec, and layer
    boundaries."""

    def _charter_bytes(self) -> bytes:
        return json.dumps(
            {
                'project_name': 'demo',
                'problem_statement': 'Solve X deterministically',
                'non_goals': ['No UI'],
                'target_medal': 'PLATINUM',
                'allowed_source_roots': ['src/demo'],
                'protected_paths': ['.github/workflows/', 'AGENTS.md'],
                'layer_boundaries': [
                    {
                        'module_prefix': 'src/demo/core.py',
                        'forbidden_imports': ['demo.cli'],
                    }
                ],
                'max_changed_files': 5,
                'required_openspec': 'docs/openspec/0001-demo.md',
            }
        ).encode()

    def test_valid_pr_passes_and_violations_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'src/demo').mkdir(parents=True)
            (root / 'docs/openspec').mkdir(parents=True)
            (root / 'docs/openspec/0001-demo.md').write_text(
                '# spec\n', encoding='utf-8'
            )
            (root / 'src/demo/core.py').write_text(
                'VALUE = 1\n', encoding='utf-8'
            )
            charter = self._charter_bytes()

            status, findings = unsafe_perform_io(
                charter_gate.verify_invariant_charter(
                    root, charter, ['src/demo/core.py'], ['src/demo/core.py']
                ).unwrap()
            )
            self.assertEqual((status, findings), ('pass', []))

            status_p, _ = unsafe_perform_io(
                charter_gate.verify_invariant_charter(
                    root, charter, ['AGENTS.md'], ['src/demo/core.py']
                ).unwrap()
            )
            self.assertEqual(status_p, 'fail')
            status_ok, _ = unsafe_perform_io(
                charter_gate.verify_invariant_charter(
                    root,
                    charter,
                    ['AGENTS.md'],
                    ['src/demo/core.py'],
                    allow_protected_edits=True,
                ).unwrap()
            )
            self.assertEqual(status_ok, 'pass')

            status_r, _ = unsafe_perform_io(
                charter_gate.verify_invariant_charter(
                    root, charter, ['rogue/x.py'], ['src/demo/core.py']
                ).unwrap()
            )
            self.assertEqual(status_r, 'fail')
            status_c, _ = unsafe_perform_io(
                charter_gate.verify_invariant_charter(
                    root,
                    charter,
                    [f'docs/f{i}.md' for i in range(6)],
                    ['src/demo/core.py'],
                ).unwrap()
            )
            self.assertEqual(status_c, 'fail')

            (root / 'src/demo/core.py').write_text(
                'import demo.cli\n', encoding='utf-8'
            )
            status_l, findings_l = unsafe_perform_io(
                charter_gate.verify_invariant_charter(
                    root, charter, ['src/demo/core.py'], ['src/demo/core.py']
                ).unwrap()
            )
            self.assertEqual(status_l, 'fail')
            self.assertTrue(
                any('layer boundary' in f['message'] for f in findings_l)
            )
