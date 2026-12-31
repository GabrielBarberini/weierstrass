"""Unit tests for community invariant charter gate."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

import pytest
from agent_verification import charter_gate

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

            status, findings = charter_gate.verify_invariant_charter(
                root, charter, ['src/demo/core.py'], ['src/demo/core.py']
            )
            self.assertEqual((status, findings), ('pass', []))

            # Protected path edit blocks unless allowed
            status_p, _ = charter_gate.verify_invariant_charter(
                root, charter, ['AGENTS.md'], ['src/demo/core.py']
            )
            self.assertEqual(status_p, 'fail')
            status_ok, _ = charter_gate.verify_invariant_charter(
                root,
                charter,
                ['AGENTS.md'],
                ['src/demo/core.py'],
                allow_protected_edits=True,
            )
            self.assertEqual(status_ok, 'pass')

            # Out-of-root python file and scope cap block
            status_r, _ = charter_gate.verify_invariant_charter(
                root, charter, ['rogue/x.py'], ['src/demo/core.py']
            )
            self.assertEqual(status_r, 'fail')
            status_c, _ = charter_gate.verify_invariant_charter(
                root,
                charter,
                [f'docs/f{i}.md' for i in range(6)],
                ['src/demo/core.py'],
            )
            self.assertEqual(status_c, 'fail')

            # Layer boundary violation blocks
            (root / 'src/demo/core.py').write_text(
                'import demo.cli\n', encoding='utf-8'
            )
            status_l, findings_l = charter_gate.verify_invariant_charter(
                root, charter, ['src/demo/core.py'], ['src/demo/core.py']
            )
            self.assertEqual(status_l, 'fail')
            self.assertTrue(
                any('layer boundary' in f['message'] for f in findings_l)
            )
