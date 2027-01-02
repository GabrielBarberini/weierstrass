"""Unit tests for pure starter project template renderers."""

from __future__ import annotations

import json
import unittest

import pytest

from weierstrass import templates

pytestmark = [pytest.mark.behavior]

_APP = 'demo-app'
_PKG = 'demo_app'
_GOAL = 'Solve X'


class TemplatesTest(unittest.TestCase):
    """Verify deterministic rendering across starter project templates."""

    def test_render_starter_metadata_and_code_templates(self) -> None:
        """Render JSON, TOML, Markdown, Python, and lockfile templates."""
        rendered_json = templates.render_json({'b': 2, 'a': 1})
        self.assertEqual(rendered_json, '{\n  "a": 1,\n  "b": 2\n}\n')
        pyproject = templates.render_pyproject(_APP, _PKG, 'Solve')
        self.assertIn(f'name = "{_APP}"', pyproject)
        readme = templates.render_readme(_APP, _GOAL)
        self.assertIn(f'# {_APP}', readme)
        self.assertIn(_GOAL, readme)
        charter = json.loads(
            templates.render_starter_charter(
                _APP, _PKG, _GOAL, ['No UI'], 'maint'
            )
        )
        self.assertEqual(charter['target_medal'], 'PLATINUM')
        self.assertIn(_APP, templates.render_starter_init(_APP, _GOAL))
        self.assertIn('Protocol', templates.render_starter_interfaces(_APP))
        self.assertIn('clamp_score', templates.render_starter_invariants(_APP))
        self.assertIn('InvariantModel', templates.render_starter_models(_APP))
        self.assertIn('def test_', templates.render_starter_test(_PKG))
        lock = templates.render_uv_lock(
            _APP, 'name = "weierstrass"\nversion = "0.3.0"\n'
        )
        self.assertIn(f'name = "{_APP}"', lock)
