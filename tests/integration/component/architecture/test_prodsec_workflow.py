"""Coverage contract for .prodsec.yml ensuring only complexity-baseline.json is
excluded."""

from __future__ import annotations

import unittest
from pathlib import Path

import pytest

pytestmark = [pytest.mark.conformance, pytest.mark.filesystem]

_REPO_ROOT = Path(__file__).resolve().parents[4]
_ONLY_ALLOWED_EXCLUDE = '.weierstrass/complexity-baseline.json'


def _parse_prodsec(text: str) -> tuple[list[str], list[str]]:
    critical: list[str] = []
    excluded: list[str] = []
    section = ''
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line == 'critical_paths:':
            section = 'critical'
            continue
        if line == 'exclude_paths:':
            section = 'exclude'
            continue
        if line.startswith('- '):
            entry = line[2:].strip()
            if section == 'critical':
                critical.append(entry)
            elif section == 'exclude':
                excluded.append(entry)
    return critical, excluded


class ProdsecWorkflowTest(unittest.TestCase):
    """Ensure every .github and .weierstrass artifact is covered by
    .prodsec.yml."""

    def test_only_complexity_baseline_excluded_and_all_assets_covered(
        self,
    ) -> None:
        critical, excluded = _parse_prodsec(
            (_REPO_ROOT / '.prodsec.yml').read_text(encoding='utf-8')
        )
        self.assertEqual(excluded, [_ONLY_ALLOWED_EXCLUDE])
        for root_dir in ('.github', '.weierstrass'):
            for path in sorted((_REPO_ROOT / root_dir).rglob('*')):
                if (
                    not path.is_file()
                    or '__pycache__' in path.parts
                    or path.suffix == '.pyc'
                ):
                    continue
                rel = path.relative_to(_REPO_ROOT).as_posix()
                if rel == _ONLY_ALLOWED_EXCLUDE:
                    continue
                covered = any(
                    rel == item
                    or (item.endswith('/') and rel.startswith(item))
                    for item in critical
                )
                self.assertTrue(
                    covered,
                    f'uncovered {root_dir} artifact in .prodsec.yml: {rel}',
                )
