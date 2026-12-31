"""16-element Free Heyting Algebra lattice, medal tiers, drift, and bipartite
coverage."""

from __future__ import annotations

import ast
import collections
from typing import Any

BIT_SIMPLE = 1
BIT_COMPOSABLE = 2
BIT_SECURE = 4
BIT_NAVIGABLE = 8

PILLAR_BITS = (
    ('SIMPLE', BIT_SIMPLE),
    ('COMPOSABLE', BIT_COMPOSABLE),
    ('SECURE', BIT_SECURE),
    ('NAVIGABLE', BIT_NAVIGABLE),
)
MEDAL_BY_COUNT = {
    4: 'PLATINUM',
    3: 'GOLD',
    2: 'SILVER',
    1: 'BRONZE',
    0: 'SLOP',
}
MEDAL_RANK = {'SLOP': 0, 'BRONZE': 1, 'SILVER': 2, 'GOLD': 3, 'PLATINUM': 4}
VERDICT_NAMES = {
    mask: (
        'IDEAL'
        if mask == 0xF
        else (
            'SLOP'
            if mask == 0
            else '_'.join(name for name, bit in PILLAR_BITS if mask & bit)
        )
    )
    for mask in range(16)
}


def score_simple(max_func: int, entropy: float) -> tuple[float, bool]:
    """Normalize SIMPLE pillar score [0.0, 1.0] and pass gate (floor 0.40)."""
    func_score = max(0.0, min(1.0, 1.0 - max(0, max_func - 1) / 15.0))
    if 0.2 <= entropy <= 0.8:
        entropy_score = 1.0
    elif entropy < 0.2:
        entropy_score = max(0.0, entropy / 0.2) * 0.35
    else:
        entropy_score = max(0.0, (1.0 - entropy) / 0.2) * 0.35
    score = round(min(func_score, entropy_score), 4)
    passed = max_func <= 10 and 0.2 <= entropy <= 0.8 and score >= 0.40
    return score, passed


def score_composable(fan_out: int) -> tuple[float, bool]:
    """Normalize COMPOSABLE pillar score [0.0, 1.0] and pass gate (floor
    0.80)."""
    if fan_out <= 10:
        score = round(1.0 - 0.02 * fan_out, 4)
        return score, score >= 0.80
    score = round(max(0.0, 0.78 - 0.08 * (fan_out - 10)), 4)
    return score, False


def score_secure(dangerous_calls: int, taint_flows: int) -> tuple[float, bool]:
    """Normalize SECURE pillar score [0.0, 1.0] and pass gate (floor 1.00)."""
    issues = dangerous_calls + taint_flows
    if issues == 0:
        return 1.0, True
    return round(max(0.0, 1.0 - 0.5 * issues), 4), False


def score_navigable(max_scd: float) -> tuple[float, bool]:
    """
    Normalize NAVIGABLE pillar score [0.0, 1.0] (gate <= 10.0, cap 12.0, floor
    0.40).
    """
    if max_scd <= 10.0:
        score = round(max(0.40, 1.0 - 0.06 * max_scd), 4)
        return score, True
    if max_scd >= 12.0:
        return 0.0, False
    score = round(0.39 * ((12.0 - max_scd) / 2.0), 4)
    return score, False


def classify_pillars(
    simple_ok: bool, composable_ok: bool, secure_ok: bool, navigable_ok: bool
) -> tuple[int, str, str]:
    """Return (lattice_mask, verdict_name, medal_name) for the 4 independent
    pillars."""
    mask = (
        (BIT_SIMPLE if simple_ok else 0)
        | (BIT_COMPOSABLE if composable_ok else 0)
        | (BIT_SECURE if secure_ok else 0)
        | (BIT_NAVIGABLE if navigable_ok else 0)
    )
    count = mask.bit_count()
    return mask, VERDICT_NAMES[mask], MEDAL_BY_COUNT[count]


def heyting_meet(left: int, right: int) -> int:
    """Greatest lower bound (AND) in the 16-element Free Heyting Algebra."""
    return (left & right) & 0xF


def heyting_join(left: int, right: int) -> int:
    """Least upper bound (OR) in the 16-element Free Heyting Algebra."""
    return (left | right) & 0xF


def heyting_implies(left: int, right: int) -> int:
    """Relative pseudo-complement (left => right) in the 16-element
    Boolean/Heyting cube."""
    return ((~left) | right) & 0xF


def project_verdict(file_masks: list[int]) -> tuple[int, str, str]:
    """Compute project-level verdict as the Heyting meet over all evaluated
    files."""
    if not file_masks:
        return 0xF, 'IDEAL', 'PLATINUM'
    mask = 0xF
    for item in file_masks:
        mask = heyting_meet(mask, item)
    return mask, VERDICT_NAMES[mask], MEDAL_BY_COUNT[mask.bit_count()]


def _uast_kgrams(
    source_text: str, k: int = 3
) -> collections.Counter[tuple[str, ...]]:
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return collections.Counter()
    seq = [type(node).__name__ for node in ast.walk(tree)]
    if len(seq) < k:
        return (
            collections.Counter([tuple(seq)]) if seq else collections.Counter()
        )
    return collections.Counter(
        tuple(seq[i : i + k]) for i in range(len(seq) - k + 1)
    )


def compute_uast_drift(before_src: str, after_src: str) -> float:
    """
    Measure structural topological drift in [0.0, 1.0] via UAST k-gram multiset
    distance.
    """
    left = _uast_kgrams(before_src)
    right = _uast_kgrams(after_src)
    if not left and not right:
        return 0.0
    all_keys = set(left) | set(right)
    inter = sum(min(left[k], right[k]) for k in all_keys)
    union = sum(max(left[k], right[k]) for k in all_keys)
    return round(1.0 - (inter / union), 6) if union else 0.0


def _public_declarations(source_text: str) -> set[str]:
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return set()
    decls: set[str] = set()
    for node in tree.body:
        if isinstance(
            node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
        ):
            if not node.name.startswith('_'):
                decls.add(node.name)
    return decls


def _referenced_names(source_text: str) -> set[str]:
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return set()
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def compute_bipartite_coverage(
    src_contents: dict[str, str], test_contents: dict[str, str]
) -> dict[str, Any]:
    """
    Compute declaration-level bipartite structural coverage without executing
    tests.
    """
    all_decls = sorted(
        f'{path}::{decl}'
        for path, text in src_contents.items()
        for decl in _public_declarations(text)
    )
    test_refs: set[str] = set()
    for text in test_contents.values():
        test_refs.update(_referenced_names(text))
    matched = [
        entry for entry in all_decls if entry.split('::', 1)[1] in test_refs
    ]
    uncovered = [entry for entry in all_decls if entry not in matched]
    ratio = round(len(matched) / len(all_decls), 4) if all_decls else 1.0
    return {
        'total_declarations': len(all_decls),
        'matched_declarations': len(matched),
        'coverage_ratio': ratio,
        'uncovered': uncovered,
    }
