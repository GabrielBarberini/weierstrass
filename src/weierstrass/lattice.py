"""Pure 16-element Free Heyting Algebra and Topos Quality Medal classifier."""

from __future__ import annotations

from returns.result import Failure, Result, Success

from .models import LatticeVerdict

BIT_SIMPLE = 1
BIT_COMPOSABLE = 2
BIT_SECURE = 4
BIT_NAVIGABLE = 8

PILLARS = ('SIMPLE', 'COMPOSABLE', 'SECURE', 'NAVIGABLE')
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


def mask_from_flags(
    simple: bool, composable: bool, secure: bool, navigable: bool
) -> int:
    """Encode four pillar booleans into a 4-bit lattice mask.

    post: 0 <= __return__ <= 15
    """
    return (
        (1 if simple else 0)
        | (2 if composable else 0)
        | (4 if secure else 0)
        | (8 if navigable else 0)
    )


def heyting_meet(left: int, right: int) -> int:
    """Return the meet (greatest lower bound) of two lattice elements.

    pre: 0 <= left <= 15 and 0 <= right <= 15
    post: 0 <= __return__ <= 15 and (__return__ & left) == __return__
    """
    return (left & right) & 0xF


def heyting_join(left: int, right: int) -> int:
    """Return the join (least upper bound) of two lattice elements.

    pre: 0 <= left <= 15 and 0 <= right <= 15
    post: 0 <= __return__ <= 15 and (left & __return__) == left
    """
    return (left | right) & 0xF


def heyting_implies(left: int, right: int) -> int:
    """Return the relative pseudo-complement (left => right) in the 4-cube.

    pre: 0 <= left <= 15 and 0 <= right <= 15
    post: 0 <= __return__ <= 15
    post: ((left & __return__) & ~right) == 0
    """
    return ((~left) | right) & 0xF


def classify_mask(mask: int) -> tuple[str, str]:
    """Map a 4-bit lattice mask to its canonical (verdict_name, medal_name).

    pre: 0 <= mask <= 15
    post: __return__[1] in ("PLATINUM", "GOLD", "SILVER", "BRONZE", "SLOP")
    """
    if mask == 0xF:
        return 'IDEAL', 'PLATINUM'
    if mask == 0:
        return 'SLOP', 'SLOP'
    names = [name for idx, name in enumerate(PILLARS) if mask & (1 << idx)]
    return '_'.join(names), MEDAL_BY_COUNT[len(names)]


def parse_mask(raw: int) -> Result[int, str]:
    """Validate an integer lattice mask without raising exceptions."""
    if 0 <= raw <= 15:
        return Success(raw)
    return Failure(f'lattice mask out of range [0, 15]: {raw}')


def classify_mask_safe(raw: int) -> Result[tuple[str, str], str]:
    """Validate and classify a lattice mask inside a Result container."""
    return parse_mask(raw).map(classify_mask)


def _to_verdict_model(mask: int) -> LatticeVerdict:
    verdict, medal = classify_mask(mask)
    return LatticeVerdict.model_validate(
        {'mask': mask, 'verdict': verdict, 'medal': medal}
    )


def classify_verdict(raw: int) -> Result[LatticeVerdict, str]:
    """Validate and classify a lattice mask into a frozen LatticeVerdict
    model."""
    return parse_mask(raw).map(_to_verdict_model)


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
    """Normalize NAVIGABLE pillar score [0.0, 1.0] (gate <= 10.0, cap 12.0,
    floor 0.40)."""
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
    mask = mask_from_flags(simple_ok, composable_ok, secure_ok, navigable_ok)
    return mask, VERDICT_NAMES[mask], MEDAL_BY_COUNT[mask.bit_count()]


def project_verdict(file_masks: list[int]) -> tuple[int, str, str]:
    """Compute project-level verdict as the Heyting meet over all evaluated
    files."""
    if not file_masks:
        return 0xF, 'IDEAL', 'PLATINUM'
    mask = 0xF
    for item in file_masks:
        mask = heyting_meet(mask, item)
    return mask, VERDICT_NAMES[mask], MEDAL_BY_COUNT[mask.bit_count()]
