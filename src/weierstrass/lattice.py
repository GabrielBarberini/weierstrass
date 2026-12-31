"""Pure 16-element Free Heyting Algebra and Topos Quality Medal classifier."""

from __future__ import annotations

from returns.result import Failure, Result, Success

from .models import LatticeVerdict

PILLARS = ('SIMPLE', 'COMPOSABLE', 'SECURE', 'NAVIGABLE')
MEDAL_BY_COUNT = {
    4: 'PLATINUM',
    3: 'GOLD',
    2: 'SILVER',
    1: 'BRONZE',
    0: 'SLOP',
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
