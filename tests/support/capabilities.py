"""Capability declaration helpers attached to fixtures opening boundaries."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any, TypeVar

from tests.support.architecture import CAPABILITIES

CAPABILITY_ATTRIBUTE = '__test_capabilities__'

F = TypeVar('F', bound=Callable[..., Any])


def declares(*capabilities: str) -> Callable[[F], F]:
    """Record the runtime capabilities a fixture opens for its consumers."""
    unknown = sorted(set(capabilities) - CAPABILITIES)
    if unknown:
        raise ValueError(
            "declares() takes runtime capabilities "
            f"({', '.join(sorted(CAPABILITIES))}); got {', '.join(unknown)}"
        )

    def decorate(fixture: F) -> F:
        existing = getattr(fixture, CAPABILITY_ATTRIBUTE, frozenset())
        setattr(
            fixture,
            CAPABILITY_ATTRIBUTE,
            frozenset(existing) | frozenset(capabilities),
        )
        return fixture

    return decorate


def capabilities_of(fixture: object) -> frozenset[str]:
    """Return the capabilities declared on a fixture callable, if any."""
    target = getattr(fixture, '__wrapped__', fixture)
    return frozenset(
        getattr(target, CAPABILITY_ATTRIBUTE, None)
        or getattr(fixture, CAPABILITY_ATTRIBUTE, None)
        or frozenset()
    )


def _collect_fixture_caps(
    name: str,
    index: int | None,
    fixture_defs: dict[str, tuple[Any, ...]],
    visiting: set[tuple[str, int]],
    declared: set[str],
) -> None:
    definitions = fixture_defs.get(name) or ()
    pos = len(definitions) - 1 if index is None else index
    key = (name, pos)
    if key in visiting or pos < 0 or pos >= len(definitions):
        return
    visiting.add(key)
    active = definitions[pos]
    declared.update(capabilities_of(active.func))
    deps = active.argnames
    if name in deps and pos > 0:
        _collect_fixture_caps(name, pos - 1, fixture_defs, visiting, declared)
    for dep in deps:
        if dep != name:
            _collect_fixture_caps(dep, None, fixture_defs, visiting, declared)
    visiting.remove(key)


def capabilities_for_item(item: Any) -> frozenset[str]:
    """Return capabilities declared transitively by fixtures requested by
    item."""
    fixture_defs = getattr(
        getattr(item, '_fixtureinfo', None), 'name2fixturedefs', {}
    )
    declared: set[str] = set()
    visiting: set[tuple[str, int]] = set()
    for name in getattr(item, 'fixturenames', ()):
        _collect_fixture_caps(name, None, fixture_defs, visiting, declared)
    return frozenset(declared)
