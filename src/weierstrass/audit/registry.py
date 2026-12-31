"""Convention-driven discovery and sequential IOResult fold for gates."""

from __future__ import annotations

from typing import Any, cast

from returns import io

from . import (
    contract_gates,
    contracts,
    deep_gates,
    paradigm_gates,
    static_gates,
)

_GATE_MODULES = (static_gates, contract_gates, paradigm_gates, deep_gates)
_GATE_MODULE_NAMES = frozenset(mod.__name__ for mod in _GATE_MODULES)


def discover_gates() -> tuple[contracts.GatePort, ...]:
    """Instantiate registered BaseGate subclasses sorted by (order, name)."""
    gates = [
        cast(contracts.GatePort, cls())
        for cls in contracts.BaseGate.__subclasses__()
        if cls.name and cls.__module__ in _GATE_MODULE_NAMES
    ]
    gates.sort(key=lambda gate: (gate.order, gate.name))
    return tuple(gates)


def gate_by_name(name: str) -> contracts.GatePort | None:
    """Look up a registered gate by its canonical name."""
    for gate in discover_gates():
        if gate.name == name:
            return gate
    return None


def _record_outcome(
    state: dict[str, Any], outcome: contracts.GateOutcome
) -> None:
    state['tools'][outcome.tool] = outcome.tool_payload()
    state['findings'].extend(outcome.finding_dicts())
    state['ctx'] = state['ctx'].with_status(outcome.tool, outcome.status)


def fold_gates(
    gates: tuple[contracts.GatePort, ...],
    ctx: contracts.AuditContext,
    sink: dict[str, Any] | None = None,
) -> io.IOResult[tuple[dict[str, Any], list[dict[str, str]]], str]:
    """Run gates sequentially, preserving completed outcomes on failure."""
    target = sink if sink is not None else {'tools': {}, 'findings': []}
    state: dict[str, Any] = {
        'tools': target['tools'],
        'findings': target['findings'],
        'ctx': ctx,
    }
    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for gate in gates:

        def _next(
            _prev: None, active: contracts.GatePort = gate
        ) -> io.IOResult[None, str]:
            return active.run(state['ctx']).map(
                lambda outcome: _record_outcome(state, outcome)
            )

        acc = acc.bind(_next)
    return acc.map(lambda _: (state['tools'], state['findings']))
