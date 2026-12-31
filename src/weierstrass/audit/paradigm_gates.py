"""BaseGate adapters for functional and interface-driven paradigm gates."""

from __future__ import annotations

from returns import io

from . import contracts, functional_gate, interface_gate


def _src_files(ctx: contracts.AuditContext) -> list[str]:
    return [p for p in ctx.all_python_files if p.startswith('src/')]


class FunctionalGate(contracts.BaseGate):
    """Gate plugin enforcing dry-python/returns invariants in src/."""

    name = 'functional'
    phase = 'contract'
    order = 60

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_functional_paradigm with typed FunctionalPolicy."""
        return functional_gate.verify_functional_paradigm(
            ctx.request.repo_root,
            _src_files(ctx),
            ctx.policy.functional.model_dump(mode='json'),
        ).map(lambda res: contracts.build_outcome(self.name, res[0], res[1]))


class InterfacesGate(contracts.BaseGate):
    """Gate plugin enforcing Pydantic InvariantModel and Protocol ports."""

    name = 'interfaces'
    phase = 'contract'
    order = 70

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_interface_driven with typed InterfacesPolicy."""
        return interface_gate.verify_interface_driven(
            ctx.request.repo_root,
            _src_files(ctx),
            ctx.policy.interfaces.model_dump(mode='json'),
        ).map(lambda res: contracts.build_outcome(self.name, res[0], res[1]))
