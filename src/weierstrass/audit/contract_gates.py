"""BaseGate plugins for Topos, invariant charter, and Lean 4 proof gates."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from returns import io

from . import (
    ASSET_DIR,
    asymptotic_gate,
    charter_gate,
    complexity_gate,
    contracts,
    git_base,
    topos_gate,
)


def _none_bytes(_err: str) -> io.IOResult[bytes | None, str]:
    return io.IOSuccess(None)


def _try_load_asset(
    repo_root: Path, base_rev: str, name: str
) -> io.IOResult[bytes | None, str]:
    fetched: io.IOResult[bytes | None, str] = git_base.fetch_base_blob(
        repo_root,
        base_rev,
        f'{ASSET_DIR}/{name}',
        allow_working_tree_fallback=True,
    ).map(lambda pair: pair[0])
    return fetched.lash(_none_bytes)


def _topos_summary(report: dict[str, Any]) -> dict[str, Any]:
    return {
        'verdict': report['project_verdict'],
        'medal': report['project_medal'],
        'file_count': report['file_count'],
        'bipartite_coverage': report.get('bipartite_coverage', {}),
    }


class ToposGate(contracts.BaseGate):
    """Gate plugin enforcing Topos PLATINUM/IDEAL, entropy, and drift."""

    name = 'topos'
    phase = 'contract'
    order = 40

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_topos_ratchet with typed ToposPolicy thresholds."""
        root = ctx.request.repo_root
        base_rev = ctx.request.base_rev
        policy_dict = ctx.policy.topos.model_dump(mode='json')
        return _try_load_asset(root, base_rev, 'topos-baseline.json').bind(
            lambda base_bytes: topos_gate.verify_topos_ratchet(
                root,
                list(ctx.scoped_files),
                list(ctx.all_python_files),
                base_bytes,
                policy_dict,
                base_rev,
            ).map(
                lambda res: contracts.build_outcome(
                    self.name, res[0], res[1], _topos_summary(res[2])
                )
            )
        )


class InvariantsGate(contracts.BaseGate):
    """Gate plugin enforcing project charter, layers, and protected paths."""

    name = 'invariants'
    phase = 'contract'
    order = 50

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_invariant_charter against PR-base charter JSON."""
        root = ctx.request.repo_root
        return git_base.fetch_base_blob(
            root,
            ctx.request.base_rev,
            f'{ASSET_DIR}/invariant-charter.json',
            allow_working_tree_fallback=True,
        ).bind(
            lambda pair: charter_gate.verify_invariant_charter(
                root,
                pair[0],
                list(ctx.changed_files),
                list(ctx.all_python_files),
                ctx.request.allow_protected_edits,
            ).map(
                lambda res: contracts.build_outcome(self.name, res[0], res[1])
            )
        )


class AsymptoticGate(contracts.BaseGate):
    """Gate plugin verifying Lean 4 symbolic time and space bounds."""

    name = 'asymptotic'
    phase = 'contract'
    order = 80

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_asymptotic_complexity against PR-base bounds."""
        root = ctx.request.repo_root
        cand_path = root / ASSET_DIR / 'asymptotic-complexity-baseline.json'
        cand_bytes = cand_path.read_bytes() if cand_path.is_file() else b'{}'
        kernel_rel = ctx.policy.asymptotic.proof_kernel_path
        return _try_load_asset(
            root, ctx.request.base_rev, 'asymptotic-complexity-baseline.json'
        ).bind(
            lambda base_bytes: complexity_gate.collect_all_scores(
                root, rev=None
            ).bind(
                lambda head_methods: git_base.compute_python_tree_digest(
                    root, rev=None
                ).bind(
                    lambda head_digest: (
                        asymptotic_gate.verify_asymptotic_complexity(
                            root,
                            base_bytes,
                            cand_bytes,
                            head_methods,
                            head_digest,
                            kernel_rel,
                            ctx.request.require_lean,
                        ).map(
                            lambda res: contracts.build_outcome(
                                self.name, res[0], res[1], res[2]
                            )
                        )
                    )
                )
            )
        )
