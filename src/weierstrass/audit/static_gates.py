"""BaseGate plugins for dependency, Semgrep, and complexity gates."""

from __future__ import annotations

from pathlib import Path

from returns import io

from . import (
    ASSET_DIR,
    complexity_gate,
    contracts,
    dependency_gate,
    evidence,
    git_base,
    semgrep_gate,
)


def load_asset(
    repo_root: Path, base_rev: str, name: str, fallback: bool = True
) -> io.IOResult[bytes, str]:
    """Fetch a policy or baseline blob from base_rev under .weierstrass/."""
    return git_base.fetch_base_blob(
        repo_root,
        base_rev,
        f'{ASSET_DIR}/{name}',
        allow_working_tree_fallback=fallback,
    ).map(lambda pair: pair[0])


class DependencyAdmissionGate(contracts.BaseGate):
    """Gate plugin verifying locked registry SHA-256 and manifest hashes."""

    name = 'dependency-admission'
    phase = 'static'
    order = 10

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_dependency_admission against PR-base manifest."""
        root = ctx.request.repo_root
        return load_asset(
            root, ctx.request.base_rev, 'dependency-lock-manifest.json'
        ).bind(
            lambda manifest: dependency_gate.verify_dependency_admission(
                root, manifest
            ).map(
                lambda res: contracts.build_outcome(self.name, res[0], res[1])
            )
        )


class SemgrepGate(contracts.BaseGate):
    """Gate plugin executing vendored Semgrep invariant rules."""

    name = 'semgrep'
    phase = 'static'
    order = 20
    pass_statuses = ('pass', 'no-eligible')

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_semgrep over scoped Python files."""
        root = ctx.request.repo_root
        rules_dir = root / ASSET_DIR / 'semgrep-rules'
        enforce = self.name in ctx.request.enforced_tools
        return semgrep_gate.verify_semgrep(
            root, list(ctx.scoped_files), rules_dir, enforce=enforce
        ).map(lambda res: contracts.build_outcome(self.name, res[0], res[1]))


class ComplexityGate(contracts.BaseGate):
    """Gate plugin enforcing local-AST cyclomatic and cognitive ratchets."""

    name = 'complexity'
    phase = 'static'
    order = 30
    pass_statuses = ('pass', 'partial')

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_complexity using prior dependency and Semgrep status."""
        root = ctx.request.repo_root
        base_rev = ctx.request.base_rev
        cand_path = root / ASSET_DIR / 'complexity-baseline.json'
        cand_io = (
            evidence.read_bytes_io(cand_path)
            if cand_path.is_file()
            else io.IOSuccess(b'{}')
        )
        limits = ctx.policy.limits.model_dump(mode='json')
        dep_status = ctx.status_of('dependency-admission', 'pass')
        sem_status = ctx.status_of('semgrep', 'no-eligible')
        return load_asset(root, base_rev, 'complexity-baseline.json').bind(
            lambda base_bytes: cand_io.bind(
                lambda cand_bytes: complexity_gate.verify_complexity(
                    root,
                    base_rev,
                    ctx.request.head_rev,
                    base_bytes,
                    cand_bytes,
                    list(ctx.scoped_files),
                    limits,
                    dep_status,
                    sem_status,
                ).map(
                    lambda res: contracts.build_outcome(
                        self.name, res[0], res[1]
                    )
                )
            )
        )
