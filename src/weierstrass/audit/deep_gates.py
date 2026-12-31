"""BaseGate plugins for CrossHair symbolic and SonarCloud floor gates."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from returns import io, result

from . import (
    ASSET_DIR,
    contracts,
    crosshair_gate,
    evidence,
    git_base,
    sonar_gate,
)


def _load_asset(
    repo_root: Path, base_rev: str, name: str
) -> io.IOResult[bytes, str]:
    return git_base.fetch_base_blob(
        repo_root,
        base_rev,
        f'{ASSET_DIR}/{name}',
        allow_working_tree_fallback=True,
    ).map(lambda pair: pair[0])


def _extract_issues_list(
    raw: bytes,
) -> result.Result[list[dict[str, Any]] | None, str]:
    return evidence.parse_json_bytes(raw).bind(
        lambda data: (
            result.Success(data.get('issues', []))
            if isinstance(data, dict)
            else result.Failure('sonar issues JSON must be an object')
        )
    )


def _load_sonar_issues(
    repo_root: Path, sonar_issues_path: Path | None
) -> io.IOResult[list[dict[str, Any]] | None, str]:
    if sonar_issues_path is None or not sonar_issues_path.is_file():
        return io.IOSuccess(None)
    return io.IOResult.from_result(
        evidence.resolve_safe_path(sonar_issues_path, (repo_root,))
    ).bind(
        lambda safe_issues: evidence.read_bytes_io(safe_issues).bind_result(
            _extract_issues_list
        )
    )


class CrossHairGate(contracts.BaseGate):
    """Opt-in gate plugin verifying sealed CrossHair Z3 contracts."""

    name = 'crosshair'
    phase = 'deep'
    order = 90

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_crosshair against PR-base inventory and seal."""
        root = ctx.request.repo_root
        base_rev = ctx.request.base_rev
        return _load_asset(root, base_rev, 'crosshair-contracts.json').bind(
            lambda inv: _load_asset(root, base_rev, 'crosshair-seal.json')
            .lash(lambda _: io.IOSuccess(b''))
            .bind(
                lambda seal: crosshair_gate.verify_crosshair(
                    root, inv, seal
                ).map(
                    lambda res: contracts.build_outcome(
                        self.name, res[0], res[1]
                    )
                )
            )
        )


class SonarGate(contracts.BaseGate):
    """Opt-in gate plugin enforcing SonarCloud issue floor and schema v2."""

    name = 'sonar'
    phase = 'deep'
    order = 100

    def run(
        self, ctx: contracts.AuditContext
    ) -> io.IOResult[contracts.GateOutcome, str]:
        """Run verify_sonar against PR-base floor and dispositions."""
        root = ctx.request.repo_root
        base_rev = ctx.request.base_rev
        return _load_asset(root, base_rev, 'sonar-baseline.json').bind(
            lambda floor: _load_asset(
                root, base_rev, 'sonar-dispositions.json'
            ).bind(
                lambda disp: _load_asset(
                    root, base_rev, 'sonar-disposition-evidence-files.txt'
                ).bind(
                    lambda ev_files: _load_sonar_issues(
                        root, ctx.request.sonar_issues
                    ).bind(
                        lambda issues: sonar_gate.verify_sonar(
                            root,
                            floor,
                            disp,
                            ev_files,
                            issues,
                            ctx.request.sonar_candidate,
                        ).map(
                            lambda res: contracts.build_outcome(
                                self.name, res[0], res[1]
                            )
                        )
                    )
                )
            )
        )
