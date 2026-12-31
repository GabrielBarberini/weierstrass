"""Dispatch helpers for CrossHair symbolic and Sonar deep gates."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from returns import io, result

from . import ASSET_DIR, crosshair_gate, evidence, git_base, sonar_gate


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


def _run_crosshair(
    repo_root: Path, base_rev: str
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    return _load_asset(repo_root, base_rev, 'crosshair-contracts.json').bind(
        lambda contracts: _load_asset(
            repo_root, base_rev, 'crosshair-seal.json'
        )
        .lash(lambda _: io.IOSuccess(b''))
        .bind(
            lambda seal: crosshair_gate.verify_crosshair(
                repo_root, contracts, seal
            )
        )
    )


def _run_sonar(
    repo_root: Path,
    base_rev: str,
    sonar_issues_path: Path | None,
    sonar_candidate_path: Path | None,
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    return _load_asset(repo_root, base_rev, 'sonar-baseline.json').bind(
        lambda floor: _load_asset(
            repo_root, base_rev, 'sonar-dispositions.json'
        ).bind(
            lambda disp: _load_asset(
                repo_root, base_rev, 'sonar-disposition-evidence-files.txt'
            ).bind(
                lambda ev_files: _load_sonar_issues(
                    repo_root, sonar_issues_path
                ).bind(
                    lambda issues: sonar_gate.verify_sonar(
                        repo_root,
                        floor,
                        disp,
                        ev_files,
                        issues,
                        sonar_candidate_path,
                    )
                )
            )
        )
    )


def run_deep_gates(
    repo_root: Path,
    base_rev: str,
    selected: set[str],
    sonar_issues_path: Path | None = None,
    sonar_candidate_path: Path | None = None,
) -> io.IOResult[tuple[dict[str, Any], list[dict[str, str]]], str]:
    """Run requested CrossHair and Sonar gates and return (tools, findings)."""
    tools: dict[str, Any] = {}
    findings: list[dict[str, str]] = []
    acc: io.IOResult[None, str] = io.IOSuccess(None)
    if 'crosshair' in selected:
        acc = acc.bind(
            lambda _: _run_crosshair(repo_root, base_rev).map(
                lambda res: _record(tools, findings, 'crosshair', res)
            )
        )
    if 'sonar' in selected:
        acc = acc.bind(
            lambda _: _run_sonar(
                repo_root, base_rev, sonar_issues_path, sonar_candidate_path
            ).map(lambda res: _record(tools, findings, 'sonar', res))
        )
    return acc.map(lambda _: (tools, findings))


def _record(
    tools: dict[str, Any],
    findings: list[dict[str, str]],
    name: str,
    res: tuple[str, list[dict[str, str]]],
) -> None:
    tools[name] = {'status': res[0]}
    findings.extend(res[1])
