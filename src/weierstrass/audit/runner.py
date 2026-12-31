"""Audit orchestrator executing all trusted-base gates and writing report."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from returns import io

from . import (
    DEFAULT_ROOTS,
    contract_gates,
    deep_gates,
    evidence,
    git_base,
    static_gates,
)

DEFAULT_STATIC_TOOLS = (
    'dependency-admission',
    'semgrep',
    'complexity',
    'topos',
    'invariants',
    'functional',
    'interfaces',
    'asymptotic',
)
_ENFORCE_MAP = {
    'dependency-admission': 'enforce_dependency_admission',
    'complexity': 'enforce_complexity',
    'semgrep': 'enforce_semgrep',
    'topos': 'enforce_topos',
    'invariants': 'enforce_invariants',
    'functional': 'enforce_functional',
    'interfaces': 'enforce_interfaces',
    'asymptotic': 'enforce_asymptotic',
    'crosshair': 'enforce_crosshair',
    'sonar': 'enforce_sonar',
}


def add_audit_arguments(parser: argparse.ArgumentParser) -> None:
    """Attach standard wst audit flags to an ArgumentParser."""
    parser.add_argument('--repo-root', default='.')
    parser.add_argument('--base-rev', default='HEAD')
    parser.add_argument('--head-rev', default='HEAD')
    parser.add_argument('--only-tools', default='')
    parser.add_argument('--output', default='agent-verification.json')
    parser.add_argument('--sonar-issues', default='')
    parser.add_argument(
        '--sonar-candidate', default='sonar-baseline-candidate.json'
    )
    parser.add_argument('--allow-protected-edits', action='store_true')
    parser.add_argument('--require-lean', action='store_true')
    for attr in _ENFORCE_MAP.values():
        parser.add_argument(f"--{attr.replace('_', '-')}", action='store_true')


def build_parser() -> argparse.ArgumentParser:
    """Create a standalone argument parser for wst audit."""
    parser = argparse.ArgumentParser(
        description='Run trusted-base agent verification gates.'
    )
    add_audit_arguments(parser)
    return parser


def _resolve_selected_tools(args: argparse.Namespace) -> set[str]:
    if args.only_tools.strip():
        return {
            item.strip() for item in args.only_tools.split(',') if item.strip()
        }
    selected = set(DEFAULT_STATIC_TOOLS)
    for tool_name, attr in _ENFORCE_MAP.items():
        if getattr(args, attr, False):
            selected.add(tool_name)
    return selected


def _list_repo_python_files(repo_root: Path) -> list[str]:
    found: list[str] = []
    for root in DEFAULT_ROOTS:
        base = repo_root / root
        if not base.exists():
            continue
        found.extend(
            p.relative_to(repo_root).as_posix()
            for p in sorted(base.rglob('*.py'))
            if '__pycache__' not in p.parts
        )
    return sorted(set(found))


def _gate_passed(tool_name: str, tool_info: dict[str, Any]) -> bool:
    status = str(tool_info.get('status', 'fail'))
    if tool_name == 'semgrep':
        return status in ('pass', 'no-eligible')
    if tool_name == 'complexity':
        return status in ('pass', 'partial')
    return status == 'pass'


def _compute_exit_code(args: argparse.Namespace, tools: dict[str, Any]) -> int:
    for tool_name, attr in _ENFORCE_MAP.items():
        if not getattr(args, attr, False):
            continue
        if tool_name not in tools or not _gate_passed(
            tool_name, tools[tool_name]
        ):
            return 1
    return 0


def _run_pipeline(
    repo_root: Path,
    args: argparse.Namespace,
    selected: set[str],
    state: dict[str, Any],
) -> io.IOResult[int, str]:
    enforce_flags = {
        'semgrep': bool(args.enforce_semgrep),
        'allow_protected_edits': bool(args.allow_protected_edits),
        'require_lean': bool(args.require_lean),
    }
    all_py = _list_repo_python_files(repo_root)
    sonar_issues = Path(args.sonar_issues) if args.sonar_issues else None
    sonar_cand = Path(args.sonar_candidate) if args.sonar_candidate else None

    def _with_policy(
        scoped: list[str], changed: list[str], policy: dict[str, Any]
    ) -> io.IOResult[int, str]:
        state['scoped'] = scoped
        return static_gates.run_static_gates(
            repo_root,
            args.base_rev,
            args.head_rev,
            scoped,
            policy,
            selected,
            enforce_flags,
        ).bind(
            lambda st: _merge_and_continue(
                state,
                st,
                contract_gates.run_contract_gates(
                    repo_root,
                    args.base_rev,
                    scoped,
                    all_py,
                    policy,
                    selected,
                    enforce_flags,
                    changed,
                ),
                deep_gates.run_deep_gates(
                    repo_root,
                    args.base_rev,
                    selected,
                    sonar_issues,
                    sonar_cand,
                ),
                args,
            )
        )

    return git_base.list_changed_python_files(
        repo_root, args.base_rev, args.head_rev
    ).bind(
        lambda scoped: git_base.list_changed_files(
            repo_root, args.base_rev, args.head_rev
        ).bind(
            lambda changed: static_gates.load_asset(
                repo_root, args.base_rev, 'scope-policy.json'
            )
            .bind_result(evidence.parse_json_bytes)
            .bind(lambda policy: _with_policy(scoped, changed, policy))
        )
    )


def _merge_and_continue(
    state: dict[str, Any],
    st_pair: tuple[dict[str, Any], list[dict[str, str]]],
    ct_io: io.IOResult[tuple[dict[str, Any], list[dict[str, str]]], str],
    dp_io: io.IOResult[tuple[dict[str, Any], list[dict[str, str]]], str],
    args: argparse.Namespace,
) -> io.IOResult[int, str]:
    state['tools'].update(st_pair[0])
    state['findings'].extend(st_pair[1])
    return ct_io.bind(lambda ct: _after_contracts(state, ct, dp_io, args))


def _after_contracts(
    state: dict[str, Any],
    ct_pair: tuple[dict[str, Any], list[dict[str, str]]],
    dp_io: io.IOResult[tuple[dict[str, Any], list[dict[str, str]]], str],
    args: argparse.Namespace,
) -> io.IOResult[int, str]:
    state['tools'].update(ct_pair[0])
    state['findings'].extend(ct_pair[1])
    return dp_io.map(lambda dp: _after_deep(state, dp, args))


def _after_deep(
    state: dict[str, Any],
    dp_pair: tuple[dict[str, Any], list[dict[str, str]]],
    args: argparse.Namespace,
) -> int:
    state['tools'].update(dp_pair[0])
    state['findings'].extend(dp_pair[1])
    return _compute_exit_code(args, state['tools'])


def run_audit(args: argparse.Namespace) -> io.IOResult[int, str]:
    """Execute audit gates, always write evidence JSON, and return exit."""
    repo_root = Path(args.repo_root).resolve()
    selected = _resolve_selected_tools(args)
    state: dict[str, Any] = {'tools': {}, 'findings': [], 'scoped': []}

    def _on_error(err: str) -> io.IOResult[int, str]:
        state['findings'].append(
            evidence.make_finding(
                'runner', '.', f'verifier error: {err}', repo_root
            )
        )
        return io.IOSuccess(1)

    def _write(exit_code: int) -> io.IOResult[int, str]:
        action = 'pass' if not state['findings'] else 'block'
        scoped: list[str] = state['scoped']
        report = evidence.build_verification_report(
            args.base_rev,
            args.head_rev,
            state['findings'],
            {
                'changed_python_count': len(scoped),
                'changed_python_files': scoped[:200],
            },
            state['tools'],
            action,
        )
        return evidence.write_atomic_json(Path(args.output), report).map(
            lambda _: exit_code
        )

    return (
        _run_pipeline(repo_root, args, selected, state)
        .lash(_on_error)
        .bind(_write)
    )
