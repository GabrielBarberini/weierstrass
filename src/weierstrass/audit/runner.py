"""Audit orchestrator executing registered GatePort plugins via the joint."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from returns import io

from . import (
    ASSET_DIR,
    DEFAULT_ROOTS,
    contracts,
    evidence,
    git_base,
    registry,
)


def add_audit_arguments(parser: argparse.ArgumentParser) -> None:
    """Attach common and registry-derived wst audit flags to parser."""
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
    for gate in registry.discover_gates():
        parser.add_argument(gate.enforce_flag, action='store_true')


def build_parser() -> argparse.ArgumentParser:
    """Create a standalone argument parser for wst audit."""
    parser = argparse.ArgumentParser(
        description='Run trusted-base agent verification gates.'
    )
    add_audit_arguments(parser)
    return parser


def _resolve_enforced_tools(args: argparse.Namespace) -> tuple[str, ...]:
    return tuple(
        gate.name
        for gate in registry.discover_gates()
        if getattr(args, gate.enforce_attr, False)
    )


def _resolve_selected_tools(
    args: argparse.Namespace, enforced: tuple[str, ...]
) -> tuple[str, ...]:
    if args.only_tools.strip():
        return tuple(
            item.strip() for item in args.only_tools.split(',') if item.strip()
        )
    enforced_set = set(enforced)
    return tuple(
        gate.name
        for gate in registry.discover_gates()
        if gate.default_enabled or gate.name in enforced_set
    )


def _list_repo_python_files(repo_root: Path) -> tuple[str, ...]:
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
    return tuple(sorted(set(found)))


def _gate_passed(tool_name: str, tool_info: dict[str, Any]) -> bool:
    status = str(tool_info.get('status', 'fail'))
    gate = registry.gate_by_name(tool_name)
    if gate is not None:
        return gate.accepts_status(status)
    return status == 'pass'


def _compute_exit_code(
    enforced: tuple[str, ...], tools: dict[str, Any]
) -> int:
    for tool_name in enforced:
        if tool_name not in tools or not _gate_passed(
            tool_name, tools[tool_name]
        ):
            return 1
    return 0


def _build_request(args: argparse.Namespace) -> contracts.AuditRequest:
    enforced = _resolve_enforced_tools(args)
    selected = _resolve_selected_tools(args, enforced)
    return contracts.AuditRequest(
        repo_root=Path(args.repo_root).resolve(),
        base_rev=args.base_rev,
        head_rev=args.head_rev,
        selected_tools=selected,
        enforced_tools=enforced,
        output_path=Path(args.output),
        allow_protected_edits=bool(args.allow_protected_edits),
        require_lean=bool(args.require_lean),
        sonar_issues=Path(args.sonar_issues) if args.sonar_issues else None,
        sonar_candidate=(
            Path(args.sonar_candidate) if args.sonar_candidate else None
        ),
    )


def _load_scope_policy(
    repo_root: Path, base_rev: str
) -> io.IOResult[contracts.ScopePolicy, str]:
    return (
        git_base.fetch_base_blob(
            repo_root,
            base_rev,
            f'{ASSET_DIR}/scope-policy.json',
            allow_working_tree_fallback=True,
        )
        .map(lambda pair: pair[0])
        .bind_result(evidence.parse_json_bytes)
        .bind_result(contracts.parse_scope_policy)
    )


def _run_pipeline(
    request: contracts.AuditRequest, state: dict[str, Any]
) -> io.IOResult[int, str]:
    root = request.repo_root
    all_py = _list_repo_python_files(root)
    selected = set(request.selected_tools)

    def _exec_gates(
        scoped: list[str], changed: list[str], policy: contracts.ScopePolicy
    ) -> io.IOResult[int, str]:
        state['scoped'] = scoped
        ctx = contracts.AuditContext(
            request=request,
            policy=policy,
            scoped_files=tuple(scoped),
            changed_files=tuple(changed),
            all_python_files=all_py,
        )
        gates = tuple(
            gate for gate in registry.discover_gates() if gate.name in selected
        )
        return registry.fold_gates(gates, ctx).map(
            lambda pair: _record_and_exit(state, pair, request.enforced_tools)
        )

    return git_base.list_changed_python_files(
        root, request.base_rev, request.head_rev
    ).bind(
        lambda scoped: git_base.list_changed_files(
            root, request.base_rev, request.head_rev
        ).bind(
            lambda changed: _load_scope_policy(root, request.base_rev).bind(
                lambda policy: _exec_gates(scoped, changed, policy)
            )
        )
    )


def _record_and_exit(
    state: dict[str, Any],
    pair: tuple[dict[str, Any], list[dict[str, str]]],
    enforced: tuple[str, ...],
) -> int:
    state['tools'].update(pair[0])
    state['findings'].extend(pair[1])
    return _compute_exit_code(enforced, state['tools'])


class _AuditOperation:
    """OperationPort adapter executing the audit gate fold via the joint."""

    def __init__(self, state: dict[str, Any]) -> None:
        self._state = state

    def execute(
        self, request: contracts.AuditRequest
    ) -> io.IOResult[int, str]:
        return _run_pipeline(request, self._state)


def run_audit(args: argparse.Namespace) -> io.IOResult[int, str]:
    """Execute audit gates through the joint and always write evidence."""
    request = _build_request(args)
    state: dict[str, Any] = {'tools': {}, 'findings': [], 'scoped': []}

    def _on_error(err: str) -> io.IOResult[int, str]:
        state['findings'].append(
            evidence.make_finding(
                'runner', '.', f'verifier error: {err}', request.repo_root
            )
        )
        return io.IOSuccess(1)

    def _write(exit_code: int) -> io.IOResult[int, str]:
        action = 'pass' if not state['findings'] else 'block'
        scoped: list[str] = state['scoped']
        report = evidence.build_verification_report(
            request.base_rev,
            request.head_rev,
            state['findings'],
            {
                'changed_python_count': len(scoped),
                'changed_python_files': scoped[:200],
            },
            state['tools'],
            action,
        )
        return evidence.write_atomic_json(request.output_path, report).map(
            lambda _: exit_code
        )

    return (
        contracts.run_audit_joint(request, _AuditOperation(state))
        .lash(_on_error)
        .bind(_write)
    )
