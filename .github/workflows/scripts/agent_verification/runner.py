"""CLI runner orchestrating trusted-base agent verification and evidence
output."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from . import contract_gates, deep_gates, evidence, git_base, static_gates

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


def build_parser() -> argparse.ArgumentParser:
    """Create the argument parser for verify_agent.py."""
    parser = argparse.ArgumentParser(
        description='Run trusted-base agent verification gates.'
    )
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
    roots = ('src', '.github/workflows/scripts')
    found: list[str] = []
    for root in roots:
        base = repo_root / root
        if not base.exists():
            continue
        for py_path in sorted(base.rglob('*.py')):
            if '__pycache__' not in py_path.parts:
                found.append(py_path.relative_to(repo_root).as_posix())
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
        if getattr(args, attr, False) and tool_name in tools:
            if not _gate_passed(tool_name, tools[tool_name]):
                return 1
        elif getattr(args, attr, False) and tool_name not in tools:
            return 1
    return 0


def run_cli(argv: list[str] | None = None) -> int:
    """Execute verification gates, always write evidence JSON, and return gate
    exit code."""
    args = build_parser().parse_args(argv)
    repo_root = Path(args.repo_root).resolve()
    selected = _resolve_selected_tools(args)
    enforce_flags = {
        'semgrep': args.enforce_semgrep,
        'allow_protected_edits': args.allow_protected_edits,
        'require_lean': args.require_lean,
    }
    tools: dict[str, Any] = {}
    findings: list[dict[str, str]] = []
    scoped_files: list[str] = []
    try:
        scoped_files = git_base.list_changed_python_files(
            repo_root, args.base_rev, args.head_rev
        )
        changed_files = git_base.list_changed_files(
            repo_root, args.base_rev, args.head_rev
        )
        all_py = _list_repo_python_files(repo_root)
        st_tools, st_findings = static_gates.run_static_gates(
            repo_root,
            args.base_rev,
            args.head_rev,
            scoped_files,
            all_py,
            selected,
            enforce_flags,
            changed_files,
        )
        tools.update(st_tools)
        findings.extend(st_findings)
        policy_raw, _ = git_base.fetch_base_blob(
            repo_root,
            args.base_rev,
            '.github/workflows/scripts/assets/agent-verification/scope-policy.json',
        )
        policy = json.loads(policy_raw.decode('utf-8'))
        ct_tools, ct_findings = contract_gates.run_contract_gates(
            repo_root,
            args.base_rev,
            all_py,
            policy,
            selected,
            args.require_lean,
        )
        tools.update(ct_tools)
        findings.extend(ct_findings)
        sonar_issues = Path(args.sonar_issues) if args.sonar_issues else None
        sonar_cand = (
            Path(args.sonar_candidate) if args.sonar_candidate else None
        )
        dp_tools, dp_findings = deep_gates.run_deep_gates(
            repo_root, args.base_rev, selected, sonar_issues, sonar_cand
        )
        tools.update(dp_tools)
        findings.extend(dp_findings)
    except Exception as exc:
        findings.append(
            evidence.make_finding(
                'runner', '.', f'verifier error: {exc}', repo_root
            )
        )
        exit_code = 1
    else:
        exit_code = _compute_exit_code(args, tools)
    action = 'pass' if not findings else 'block'
    report = evidence.build_verification_report(
        args.base_rev,
        args.head_rev,
        findings,
        {
            'changed_python_count': len(scoped_files),
            'changed_python_files': scoped_files[:200],
        },
        tools,
        action,
    )
    evidence.write_atomic_json(Path(args.output), report)
    return exit_code
