"""Pure IOResult-returning command dispatch invoked by weierstrass.cli."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from returns import io

from . import coverage_gate, external_commands, runner, topos_gate

add_audit_arguments = runner.add_audit_arguments


def run_audit_cmd(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Execute wst audit and return (exit_code, empty_stdout)."""
    return runner.run_audit(args).map(lambda rc: (rc, ''))


def run_topos_cmd(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Evaluate Topos 4-pillar Heyting medals over src/."""
    target = Path(args.path).resolve()
    base = target / 'src'
    py_files = (
        sorted(
            p.relative_to(target).as_posix()
            for p in sorted(base.rglob('*.py'))
            if '__pycache__' not in p.parts
        )
        if base.exists()
        else []
    )
    return topos_gate.evaluate_repository_topos(target, py_files).map(
        lambda report: _format_topos(report, bool(args.json))
    )


def _format_topos(report: dict[str, object], as_json: bool) -> tuple[int, str]:
    rc = 0 if report['project_medal'] == 'PLATINUM' else 1
    if as_json:
        return rc, json.dumps(report, indent=2, sort_keys=True)
    lines = [
        f"Project: {report['project_medal']} "
        f"({report['project_verdict']}) over {report['file_count']} files"
    ]
    files = report['files']
    if isinstance(files, dict):
        for rel, entry in files.items():
            lines.append(f"  {entry['medal']:8s} {entry['verdict']:28s} {rel}")
    return rc, '\n'.join(lines)


def run_coverage_cmd(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Compare exported branch coverage JSON against the PR-base floor."""
    return coverage_gate.compare_branch_coverage_files(
        Path(args.repo_root).resolve(),
        Path(args.baseline),
        Path(args.export),
    ).map(
        lambda res: (
            0 if res[0] == 'pass' else 1,
            json.dumps({'status': res[0], 'findings': res[1]}, sort_keys=True),
        )
    )


_DISPATCH = {
    'topos': run_topos_cmd,
    'audit': run_audit_cmd,
    'verify': run_audit_cmd,
    'coverage': run_coverage_cmd,
    'codeql-bind': external_commands.run_codeql_bind_cmd,
    'codeql-enforce': external_commands.run_codeql_enforce_cmd,
    'sonar-fetch': external_commands.run_sonar_fetch_cmd,
}


def dispatch_command(
    args: argparse.Namespace,
) -> io.IOResult[tuple[int, str], str]:
    """Route a parsed audit or auxiliary CLI command to its handler."""
    return _DISPATCH[args.command](args)
