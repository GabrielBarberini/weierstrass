"""Containerized Semgrep verification gate with vendored rules."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable
from pathlib import Path

from . import evidence, git_base

SemgrepRunner = Callable[[Path, list[str], Path], tuple[int, str, str]]
DEFAULT_IMAGE = 'weierstrass-semgrep:1.172.0'


def _default_docker_runner(
    repo_root: Path, files: list[str], rules_dir: Path
) -> tuple[int, str, str]:
    docker = shutil.which('docker')
    if docker is None:
        return 127, '', 'docker binary not available for containerized semgrep'
    cmd = [
        docker,
        'run',
        '--rm',
        '-v',
        f'{repo_root.resolve()}:/work:ro',
        '-w',
        '/work',
        DEFAULT_IMAGE,
        'semgrep',
        '--config',
        rules_dir.relative_to(repo_root).as_posix(),
        '--json',
        '--error',
        '--quiet',
        *files,
    ]
    proc = git_base.run_command(cmd)
    return (
        proc.returncode,
        proc.stdout.decode('utf-8', errors='replace'),
        proc.stderr.decode('utf-8', errors='replace'),
    )


def _collect_semgrep_findings(
    repo_root: Path, payload: dict[str, object]
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    raw_errors = payload.get('errors', [])
    if isinstance(raw_errors, list):
        for err in raw_errors:
            msg = str(err.get('message', 'semgrep execution error'))
            findings.append(
                evidence.make_finding(
                    'semgrep', str(err.get('path', '.')), msg, repo_root
                )
            )
    raw_results = payload.get('results', [])
    if isinstance(raw_results, list):
        for hit in raw_results:
            rule_id = str(hit.get('check_id', 'unknown-rule'))
            msg = str(hit.get('extra', {}).get('message', rule_id))
            findings.append(
                evidence.make_finding(
                    'semgrep',
                    str(hit.get('path', '.')),
                    f'{rule_id}: {msg}',
                    repo_root,
                )
            )
    return findings


def _parse_semgrep_output(
    repo_root: Path, code: int, stdout: str, stderr: str
) -> tuple[str, list[dict[str, str]]]:
    if code == 127:
        return 'fail', [
            evidence.make_finding(
                'semgrep', 'Dockerfile.semgrep', stderr.strip(), repo_root
            )
        ]
    if not stdout.strip():
        msg = stderr.strip() or f'semgrep exited {code} with empty JSON output'
        return 'fail', [evidence.make_finding('semgrep', '.', msg, repo_root)]
    try:
        payload = json.loads(stdout)
    except ValueError as exc:
        return 'fail', [
            evidence.make_finding(
                'semgrep', '.', f'malformed semgrep JSON: {exc}', repo_root
            )
        ]
    if not isinstance(payload, dict):
        return 'fail', [
            evidence.make_finding(
                'semgrep', '.', 'unexpected semgrep payload shape', repo_root
            )
        ]
    findings = _collect_semgrep_findings(repo_root, payload)
    if code != 0 and not findings:
        findings.append(
            evidence.make_finding(
                'semgrep',
                '.',
                f'semgrep exited {code}: {stderr.strip()}',
                repo_root,
            )
        )
    return ('pass' if not findings else 'fail'), findings


def verify_semgrep(
    repo_root: Path,
    scoped_files: list[str],
    rules_dir: Path,
    enforce: bool = True,
    runner_fn: SemgrepRunner | None = None,
) -> tuple[str, list[dict[str, str]]]:
    """Run pinned containerized Semgrep over eligible Python files."""
    eligible = sorted(
        f
        for f in scoped_files
        if f.endswith('.py') and (repo_root / f).is_file()
    )
    if not eligible:
        return 'no-eligible', []
    if runner_fn is None and shutil.which('docker') is None and not enforce:
        return 'skipped-local', []
    runner = runner_fn if runner_fn is not None else _default_docker_runner
    code, stdout, stderr = runner(repo_root, eligible, rules_dir)
    return _parse_semgrep_output(repo_root, code, stdout, stderr)
