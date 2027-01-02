"""Containerized Semgrep verification gate with vendored rules."""

from __future__ import annotations

import shutil
from collections.abc import Callable
from pathlib import Path

from returns import io, result

from . import evidence, git_base

SemgrepRunner = Callable[
    [Path, list[str], Path], io.IOResult[tuple[int, str, str], str]
]
DEFAULT_IMAGE = 'weierstrass-semgrep:1.172.0'


def default_docker_runner(
    repo_root: Path, files: list[str], rules_dir: Path
) -> io.IOResult[tuple[int, str, str], str]:
    """Run pinned containerized Semgrep over files using vendored rules."""
    docker = shutil.which('docker')
    if docker is None:
        return io.IOSuccess(
            (127, '', 'docker binary not available for containerized semgrep')
        )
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
    return git_base.run_command(cmd).map(
        lambda proc: (
            proc.returncode,
            proc.stdout.decode('utf-8', errors='replace'),
            proc.stderr.decode('utf-8', errors='replace'),
        )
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


def _fail(root: Path, path: str, msg: str) -> tuple[str, list[dict[str, str]]]:
    return 'fail', [evidence.make_finding('semgrep', path, msg, root)]


def _parse_semgrep_payload(
    repo_root: Path, code: int, stdout: str, stderr: str
) -> tuple[str, list[dict[str, str]]]:
    parsed = evidence.parse_json_bytes(stdout.encode('utf-8'))
    if isinstance(parsed, result.Failure):
        return _fail(
            repo_root, '.', f'malformed semgrep JSON: {parsed.failure()}'
        )
    payload = parsed.unwrap()
    if not isinstance(payload, dict):
        return _fail(repo_root, '.', 'unexpected semgrep payload shape')
    findings = _collect_semgrep_findings(repo_root, payload)
    if code != 0 and not findings:
        return _fail(
            repo_root, '.', f'semgrep exited {code}: {stderr.strip()}'
        )
    return ('pass' if not findings else 'fail'), findings


def _parse_semgrep_output(
    repo_root: Path, code: int, stdout: str, stderr: str
) -> tuple[str, list[dict[str, str]]]:
    if code == 127:
        return _fail(repo_root, 'Dockerfile.semgrep', stderr.strip())
    if not stdout.strip():
        msg = stderr.strip() or f'semgrep exited {code} with empty JSON output'
        return _fail(repo_root, '.', msg)
    return _parse_semgrep_payload(repo_root, code, stdout, stderr)


def _eligible_files(repo_root: Path, scoped_files: list[str]) -> list[str]:
    return sorted(
        f
        for f in scoped_files
        if f.endswith('.py') and (repo_root / f).is_file()
    )


def verify_semgrep(
    repo_root: Path,
    scoped_files: list[str],
    rules_dir: Path,
    enforce: bool = True,
    runner_fn: SemgrepRunner | None = None,
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Run pinned containerized Semgrep over eligible Python files."""
    eligible = _eligible_files(repo_root, scoped_files)
    if not eligible:
        return io.IOSuccess(('no-eligible', []))
    if runner_fn is None and shutil.which('docker') is None and not enforce:
        return io.IOSuccess(('skipped-local', []))
    runner = runner_fn if runner_fn is not None else default_docker_runner
    return runner(repo_root, eligible, rules_dir).map(
        lambda out: _parse_semgrep_output(repo_root, out[0], out[1], out[2])
    )
