"""Local-AST complexity ratchet and stale-digest remint recovery."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from returns import io, result

from . import complexity_ast, evidence, git_base, paradigm_common

_BASELINE_FILE = 'complexity-baseline.json'
_BASELINE_REL = f'.weierstrass/{_BASELINE_FILE}'
_DEFAULT_ROOTS: tuple[str, ...] = ('src',)
_SHA1_RE = re.compile(r'^[0-9a-f]{40}$')

cyclomatic_complexity = complexity_ast.cyclomatic_complexity
cognitive_complexity = complexity_ast.cognitive_complexity
score_file_methods = complexity_ast.score_file_methods


def _read_source_for_rev(
    repo_root: Path, rel: str, rev: str | None
) -> io.IOResult[str, str]:
    if rev is None:
        return evidence.read_bytes_io(repo_root / rel).map(
            lambda raw: raw.decode('utf-8')
        )
    return git_base.fetch_base_blob(
        repo_root, rev, rel, allow_working_tree_fallback=False
    ).map(lambda pair: pair[0].decode('utf-8'))


def collect_all_scores(
    repo_root: Path,
    rev: str | None = None,
    roots: tuple[str, ...] = _DEFAULT_ROOTS,
) -> io.IOResult[dict[str, dict[str, int]], str]:
    """Collect sorted method complexity scores across all roots."""
    paths = git_base._iter_working_python_files(repo_root, roots)
    scores: dict[str, dict[str, int]] = {}

    def _step(rel: str) -> io.IOResult[None, str]:
        return _read_source_for_rev(repo_root, rel, rev).map(
            lambda text: scores.update(score_file_methods(text, rel))
        )

    return paradigm_common.fold_io_items(paths, _step).map(
        lambda _: dict(sorted(scores.items()))
    )


def generate_complexity_baseline(
    repo_root: Path,
    source_revision: str,
    roots: tuple[str, ...] = _DEFAULT_ROOTS,
    rev: str | None = None,
) -> io.IOResult[dict[str, Any], str]:
    """Generate the compact approved-clean-pass-band complexity baseline."""
    return git_base.compute_python_tree_digest(
        repo_root, rev=rev, roots=roots
    ).bind(
        lambda digest: collect_all_scores(repo_root, rev=rev, roots=roots).map(
            lambda methods: {
                'schema_version': '1.0.0',
                'policy_mode': 'approved-clean-pass-band',
                'source_revision': source_revision,
                'source_digest': digest,
                'limits': {'cyclomatic': 10, 'cognitive': 15},
                'methods': methods,
            }
        )
    )


def _evaluate_stale_remint(
    repo_root: Path,
    candidate: dict[str, Any],
    regen: dict[str, Any],
    flags: tuple[bool, bool, bool],
) -> tuple[str, list[dict[str, str]]]:
    tree_equal, rev_valid, gates_ok = flags
    matches_regen = (
        candidate.get('source_digest') == regen['source_digest']
        and candidate.get('methods') == regen['methods']
    )
    if tree_equal and rev_valid and matches_regen and gates_ok:
        return 'partial', [
            evidence.make_finding(
                'complexity',
                _BASELINE_REL,
                'complexity-baseline-unavailable',
                repo_root,
            )
        ]
    reason = (
        f'stale-digest remint rejected (tree={tree_equal}, '
        f'rev={rev_valid}, regen={matches_regen}, gates={gates_ok})'
    )
    return 'fail', [
        evidence.make_finding('complexity', _BASELINE_FILE, reason, repo_root)
    ]


def _check_stale_remint(
    repo_root: Path,
    base_rev: str,
    base_digest: str,
    head_digest: str,
    candidate: dict[str, Any],
    dep_status: str,
    semgrep_status: str,
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    src_rev = candidate.get('source_revision')
    rev_valid = isinstance(src_rev, str) and bool(_SHA1_RE.match(src_rev))
    gates_ok = dep_status == 'pass' and semgrep_status in (
        'pass',
        'no-eligible',
    )
    flags = (base_digest == head_digest, rev_valid, gates_ok)
    return generate_complexity_baseline(
        repo_root, str(src_rev or ''), rev=base_rev
    ).map(
        lambda regen: _evaluate_stale_remint(
            repo_root, candidate, regen, flags
        )
    )


def _check_single_method(
    repo_root: Path,
    rel: str,
    key: str,
    score: dict[str, int],
    base_methods: dict[str, dict[str, int]],
    caps: tuple[int, int],
) -> list[dict[str, str]]:
    cyc_cap, cog_cap = caps
    findings: list[dict[str, str]] = []
    if score['cyclomatic'] > cyc_cap:
        findings.append(
            evidence.make_finding(
                'complexity',
                rel,
                f"{key} cyclomatic {score['cyclomatic']} > {cyc_cap}",
                repo_root,
            )
        )
    if score['cognitive'] > cog_cap:
        findings.append(
            evidence.make_finding(
                'complexity',
                rel,
                f"{key} cognitive {score['cognitive']} > {cog_cap}",
                repo_root,
            )
        )
    prev = base_methods.get(key)
    if prev and (
        score['cyclomatic'] > prev['cyclomatic']
        or score['cognitive'] > prev['cognitive']
    ):
        findings.append(
            evidence.make_finding(
                'complexity',
                rel,
                f'{key} score increased over frozen baseline',
                repo_root,
            )
        )
    return findings


def _check_method_scores(
    repo_root: Path,
    scoped_files: list[str],
    base_methods: dict[str, dict[str, int]],
    limits: dict[str, int],
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    caps = (
        int(limits.get('cyclomatic', 10)),
        int(limits.get('cognitive', 15)),
    )
    for rel in scoped_files:
        path = repo_root / rel
        if not path.is_file():
            continue
        scores = score_file_methods(path.read_text(encoding='utf-8'), rel)
        for key, score in scores.items():
            findings.extend(
                _check_single_method(
                    repo_root, rel, key, score, base_methods, caps
                )
            )
    return findings


def _verify_candidate_integrity(
    repo_root: Path,
    cand_data: dict[str, Any],
    head_tree_digest: str,
    actual_methods: dict[str, dict[str, int]],
) -> list[dict[str, str]]:
    checks = (
        (
            cand_data.get('source_digest') != head_tree_digest,
            'candidate baseline source_digest does not match HEAD Python tree',
        ),
        (
            cand_data.get('policy_mode') != 'approved-clean-pass-band',
            'candidate baseline policy_mode tampered',
        ),
        (
            cand_data.get('limits') != {'cyclomatic': 10, 'cognitive': 15},
            'candidate baseline limits tampered',
        ),
        (
            cand_data.get('methods') != actual_methods,
            'candidate baseline methods do not match HEAD',
        ),
    )
    return [
        evidence.make_finding('complexity', _BASELINE_FILE, message, repo_root)
        for failed, message in checks
        if failed
    ]


def verify_complexity(
    repo_root: Path,
    base_rev: str,
    _head_rev: str,
    base_baseline_bytes: bytes,
    candidate_baseline_bytes: bytes,
    scoped_files: list[str],
    limits: dict[str, int],
    dep_status: str = 'pass',
    semgrep_status: str = 'no-eligible',
) -> io.IOResult[tuple[str, list[dict[str, str]]], str]:
    """Enforce cyclomatic/cognitive caps, frozen scores, and stale remint."""
    parsed = evidence.parse_json_bytes(base_baseline_bytes).bind(
        lambda base_data: evidence.parse_json_bytes(
            candidate_baseline_bytes
        ).map(lambda cand_data: (base_data, cand_data))
    )
    if isinstance(parsed, result.Failure):
        return io.IOSuccess(
            (
                'fail',
                [
                    evidence.make_finding(
                        'complexity',
                        _BASELINE_FILE,
                        str(parsed.failure()),
                        repo_root,
                    )
                ],
            )
        )
    base_data, cand_data = parsed.unwrap()
    return git_base.compute_python_tree_digest(repo_root, rev=base_rev).bind(
        lambda base_digest: git_base.compute_python_tree_digest(
            repo_root, rev=None
        ).bind(
            lambda head_digest: (
                _check_stale_remint(
                    repo_root,
                    base_rev,
                    base_digest,
                    head_digest,
                    cand_data,
                    dep_status,
                    semgrep_status,
                )
                if base_data.get('source_digest') != base_digest
                else collect_all_scores(
                    repo_root, rev=None, roots=_DEFAULT_ROOTS
                ).map(
                    lambda actual: _finalize_complexity(
                        repo_root,
                        scoped_files,
                        base_data,
                        cand_data,
                        limits,
                        head_digest,
                        actual,
                    )
                )
            )
        )
    )


def _finalize_complexity(
    repo_root: Path,
    scoped_files: list[str],
    base_data: dict[str, Any],
    cand_data: dict[str, Any],
    limits: dict[str, int],
    head_digest: str,
    actual_methods: dict[str, dict[str, int]],
) -> tuple[str, list[dict[str, str]]]:
    findings = _check_method_scores(
        repo_root, scoped_files, base_data.get('methods', {}), limits
    )
    findings.extend(
        _verify_candidate_integrity(
            repo_root, cand_data, head_digest, actual_methods
        )
    )
    return ('pass' if not findings else 'fail'), findings
