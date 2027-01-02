"""Topos verification gate reusing weierstrass.lattice."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from returns import io, result

from .. import lattice
from . import evidence, git_base, topos_ast, topos_graph


def _evaluate_single_file(
    source_text: str, mdg_entry: dict[str, Any]
) -> dict[str, Any]:
    ast_m = topos_ast.extract_ast_nav_metrics(source_text)
    cpg_m = topos_graph.extract_cpg_security_metrics(source_text)
    if not ast_m['parse_ok']:
        mask, verdict, medal = lattice.classify_pillars(
            False, False, False, False
        )
        return {
            'mask': mask,
            'verdict': verdict,
            'medal': medal,
            'pillars': {},
            'raw': {'ast': ast_m, 'mdg': mdg_entry, 'cpg': cpg_m},
        }
    s_score, s_ok = lattice.score_simple(ast_m['max_func'], ast_m['entropy'])
    c_score, c_ok = lattice.score_composable(mdg_entry['fan_out'])
    sc_score, sc_ok = lattice.score_secure(
        cpg_m['dangerous_calls'], cpg_m['taint_flows']
    )
    n_score, n_ok = lattice.score_navigable(ast_m['max_function_divergence'])
    mask, verdict, medal = lattice.classify_pillars(s_ok, c_ok, sc_ok, n_ok)
    return {
        'mask': mask,
        'verdict': verdict,
        'medal': medal,
        'pillars': {
            'SIMPLE': {'score': s_score, 'passed': s_ok},
            'COMPOSABLE': {'score': c_score, 'passed': c_ok},
            'SECURE': {'score': sc_score, 'passed': sc_ok},
            'NAVIGABLE': {'score': n_score, 'passed': n_ok},
        },
        'raw': {'ast': ast_m, 'mdg': mdg_entry, 'cpg': cpg_m},
    }


def _score_topos_files(
    repo_root: Path,
    sorted_paths: list[str],
    mdg: dict[str, dict[str, Any]],
) -> io.IOResult[dict[str, Any], str]:
    files_report: dict[str, dict[str, Any]] = {}
    masks: list[int] = []
    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for rel in sorted_paths:

        def _next(_prev: None, r: str = rel) -> io.IOResult[None, str]:
            return evidence.read_bytes_io(repo_root / r).map(
                lambda raw: _record_file(
                    r, raw.decode('utf-8'), mdg[r], files_report, masks
                )
            )

        acc = acc.bind(_next)
    return acc.map(lambda _: _build_report(sorted_paths, files_report, masks))


def evaluate_repository_topos(
    repo_root: Path, file_paths: list[str]
) -> io.IOResult[dict[str, Any], str]:
    """Evaluate all given Python files across all 4 Topos pillars."""
    sorted_paths = sorted(p for p in file_paths if (repo_root / p).is_file())
    return topos_graph.build_repo_mdg(repo_root, sorted_paths).bind(
        lambda mdg: _score_topos_files(repo_root, sorted_paths, mdg)
    )


def _record_file(
    rel: str,
    text: str,
    mdg_entry: dict[str, Any],
    files_report: dict[str, dict[str, Any]],
    masks: list[int],
) -> None:
    entry = _evaluate_single_file(text, mdg_entry)
    files_report[rel] = entry
    masks.append(entry['mask'])


def _build_report(
    sorted_paths: list[str],
    files_report: dict[str, dict[str, Any]],
    masks: list[int],
) -> dict[str, Any]:
    proj_mask, proj_verdict, proj_medal = lattice.project_verdict(masks)
    return {
        'schema_version': '1.0.0',
        'project_mask': proj_mask,
        'project_verdict': proj_verdict,
        'project_medal': proj_medal,
        'file_count': len(sorted_paths),
        'files': files_report,
    }


def _extract_entropy(entry: dict[str, Any]) -> float | None:
    raw = entry.get('raw')
    ast_m = raw.get('ast') if isinstance(raw, dict) else None
    entropy = ast_m.get('entropy') if isinstance(ast_m, dict) else None
    if isinstance(entropy, bool) or not isinstance(entropy, int | float):
        return None
    return float(entropy)


def _check_entropy_regression(
    repo_root: Path,
    rel: str,
    current: dict[str, Any],
    prev: dict[str, Any],
    target: float,
) -> list[dict[str, str]]:
    cur_e = _extract_entropy(current)
    prev_e = _extract_entropy(prev)
    if cur_e is None or prev_e is None:
        return []
    cur_dist = round(abs(cur_e - target), 6)
    prev_dist = round(abs(prev_e - target), 6)
    if cur_dist <= prev_dist:
        return []
    return [
        evidence.make_finding(
            'topos',
            rel,
            f'entropy regressed from {prev_e:.6f} '
            f'(|e-{target:.2f}|={prev_dist:.6f}) to {cur_e:.6f} '
            f'(|e-{target:.2f}|={cur_dist:.6f})',
            repo_root,
        )
    ]


def _check_file_regressions(
    repo_root: Path,
    report: dict[str, Any],
    base_files: dict[str, Any],
    required_medal: str,
    entropy_target: float = 0.5,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    min_rank = lattice.MEDAL_RANK.get(required_medal, 4)
    for rel, current in report['files'].items():
        if lattice.MEDAL_RANK.get(current['medal'], 0) < min_rank:
            failed = [
                k for k, v in current['pillars'].items() if not v['passed']
            ]
            detail = (
                f"medal {current['medal']} ({current['verdict']}) "
                f'below {required_medal}; failed={failed}'
            )
            findings.append(
                evidence.make_finding('topos', rel, detail, repo_root)
            )
        prev = base_files.get(rel)
        if not prev:
            continue
        if lattice.MEDAL_RANK.get(
            current['medal'], 0
        ) < lattice.MEDAL_RANK.get(prev.get('medal', 'SLOP'), 0):
            findings.append(
                evidence.make_finding(
                    'topos',
                    rel,
                    f"medal regressed from {prev.get('medal')} "
                    f"to {current['medal']}",
                    repo_root,
                )
            )
        findings.extend(
            _check_entropy_regression(
                repo_root, rel, current, prev, entropy_target
            )
        )
    return findings


def _check_single_drift(
    repo_root: Path, rel: str, base_rev: str, max_drift: float
) -> io.IOResult[list[dict[str, str]], str]:
    path = repo_root / rel
    if not path.is_file():
        return io.IOSuccess([])
    fetched = git_base.fetch_base_blob(
        repo_root, base_rev, rel, allow_working_tree_fallback=True
    ).lash(lambda _: io.IOSuccess((b'', 'unavailable')))
    return fetched.bind(
        lambda pair: (
            io.IOSuccess([])
            if pair[1] != 'trusted-base'
            else evidence.read_bytes_io(path).map(
                lambda new_raw: _drift_finding(
                    repo_root, rel, pair[0], new_raw, max_drift
                )
            )
        )
    )


def _drift_finding(
    repo_root: Path,
    rel: str,
    old_bytes: bytes,
    new_bytes: bytes,
    max_drift: float,
) -> list[dict[str, str]]:
    drift = topos_ast.compute_uast_drift(
        old_bytes.decode('utf-8', errors='replace'),
        new_bytes.decode('utf-8', errors='replace'),
    )
    if drift > max_drift:
        return [
            evidence.make_finding(
                'topos',
                rel,
                f'topological drift {drift} > {max_drift}',
                repo_root,
            )
        ]
    return []


def _check_drift(
    repo_root: Path,
    scoped_files: list[str],
    base_rev: str,
    max_drift: float,
) -> io.IOResult[list[dict[str, str]], str]:
    findings: list[dict[str, str]] = []

    def _step(rel: str) -> io.IOResult[None, str]:
        return _check_single_drift(repo_root, rel, base_rev, max_drift).map(
            findings.extend
        )

    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for rel in scoped_files:

        def _next(_prev: None, r: str = rel) -> io.IOResult[None, str]:
            return _step(r)

        acc = acc.bind(_next)
    return acc.map(lambda _: findings)


def _read_text_map(
    repo_root: Path, paths: list[str]
) -> io.IOResult[dict[str, str], str]:
    mapping: dict[str, str] = {}

    def _step(rel: str) -> io.IOResult[None, str]:
        return evidence.read_bytes_io(repo_root / rel).map(
            lambda raw: mapping.__setitem__(rel, raw.decode('utf-8'))
        )

    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for rel in paths:

        def _next(_prev: None, r: str = rel) -> io.IOResult[None, str]:
            return _step(r)

        acc = acc.bind(_next)
    return acc.map(lambda _: mapping)


def _parse_base_files(
    repo_root: Path, base_baseline_bytes: bytes | None
) -> result.Result[dict[str, Any], dict[str, str]]:
    if not base_baseline_bytes:
        return result.Success({})
    parsed = evidence.parse_json_bytes(base_baseline_bytes)
    if isinstance(parsed, result.Failure):
        return result.Failure(
            evidence.make_finding(
                'topos',
                'topos-baseline.json',
                str(parsed.failure()),
                repo_root,
            )
        )
    files: dict[str, Any] = parsed.unwrap().get('files', {})
    return result.Success(files)


def _list_repo_test_paths(repo_root: Path) -> list[str]:
    tests_dir = repo_root / 'tests'
    if not tests_dir.exists():
        return []
    return [
        p.relative_to(repo_root).as_posix()
        for p in sorted(tests_dir.rglob('*.py'))
    ]


def verify_topos_ratchet(
    repo_root: Path,
    scoped_files: list[str],
    all_python_files: list[str],
    base_baseline_bytes: bytes | None,
    policy: dict[str, Any],
    base_rev: str,
) -> io.IOResult[tuple[str, list[dict[str, str]], dict[str, Any]], str]:
    """Enforce Topos PLATINUM/IDEAL, entropy ratchet, and drift."""
    required_medal = str(policy.get('required_medal', 'PLATINUM'))
    max_drift = float(policy.get('max_topological_drift', 1.0))
    entropy_target = float(policy.get('entropy_target', 0.5))

    def _run_checks(
        report: dict[str, Any],
    ) -> io.IOResult[tuple[str, list[dict[str, str]], dict[str, Any]], str]:
        base_res = _parse_base_files(repo_root, base_baseline_bytes)
        if isinstance(base_res, result.Failure):
            return io.IOSuccess(('fail', [base_res.failure()], report))
        reg_findings = _check_file_regressions(
            repo_root,
            report,
            base_res.unwrap(),
            required_medal,
            entropy_target,
        )
        src_paths = [
            p
            for p in all_python_files
            if p.startswith('src/') and (repo_root / p).is_file()
        ]
        test_paths = _list_repo_test_paths(repo_root)
        return _check_drift(repo_root, scoped_files, base_rev, max_drift).bind(
            lambda drift_f: _read_text_map(repo_root, src_paths).bind(
                lambda src_map: _read_text_map(repo_root, test_paths).map(
                    lambda test_map: _finish_topos(
                        report, reg_findings + drift_f, src_map, test_map
                    )
                )
            )
        )

    return evaluate_repository_topos(repo_root, all_python_files).bind(
        _run_checks
    )


def _finish_topos(
    report: dict[str, Any],
    findings: list[dict[str, str]],
    src_map: dict[str, str],
    test_map: dict[str, str],
) -> tuple[str, list[dict[str, str]], dict[str, Any]]:
    report['bipartite_coverage'] = topos_ast.compute_bipartite_coverage(
        src_map, test_map
    )
    return ('pass' if not findings else 'fail'), findings, report
