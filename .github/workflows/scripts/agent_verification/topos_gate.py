"""Topos verification gate combining local stdlib engine and optional official
CLI."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from . import evidence, git_base, topos_ast, topos_graph, topos_lattice


def _evaluate_single_file(
    source_text: str, mdg_entry: dict[str, Any]
) -> dict[str, Any]:
    ast_m = topos_ast.extract_ast_nav_metrics(source_text)
    cpg_m = topos_graph.extract_cpg_security_metrics(source_text)
    if not ast_m['parse_ok']:
        mask, verdict, medal = topos_lattice.classify_pillars(
            False, False, False, False
        )
        return {
            'mask': mask,
            'verdict': verdict,
            'medal': medal,
            'pillars': {},
            'raw': {'ast': ast_m, 'mdg': mdg_entry, 'cpg': cpg_m},
        }
    s_score, s_ok = topos_lattice.score_simple(
        ast_m['max_func'], ast_m['entropy']
    )
    c_score, c_ok = topos_lattice.score_composable(mdg_entry['fan_out'])
    sc_score, sc_ok = topos_lattice.score_secure(
        cpg_m['dangerous_calls'], cpg_m['taint_flows']
    )
    n_score, n_ok = topos_lattice.score_navigable(
        ast_m['max_function_divergence']
    )
    mask, verdict, medal = topos_lattice.classify_pillars(
        s_ok, c_ok, sc_ok, n_ok
    )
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


def evaluate_repository_topos(
    repo_root: Path, file_paths: list[str]
) -> dict[str, Any]:
    """
    Evaluate all given Python files across all 4 Topos pillars and the Heyting
    lattice.
    """
    sorted_paths = sorted(p for p in file_paths if (repo_root / p).is_file())
    mdg = topos_graph.build_repo_mdg(repo_root, sorted_paths)
    files_report: dict[str, dict[str, Any]] = {}
    masks: list[int] = []
    for rel in sorted_paths:
        text = (repo_root / rel).read_text(encoding='utf-8')
        entry = _evaluate_single_file(text, mdg[rel])
        files_report[rel] = entry
        masks.append(entry['mask'])
    proj_mask, proj_verdict, proj_medal = topos_lattice.project_verdict(masks)
    return {
        'schema_version': '1.0.0',
        'project_mask': proj_mask,
        'project_verdict': proj_verdict,
        'project_medal': proj_medal,
        'file_count': len(sorted_paths),
        'files': files_report,
    }


def run_official_topos_cli(repo_root: Path) -> dict[str, Any] | None:
    """Invoke the official pinned topos CLI when installed on PATH."""
    binary = shutil.which('topos')
    if binary is None:
        return None
    proc = git_base.run_command(
        [binary, 'evaluate', '.', '-r', '--json'], cwd=repo_root
    )
    if proc.returncode != 0:
        return {
            'ok': False,
            'error': proc.stderr.decode('utf-8', errors='replace').strip(),
        }
    try:
        return {'ok': True, 'payload': json.loads(proc.stdout.decode('utf-8'))}
    except ValueError as exc:
        return {'ok': False, 'error': f'malformed topos CLI JSON: {exc}'}


def _check_file_regressions(
    repo_root: Path,
    report: dict[str, Any],
    base_files: dict[str, Any],
    required_medal: str,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    min_rank = topos_lattice.MEDAL_RANK.get(required_medal, 4)
    for rel, current in report['files'].items():
        if topos_lattice.MEDAL_RANK.get(current['medal'], 0) < min_rank:
            failed = [
                k for k, v in current['pillars'].items() if not v['passed']
            ]
            detail = (
                f"medal {current['medal']} ({current['verdict']}) "
                f"below {required_medal}; failed={failed}"
            )
            findings.append(
                evidence.make_finding('topos', rel, detail, repo_root)
            )
        prev = base_files.get(rel)
        if not prev:
            continue
        if topos_lattice.MEDAL_RANK.get(
            current['medal'], 0
        ) < topos_lattice.MEDAL_RANK.get(prev.get('medal', 'SLOP'), 0):
            findings.append(
                evidence.make_finding(
                    'topos',
                    rel,
                    f"medal regressed from {prev.get('medal')} "
                    f"to {current['medal']}",
                    repo_root,
                )
            )
    return findings


def _check_drift(
    repo_root: Path,
    scoped_files: list[str],
    base_rev: str,
    max_drift: float,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for rel in scoped_files:
        path = repo_root / rel
        if not path.is_file():
            continue
        try:
            old_bytes, source = git_base.fetch_base_blob(
                repo_root, base_rev, rel, allow_working_tree_fallback=True
            )
        except git_base.TrustedBaseError:
            continue
        if source != 'trusted-base':
            continue
        drift = topos_lattice.compute_uast_drift(
            old_bytes.decode('utf-8', errors='replace'),
            path.read_text(encoding='utf-8'),
        )
        if drift > max_drift:
            findings.append(
                evidence.make_finding(
                    'topos',
                    rel,
                    f'topological drift {drift} > {max_drift}',
                    repo_root,
                )
            )
    return findings


def verify_topos_ratchet(
    repo_root: Path,
    scoped_files: list[str],
    all_python_files: list[str],
    base_baseline_bytes: bytes | None,
    policy: dict[str, Any],
    base_rev: str,
) -> tuple[str, list[dict[str, str]], dict[str, Any]]:
    """Enforce Topos PLATINUM/IDEAL medal, non-regression, and structural drift
    limits."""
    report = evaluate_repository_topos(repo_root, all_python_files)
    required_medal = str(policy.get('required_medal', 'PLATINUM'))
    max_drift = float(policy.get('max_topological_drift', 1.0))
    base_files: dict[str, Any] = {}
    if base_baseline_bytes:
        try:
            base_files = json.loads(base_baseline_bytes.decode('utf-8')).get(
                'files', {}
            )
        except ValueError as exc:
            return (
                'fail',
                [
                    evidence.make_finding(
                        'topos', 'topos-baseline.json', str(exc), repo_root
                    )
                ],
                report,
            )
    findings = _check_file_regressions(
        repo_root, report, base_files, required_medal
    )
    findings.extend(_check_drift(repo_root, scoped_files, base_rev, max_drift))
    src_map = {
        p: (repo_root / p).read_text(encoding='utf-8')
        for p in all_python_files
        if p.startswith('src/') and (repo_root / p).is_file()
    }
    test_map = (
        {
            p.relative_to(repo_root).as_posix(): p.read_text(encoding='utf-8')
            for p in sorted((repo_root / 'tests').rglob('*.py'))
        }
        if (repo_root / 'tests').exists()
        else {}
    )
    report['bipartite_coverage'] = topos_lattice.compute_bipartite_coverage(
        src_map, test_map
    )
    return ('pass' if not findings else 'fail'), findings, report
