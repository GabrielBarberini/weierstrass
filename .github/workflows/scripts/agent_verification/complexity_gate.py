"""Local-AST complexity ratchet and stale-digest remint recovery."""

from __future__ import annotations

import ast
import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from .evidence import make_finding
from .git_base import compute_python_tree_digest, fetch_base_blob

_BASELINE_FILE = 'complexity-baseline.json'

_SHA1_RE = re.compile(r'^[0-9a-f]{40}$')
DEFAULT_ROOTS = ('src', '.github/workflows/scripts')
_FUNC_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)


def cyclomatic_complexity(node: ast.AST) -> int:
    """Compute McCabe cyclomatic complexity for a function or method AST
    node."""
    score = 1
    for child in ast.walk(node):
        if isinstance(
            child,
            ast.If
            | ast.For
            | ast.AsyncFor
            | ast.While
            | ast.ExceptHandler
            | ast.IfExp,
        ):
            score += 1
        elif isinstance(child, ast.BoolOp):
            score += max(0, len(child.values) - 1)
        elif isinstance(child, ast.comprehension):
            score += len(child.ifs)
        elif isinstance(child, ast.match_case) and not isinstance(
            child.pattern, ast.MatchAs
        ):
            score += 1
    return score


def _bool_op_switches(expr: ast.BoolOp) -> int:
    """Count operator-type switches inside a boolean expression."""
    switches = 1
    stack: list[tuple[ast.AST, type[ast.boolop]]] = [
        (v, type(expr.op)) for v in expr.values
    ]
    while stack:
        current, parent_op = stack.pop()
        if isinstance(current, ast.BoolOp):
            if not isinstance(current.op, parent_op):
                switches += 1
            for value in current.values:
                stack.append((value, type(current.op)))
    return switches


def _is_recursive_call(node: ast.AST, func_name: str) -> bool:
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == func_name
    )


def _score_cognitive_node(child: ast.AST, nesting: int, func_name: str) -> int:
    if isinstance(child, ast.If):
        return _score_if_chain(child, nesting, func_name)
    if isinstance(
        child,
        ast.For | ast.AsyncFor | ast.While | ast.ExceptHandler | ast.IfExp,
    ):
        return (
            1
            + nesting
            + _walk_cognitive(
                list(ast.iter_child_nodes(child)), nesting + 1, func_name
            )
        )
    if isinstance(child, ast.Match):
        return (
            1
            + nesting
            + sum(
                _walk_cognitive(case.body, nesting + 1, func_name)
                for case in child.cases
            )
        )
    if isinstance(child, ast.BoolOp):
        return _bool_op_switches(child)
    if isinstance(child, (*_FUNC_NODES, ast.Lambda)):
        return _walk_cognitive(
            list(ast.iter_child_nodes(child)), nesting + 1, func_name
        )
    rec = 1 if _is_recursive_call(child, func_name) else 0
    return rec + _walk_cognitive(
        list(ast.iter_child_nodes(child)), nesting, func_name
    )


def _walk_cognitive(
    nodes: Sequence[ast.AST], nesting: int, func_name: str
) -> int:
    return sum(
        _score_cognitive_node(child, nesting, func_name) for child in nodes
    )


def _score_if_chain(
    node: ast.If, nesting: int, func_name: str, is_elif: bool = False
) -> int:
    score = 1 if is_elif else 1 + nesting
    score += _walk_cognitive([node.test], nesting, func_name)
    score += _walk_cognitive(node.body, nesting + 1, func_name)
    if len(node.orelse) == 1 and isinstance(node.orelse[0], ast.If):
        score += _score_if_chain(
            node.orelse[0], nesting, func_name, is_elif=True
        )
    elif node.orelse:
        score += 1 + _walk_cognitive(node.orelse, nesting + 1, func_name)
    return score


def cognitive_complexity(node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Compute Sonar-style cognitive complexity for a function or method."""
    return _walk_cognitive(node.body, 0, node.name)


def _collect_methods(
    body: Sequence[ast.stmt],
    rel_path: str,
    prefix: str,
    out: dict[str, dict[str, int]],
) -> None:
    for stmt in body:
        if isinstance(stmt, ast.ClassDef):
            next_prefix = f'{prefix}.{stmt.name}' if prefix else stmt.name
            _collect_methods(stmt.body, rel_path, next_prefix, out)
        elif isinstance(stmt, _FUNC_NODES):
            qualname = f'{prefix}.{stmt.name}' if prefix else stmt.name
            key = f'{rel_path}::{qualname}'
            out[key] = {
                'cyclomatic': cyclomatic_complexity(stmt),
                'cognitive': cognitive_complexity(stmt),
            }
            _collect_methods(stmt.body, rel_path, qualname, out)


def score_file_methods(
    source_text: str, rel_path: str
) -> dict[str, dict[str, int]]:
    """Return sorted method complexity scores for a single Python source
    file."""
    tree = ast.parse(source_text, filename=rel_path)
    out: dict[str, dict[str, int]] = {}
    _collect_methods(tree.body, rel_path, '', out)
    return dict(sorted(out.items()))


def _collect_all_scores(
    repo_root: Path,
    rev: str | None,
    roots: tuple[str, ...],
) -> dict[str, dict[str, int]]:
    scores: dict[str, dict[str, int]] = {}
    for root in roots:
        base = repo_root / root
        if not base.exists():
            continue
        for py_path in sorted(base.rglob('*.py')):
            if '__pycache__' in py_path.parts:
                continue
            rel = py_path.relative_to(repo_root).as_posix()
            if rev is None:
                text = py_path.read_text(encoding='utf-8')
            else:
                raw, _ = fetch_base_blob(
                    repo_root, rev, rel, allow_working_tree_fallback=False
                )
                text = raw.decode('utf-8')
            scores.update(score_file_methods(text, rel))
    return dict(sorted(scores.items()))


def generate_complexity_baseline(
    repo_root: Path,
    source_revision: str,
    roots: tuple[str, ...] = DEFAULT_ROOTS,
    rev: str | None = None,
) -> dict[str, Any]:
    """Generate the compact approved-clean-pass-band complexity baseline."""
    return {
        'schema_version': '1.0.0',
        'policy_mode': 'approved-clean-pass-band',
        'source_revision': source_revision,
        'source_digest': compute_python_tree_digest(
            repo_root, rev=rev, roots=roots
        ),
        'limits': {'cyclomatic': 10, 'cognitive': 15},
        'methods': _collect_all_scores(repo_root, rev=rev, roots=roots),
    }


def _check_stale_remint(
    repo_root: Path,
    base_rev: str,
    base_digest: str,
    head_digest: str,
    candidate: dict[str, Any],
    dep_status: str,
    semgrep_status: str,
) -> tuple[str, list[dict[str, str]]]:
    tree_equal = base_digest == head_digest
    rev_valid = isinstance(candidate.get('source_revision'), str) and bool(
        _SHA1_RE.match(candidate['source_revision'])
    )
    regen = generate_complexity_baseline(
        repo_root, candidate.get('source_revision', ''), rev=base_rev
    )
    matches_regen = (
        candidate.get('source_digest') == regen['source_digest']
        and candidate.get('methods') == regen['methods']
    )
    gates_ok = dep_status == 'pass' and semgrep_status in (
        'pass',
        'no-eligible',
    )
    if tree_equal and rev_valid and matches_regen and gates_ok:
        return 'partial', [
            make_finding(
                'complexity',
                '.github/workflows/scripts/assets/agent-verification/complexity-baseline.json',
                'complexity-baseline-unavailable',
                repo_root,
            )
        ]
    reason = (
        f'stale-digest remint rejected (tree={tree_equal}, rev={rev_valid}, '
        f'regen={matches_regen}, gates={gates_ok})'
    )
    return 'fail', [
        make_finding('complexity', _BASELINE_FILE, reason, repo_root)
    ]


def _check_single_method(
    repo_root: Path,
    rel: str,
    key: str,
    score: dict[str, int],
    base_methods: dict[str, dict[str, int]],
    cyc_cap: int,
    cog_cap: int,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if score['cyclomatic'] > cyc_cap:
        findings.append(
            make_finding(
                'complexity',
                rel,
                f"{key} cyclomatic {score['cyclomatic']} > {cyc_cap}",
                repo_root,
            )
        )
    if score['cognitive'] > cog_cap:
        findings.append(
            make_finding(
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
            make_finding(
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
    cyc_cap = int(limits.get('cyclomatic', 10))
    cog_cap = int(limits.get('cognitive', 15))
    for rel in scoped_files:
        path = repo_root / rel
        if not path.is_file():
            continue
        scores = score_file_methods(path.read_text(encoding='utf-8'), rel)
        for key, score in scores.items():
            findings.extend(
                _check_single_method(
                    repo_root, rel, key, score, base_methods, cyc_cap, cog_cap
                )
            )
    return findings


def _verify_candidate_integrity(
    repo_root: Path,
    cand_data: dict[str, Any],
    head_tree_digest: str,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    if cand_data.get('source_digest') != head_tree_digest:
        findings.append(
            make_finding(
                'complexity',
                _BASELINE_FILE,
                'candidate baseline source_digest '
                'does not match HEAD Python tree',
                repo_root,
            )
        )
    if cand_data.get('policy_mode') != 'approved-clean-pass-band':
        findings.append(
            make_finding(
                'complexity',
                _BASELINE_FILE,
                'candidate baseline policy_mode tampered',
                repo_root,
            )
        )
    if cand_data.get('limits') != {'cyclomatic': 10, 'cognitive': 15}:
        findings.append(
            make_finding(
                'complexity',
                _BASELINE_FILE,
                'candidate baseline limits tampered',
                repo_root,
            )
        )
    actual_methods = _collect_all_scores(
        repo_root, rev=None, roots=DEFAULT_ROOTS
    )
    if cand_data.get('methods') != actual_methods:
        findings.append(
            make_finding(
                'complexity',
                _BASELINE_FILE,
                'candidate baseline methods do not match HEAD',
                repo_root,
            )
        )
    return findings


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
) -> tuple[str, list[dict[str, str]]]:
    """
    Enforce cyclomatic/cognitive caps, frozen scores, and stale-digest remint
    rules.
    """
    try:
        base_data = json.loads(base_baseline_bytes.decode('utf-8'))
        cand_data = json.loads(candidate_baseline_bytes.decode('utf-8'))
    except ValueError as exc:
        return 'fail', [
            make_finding('complexity', _BASELINE_FILE, str(exc), repo_root)
        ]

    base_tree_digest = compute_python_tree_digest(repo_root, rev=base_rev)
    head_tree_digest = compute_python_tree_digest(repo_root, rev=None)
    if base_data.get('source_digest') != base_tree_digest:
        return _check_stale_remint(
            repo_root,
            base_rev,
            base_tree_digest,
            head_tree_digest,
            cand_data,
            dep_status,
            semgrep_status,
        )
    findings = _check_method_scores(
        repo_root, scoped_files, base_data.get('methods', {}), limits
    )
    findings.extend(
        _verify_candidate_integrity(repo_root, cand_data, head_tree_digest)
    )
    return ('pass' if not findings else 'fail'), findings
