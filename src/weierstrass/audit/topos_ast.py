"""Pure AST, entropy, SCD, UAST drift, and bipartite coverage metrics."""

from __future__ import annotations

import ast
import collections
import math
import zlib
from typing import Any

from returns import result

from . import complexity_gate

_SCOPE_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.With,
    ast.AsyncWith,
    ast.Try,
    ast.TryStar,
    ast.ExceptHandler,
    ast.Match,
    ast.match_case,
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
)
_CFG_DEPTH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.Try,
    ast.TryStar,
    ast.With,
    ast.AsyncWith,
    ast.Match,
)


@result.safe
def _safe_parse(source_text: str) -> ast.Module:
    return ast.parse(source_text)


def _is_trivial_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Import | ast.ImportFrom):
        return True
    return isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)


def _is_marker_only_module(tree: ast.Module) -> bool:
    substantive = 0
    for stmt in tree.body:
        if isinstance(
            stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
        ):
            return False
        if not _is_trivial_stmt(stmt):
            substantive += 1
    return substantive <= 2


def compute_ast_entropy(
    source_text: str, tree: ast.Module | None = None
) -> float:
    """Compute Topos ast.entropy as a Kolmogorov-complexity proxy."""
    raw = source_text.encode('utf-8')
    if len(raw) >= 256:
        compressor = zlib.compressobj(level=6, wbits=-15)
        compressed = compressor.compress(raw) + compressor.flush()
        return round(min(1.0, max(0.0, len(compressed) / len(raw))), 6)
    parsed = tree if tree is not None else ast.parse(source_text)
    if _is_marker_only_module(parsed):
        return 0.5
    kinds = [type(node).__name__ for node in ast.walk(parsed)]
    counts = collections.Counter(kinds)
    total = float(len(kinds))
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    return round(min(1.0, max(0.0, entropy / math.log2(total))), 6)


def _direct_child_scopes(node: ast.AST) -> list[ast.AST]:
    found: list[ast.AST] = []
    stack = list(ast.iter_child_nodes(node))
    while stack:
        current = stack.pop()
        if isinstance(current, _SCOPE_NODES):
            found.append(current)
            continue
        stack.extend(ast.iter_child_nodes(current))
    return found


def compute_function_scd(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> float:
    """Compute SCD: sum(depth(u) * ln(1 + fanout(u)))."""
    total = 0.0
    stack: list[tuple[ast.AST, int]] = [(func_node, 0)]
    while stack:
        current, depth = stack.pop()
        children = _direct_child_scopes(current)
        if depth > 0 and children:
            total += depth * math.log1p(len(children))
        for child in children:
            stack.append((child, depth + 1))
    return round(total, 6)


def _nesting_depth_of(node: ast.AST, depth: int) -> int:
    best = depth
    for child in ast.iter_child_nodes(node):
        next_depth = (
            depth + 1 if isinstance(child, _CFG_DEPTH_NODES) else depth
        )
        sub = _nesting_depth_of(child, next_depth)
        best = max(best, sub)
    return best


def compute_max_nesting_depth(tree: ast.AST) -> int:
    """Return cfg.nesting_depth across all control structures in tree."""
    return _nesting_depth_of(tree, 0)


def extract_ast_nav_metrics(source_text: str) -> dict[str, Any]:
    """Extract SIMPLE and NAVIGABLE raw metrics from Python source text."""
    parsed = _safe_parse(source_text)
    if isinstance(parsed, result.Failure):
        return {
            'parse_ok': False,
            'parse_error': str(parsed.failure()),
            'max_func': 999,
            'entropy': 1.0,
            'cfg_cyclomatic': 999,
            'cfg_nesting_depth': 999,
            'max_function_divergence': 999.0,
        }
    tree = parsed.unwrap()
    funcs = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    max_func = max(
        (complexity_gate.cyclomatic_complexity(f) for f in funcs), default=1
    )
    max_scd = max((compute_function_scd(f) for f in funcs), default=0.0)
    return {
        'parse_ok': True,
        'max_func': max_func,
        'entropy': compute_ast_entropy(source_text, tree),
        'cfg_cyclomatic': complexity_gate.cyclomatic_complexity(tree),
        'cfg_nesting_depth': compute_max_nesting_depth(tree),
        'max_function_divergence': max_scd,
    }


def _uast_kgrams(
    source_text: str, k: int = 3
) -> collections.Counter[tuple[str, ...]]:
    parsed = _safe_parse(source_text)
    if isinstance(parsed, result.Failure):
        return collections.Counter()
    seq = [type(node).__name__ for node in ast.walk(parsed.unwrap())]
    if len(seq) < k:
        return (
            collections.Counter([tuple(seq)]) if seq else collections.Counter()
        )
    return collections.Counter(
        tuple(seq[i : i + k]) for i in range(len(seq) - k + 1)
    )


def compute_uast_drift(before_src: str, after_src: str) -> float:
    """Measure topological drift in [0.0, 1.0] via UAST k-gram distance."""
    left = _uast_kgrams(before_src)
    right = _uast_kgrams(after_src)
    if not left and not right:
        return 0.0
    all_keys = set(left) | set(right)
    inter = sum(min(left[k], right[k]) for k in all_keys)
    union = sum(max(left[k], right[k]) for k in all_keys)
    return round(1.0 - (inter / union), 6) if union else 0.0


def _public_declarations(source_text: str) -> set[str]:
    parsed = _safe_parse(source_text)
    if isinstance(parsed, result.Failure):
        return set()
    return {
        node.name
        for node in parsed.unwrap().body
        if isinstance(
            node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
        )
        and not node.name.startswith('_')
    }


def _referenced_names(source_text: str) -> set[str]:
    parsed = _safe_parse(source_text)
    if isinstance(parsed, result.Failure):
        return set()
    names: set[str] = set()
    for node in ast.walk(parsed.unwrap()):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
    return names


def compute_bipartite_coverage(
    src_contents: dict[str, str], test_contents: dict[str, str]
) -> dict[str, Any]:
    """Compute declaration-level bipartite coverage without running tests."""
    all_decls = sorted(
        f'{path}::{decl}'
        for path, text in src_contents.items()
        for decl in _public_declarations(text)
    )
    test_refs: set[str] = set()
    for text in test_contents.values():
        test_refs.update(_referenced_names(text))
    matched = [
        entry for entry in all_decls if entry.split('::', 1)[1] in test_refs
    ]
    uncovered = [entry for entry in all_decls if entry not in matched]
    ratio = round(len(matched) / len(all_decls), 4) if all_decls else 1.0
    return {
        'total_declarations': len(all_decls),
        'matched_declarations': len(matched),
        'coverage_ratio': ratio,
        'uncovered': uncovered,
    }
