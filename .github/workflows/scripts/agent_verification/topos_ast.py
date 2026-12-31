"""Pure-stdlib AST and scope metrics for Topos SIMPLE and NAVIGABLE pillars."""

from __future__ import annotations

import ast
import collections
import math
import zlib
from typing import Any

from .complexity_gate import cyclomatic_complexity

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


def _is_marker_only_module(tree: ast.Module) -> bool:
    """Return True for empty or docstring/import/constant-only marker
    modules."""
    substantive = 0
    for stmt in tree.body:
        if isinstance(
            stmt, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef
        ):
            return False
        if isinstance(stmt, ast.Import | ast.ImportFrom):
            continue
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant):
            continue
        substantive += 1
    return substantive <= 2


def compute_ast_entropy(
    source_text: str, tree: ast.Module | None = None
) -> float:
    """Compute Topos ast.entropy as a Kolmogorov-complexity compression
    proxy."""
    raw = source_text.encode('utf-8')
    if len(raw) >= 256:
        compressor = zlib.compressobj(level=6, wbits=-15)
        compressed = compressor.compress(raw) + compressor.flush()
        return round(min(1.0, max(0.0, len(compressed) / len(raw))), 6)
    parsed = tree if tree is not None else ast.parse(source_text)
    if _is_marker_only_module(parsed):
        return 0.5
    kinds = [type(node).__name__ for node in ast.walk(parsed)]
    if len(kinds) < 2:
        return 0.5
    counts = collections.Counter(kinds)
    total = float(len(kinds))
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values())
    return round(min(1.0, max(0.0, entropy / math.log2(total))), 6)


def _direct_child_scopes(node: ast.AST) -> list[ast.AST]:
    """Return immediate scope-opening descendant nodes without crossing nested
    scopes."""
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
    """Compute Semantic Compositional Divergence: sum(depth(u) * ln(1 +
    fanout(u)))."""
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
    try:
        tree = ast.parse(source_text)
    except SyntaxError as exc:
        return {
            'parse_ok': False,
            'parse_error': str(exc),
            'max_func': 999,
            'entropy': 1.0,
            'cfg_cyclomatic': 999,
            'cfg_nesting_depth': 999,
            'max_function_divergence': 999.0,
        }
    funcs = [
        n
        for n in ast.walk(tree)
        if isinstance(n, ast.FunctionDef | ast.AsyncFunctionDef)
    ]
    max_func = max((cyclomatic_complexity(f) for f in funcs), default=1)
    max_scd = max((compute_function_scd(f) for f in funcs), default=0.0)
    return {
        'parse_ok': True,
        'max_func': max_func,
        'entropy': compute_ast_entropy(source_text, tree),
        'cfg_cyclomatic': cyclomatic_complexity(tree),
        'cfg_nesting_depth': compute_max_nesting_depth(tree),
        'max_function_divergence': max_scd,
    }
