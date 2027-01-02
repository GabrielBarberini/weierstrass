"""Pure local-AST cyclomatic and cognitive complexity scoring helpers."""

from __future__ import annotations

import ast
from collections import abc

_FUNC_NODES = (ast.FunctionDef, ast.AsyncFunctionDef)
_CYC_BRANCH_NODES = (
    ast.If,
    ast.For,
    ast.AsyncFor,
    ast.While,
    ast.ExceptHandler,
    ast.IfExp,
)


def _node_cyclomatic_delta(child: ast.AST) -> int:
    if isinstance(child, _CYC_BRANCH_NODES):
        return 1
    if isinstance(child, ast.BoolOp):
        return max(0, len(child.values) - 1)
    if isinstance(child, ast.comprehension):
        return len(child.ifs)
    if isinstance(child, ast.match_case) and not isinstance(
        child.pattern, ast.MatchAs
    ):
        return 1
    return 0


def cyclomatic_complexity(node: ast.AST) -> int:
    """Compute McCabe cyclomatic complexity for a function or method AST."""
    return 1 + sum(_node_cyclomatic_delta(child) for child in ast.walk(node))


def _bool_op_switches(expr: ast.BoolOp) -> int:
    switches = 1
    stack: list[tuple[ast.AST, type[ast.boolop]]] = [
        (v, type(expr.op)) for v in expr.values
    ]
    while stack:
        current, parent_op = stack.pop()
        if not isinstance(current, ast.BoolOp):
            continue
        switches += int(not isinstance(current.op, parent_op))
        stack.extend((value, type(current.op)) for value in current.values)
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
        kids = list(ast.iter_child_nodes(child))
        return 1 + nesting + _walk_cognitive(kids, nesting + 1, func_name)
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
        kids = list(ast.iter_child_nodes(child))
        return _walk_cognitive(kids, nesting + 1, func_name)
    rec = int(_is_recursive_call(child, func_name))
    return rec + _walk_cognitive(
        list(ast.iter_child_nodes(child)), nesting, func_name
    )


def _walk_cognitive(
    nodes: abc.Sequence[ast.AST], nesting: int, func_name: str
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
        return score + _score_if_chain(
            node.orelse[0], nesting, func_name, is_elif=True
        )
    if node.orelse:
        return score + 1 + _walk_cognitive(node.orelse, nesting + 1, func_name)
    return score


def cognitive_complexity(node: ast.FunctionDef | ast.AsyncFunctionDef) -> int:
    """Compute Sonar-style cognitive complexity for a function or method."""
    return _walk_cognitive(node.body, 0, node.name)


def _record_method_stmt(
    stmt: ast.stmt,
    rel_path: str,
    prefix: str,
    out: dict[str, dict[str, int]],
) -> None:
    if isinstance(stmt, ast.ClassDef):
        next_prefix = f'{prefix}.{stmt.name}' if prefix else stmt.name
        _collect_methods(stmt.body, rel_path, next_prefix, out)
        return
    if not isinstance(stmt, _FUNC_NODES):
        return
    qualname = f'{prefix}.{stmt.name}' if prefix else stmt.name
    key = f'{rel_path}::{qualname}'
    out[key] = {
        'cyclomatic': cyclomatic_complexity(stmt),
        'cognitive': cognitive_complexity(stmt),
    }
    _collect_methods(stmt.body, rel_path, qualname, out)


def _collect_methods(
    body: abc.Sequence[ast.stmt],
    rel_path: str,
    prefix: str,
    out: dict[str, dict[str, int]],
) -> None:
    for stmt in body:
        _record_method_stmt(stmt, rel_path, prefix, out)


def score_file_methods(
    source_text: str, rel_path: str
) -> dict[str, dict[str, int]]:
    """Return sorted method complexity scores for a single Python source."""
    tree = ast.parse(source_text, filename=rel_path)
    out: dict[str, dict[str, int]] = {}
    _collect_methods(tree.body, rel_path, '', out)
    return dict(sorted(out.items()))
