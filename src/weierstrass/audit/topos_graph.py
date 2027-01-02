"""Pure MDG (COMPOSABLE) and CPG (SECURE) extractors for Topos."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

from returns import io, result

from . import evidence

_Strs = set[str]
_Pair = tuple[_Strs, _Strs]
_IGNORED_IMPORT_ROOTS = frozenset({'__future__', 'typing'})
_DANGEROUS_NAMES = frozenset({'eval', 'exec', 'compile', '__import__'})
_DANGEROUS_ATTRS = frozenset(
    {
        'os.system',
        'os.popen',
        'pickle.load',
        'pickle.loads',
        'marshal.loads',
        'tempfile.mktemp',
    }
)
_TAINT_SOURCE_CALLS = frozenset(
    {'input', 'os.getenv', 'socket.recv', 'urllib.request.urlopen'}
)
_TAINT_SINKS = frozenset({'eval', 'exec', 'os.system', 'os.popen'})
_SANITIZERS = frozenset({'shlex.quote', 'int', 'float', 'bool'})


@result.safe
def _safe_parse(source_text: str, rel: str = '<string>') -> ast.Module:
    return ast.parse(source_text, filename=rel)


def _dotted_name(node: ast.AST) -> str | None:
    parts: list[str] = []
    current: ast.AST | None = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
        return '.'.join(reversed(parts))
    return None


def _record_import(node: ast.Import, syms: _Strs, mods: _Strs) -> None:
    for alias in node.names:
        if alias.name.split('.')[0] not in _IGNORED_IMPORT_ROOTS:
            syms.add(alias.name)
            mods.add(alias.name)


def _record_import_from(
    node: ast.ImportFrom, syms: _Strs, mods: _Strs
) -> None:
    mod = node.module or ''
    if mod.split('.')[0] in _IGNORED_IMPORT_ROOTS:
        return
    if mod:
        mods.add(mod)
    prefix = '.' * node.level + mod
    for alias in node.names:
        syms.add(f'{prefix}:{alias.name}')


def _collect_imports(tree: ast.Module) -> _Pair:
    syms: _Strs = set()
    mods: _Strs = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            _record_import(node, syms, mods)
        elif isinstance(node, ast.ImportFrom):
            _record_import_from(node, syms, mods)
    return syms, mods


def _resolve_repo_target(
    mod_name: str, known_modules: dict[str, str]
) -> str | None:
    candidate = mod_name.lstrip('.')
    while candidate:
        if candidate in known_modules:
            return known_modules[candidate]
        if '.' not in candidate:
            break
        candidate = candidate.rsplit('.', 1)[0]
    return None


def _module_aliases_for_path(rel_path: str) -> list[str]:
    stem = rel_path[:-3] if rel_path.endswith('.py') else rel_path
    parts = [p for p in stem.split('/') if p]
    if parts[:1] == ['src']:
        parts = parts[1:]
    if parts[-1:] == ['__init__']:
        parts = parts[:-1]
    return ['.'.join(parts)] if parts else []


def _parse_file_imports(path: Path, rel: str) -> io.IOResult[_Pair, str]:
    if not path.is_file():
        return io.IOSuccess((set(), set()))
    return evidence.read_bytes_io(path).map(
        lambda raw: _imports_from_text(
            raw.decode('utf-8', errors='replace'), rel
        )
    )


def _imports_from_text(text: str, rel: str) -> _Pair:
    parsed = _safe_parse(text, rel)
    if isinstance(parsed, result.Failure):
        return set(), set()
    return _collect_imports(parsed.unwrap())


def _format_mdg_entry(
    efferent: int, afferent: int, modules: _Strs
) -> dict[str, Any]:
    total = afferent + efferent
    instability = round(efferent / total, 4) if total > 0 else 0.0
    return {
        'fan_out': efferent,
        'fan_in': afferent,
        'instability': instability,
        'imports': sorted(modules),
    }


def _record_mdg_entry(
    rel: str,
    parsed: _Pair,
    known: dict[str, str],
    syms_map: dict[str, _Strs],
    mods_map: dict[str, _Strs],
    fan_in: dict[str, int],
) -> None:
    syms, mods = parsed
    syms_map[rel] = syms
    mods_map[rel] = mods
    for mod in mods:
        target = _resolve_repo_target(mod, known)
        if target and target != rel:
            fan_in[target] += 1


def build_repo_mdg(
    repo_root: Path, file_paths: list[str]
) -> io.IOResult[dict[str, dict[str, Any]], str]:
    """Build Module Dependency Graph metrics per file."""
    known = {
        alias: rel
        for rel in file_paths
        for alias in _module_aliases_for_path(rel)
    }
    syms: dict[str, _Strs] = {}
    mods: dict[str, _Strs] = {}
    fan_in: dict[str, int] = dict.fromkeys(file_paths, 0)
    acc: io.IOResult[None, str] = io.IOSuccess(None)
    for rel in file_paths:

        def _next(_prev: None, r: str = rel) -> io.IOResult[None, str]:
            return _parse_file_imports(repo_root / r, r).map(
                lambda p: _record_mdg_entry(r, p, known, syms, mods, fan_in)
            )

        acc = acc.bind(_next)
    return acc.map(
        lambda _: {
            r: _format_mdg_entry(len(syms[r]), fan_in[r], mods[r])
            for r in file_paths
        }
    )


def _is_shell_true_call(node: ast.Call, dotted: str | None) -> bool:
    if not dotted or not dotted.startswith('subprocess.'):
        return False
    return any(
        kw.arg == 'shell'
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is True
        for kw in node.keywords
    )


def _is_unsafe_yaml_load(node: ast.Call, dotted: str | None) -> bool:
    if dotted != 'yaml.load':
        return False
    return not any(
        kw.arg == 'Loader'
        and _dotted_name(kw.value) in ('SafeLoader', 'yaml.SafeLoader')
        for kw in node.keywords
    )


def _check_dangerous_call(node: ast.Call) -> str | None:
    dotted = _dotted_name(node.func)
    if dotted in _DANGEROUS_NAMES or dotted in _DANGEROUS_ATTRS:
        return f'dangerous call: {dotted}'
    if _is_shell_true_call(node, dotted):
        return f'dangerous call: {dotted}(shell=True)'
    if _is_unsafe_yaml_load(node, dotted):
        return 'dangerous call: yaml.load without SafeLoader'
    return None


def _check_call_taint(node: ast.Call) -> bool | None:
    dotted = _dotted_name(node.func)
    if dotted in _SANITIZERS:
        return False
    if dotted in _TAINT_SOURCE_CALLS:
        return True
    return None


def _is_tainted_dotted(dotted: str | None) -> bool:
    if dotted in ('sys.argv', 'os.environ'):
        return True
    return bool(dotted and dotted.startswith('request.'))


def _attr_is_tainted(node: ast.Attribute, tainted: set[str]) -> bool:
    cur: ast.AST = node
    first = node.attr
    while isinstance(cur, ast.Attribute):
        first, cur = cur.attr, cur.value
    if isinstance(cur, ast.Name):
        return cur.id in tainted or _is_tainted_dotted(f'{cur.id}.{first}')
    return _expr_is_tainted(cur, tainted)


def _expr_is_tainted(node: ast.AST, tainted: set[str]) -> bool:
    if isinstance(node, ast.Call):
        verdict = _check_call_taint(node)
        if verdict is not None:
            return verdict
    if isinstance(node, ast.Name):
        return node.id in tainted
    if isinstance(node, ast.Attribute):
        return _attr_is_tainted(node, tainted)
    return any(
        _expr_is_tainted(child, tainted)
        for child in ast.iter_child_nodes(node)
    )


def _is_taint_sink(node: ast.Call) -> str | None:
    dotted = _dotted_name(node.func)
    if dotted in _TAINT_SINKS:
        return dotted
    if dotted and dotted.startswith('subprocess.'):
        return dotted
    if dotted and dotted.endswith('.execute'):
        return dotted
    return None


def _record_taint_assign(node: ast.Assign, tainted: set[str]) -> None:
    if not _expr_is_tainted(node.value, tainted):
        return
    for target in node.targets:
        if isinstance(target, ast.Name):
            tainted.add(target.id)


def _check_taint_call(
    func_name: str, node: ast.Call, tainted: set[str]
) -> str | None:
    sink = _is_taint_sink(node)
    if sink and any(_expr_is_tainted(arg, tainted) for arg in node.args):
        return f'taint flow into {sink} in {func_name}'
    return None


def _visit_taint_node(
    func_name: str, node: ast.AST, tainted: set[str], hits: list[str]
) -> None:
    if isinstance(node, ast.Assign):
        _record_taint_assign(node, tainted)
        return
    if not isinstance(node, ast.Call):
        return
    hit = _check_taint_call(func_name, node, tainted)
    if hit:
        hits.append(hit)


def _scan_function_taint(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[str]:
    tainted: set[str] = set()
    hits: list[str] = []
    for node in ast.walk(func):
        _visit_taint_node(func.name, node, tainted, hits)
    return hits


def _collect_cpg_node(
    node: ast.AST, dangerous: list[str], taint: list[str]
) -> None:
    if isinstance(node, ast.Call):
        hit = _check_dangerous_call(node)
        if hit:
            dangerous.append(hit)
    elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        taint.extend(_scan_function_taint(node))


def extract_cpg_security_metrics(source_text: str) -> dict[str, Any]:
    """Extract CPG dangerous_calls and intra-procedural taint_flows."""
    parsed = _safe_parse(source_text)
    if isinstance(parsed, result.Failure):
        return {
            'dangerous_calls': 1,
            'taint_flows': 0,
            'findings': ['unparseable source'],
        }
    dangerous: list[str] = []
    taint: list[str] = []
    for node in ast.walk(parsed.unwrap()):
        _collect_cpg_node(node, dangerous, taint)
    return {
        'dangerous_calls': len(dangerous),
        'taint_flows': len(taint),
        'findings': dangerous + taint,
    }
