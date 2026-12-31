"""Pure-stdlib MDG (COMPOSABLE) and CPG (SECURE) extractors for Topos."""

from __future__ import annotations

import ast
from pathlib import Path
from typing import Any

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


def _record_import(
    node: ast.Import, symbols: set[str], modules: set[str]
) -> None:
    for alias in node.names:
        if alias.name.split('.')[0] not in _IGNORED_IMPORT_ROOTS:
            symbols.add(alias.name)
            modules.add(alias.name)


def _record_import_from(
    node: ast.ImportFrom, symbols: set[str], modules: set[str]
) -> None:
    mod = node.module or ''
    if mod.split('.')[0] in _IGNORED_IMPORT_ROOTS:
        return
    if mod:
        modules.add(mod)
    prefix = '.' * node.level + mod
    for alias in node.names:
        symbols.add(f'{prefix}:{alias.name}')


def _collect_imports(tree: ast.Module) -> tuple[set[str], set[str]]:
    """Return (runtime_symbols, imported_module_names) excluding
    typing/__future__."""
    symbols: set[str] = set()
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            _record_import(node, symbols, modules)
        elif isinstance(node, ast.ImportFrom):
            _record_import_from(node, symbols, modules)
    return symbols, modules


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
    aliases: list[str] = []
    if parts and parts[0] == 'src':
        parts = parts[1:]
    if parts and parts[-1] == '__init__':
        parts = parts[:-1]
    if parts:
        aliases.append('.'.join(parts))
    return aliases


def _parse_file_imports(path: Path, rel: str) -> tuple[set[str], set[str]]:
    if not path.is_file():
        return set(), set()
    try:
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=rel)
    except SyntaxError:
        return set(), set()
    return _collect_imports(tree)


def _format_mdg_entry(
    efferent: int, afferent: int, modules: set[str]
) -> dict[str, Any]:
    total = afferent + efferent
    instability = round(efferent / total, 4) if total > 0 else 0.0
    return {
        'fan_out': efferent,
        'fan_in': afferent,
        'instability': instability,
        'imports': sorted(modules),
    }


def build_repo_mdg(
    repo_root: Path, file_paths: list[str]
) -> dict[str, dict[str, Any]]:
    """Build Module Dependency Graph metrics (fan_out, fan_in, instability) per
    file."""
    known_modules = {
        alias: rel
        for rel in file_paths
        for alias in _module_aliases_for_path(rel)
    }
    file_symbols: dict[str, set[str]] = {}
    file_modules: dict[str, set[str]] = {}
    fan_in: dict[str, int] = dict.fromkeys(file_paths, 0)
    for rel in file_paths:
        syms, mods = _parse_file_imports(repo_root / rel, rel)
        file_symbols[rel] = syms
        file_modules[rel] = mods
        for mod in mods:
            target = _resolve_repo_target(mod, known_modules)
            if target and target != rel:
                fan_in[target] += 1
    return {
        rel: _format_mdg_entry(
            len(file_symbols[rel]), fan_in[rel], file_modules[rel]
        )
        for rel in file_paths
    }


def _is_shell_true_call(node: ast.Call, dotted: str | None) -> bool:
    if not dotted or not dotted.startswith('subprocess.'):
        return False
    for kw in node.keywords:
        if (
            kw.arg == 'shell'
            and isinstance(kw.value, ast.Constant)
            and kw.value.value is True
        ):
            return True
    return False


def _is_unsafe_yaml_load(node: ast.Call, dotted: str | None) -> bool:
    if dotted != 'yaml.load':
        return False
    for kw in node.keywords:
        if kw.arg == 'Loader' and _dotted_name(kw.value) in (
            'SafeLoader',
            'yaml.SafeLoader',
        ):
            return False
    return True


def _check_dangerous_call(node: ast.Call) -> str | None:
    dotted = _dotted_name(node.func)
    if dotted in _DANGEROUS_NAMES or dotted in _DANGEROUS_ATTRS:
        return f'dangerous call: {dotted}'
    if _is_shell_true_call(node, dotted):
        return f'dangerous call: {dotted}(shell=True)'
    if _is_unsafe_yaml_load(node, dotted):
        return 'dangerous call: yaml.load without SafeLoader'
    return None


def _expr_is_tainted(node: ast.AST, tainted: set[str]) -> bool:
    if isinstance(node, ast.Call):
        dotted = _dotted_name(node.func)
        if dotted in _SANITIZERS:
            return False
        if dotted in _TAINT_SOURCE_CALLS:
            return True
    if isinstance(node, ast.Name):
        return node.id in tainted
    dotted = _dotted_name(node)
    if dotted in ('sys.argv', 'os.environ'):
        return True
    if dotted and dotted.startswith('request.'):
        return True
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


def _scan_function_taint(
    func: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[str]:
    tainted: set[str] = set()
    hits: list[str] = []
    for node in ast.walk(func):
        if isinstance(node, ast.Assign):
            _record_taint_assign(node, tainted)
        elif isinstance(node, ast.Call):
            sink = _is_taint_sink(node)
            if sink and any(
                _expr_is_tainted(arg, tainted) for arg in node.args
            ):
                hits.append(f'taint flow into {sink} in {func.name}')
    return hits


def extract_cpg_security_metrics(source_text: str) -> dict[str, Any]:
    """Extract CPG dangerous_calls and intra-procedural taint_flows."""
    try:
        tree = ast.parse(source_text)
    except SyntaxError:
        return {
            'dangerous_calls': 1,
            'taint_flows': 0,
            'findings': ['unparseable source'],
        }
    dangerous: list[str] = []
    taint: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            hit = _check_dangerous_call(node)
            if hit:
                dangerous.append(hit)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            taint.extend(_scan_function_taint(node))
    return {
        'dangerous_calls': len(dangerous),
        'taint_flows': len(taint),
        'findings': dangerous + taint,
    }
