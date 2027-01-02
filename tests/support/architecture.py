"""Static checks enforcing the four-dimensional test taxonomy.

Technical scope is derived from the file path; intended proof, operating mode,
and runtime capabilities are orthogonal dimensions declared via pytest markers
or ``@declares(...)`` on fixtures.
"""

from __future__ import annotations

import ast
from pathlib import Path

SCOPES = frozenset({'unit', 'component', 'system', 'end_to_end'})
INTENTS = frozenset({'behavior', 'conformance', 'acceptance'})
MODES = frozenset({'hermetic', 'deployed', 'live'})
CAPABILITIES = frozenset({'filesystem', 'subprocess', 'git', 'socket', 'lean'})
TAXONOMY_MARKERS = SCOPES | INTENTS | MODES | CAPABILITIES
PYTEST_BUILTIN_MARKERS = frozenset(
    {'parametrize', 'usefixtures', 'skip', 'skipif', 'xfail', 'filterwarnings'}
)
PROJECT_MARKERS = frozenset({'quarantine'})
KNOWN_MARKERS = TAXONOMY_MARKERS | PYTEST_BUILTIN_MARKERS | PROJECT_MARKERS

SCOPE_PATHS = {
    ('unit',): 'unit',
    ('integration', 'component'): 'component',
    ('integration', 'system'): 'system',
    ('end_to_end',): 'end_to_end',
}
EXCLUDED_PARTS: frozenset[str] = frozenset()

ASSEMBLY_BOUNDARIES = {
    'subprocess': ('subprocess', 'subprocess boundary'),
    'socket': ('socket', 'socket boundary'),
    'EnvBuilder': ('subprocess', 'virtual-environment build boundary'),
    'Repo': ('git', 'Git repository boundary'),
}

CAPABILITY_BOUNDARIES = {
    'Path': 'filesystem',
    'open': 'filesystem',
    'read_text': 'filesystem',
    'write_text': 'filesystem',
    'read_bytes': 'filesystem',
    'write_bytes': 'filesystem',
    'tmp_path': 'filesystem',
    'tmp_path_factory': 'filesystem',
    'TemporaryDirectory': 'filesystem',
    'mkdir': 'filesystem',
    'makedirs': 'filesystem',
    'listdir': 'filesystem',
    'scandir': 'filesystem',
    'rglob': 'filesystem',
    'iterdir': 'filesystem',
    'exists': 'filesystem',
    'stat': 'filesystem',
    'contract_root': 'filesystem',
}

PLACEHOLDER_DOCSTRINGS = frozenset(
    {
        'verify the expected behavior',
        'verify expected behavior',
        'test',
        'tests the function',
        'works',
        'happy path',
        'should work',
        'it works',
        'todo',
    }
)
NAME_CARRIES_CONTRACT_SEGMENTS = 4


def _relative_parts(path: Path, tests_root: Path) -> tuple[str, ...] | None:
    try:
        return path.relative_to(tests_root).parts
    except ValueError:
        return None


def scope_for_path(path: Path, tests_root: Path) -> str | None:
    """Return the technical scope represented by path, or None if outside the
    taxonomy."""
    parts = _relative_parts(path, tests_root)
    if parts is None or EXCLUDED_PARTS.intersection(parts):
        return None
    for prefix, scope in SCOPE_PATHS.items():
        if parts[: len(prefix)] == prefix:
            return scope
    return None


def _marker_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for decorator in getattr(node, 'decorator_list', []):
        value = (
            decorator.func if isinstance(decorator, ast.Call) else decorator
        )
        if not isinstance(value, ast.Attribute):
            continue
        if (
            isinstance(value.value, ast.Attribute)
            and value.value.attr == 'mark'
        ):
            names.add(value.attr)
    return names


def _referenced_names(tree: ast.AST) -> set[str]:
    """Return every bare name, attribute, argument name, and imported alias."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
        elif isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, ast.alias):
            names.add((node.asname or node.name).split('.')[0])
    return names


def _module_marker_names(tree: ast.Module) -> set[str]:
    """Return pytestmark names declared at module scope."""
    names: set[str] = set()
    for node in tree.body:
        if not isinstance(node, ast.Assign | ast.AnnAssign):
            continue
        targets = (
            node.targets if isinstance(node, ast.Assign) else [node.target]
        )
        if not any(
            isinstance(target, ast.Name) and target.id == 'pytestmark'
            for target in targets
        ):
            continue
        value = node.value
        values = (
            value.elts if isinstance(value, ast.List | ast.Tuple) else [value]
        )
        for element in values:
            names.update(
                _marker_names(
                    type('Marker', (), {'decorator_list': [element]})()
                )
            )
    return names


def _declared_capability_names(tree: ast.Module) -> set[str]:
    """Return capabilities declared through the ``declares`` decorator."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        target = func.attr if isinstance(func, ast.Attribute) else None
        target = target or (func.id if isinstance(func, ast.Name) else None)
        if target != 'declares':
            continue
        for argument in node.args:
            if isinstance(argument, ast.Constant) and isinstance(
                argument.value, str
            ):
                names.add(argument.value)
    return names


def _is_fixture(node: ast.AST) -> bool:
    for decorator in getattr(node, 'decorator_list', []):
        value = (
            decorator.func if isinstance(decorator, ast.Call) else decorator
        )
        if isinstance(value, ast.Attribute) and value.attr == 'fixture':
            return True
        if isinstance(value, ast.Name) and value.id == 'fixture':
            return True
    return False


def _declared_on(node: ast.AST) -> set[str]:
    capabilities: set[str] = set()
    for decorator in getattr(node, 'decorator_list', []):
        if not isinstance(decorator, ast.Call):
            continue
        func = decorator.func
        name = func.attr if isinstance(func, ast.Attribute) else None
        name = name or (func.id if isinstance(func, ast.Name) else None)
        if name != 'declares':
            continue
        for argument in decorator.args:
            if isinstance(argument, ast.Constant) and isinstance(
                argument.value, str
            ):
                capabilities.add(argument.value)
    return capabilities


def _opened_by(node: ast.AST) -> set[str]:
    names = _referenced_names(node)
    opened = {
        capability
        for name, (capability, _) in ASSEMBLY_BOUNDARIES.items()
        if name in names
    }
    opened |= {
        capability
        for name, capability in CAPABILITY_BOUNDARIES.items()
        if name in names
    }
    return opened


def _fixture_sources(tests_root: Path) -> list[Path]:
    """Return every fixture-defining module excluding the root network
    guard."""
    sources = [
        path
        for path in sorted(tests_root.rglob('conftest.py'))
        if path != tests_root / 'conftest.py'
    ]
    fixtures_dir = tests_root / 'support' / 'fixtures'
    if fixtures_dir.is_dir():
        sources.extend(sorted(fixtures_dir.glob('*.py')))
    return sources


def fixture_registry(tests_root: Path) -> dict[str, frozenset[str]]:
    """Map each fixture name to the capabilities it declares."""
    registry: dict[str, set[str]] = {}
    for path in _fixture_sources(tests_root):
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            if _is_fixture(node):
                registry.setdefault(node.name, set()).update(
                    _declared_on(node)
                )
    return {name: frozenset(caps) for name, caps in registry.items()}


def audit_fixture_declarations(tests_root: Path) -> list[str]:
    """Return fixtures that open a boundary without declaring it."""
    errors: list[str] = []
    for path in _fixture_sources(tests_root):
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
                continue
            if not _is_fixture(node):
                continue
            for capability in sorted(_opened_by(node) - _declared_on(node)):
                errors.append(
                    f'{path}:{node.lineno}: fixture {node.name} opens '
                    f'{capability} without declaring it'
                )
    return errors


def _is_test_callable(node: ast.AST) -> bool:
    return isinstance(
        node, ast.FunctionDef | ast.AsyncFunctionDef
    ) and node.name.startswith('test_')


def _is_test_class(name: str) -> bool:
    return name.startswith('Test') or name.endswith('Test')


def _test_callables(
    tree: ast.Module,
) -> list[ast.FunctionDef | ast.AsyncFunctionDef]:
    found: list[ast.FunctionDef | ast.AsyncFunctionDef] = []

    def collect(body: list[ast.stmt]) -> None:
        for node in body:
            if isinstance(node, ast.ClassDef):
                collect(node.body)
            elif isinstance(
                node, ast.FunctionDef | ast.AsyncFunctionDef
            ) and node.name.startswith('test_'):
                found.append(node)

    collect(tree.body)
    return found


def _module_scope_names(tree: ast.Module) -> set[str]:
    names: set[str] = set()

    def collect(body: list[ast.stmt]) -> None:
        for node in body:
            if isinstance(node, ast.Import | ast.ImportFrom):
                continue
            if isinstance(node, ast.ClassDef):
                collect(node.body)
                continue
            if _is_test_callable(node):
                continue
            names.update(_referenced_names(node))

    collect(tree.body)
    return names


def _requested_fixture_names(
    node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> set[str]:
    arguments = node.args
    names = {
        argument.arg
        for argument in [*arguments.posonlyargs, *arguments.args]
        if argument.arg != 'self'
    }
    names.update(argument.arg for argument in arguments.kwonlyargs)
    return names


def _normalized(docstring: str) -> str:
    return ' '.join(docstring.lower().replace('.', ' ').split())


def _name_carries_contract(name: str) -> bool:
    segments = [part for part in name.split('_') if part]
    return len(segments) - 1 >= NAME_CARRIES_CONTRACT_SEGMENTS


def _audit_callable_documentation(
    path: Path,
    node: ast.FunctionDef | ast.AsyncFunctionDef,
    seen: dict[str, int],
) -> list[str]:
    errors: list[str] = []
    docstring = ast.get_docstring(node)
    if not docstring:
        if not _name_carries_contract(node.name):
            errors.append(
                f'{path}:{node.lineno}: {node.name} needs a docstring '
                'or a name that states subject, condition, and behavior'
            )
        return errors
    normalized = _normalized(docstring)
    if normalized in PLACEHOLDER_DOCSTRINGS:
        errors.append(f'{path}:{node.lineno}: docstring discloses no behavior')
        return errors
    seen[normalized] = seen.get(normalized, 0) + 1
    if seen[normalized] == 2:
        errors.append(
            f'{path}:{node.lineno}: docstring repeated within the same '
            'class and therefore discloses nothing specific'
        )
    return errors


def _audit_class_doc(path: Path, node: ast.ClassDef) -> list[str]:
    if not _is_test_class(node.name):
        return []
    class_docstring = ast.get_docstring(node)
    if not class_docstring:
        return [f'{path}:{node.lineno}: test class lacks a docstring']
    if _normalized(class_docstring) in PLACEHOLDER_DOCSTRINGS:
        return [
            f'{path}:{node.lineno}: test class docstring discloses no behavior'
        ]
    return []


def _audit_body(
    path: Path, body: list[ast.stmt], seen: dict[str, int]
) -> list[str]:
    errors: list[str] = []
    for node in body:
        if isinstance(node, ast.ClassDef):
            errors.extend(_audit_class_doc(path, node))
            errors.extend(_audit_body(path, node.body, {}))
        elif _is_test_callable(node):
            assert isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
            errors.extend(_audit_callable_documentation(path, node, seen))
    return errors


def _audit_documentation(path: Path, tree: ast.Module) -> list[str]:
    errors = (
        []
        if ast.get_docstring(tree)
        else [f'{path}: test module lacks a docstring']
    )
    errors.extend(_audit_body(path, tree.body, {}))
    return errors


def _audit_markers(
    path: Path, tree: ast.Module, scope: str
) -> tuple[list[str], set[str]]:
    errors: list[str] = []
    module_markers = _module_marker_names(tree)
    for unknown in sorted(module_markers - KNOWN_MARKERS):
        errors.append(f'{path}: unknown marker {unknown}')
    if (module_markers & SCOPES) - {scope}:
        errors.append(f'{path}: scope marker does not match {scope} path')
    for node in _test_callables(tree):
        markers = _marker_names(node)
        for unknown in sorted(markers - KNOWN_MARKERS):
            errors.append(f'{path}:{node.lineno}: unknown marker {unknown}')
        if (markers & SCOPES) - {scope}:
            errors.append(
                f'{path}:{node.lineno}: '
                f'scope marker does not match {scope} path'
            )
    return errors, module_markers


_BOUNDARIES = {
    **dict(ASSEMBLY_BOUNDARIES),
    **{
        name: (capability, name)
        for name, capability in CAPABILITY_BOUNDARIES.items()
        if name not in ASSEMBLY_BOUNDARIES
    },
}


def _boundary_violations(
    location: str,
    scope: str,
    names: set[str],
    capabilities: set[str],
    inherited: set[str],
) -> dict[str, str]:
    violations: dict[str, str] = {}
    for name in sorted(_BOUNDARIES):
        capability, description = _BOUNDARIES[name]
        directly = name in names
        if not directly and capability not in inherited:
            continue
        if scope == 'unit' and name in ASSEMBLY_BOUNDARIES:
            violations.setdefault(
                capability, f'{location}: unit scope cannot use {description}'
            )
            continue
        if capability in capabilities or (
            not directly and capability in inherited
        ):
            continue
        violations.setdefault(
            capability,
            f'{location}: {capability} must be declared for {description}',
        )
    return violations


def _audit_boundaries(
    path: Path,
    tree: ast.Module,
    scope: str,
    module_markers: set[str],
    registry: dict[str, frozenset[str]],
) -> list[str]:
    module_capabilities = set(module_markers) | _declared_capability_names(
        tree
    )
    module_violations = _boundary_violations(
        str(path), scope, _module_scope_names(tree), module_capabilities, set()
    )
    errors = [
        module_violations[capability]
        for capability in sorted(module_violations)
    ]
    for node in _test_callables(tree):
        inherited: set[str] = set()
        for fixture_name in _requested_fixture_names(node):
            inherited |= registry.get(fixture_name, frozenset())
        violations = _boundary_violations(
            f'{path}:{node.lineno}',
            scope,
            _referenced_names(node),
            module_capabilities | _marker_names(node),
            inherited,
        )
        errors.extend(
            violations[capability]
            for capability in sorted(violations)
            if capability not in module_violations
        )
    return errors


def audit_test_tree(tests_root: Path) -> list[str]:
    """Return deterministic taxonomy violations for every test module under
    tests_root."""
    errors = audit_fixture_declarations(tests_root)
    registry = fixture_registry(tests_root)
    for path in sorted(tests_root.rglob('test_*.py')):
        parts = _relative_parts(path, tests_root)
        if parts is None or EXCLUDED_PARTS.intersection(parts):
            continue
        scope = scope_for_path(path, tests_root)
        if scope is None:
            allowed = ', '.join(sorted('/'.join(p) for p in SCOPE_PATHS))
            errors.append(
                f'{path}: test module declares no technical scope; '
                f'move it under {allowed}'
            )
            continue
        tree = ast.parse(path.read_text(encoding='utf-8'), filename=str(path))
        errors.extend(_audit_documentation(path, tree))
        marker_errors, module_markers = _audit_markers(path, tree, scope)
        errors.extend(marker_errors)
        errors.extend(
            _audit_boundaries(path, tree, scope, module_markers, registry)
        )
    return errors
