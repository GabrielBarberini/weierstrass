"""Self-verification contracts for the static test taxonomy checker."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from textwrap import dedent
from typing import Any

import pytest

from tests.conftest import pytest_collection_modifyitems
from tests.support.architecture import audit_test_tree
from tests.support.capabilities import capabilities_for_item, declares

pytestmark = [pytest.mark.conformance, pytest.mark.filesystem]


def _write(root: Path, relative: str, source: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dedent(source), encoding='utf-8')
    return path


class TestDeclarationScope:
    """A capability declaration applies strictly to its target scope."""

    def test_a_marker_on_one_callable_does_not_cover_its_sibling(
        self, tmp_path: Path
    ) -> None:
        """The undeclared sibling fails even when its neighbor is marked."""
        module = _write(
            tmp_path,
            'unit/test_siblings.py',
            '''
            """Two tests reach the filesystem; one declares it."""

            import pytest


            @pytest.mark.filesystem
            def test_declared_case(tmp_path):
                """The declared test reads its own workspace."""
                assert tmp_path


            def test_undeclared_case(tmp_path):
                """The undeclared sibling opens the same boundary."""
                assert tmp_path
            ''',
        )

        violations = audit_test_tree(tmp_path)
        line_no = (
            module.read_text(encoding='utf-8')
            .splitlines()
            .index('def test_undeclared_case(tmp_path):')
        )
        assert violations == [
            f'{module}:{line_no + 1}: filesystem must be declared for tmp_path'
        ]

    def test_a_module_marker_covers_every_callable_beneath_it(
        self, tmp_path: Path
    ) -> None:
        """A module-level pytestmark covers sibling test callables."""
        _write(
            tmp_path,
            'unit/test_module_marker.py',
            '''
            """Both tests inherit the module declaration."""

            import pytest

            pytestmark = pytest.mark.filesystem


            def test_first_case(tmp_path):
                """Reads workspace under module marker."""
                assert tmp_path


            def test_second_case(tmp_path):
                """Reads workspace under the same marker."""
                assert tmp_path
            ''',
        )

        assert not audit_test_tree(tmp_path)

    def test_a_helper_outside_the_tests_is_charged_to_the_module(
        self, tmp_path: Path
    ) -> None:
        """Boundaries opened by module helpers require module-level
        declaration."""
        module = _write(
            tmp_path,
            'unit/test_helper_boundary.py',
            '''
            """A helper opens the filesystem without declaring it."""


            def _load(directory):
                """Read a checked-in file."""
                return directory.read_text()


            def test_case_using_the_helper(tmp_path):
                """Delegates file reading to helper."""
                assert _load(tmp_path) is not None
            ''',
        )

        assert audit_test_tree(tmp_path) == [
            f'{module}: filesystem must be declared for read_text'
        ]


class TestScopeCoverage:
    """No test module escapes auditing by sitting outside scope paths."""

    def test_a_module_outside_every_scope_directory_is_reported(
        self, tmp_path: Path
    ) -> None:
        """Stray test modules under support/ are rejected explicitly."""
        module = _write(
            tmp_path,
            'support/test_stray.py',
            '''
            """A test placed outside every scope directory."""


            def test_stray_case():
                """Asserts without scope classification."""
                assert True
            ''',
        )

        assert audit_test_tree(tmp_path) == [
            f'{module}: test module declares no technical scope; move it '
            'under end_to_end, integration/component, integration/system, unit'
        ]


class TestFixtureDeclarations:
    """Fixtures declare every runtime boundary they open."""

    def test_a_declaring_fixture_satisfies_the_test_that_requests_it(
        self, tmp_path: Path
    ) -> None:
        """Consumers inherit declared capabilities from fixture providers."""
        _write(
            tmp_path,
            'unit/conftest.py',
            '''
            """Fixture module declaring its boundary."""

            import pytest

            from tests.support.capabilities import declares


            @pytest.fixture
            @declares("filesystem")
            def workspace(tmp_path):
                """Provide a directory with declared capability."""
                return tmp_path
            ''',
        )
        _write(
            tmp_path,
            'unit/test_consumer.py',
            '''
            """Consumer inheriting filesystem from workspace fixture."""


            def test_case_using_the_workspace(workspace):
                """Uses a fixture-provided workspace."""
                assert workspace
            ''',
        )

        assert not audit_test_tree(tmp_path)

    def test_a_fixture_that_opens_a_boundary_silently_is_reported(
        self, tmp_path: Path
    ) -> None:
        """Undeclared boundaries opened by fixtures fail the audit."""
        conftest = _write(
            tmp_path,
            'unit/conftest.py',
            '''
            """Fixture module missing capability declaration."""

            import pytest


            @pytest.fixture
            def workspace(tmp_path):
                """Opens filesystem silently."""
                return tmp_path
            ''',
        )

        violations = audit_test_tree(tmp_path)
        assert any(
            v.startswith(str(conftest))
            and 'opens filesystem without declaring it' in v
            for v in violations
        )


class _FixtureDefinition:
    def __init__(
        self, func: Callable[..., Any], argnames: tuple[str, ...] | None = None
    ) -> None:
        self.func = func
        self.argnames = (
            argnames
            if argnames is not None
            else func.__code__.co_varnames[: func.__code__.co_argcount]
        )


class _Mark:
    def __init__(self, name: str) -> None:
        self.name = name


class _Config:
    def __init__(self, rootpath: Path) -> None:
        self.rootpath = rootpath


class _Item:
    def __init__(
        self,
        root: Path,
        relative_path: str,
        fixture_definitions: (
            dict[str, tuple[Callable[..., Any], ...]] | None
        ) = None,
        markers: tuple[str, ...] = (),
    ) -> None:
        defs = fixture_definitions or {}
        self.fspath = root / 'tests' / relative_path
        self.nodeid = relative_path
        self.fixturenames = tuple(defs)
        self._fixtureinfo = type(
            'FixtureInfo',
            (),
            {
                'name2fixturedefs': {
                    name: tuple(_FixtureDefinition(func) for func in funcs)
                    for name, funcs in defs.items()
                }
            },
        )()
        self.markers = list(markers)

    def add_marker(self, marker: str) -> None:
        self.markers.append(marker)

    def iter_markers(self) -> Any:
        return (_Mark(marker) for marker in self.markers)


class TestCapabilityCollectionHook:
    """Collection turns path scope and fixture declarations into selectable
    markers."""

    def test_a_declared_capability_becomes_a_marker_on_the_consumer(
        self, tmp_path: Path
    ) -> None:
        """Consumers receive inherited capability markers during collection."""

        @declares('filesystem', 'git')
        def workspace() -> None:
            """Fixture opening two boundaries."""

        item = _Item(
            tmp_path, 'unit/test_case.py', {'workspace': (workspace,)}
        )
        pytest_collection_modifyitems(_Config(tmp_path), [item])
        assert item.markers == ['unit', 'filesystem', 'git']

    def test_a_fixture_declaring_nothing_adds_only_scope_marker(
        self, tmp_path: Path
    ) -> None:
        """Plain fixtures add no capability markers."""

        def plain() -> None:
            """Fixture opening nothing."""

        item = _Item(tmp_path, 'unit/test_case.py', {'plain': (plain,)})
        pytest_collection_modifyitems(_Config(tmp_path), [item])
        assert item.markers == ['unit']

    def test_a_path_derived_scope_marker_is_added(
        self, tmp_path: Path
    ) -> None:
        """Component directory items automatically receive the component
        marker."""
        item = _Item(tmp_path, 'integration/component/test_case.py')
        pytest_collection_modifyitems(_Config(tmp_path), [item])
        assert item.markers == ['component']

    def test_a_conflicting_scope_marker_is_rejected(
        self, tmp_path: Path
    ) -> None:
        """Explicit scope markers contradicting the file path fail
        collection."""
        item = _Item(tmp_path, 'unit/test_case.py', markers=('system',))
        config = _Config(tmp_path)
        with pytest.raises(
            pytest.UsageError, match='scope marker must match unit path'
        ):
            pytest_collection_modifyitems(config, [item])

    def test_conflicting_operating_modes_are_rejected(
        self, tmp_path: Path
    ) -> None:
        """Multiple mutually exclusive operating modes fail collection."""
        item = _Item(
            tmp_path, 'unit/test_case.py', markers=('live', 'deployed')
        )
        config = _Config(tmp_path)
        with pytest.raises(
            pytest.UsageError, match='conflicting operating modes'
        ):
            pytest_collection_modifyitems(config, [item])


class TestCapabilityFixtureGraph:
    """Capability propagation follows active and transitive fixture
    definitions."""

    def test_invalid_declaration_names_are_rejected(self) -> None:
        """Modes and unknown labels cannot be passed to declares()."""
        with pytest.raises(ValueError, match='got live, mystery'):
            declares('live', 'mystery')

    def test_only_the_active_fixture_override_authorizes_the_test(
        self, tmp_path: Path
    ) -> None:
        """Shadowed fixture declarations do not leak to overriding
        definitions."""

        @declares('filesystem')
        def parent() -> None:
            """Shadowed fixture."""

        def override() -> None:
            """Active override."""

        item = _Item(
            tmp_path, 'unit/test_case.py', {'workspace': (parent, override)}
        )
        assert capabilities_for_item(item) == frozenset()

    def test_transitive_fixture_dependencies_propagate_capabilities(
        self, tmp_path: Path
    ) -> None:
        """Capabilities propagate across nested fixture dependencies."""

        @declares('filesystem')
        def directory() -> None:
            """Nested provider."""

        def workspace(directory: Any) -> None:
            """Dependent fixture."""
            _ = directory

        item = _Item(
            tmp_path,
            'unit/test_case.py',
            {'directory': (directory,), 'workspace': (workspace,)},
        )
        assert capabilities_for_item(item) == frozenset({'filesystem'})

    def test_optional_parameter_does_not_activate_a_fixture(
        self, tmp_path: Path
    ) -> None:
        """Defaulted parameters not injected by pytest propagate nothing."""

        @declares('filesystem')
        def directory() -> None:
            """Unrequested fixture."""

        def workspace(directory: Any = None) -> None:
            """Fixture with defaulted parameter."""
            _ = directory

        item = _Item(
            tmp_path,
            'unit/test_case.py',
            {'directory': (directory,), 'workspace': (workspace,)},
        )
        item.fixturenames = ('workspace',)
        item._fixtureinfo.name2fixturedefs['workspace'][-1].argnames = ()
        assert capabilities_for_item(item) == frozenset()

    def test_same_name_override_inherits_its_parent_declaration(
        self, tmp_path: Path
    ) -> None:
        """Self-requesting overrides compose with their parent declaration."""

        @declares('filesystem')
        def parent() -> None:
            """Parent provider."""

        @declares('git')
        def workspace(workspace: Any) -> None:
            """Composing override."""
            _ = workspace

        item = _Item(
            tmp_path, 'unit/test_case.py', {'workspace': (parent, workspace)}
        )
        assert capabilities_for_item(item) == frozenset({'filesystem', 'git'})
