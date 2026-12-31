"""Python reference adapter and immutable registry implementing
LanguageAdapter."""

from __future__ import annotations

from pathlib import Path

from returns import io, maybe

from .interfaces import LanguageAdapter

__all__ = [
    'AdapterRegistry',
    'LanguageAdapter',
    'PythonAdapter',
    'default_registry',
]


@io.impure_safe
def _read_utf8_text(path: Path) -> str:
    return path.read_text(encoding='utf-8')


class PythonAdapter:
    """Reference LanguageAdapter implementation for Python source trees."""

    language = 'python'
    file_extensions: tuple[str, ...] = ('.py',)

    def discover_files(self, repo_root: Path) -> io.IOResult[list[str], str]:
        """Discover Python files under src/ and .github/workflows/scripts/."""
        found: list[str] = []
        for root in ('src', '.github/workflows/scripts'):
            base = repo_root / root
            if not base.exists():
                continue
            for path in sorted(base.rglob('*.py')):
                if '__pycache__' not in path.parts:
                    found.append(path.relative_to(repo_root).as_posix())
        return io.IOSuccess(sorted(set(found)))

    def verify_file(
        self, rel_path: str, repo_root: Path
    ) -> io.IOResult[str, str]:
        """Verify file exists and decodes cleanly as UTF-8."""
        target = repo_root / rel_path
        if not target.is_file():
            return io.IOFailure(f'missing file: {rel_path}')
        return (
            _read_utf8_text(target)
            .alt(lambda exc: f'invalid UTF-8 in {rel_path}: {exc}')
            .map(lambda _: rel_path)
        )


class AdapterRegistry:
    """Immutable registry mapping language identifiers to LanguageAdapter
    instances."""

    def __init__(
        self, adapters: dict[str, LanguageAdapter] | None = None
    ) -> None:
        self._adapters: dict[str, LanguageAdapter] = dict(adapters or {})

    def register(self, adapter: LanguageAdapter) -> AdapterRegistry:
        """Return a new registry containing the added adapter."""
        return AdapterRegistry({**self._adapters, adapter.language: adapter})

    def get(self, language: str) -> maybe.Maybe[LanguageAdapter]:
        """Look up a registered adapter by language name without raising
        KeyError."""
        found = self._adapters.get(language)
        if found is None:
            return maybe.Nothing
        return maybe.Some(found)

    def supported_languages(self) -> list[str]:
        """Return sorted registered language names."""
        return sorted(self._adapters.keys())


def default_registry() -> AdapterRegistry:
    """Create a registry pre-populated with the Python reference adapter."""
    return AdapterRegistry().register(PythonAdapter())
