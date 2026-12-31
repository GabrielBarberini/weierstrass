"""Collection-phase hermetic network guard proof via isolated pytest
subprocesses."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.conformance,
    pytest.mark.filesystem,
    pytest.mark.subprocess,
]

TESTS_ROOT = Path(__file__).resolve().parents[2]
CONFTEST_SOURCES = (
    Path('__init__.py'),
    Path('conftest.py'),
    Path('support/__init__.py'),
    Path('support/architecture.py'),
    Path('support/capabilities.py'),
)


def _run_isolated(
    tmp_path: Path, module_body: str
) -> subprocess.CompletedProcess[str]:
    tests_dir = tmp_path / 'tests'
    for relative in CONFTEST_SOURCES:
        destination = tests_dir / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(TESTS_ROOT / relative, destination)
    probe = tests_dir / 'unit' / 'test_probe.py'
    probe.parent.mkdir(parents=True, exist_ok=True)
    probe.write_text(module_body, encoding='utf-8')
    return subprocess.run(
        [
            sys.executable,
            '-m',
            'pytest',
            'tests',
            '-q',
            '-p',
            'no:cacheprovider',
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
        shell=False,
    )


def test_module_scope_resolution_is_refused_during_collection(
    tmp_path: Path,
) -> None:
    """Import-time DNS resolution fails before contacting the network."""
    result = _run_isolated(
        tmp_path,
        '"""Probe."""\n'
        'import socket\n'
        'socket.getaddrinfo("example.com", 443)\n'
        'def test_never_reached():\n'
        '    """Collection aborts before test execution."""\n'
        '    assert True\n',
    )

    assert result.returncode != 0
    assert 'forbidden while collecting' in result.stdout + result.stderr


def test_module_scope_connection_is_refused_during_collection(
    tmp_path: Path,
) -> None:
    """Import-time outbound connect fails before leaving the host."""
    result = _run_isolated(
        tmp_path,
        '"""Probe."""\n'
        'import socket\n'
        'socket.socket().connect(("203.0.113.1", 443))\n'
        'def test_never_reached():\n'
        '    """Collection aborts before test execution."""\n'
        '    assert True\n',
    )

    assert result.returncode != 0
    assert 'forbidden while collecting' in result.stdout + result.stderr


def test_collection_guard_is_removed_before_tests_run(tmp_path: Path) -> None:
    """The collection-to-fixture handoff leaves loopback binds usable."""
    result = _run_isolated(
        tmp_path,
        '"""Probe."""\n'
        'import socket\n'
        'import pytest\n'
        'pytestmark = pytest.mark.socket\n'
        'def test_loopback_bind_still_works():\n'
        '    """A local socket binds normally during execution."""\n'
        '    sock = socket.socket()\n'
        '    sock.bind(("127.0.0.1", 0))\n'
        '    assert sock.getsockname()[0] == "127.0.0.1"\n'
        '    sock.close()\n',
    )

    assert result.returncode == 0, result.stdout + result.stderr
