"""Root pytest configuration: import path, taxonomy hooks, and network guard.

Remote network access is refused unconditionally during collection and during
hermetic test execution. Only ``live`` tests are exempt; ``deployed`` tests
may reach hosts configured explicitly in ``WEIERSTRASS_DEPLOYED_ENDPOINTS``.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pytest

from tests.support.architecture import MODES, SCOPES, scope_for_path
from tests.support.capabilities import capabilities_for_item

_REPO_ROOT = Path(__file__).resolve().parents[1]
_CONTRACT_ROOT = Path(
    os.environ.get('WEIERSTRASS_CONTRACT_ROOT', str(_REPO_ROOT))
)
_SCRIPTS_DIR = _CONTRACT_ROOT / '.github' / 'workflows' / 'scripts'
if _SCRIPTS_DIR.is_dir() and str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

_OUTBOUND_OPERATIONS = ('connect', 'connect_ex', 'sendto', 'sendmsg')
_ADDRESS_POSITIONS = {
    'connect': 0,
    'connect_ex': 0,
    'bind': 0,
    'sendto': 1,
    'sendmsg': 3,
}
_LIVE_MODE = 'live'
_DEPLOYED_MODE = 'deployed'
_DEPLOYED_ENDPOINTS_VAR = 'WEIERSTRASS_DEPLOYED_ENDPOINTS'
_RESOLVERS = (
    'getaddrinfo',
    'gethostbyname',
    'gethostbyname_ex',
    'gethostbyaddr',
    'getnameinfo',
    'create_connection',
)
_HOST_KEYWORDS = ('host', 'address', 'sockaddr')
_COLLECTION_PATCHES: list[tuple[object, str, object]] = []


def _is_loopback(address: Any) -> bool:
    """Return whether address refers to loopback or an unspecified local bind
    address."""
    if not isinstance(address, tuple) or not address:
        return False
    try:
        parsed = ipaddress.ip_address(address[0])
    except ValueError:
        return address[0] in {'localhost', ''}
    return parsed.is_loopback or parsed.is_unspecified


def _destination_of(
    name: str, args: tuple[Any, ...]
) -> tuple[Any, ...] | None:
    """Return the destination tuple from an outbound socket call, if
    present."""
    if name == 'sendto':
        tail = args[-1] if args else None
        return tail if isinstance(tail, tuple) else None
    index = _ADDRESS_POSITIONS[name]
    if len(args) <= index:
        return None
    candidate = args[index]
    return candidate if isinstance(candidate, tuple) else None


def _host_of(args: tuple[Any, ...], kwargs: dict[str, Any]) -> Any:
    """Return the host targeted by a resolver call, positional or keyword."""
    host = args[0] if args else None
    if host is None:
        for keyword in _HOST_KEYWORDS:
            if keyword in kwargs:
                host = kwargs[keyword]
                break
    if isinstance(host, tuple):
        host = host[0] if host else None
    return host


def _deployed_hosts() -> set[str]:
    """Return hosts authorized explicitly via
    WEIERSTRASS_DEPLOYED_ENDPOINTS."""
    raw = os.environ.get(_DEPLOYED_ENDPOINTS_VAR, '')
    hosts: set[str] = set()
    for item in raw.split(','):
        value = item.strip()
        if not value:
            continue
        parsed = urlparse(value if '//' in value else f'//{value}')
        if parsed.hostname:
            hosts.add(parsed.hostname)
    return hosts


def _resolved_addresses(name: str, answer: Any) -> set[str]:
    """Extract literal IP strings returned by an authorized resolver call."""
    try:
        if name == 'gethostbyname':
            return {answer} if isinstance(answer, str) else set()
        if name in ('gethostbyname_ex', 'gethostbyaddr'):
            return set(answer[2])
        if name == 'getaddrinfo':
            return {entry[4][0] for entry in answer if entry[4]}
    except (IndexError, TypeError):
        return set()
    return set()


def _validate_outbound(address: tuple[Any, ...], permitted: set[str]) -> None:
    """Reject outbound connections outside loopback and authorized deployed
    hosts."""
    if _is_loopback(address) or address[0] in permitted:
        return
    raise AssertionError(
        'remote network connections are forbidden in hermetic tests; '
        'declare live mode, or deployed mode with '
        'WEIERSTRASS_DEPLOYED_ENDPOINTS, '
        'if the call is intended'
    )


def _install_guard(target: object, name: str, guarded: Any) -> None:
    original = getattr(target, name, None)
    if original is None:
        return
    _COLLECTION_PATCHES.append((target, name, original))
    setattr(target, name, guarded(original))


def pytest_collection(session: Any) -> None:
    """Refuse remote socket and DNS access unconditionally while importing test
    modules."""
    _ = session

    def outbound(name: str) -> Any:
        def guarded(original: Any) -> Any:
            def wrapper(sock: Any, *args: Any, **kwargs: Any) -> Any:
                destination = _destination_of(name, args)
                if destination is not None and not _is_loopback(destination):
                    raise AssertionError(
                        'remote network connections are forbidden '
                        'while collecting tests'
                    )
                return original(sock, *args, **kwargs)

            return wrapper

        return guarded

    def resolution(original: Any) -> Any:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            host = _host_of(args, kwargs)
            if host not in (None, '', 'localhost') and not _is_loopback(
                (host, 0)
            ):
                raise AssertionError(
                    'remote network name resolution is forbidden '
                    'while collecting tests'
                )
            return original(*args, **kwargs)

        return wrapper

    for name in _OUTBOUND_OPERATIONS:
        _install_guard(socket.socket, name, outbound(name))
    for name in _RESOLVERS:
        _install_guard(socket, name, resolution)


def pytest_collection_finish(session: Any) -> None:
    """Remove collection-phase guards before per-test fixtures take over."""
    _ = session
    while _COLLECTION_PATCHES:
        target, name, original = _COLLECTION_PATCHES.pop()
        setattr(target, name, original)


def pytest_collection_modifyitems(config: Any, items: list[Any]) -> None:
    """Attach path-derived scope markers and fixture-inherited capability
    markers."""
    tests_root = Path(config.rootpath) / 'tests'
    for item in items:
        scope = scope_for_path(Path(str(item.fspath)), tests_root)
        if scope is None:
            raise pytest.UsageError(
                f'{item.nodeid}: test path is outside the taxonomy'
            )
        modes = {mark.name for mark in item.iter_markers()} & MODES
        if len(modes) > 1:
            raise pytest.UsageError(
                f'{item.nodeid}: conflicting operating modes {sorted(modes)}'
            )
        conflicting = (
            {mark.name for mark in item.iter_markers()} & SCOPES
        ) - {scope}
        if conflicting:
            raise pytest.UsageError(
                f'{item.nodeid}: scope marker must match {scope} path'
            )
        item.add_marker(scope)
        for capability in sorted(capabilities_for_item(item)):
            item.add_marker(capability)


def _make_outbound_guard(original: Any, name: str, permitted: set[str]) -> Any:
    def guarded(sock: Any, *args: Any, **kwargs: Any) -> Any:
        destination = _destination_of(name, args)
        if destination is not None:
            _validate_outbound(destination, permitted)
        return original(sock, *args, **kwargs)

    return guarded


def _make_resolver_guard(original: Any, name: str, permitted: set[str]) -> Any:
    def guarded(*args: Any, **kwargs: Any) -> Any:
        host = _host_of(args, kwargs)
        authorized = host in permitted
        if (
            host not in (None, '', 'localhost')
            and not authorized
            and not _is_loopback((host, 0))
        ):
            raise AssertionError(
                'remote network name resolution is forbidden in hermetic '
                'tests; '
                'declare live mode, or deployed mode with '
                'WEIERSTRASS_DEPLOYED_ENDPOINTS, '
                'if the call is intended'
            )
        answer = original(*args, **kwargs)
        if authorized:
            permitted.update(_resolved_addresses(name, answer))
        return answer

    return guarded


@pytest.fixture(autouse=True)
def deny_remote_network(request: Any, monkeypatch: Any) -> None:
    """Refuse outbound sockets and DNS outside loopback and authorized deployed
    hosts."""
    modes = {mark.name for mark in request.node.iter_markers()}
    if _LIVE_MODE in modes:
        return
    permitted = _deployed_hosts() if _DEPLOYED_MODE in modes else set()
    for resolver in _RESOLVERS:
        original = getattr(socket, resolver, None)
        if original is not None:
            monkeypatch.setattr(
                socket,
                resolver,
                _make_resolver_guard(original, resolver, permitted),
            )
    for name in _OUTBOUND_OPERATIONS:
        original = getattr(socket.socket, name, None)
        if original is not None:
            monkeypatch.setattr(
                socket.socket,
                name,
                _make_outbound_guard(original, name, permitted),
            )
