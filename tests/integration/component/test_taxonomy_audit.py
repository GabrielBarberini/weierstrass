"""The test tree conforms to the four-dimensional taxonomy and network
guard."""

from __future__ import annotations

import socket
from pathlib import Path

import pytest

from tests.conftest import (
    _deployed_hosts,
    _resolved_addresses,
    _validate_outbound,
)
from tests.support.architecture import audit_test_tree

pytestmark = [pytest.mark.conformance, pytest.mark.filesystem]

TESTS_ROOT = Path(__file__).resolve().parents[2]


def test_test_tree_has_no_taxonomy_violations() -> None:
    """Every module declares scope, intent, capabilities, and expected
    behavior."""
    violations = audit_test_tree(TESTS_ROOT)

    assert not violations, '\n'.join(
        ['Test taxonomy violations:', *violations]
    )


class TestHermeticNetworkGuard:
    """Outbound traffic is refused before it can leave the host."""

    @pytest.mark.socket
    def test_two_argument_sendto_refuses_a_remote_destination(self) -> None:
        """The common overload validates its destination tuple."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            with pytest.raises(AssertionError, match='remote network'):
                sock.sendto(b'x', ('203.0.113.1', 53))
        finally:
            sock.close()

    @pytest.mark.socket
    def test_three_argument_sendto_refuses_a_remote_destination(self) -> None:
        """The flags overload inspects the trailing destination argument."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            with pytest.raises(AssertionError, match='remote network'):
                sock.sendto(b'x', 0, ('203.0.113.1', 53))
        finally:
            sock.close()

    @pytest.mark.socket
    def test_three_argument_sendto_allows_a_loopback_destination(self) -> None:
        """Loopback datagrams remain permitted under the flags overload."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(('127.0.0.1', 0))
        try:
            assert sock.sendto(b'x', 0, receiver.getsockname()) == 1
        finally:
            sock.close()
            receiver.close()

    @pytest.mark.socket
    def test_sendmsg_refuses_a_remote_destination(self) -> None:
        """The fourth-argument destination tuple in sendmsg is checked."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            with pytest.raises(AssertionError, match='remote network'):
                sock.sendmsg([b'x'], [], 0, ('203.0.113.1', 53))
        finally:
            sock.close()

    @pytest.mark.socket
    def test_sendmsg_allows_a_loopback_destination(self) -> None:
        """Loopback datagrams remain allowed through sendmsg."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        receiver.bind(('127.0.0.1', 0))
        try:
            assert sock.sendmsg([b'x'], [], 0, receiver.getsockname()) == 1
        finally:
            sock.close()
            receiver.close()

    @pytest.mark.socket
    def test_remote_connection_is_refused_before_contact(self) -> None:
        """A routable address is refused before contacting the network."""
        with socket.socket() as client:
            with pytest.raises(AssertionError, match='remote network'):
                client.connect(('203.0.113.1', 443))

    @pytest.mark.socket
    def test_connect_ex_refuses_a_remote_destination(self) -> None:
        """The error-returning connect_ex variant enforces the same guard."""
        with socket.socket() as client:
            with pytest.raises(AssertionError, match='remote network'):
                client.connect_ex(('203.0.113.1', 443))

    @pytest.mark.socket
    def test_connect_ex_allows_a_loopback_destination(self) -> None:
        """Loopback listeners remain reachable through connect_ex."""
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        client = socket.socket()
        try:
            assert client.connect_ex(listener.getsockname()) == 0
        finally:
            client.close()
            listener.close()

    @pytest.mark.socket
    @pytest.mark.parametrize(
        'resolver',
        ['getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'gethostbyaddr'],
    )
    def test_every_resolver_entry_point_refuses_a_remote_name(
        self, resolver: str
    ) -> None:
        """DNS resolution cannot leak through direct resolver calls."""
        resolver_fn = getattr(socket, resolver)
        with pytest.raises(AssertionError, match='name resolution'):
            resolver_fn('example.com')

    @pytest.mark.socket
    def test_a_hostname_is_refused_before_the_resolver_runs(self) -> None:
        """create_connection refuses remote hostnames before DNS lookup."""
        with pytest.raises(AssertionError, match='name resolution'):
            socket.create_connection(('example.com', 443))

    @pytest.mark.socket
    def test_loopback_name_resolution_remains_available(self) -> None:
        """Localhost resolution stays usable in hermetic mode."""
        assert socket.gethostbyname('localhost')

    @pytest.mark.socket
    def test_keyword_host_is_refused_by_the_resolver_guard(self) -> None:
        """Keyword host arguments are inspected identically to positional
        ones."""
        with pytest.raises(AssertionError, match='name resolution'):
            socket.getaddrinfo(host='example.com', port=443)

    @pytest.mark.socket
    def test_keyword_address_is_refused_by_create_connection(self) -> None:
        """Keyword address arguments to create_connection are guarded."""
        with pytest.raises(AssertionError, match='name resolution'):
            socket.create_connection(address=('example.com', 443))

    @pytest.mark.socket
    @pytest.mark.parametrize('wildcard', ['0.0.0.0', '::'])  # noqa: S104
    def test_a_wildcard_bind_address_stays_resolvable(
        self, wildcard: str
    ) -> None:
        """Unspecified wildcard bind addresses stay resolvable for local
        servers."""
        assert socket.getaddrinfo(wildcard, 0)


class TestDeployedEgressBoundary:
    """A deployed contract reaches only explicitly configured endpoints."""

    def test_configured_endpoints_become_the_permitted_hosts(
        self, monkeypatch: object
    ) -> None:
        """Permitted hosts come strictly from
        WEIERSTRASS_DEPLOYED_ENDPOINTS."""
        mp = monkeypatch
        assert isinstance(mp, pytest.MonkeyPatch)
        mp.setenv(
            'WEIERSTRASS_DEPLOYED_ENDPOINTS',
            'https://service-a.internal:8443, service-b.internal:9000',
        )
        assert _deployed_hosts() == {
            'service-a.internal',
            'service-b.internal',
        }

    def test_an_unconfigured_endpoint_grants_nothing(
        self, monkeypatch: object
    ) -> None:
        """Missing configuration grants zero outbound host allowances."""
        mp = monkeypatch
        assert isinstance(mp, pytest.MonkeyPatch)
        mp.delenv('WEIERSTRASS_DEPLOYED_ENDPOINTS', raising=False)
        assert _deployed_hosts() == set()

    def test_a_public_destination_is_refused_for_a_deployed_contract(
        self,
    ) -> None:
        """Configured endpoints do not authorize arbitrary public
        destinations."""
        with pytest.raises(AssertionError, match='remote network'):
            _validate_outbound(('203.0.113.1', 443), {'service-a.internal'})

    def test_a_configured_destination_is_permitted(self) -> None:
        """Explicitly configured deployed destinations stay reachable."""
        _validate_outbound(
            ('service-a.internal', 8443), {'service-a.internal'}
        )

    def test_addresses_behind_an_authorized_name_are_carried_forward(
        self,
    ) -> None:
        """Resolved addresses for authorized names are recorded cleanly."""
        answer = [(2, 1, 6, '', ('10.0.1.7', 8443))]
        assert _resolved_addresses('getaddrinfo', answer) == {'10.0.1.7'}
