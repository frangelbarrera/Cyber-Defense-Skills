from types import SimpleNamespace

import pytest

from integrations.discovery import DiscoveryError, _target_addresses, discover_endpoints
from integrations.operator_scope import ScopeContract


def _scope(targets: list[str]) -> ScopeContract:
    return ScopeContract.from_payload({
        "scope_id": "discovery-test",
        "mode": "read-only",
        "targets": targets,
        "allowed_ports": [443],
        "active_check": True,
        "active_check_targets": targets,
        "max_seconds": 2,
        "max_concurrency": 1,
    })


def test_discovery_rejects_hostname_before_socket_connect(monkeypatch: pytest.MonkeyPatch) -> None:
    attempted: list[object] = []

    def forbidden_connect(*args: object, **kwargs: object) -> None:
        attempted.append((args, kwargs))
        raise AssertionError("network access is forbidden in this test")

    monkeypatch.setattr("integrations.discovery.socket.create_connection", forbidden_connect)

    with pytest.raises(DiscoveryError) as exc_info:
        discover_endpoints(_scope(["scanner.example"]))

    assert exc_info.value.code == "DISCOVERY_IP_TARGET_REQUIRED"
    assert attempted == []


def test_discovery_expands_only_explicit_ip_cidrs() -> None:
    scope = SimpleNamespace(targets=["192.0.2.0/30", "2001:db8::1"])

    assert _target_addresses(scope) == ["192.0.2.1", "192.0.2.2", "2001:db8::1"]


def test_discovery_rejects_default_route() -> None:
    with pytest.raises(DiscoveryError) as exc_info:
        _target_addresses(SimpleNamespace(targets=["0.0.0.0/0"]))

    assert exc_info.value.code == "DISCOVERY_NETWORK_TOO_BROAD"
