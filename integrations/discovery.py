"""Policy-bounded, read-only TCP endpoint discovery.

This module opens only TCP connections to explicitly scoped IP addresses. It
rejects hostnames so DNS resolution cannot redirect an approved name to an
address outside the scope. It never sends application payloads, reads banners,
follows routes, or performs recursive discovery.
"""
from __future__ import annotations

import ipaddress
import socket
import time
from typing import Any

from integrations.operator_scope import ScopeContract, ensure_active_discovery_approval, ensure_mode

_MAX_ADDRESSES = 256
_MAX_RESULTS = 256 * 64
_DEFAULT_CONNECT_SECONDS = 1.0


class DiscoveryError(ValueError):
    """Typed discovery failure."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def _target_addresses(scope: ScopeContract) -> list[str]:
    addresses: list[str] = []
    for target in scope.targets:
        try:
            network = ipaddress.ip_network(target, strict=False)
        except ValueError:
            raise DiscoveryError(
                "DISCOVERY_IP_TARGET_REQUIRED",
                "TCP discovery requires explicitly scoped IP addresses or CIDRs; hostnames are not resolved",
                {"target": target[:128]},
            ) from None
        if network.prefixlen == 0:
            raise DiscoveryError(
                "DISCOVERY_NETWORK_TOO_BROAD",
                "0.0.0.0/0 and ::/0 are never valid discovery targets",
            )
        iterator = (
            [network.network_address]
            if network.prefixlen == network.max_prefixlen
            else network.hosts()
        )
        for address in iterator:
            value = str(address)
            if value not in addresses:
                addresses.append(value)
            if len(addresses) >= _MAX_ADDRESSES:
                return addresses
    return addresses


def discover_endpoints(scope: ScopeContract) -> dict[str, Any]:
    """Attempt bounded TCP connects to explicitly scoped IPs; return metadata only."""
    ensure_mode(scope, "read-only", "discover_endpoints")
    if not scope.targets:
        raise DiscoveryError("DISCOVERY_TARGETS_REQUIRED", "discovery requires at least one scoped target")
    if not scope.allowed_ports:
        raise DiscoveryError("DISCOVERY_PORTS_REQUIRED", "discovery requires at least one scoped port")
    addresses = _target_addresses(scope)
    # Discovery is active for every environment, not only OT/ICS. Every
    # address must be explicitly approved in the per-call scope.
    for address in addresses:
        ensure_active_discovery_approval(scope, address, "discover_endpoints")

    started = time.monotonic()
    deadline = started + min(scope.max_seconds, 300)
    results: list[dict[str, Any]] = []
    counts = {"open": 0, "closed": 0, "timeout": 0}
    for address in addresses:
        for port in scope.allowed_ports:
            if time.monotonic() >= deadline:
                return {
                    "status": "ok",
                    "kind": "endpoint-discovery",
                    "results": results,
                    "counts": counts,
                    "truncated": True,
                    "truncation_reason": "scope_max_seconds",
                    "addresses_considered": len(addresses),
                    "ports_considered": len(scope.allowed_ports),
                    "note": "TCP connect result only; no banner, payload, recursion or route discovery",
                }
            remaining = max(0.05, min(_DEFAULT_CONNECT_SECONDS, deadline - time.monotonic()))
            entry = {"host": address, "port": port}
            try:
                with socket.create_connection((address, port), timeout=remaining):
                    state = "open"
            except socket.timeout:
                state = "timeout"
            except (ConnectionRefusedError, ConnectionResetError, OSError):
                state = "closed"
            entry["state"] = state
            counts[state] += 1
            results.append(entry)
    return {
        "status": "ok",
        "kind": "endpoint-discovery",
        "results": results[:_MAX_RESULTS],
        "counts": counts,
        "truncated": len(results) > _MAX_RESULTS,
        "addresses_considered": len(addresses),
        "ports_considered": len(scope.allowed_ports),
        "note": "TCP connect result only; no banner, payload, recursion or route discovery",
    }
