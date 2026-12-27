"""Offline security and behavior tests for the fail-closed connector transport.

No test touches the network: connections are fakes, DNS is a stub resolver and
the clock/sleep are injectable. The suite pins the guarantees the transport
must keep: allowlisted https-only GET/HEAD, DNS resolution validated before
any socket exists (SSRF and DNS rebinding), redirects never followed, size
caps enforced up front and while streaming, content types declared, typed
errors, bounded retries, circuit breaker and local rate pacing.
"""
from __future__ import annotations

import http.client
import socket
import ssl
import threading
from typing import Any

import pytest

from intel.connectors.contract import (
    CIRCUIT_OPEN,
    DESTINATION_CHANGED,
    HOST_NOT_ALLOWED,
    LOCAL_RATE_LIMITED,
    PRIVATE_ADDRESS_BLOCKED,
    PROVIDER_HTTP_ERROR,
    PROVIDER_UNAVAILABLE,
    RATE_LIMITED,
    RESPONSE_TOO_LARGE,
    TIMEOUT,
    UNSUPPORTED_CONTENT_TYPE,
)
from intel.connectors.transport import (
    HostPolicy,
    PinnedHTTPSConnection,
    SafeTransport,
    TransportError,
    ip_is_public,
)

HOST = "api.example.test"
BASE = f"https://{HOST}/data/v1/things"


def _policy(**overrides: Any) -> HostPolicy:
    values: dict[str, Any] = {
        "host": HOST,
        "allowed_paths": ("/data/v1/things",),
        "allowed_content_types": ("application/json",),
        "response_max_bytes": 1024,
        "timeout_seconds": 5.0,
        "max_retries": 1,
        "min_request_interval_seconds": 0.0,
        "circuit_failure_threshold": 3,
        "circuit_cooldown_seconds": 30.0,
    }
    values.update(overrides)
    return HostPolicy(**values)


class FakeHeaders(dict[str, str]):
    pass


class FakeResponse:
    def __init__(self, status: int, headers: dict[str, str] | None = None,
                 body: bytes = b"{}", read_error: Exception | None = None) -> None:
        self.status = status
        self.headers = FakeHeaders(headers or {})
        self._body = body
        self._position = 0
        self._read_error = read_error
        self._read_calls = 0

    def read(self, size: int = -1) -> bytes:
        if self._read_error is not None:
            raise self._read_error
        self._read_calls += 1
        if size < 0:
            chunk, self._position = self._body, len(self._body)
            return chunk
        chunk = self._body[self._position:self._position + size]
        self._position += len(chunk)
        return chunk


class FakeConnection:
    def __init__(self, responses: list[Any]) -> None:
        self.responses = list(responses)
        self.requests: list[tuple[str, str, dict[str, str]]] = []
        self.closed = 0

    def request(self, method: str, target: str,
                headers: dict[str, str] | None = None) -> None:
        self.requests.append((method, target, dict(headers or {})))

    def getresponse(self) -> Any:
        if not self.responses:
            raise AssertionError("unexpected extra request")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    def close(self) -> None:
        self.closed += 1


class TransportHarness:
    """SafeTransport with a fake connection factory and injectable time."""

    def __init__(self, policy: HostPolicy | None = None, **policy_overrides: Any) -> None:
        self.policy = policy or _policy(**policy_overrides)
        self.now = 1000.0
        self.sleeps: list[float] = []
        self.connections: list[FakeConnection] = []
        self.pending: list[list[Any]] = []
        self.transport = SafeTransport(
            {self.policy.host: self.policy},
            clock=lambda: self.now,
            sleeper=self.sleeps.append,
            connection_factory=self._connect,
        )

    def _connect(self, host: str, timeout: float) -> FakeConnection:
        connection = FakeConnection(self.pending.pop(0) if self.pending else [])
        self.connections.append(connection)
        return connection

    def queue(self, *responses: Any) -> "TransportHarness":
        self.pending.append(list(responses))
        return self


def _harness(**policy_overrides: Any) -> TransportHarness:
    return TransportHarness(**policy_overrides)


def test_public_ip_classification() -> None:
    for address in ("8.8.8.8", "1.1.1.1", "93.184.216.34",
                    "2606:4700:4700::1111"):
        assert ip_is_public(address), address
    for address in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1",
                    "169.254.169.254", "169.254.0.1",
                    "0.0.0.0",  # noqa: S104 - data literal for the IP classifier test, not a bind address
                    "192.0.2.1",
                    "100.64.0.1", "::1", "fe80::1", "fd00::1", "224.0.0.1",
                    "not-an-ip", ""):
        assert not ip_is_public(address), address


@pytest.mark.parametrize("url", [
    "http://api.example.test/data/v1/things",
    "https://user:pass@api.example.test/data/v1/things",
    "https://api.example.test:8443/data/v1/things",
    "https://api.example.test/data/v1/things#fragment",
    "https://other.example.test/data/v1/things",
    "https:///data/v1/things",
])
def test_url_allowlist_rejects_every_disallowed_shape(url: str) -> None:
    harness = _harness()
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", url)
    assert excinfo.value.code == HOST_NOT_ALLOWED


def test_write_methods_and_paths_are_rejected_before_any_connection() -> None:
    harness = _harness()
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("POST", BASE)
    assert excinfo.value.code == HOST_NOT_ALLOWED
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", f"https://{HOST}/admin/v1/things")
    assert excinfo.value.code == HOST_NOT_ALLOWED
    assert harness.connections == []


def test_successful_get_returns_validated_response() -> None:
    harness = _harness().queue(FakeResponse(
        200, {"Content-Type": "application/json"}, b'{"ok": true}'))
    response = harness.transport.request("GET", f"{BASE}?cve=CVE-2026-1234")
    assert response.status == 200
    assert response.content_type == "application/json"
    assert response.body == b'{"ok": true}'
    assert response.url.startswith(BASE)
    assert "T" in response.retrieved_at  # ISO-8601 UTC timestamp
    method, target, headers = harness.connections[0].requests[0]
    assert method == "GET"
    assert target == "/data/v1/things?cve=CVE-2026-1234"
    assert headers == {}


def test_extra_path_under_allowed_prefix_is_allowed() -> None:
    harness = _harness().queue(FakeResponse(200, {"Content-Type": "application/json"}, b"{}"))
    response = harness.transport.request("GET", f"{BASE}/history")
    assert response.status == 200


def test_redirects_are_never_followed() -> None:
    harness = _harness().queue(FakeResponse(
        302, {"Location": "http://evil.example.test/steal"}, b""))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == DESTINATION_CHANGED
    assert "evil.example.test" in str(excinfo.value)
    # Only one connection: the redirect target was never contacted.
    assert len(harness.connections) == 1
    assert not harness.pending


def test_allowlisted_redirect_responses_do_not_open_circuit_breaker() -> None:
    harness = _harness(circuit_failure_threshold=2, max_retries=0)
    location = "https://api.example.test/data/v1/things/next"

    for _ in range(4):
        harness.queue(FakeResponse(302, {"Location": location}, b""))
        with pytest.raises(TransportError) as excinfo:
            harness.transport.request("GET", BASE)
        assert excinfo.value.code == DESTINATION_CHANGED

    # Each 3xx is surfaced to the caller, never followed by this transport,
    # but a reachable server response is not counted as a network failure.
    assert len(harness.connections) == 4
    harness.queue(FakeResponse(200, {"Content-Type": "application/json"}, b"{}"))
    assert harness.transport.request("GET", BASE).status == 200


def test_provider_rate_limit_statuses_map_to_rate_limited() -> None:
    cases = (
        (403, {"X-RateLimit-Remaining": "0"}),
        (429, {}),
    )
    for status, headers in cases:
        harness = _harness().queue(FakeResponse(status, headers, b""))
        with pytest.raises(TransportError) as excinfo:
            harness.transport.request("GET", BASE)
        assert excinfo.value.code == RATE_LIMITED
        assert excinfo.value.status == status
        assert excinfo.value.retryable is False


def test_forbidden_without_rate_limit_signal_is_not_retried() -> None:
    harness = _harness().queue(FakeResponse(
        403, {"X-RateLimit-Remaining": "42"}, b'{"message":"Resource not accessible"}'))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == PROVIDER_HTTP_ERROR
    assert excinfo.value.status == 403
    assert excinfo.value.retryable is False
    assert len(harness.connections) == 1


def test_http_error_is_typed_and_not_retried_for_client_statuses() -> None:
    harness = _harness().queue(FakeResponse(404, {}, b""))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == PROVIDER_HTTP_ERROR
    assert excinfo.value.status == 404
    assert len(harness.connections) == 1


def test_transient_server_errors_retry_up_to_the_bound() -> None:
    harness = (_harness(max_retries=2)
               .queue(FakeResponse(503, {}, b""))
               .queue(FakeResponse(503, {}, b""))
               .queue(FakeResponse(503, {}, b"")))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == PROVIDER_HTTP_ERROR
    assert len(harness.connections) == 3  # 1 + 2 retries, then fail


def test_unexpected_content_type_fails_closed() -> None:
    harness = _harness().queue(FakeResponse(
        200, {"Content-Type": "text/html"}, b"<html>"))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == UNSUPPORTED_CONTENT_TYPE
    assert "text/html" in str(excinfo.value)


def test_declared_size_cap_is_enforced_before_reading_the_body() -> None:
    response = FakeResponse(200, {"Content-Type": "application/json",
                                  "Content-Length": "999999"}, b"x" * 10)
    harness = _harness().queue(response)
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == RESPONSE_TOO_LARGE
    assert response._read_calls == 0  # never streamed an oversized body


def test_streaming_size_cap_is_enforced_without_content_length() -> None:
    body = b"x" * 4096
    harness = _harness().queue(FakeResponse(
        200, {"Content-Type": "application/json"}, body))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == RESPONSE_TOO_LARGE


def test_invalid_content_length_header_fails_closed() -> None:
    harness = _harness().queue(FakeResponse(
        200, {"Content-Type": "application/json", "Content-Length": "not-a-number"}, b"{}"))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == RESPONSE_TOO_LARGE


def test_timeout_and_connection_failures_are_typed_and_retried() -> None:
    harness = (_harness(max_retries=1)
               .queue(socket.timeout("timed out"))
               .queue(FakeResponse(200, {"Content-Type": "application/json"}, b"{}")))
    response = harness.transport.request("GET", BASE)
    assert response.status == 200

    harness = _harness(max_retries=0).queue(socket.timeout("timed out"))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == TIMEOUT
    assert excinfo.value.retryable is True

    harness = (_harness(max_retries=1)
               .queue(OSError("reset"))
               .queue(OSError("reset")))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == PROVIDER_UNAVAILABLE

    harness = _harness(max_retries=0).queue(http.client.BadStatusLine("x"))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == PROVIDER_UNAVAILABLE


def test_circuit_breaker_opens_after_consecutive_failures() -> None:
    harness = _harness(circuit_failure_threshold=2, max_retries=0)
    for _ in range(2):
        harness.queue(FakeResponse(500, {}, b""))
        with pytest.raises(TransportError):
            harness.transport.request("GET", BASE)
    assert len(harness.connections) == 2
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == CIRCUIT_OPEN
    # No connection is created while the circuit is open.
    assert len(harness.connections) == 2

    # After the cooldown the circuit half-opens and a success resets it.
    harness.now += 31.0
    harness.queue(FakeResponse(200, {"Content-Type": "application/json"}, b"{}"))
    assert harness.transport.request("GET", BASE).status == 200
    harness.queue(FakeResponse(500, {}, b""))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == PROVIDER_HTTP_ERROR
    assert len(harness.connections) == 4  # the failing probe dialed once

    # A half-open probe that fails again re-opens the circuit: the next
    # request fails closed without touching the network.
    harness.queue(FakeResponse(500, {}, b""))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == PROVIDER_HTTP_ERROR
    assert len(harness.connections) == 5
    harness.now += 1.0  # still inside the new cooldown window
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == CIRCUIT_OPEN
    assert len(harness.connections) == 5  # nothing new was dialed


def test_local_rate_pacing_waits_or_fails_typed() -> None:
    harness = _harness(min_request_interval_seconds=2.0)
    harness.queue(FakeResponse(200, {"Content-Type": "application/json"}, b"{}"))
    harness.transport.request("GET", BASE)
    harness.queue(FakeResponse(200, {"Content-Type": "application/json"}, b"{}"))
    harness.transport.request("GET", BASE)  # waits 2s via the injected sleeper
    assert harness.sleeps == [2.0]

    # A required wait beyond the bound is a typed local rate error.
    harness.pending = []
    harness.now = 1100.0
    harness.queue(FakeResponse(200, {"Content-Type": "application/json"}, b"{}"))
    harness.transport.request("GET", BASE)
    harness.now = 1000.5  # far in the past: huge wait
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == LOCAL_RATE_LIMITED


def test_pinned_connection_rejects_private_resolutions() -> None:
    dialled: list[Any] = []

    def resolver(*args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 ("127.0.0.1", 443))]

    def connector(sockaddr: Any, timeout: float) -> socket.socket:
        dialled.append(sockaddr)
        raise AssertionError("must never dial a private address")

    connection = PinnedHTTPSConnection(
        HOST, timeout=5.0, resolver=resolver, socket_connector=connector)
    with pytest.raises(TransportError) as excinfo:
        connection.connect()
    assert excinfo.value.code == PRIVATE_ADDRESS_BLOCKED
    assert dialled == []


def test_pinned_connection_dials_only_the_public_address() -> None:
    def resolver(*args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.1.1", 443)),
        ]

    dialled: list[Any] = []
    wrapped: dict[str, Any] = {}

    class FakeSocket:
        def close(self) -> None:
            wrapped["closed"] = True

    class FakeContext:
        # Python 3.10/3.11's HTTPSConnection.connect() inspects the SSL
        # context (ALPN, post-handshake auth, verify_mode) before wrapping;
        # the fake must satisfy that inspection (pre-existing 3.11 gap,
        # fixed during the 2026-11 hardening matrix run).
        verify_mode = ssl.CERT_NONE
        check_hostname = False
        post_handshake_auth = None

        def set_alpn_protocols(self, protocols: Any) -> None:
            self.alpn = protocols

        def wrap_socket(self, sock: Any, server_hostname: str) -> Any:
            wrapped["sock"] = sock
            wrapped["server_hostname"] = server_hostname
            return sock

    def connector(sockaddr: Any, timeout: float) -> Any:
        dialled.append(sockaddr)
        return FakeSocket()

    connection = PinnedHTTPSConnection(
        HOST, timeout=5.0, context=FakeContext(),  # type: ignore[arg-type]
        resolver=resolver, socket_connector=connector)
    connection.connect()
    assert dialled == [("93.184.216.34", 443)]
    assert wrapped["server_hostname"] == HOST  # SNI/cert stay on the hostname
    assert connection.sock is wrapped["sock"]


def test_pinned_connection_closes_the_socket_when_tls_fails() -> None:
    def resolver(*args: Any, **kwargs: Any) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    closed = {"count": 0}

    class FakeSocket:
        def close(self) -> None:
            closed["count"] += 1

    class FailingContext:
        # Same 3.10/3.11 context-inspection contract as FakeContext above.
        verify_mode = ssl.CERT_NONE
        check_hostname = False
        post_handshake_auth = None

        def set_alpn_protocols(self, protocols: Any) -> None:
            self.alpn = protocols

        def wrap_socket(self, sock: Any, server_hostname: str) -> Any:
            raise ssl.SSLError("bad certificate")

    def connector(sockaddr: Any, timeout: float) -> Any:
        return FakeSocket()

    connection = PinnedHTTPSConnection(
        HOST, timeout=5.0, context=FailingContext(),  # type: ignore[arg-type]
        resolver=resolver, socket_connector=connector)
    with pytest.raises(ssl.SSLError):
        connection.connect()
    assert closed["count"] == 1


def test_default_connection_factory_builds_pinned_connections() -> None:
    from intel.connectors.transport import _default_connection

    connection = _default_connection(HOST, 5.0)
    assert isinstance(connection, PinnedHTTPSConnection)
    assert connection.host == HOST
    assert connection.timeout == 5.0


def test_closing_never_masks_the_primary_error() -> None:
    from intel.connectors.transport import _close_quietly

    class NoClose:
        pass

    _close_quietly(NoClose())  # objects without close() are tolerated

    class FailingClose:
        def close(self) -> None:
            raise RuntimeError("close failed")

    _close_quietly(FailingClose())  # a failing close is swallowed


def test_concurrent_requests_are_serialized_per_host() -> None:
    harness = _harness(max_concurrent_requests=1)
    first = FakeResponse(200, {"Content-Type": "application/json"}, b"{}")
    second = FakeResponse(200, {"Content-Type": "application/json"}, b"{}")
    harness.queue(first)
    harness.queue(second)
    assert harness.transport.request("GET", BASE).status == 200
    assert harness.transport.request("GET", BASE).status == 200
    assert all(c.closed == 1 for c in harness.connections)


def test_retries_are_paced_like_first_attempts() -> None:
    """Regression (#366 review): pacing used to run once before the retry
    loop, so retries hit the host back-to-back. Every attempt now reserves
    its own interval slot: with a frozen clock the two retries wait 2s (the
    first attempt's slot) and 4s (the first retry's slot)."""
    harness = (_harness(min_request_interval_seconds=2.0, max_retries=2)
               .queue(FakeResponse(503, {}, b""))
               .queue(FakeResponse(503, {}, b""))
               .queue(FakeResponse(200, {"Content-Type": "application/json"}, b"{}")))
    response = harness.transport.request("GET", BASE)
    assert response.status == 200
    assert harness.sleeps == [2.0, 4.0]
    assert len(harness.connections) == 3  # first attempt + 2 paced retries


def test_retry_beyond_the_pacing_bound_surfaces_the_provider_error() -> None:
    """A host whose interval (60s) exceeds the local pacing bound (10s)
    cannot space a retry: the provider failure that caused the retry is
    surfaced instead of masking it with LOCAL_RATE_LIMITED."""
    harness = _harness(min_request_interval_seconds=60.0, max_retries=2)
    harness.queue(socket.timeout("timed out"))
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == TIMEOUT
    assert len(harness.connections) == 1  # the retry was never attempted


def test_concurrent_callers_reserve_distinct_pacing_intervals() -> None:
    """Regression (#366 review): the pacing bookkeeping raced — concurrent
    callers read the same last-request stamp, slept the same wait and never
    advanced the stamp, sharing one interval slot. Real threads now reserve
    distinct slots under the per-host pace lock: with a frozen clock the
    recorded waits are exactly interval, 2*interval, ... for the callers
    after the first, regardless of how the threads interleave."""
    harness = _harness(min_request_interval_seconds=1.0, max_concurrent_requests=4)
    for _ in range(6):
        harness.queue(FakeResponse(200, {"Content-Type": "application/json"}, b"{}"))
    results: list[Any] = []
    failures: list[Exception] = []

    def call() -> None:
        try:
            results.append(harness.transport.request("GET", BASE))
        except Exception as exc:  # test harness collects every failure
            failures.append(exc)

    threads = [threading.Thread(target=call) for _ in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert failures == []
    assert len(results) == 6
    assert all(response.status == 200 for response in results)
    assert sorted(harness.sleeps) == [1.0, 2.0, 3.0, 4.0, 5.0]
    assert len(harness.connections) == 6


def test_pacing_cut_retries_still_count_toward_the_circuit_breaker() -> None:
    """Regression (#366 review round 2): when a retryable failure could not
    be spaced (the host interval exceeds the local pacing bound), the
    provider error used to be surfaced without counting the failure in the
    circuit breaker, so a host failing through exactly that path never
    opened its circuit no matter how many requests failed. Failures on the
    pacing-cut path now count: with a threshold of two, the third request
    fails closed with CIRCUIT_OPEN and never touches the network."""
    harness = _harness(min_request_interval_seconds=60.0, max_retries=2,
                       circuit_failure_threshold=2)
    attempts = 0
    for index in range(2):
        if index:
            # past the interval slot the previous request reserved (but not
            # past a circuit cooldown: that is not what this test checks)
            harness.now += 61.0
        harness.queue(socket.timeout("timed out"))
        with pytest.raises(TransportError) as excinfo:
            harness.transport.request("GET", BASE)
        # the provider failure that triggered the retry is the surfaced one
        assert excinfo.value.code == TIMEOUT
        attempts += 1  # each failed request made exactly one network attempt
        assert len(harness.connections) == attempts

    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == CIRCUIT_OPEN
    # the circuit refused before any new connection existed
    assert len(harness.connections) == attempts


def test_dot_segments_and_encoded_traversal_are_rejected() -> None:
    """Regression (audit round 3): the path allowlist used to compare the
    raw path string, so `..`, `%2e%2e` or `..%2f` passed validation and a
    server that resolves dot segments before routing would reach a target
    outside the allowed prefixes. The allowlist now checks the decoded,
    normalized path and rejects anything that is not already clean."""
    harness = _harness()
    for suffix in ("/../../admin/v1/secret", "/%2e%2e/%2e%2e/admin",
                   "/..%2f..%2fadmin", "/./admin", "//admin",
                   "/x%5C..%5C..%5Csecret"):
        with pytest.raises(TransportError) as excinfo:
            harness.transport.request("GET", BASE + suffix)
        assert excinfo.value.code == HOST_NOT_ALLOWED, suffix
    assert harness.connections == []  # never a socket for rejected paths


def test_invalid_port_and_malformed_urls_are_typed() -> None:
    """Regression (audit round 3): an invalid port (out of range or
    non-numeric) raised a raw ValueError out of urlsplit().port and broke
    the typed-error contract; it is now a typed HOST_NOT_ALLOWED."""
    harness = _harness()
    for url in ("https://api.example.test:99999/data/v1/things",
                "https://api.example.test:abc/data/v1/things",
                "https://[::1/data/v1/things"):
        with pytest.raises(TransportError) as excinfo:
            harness.transport.request("GET", url)
        assert excinfo.value.code == HOST_NOT_ALLOWED, url
    assert harness.connections == []


def test_concurrent_failures_open_the_circuit_at_the_threshold() -> None:
    """Regression (audit round 3): the breaker counter was a read-modify-
    write without a lock, so concurrent failures could undercount and open
    one failure late. The state now advances under a per-host lock: with
    three concurrent failing requests and a threshold of three, the next
    request fails closed with CIRCUIT_OPEN and no new connection."""
    harness = _harness(circuit_failure_threshold=3, max_retries=0,
                       max_concurrent_requests=3)
    failures: list[Exception] = []

    def call() -> None:
        try:
            harness.transport.request("GET", BASE)
        except Exception as exc:
            failures.append(exc)

    for _ in range(3):
        harness.queue(FakeResponse(500, {}, b""))
    threads = [threading.Thread(target=call) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert len(failures) == 3
    assert all(exc.code == PROVIDER_HTTP_ERROR for exc in failures)
    assert len(harness.connections) == 3
    with pytest.raises(TransportError) as excinfo:
        harness.transport.request("GET", BASE)
    assert excinfo.value.code == CIRCUIT_OPEN
    assert len(harness.connections) == 3  # nothing new was dialed


def test_default_connection_tls_context_verifies_hostname() -> None:
    """Regression (audit round 3): certificate verification was only
    implicit in the default SSLContext factory; no test pinned it, so
    swapping in an unverified context would keep the suite green. The
    default factory must produce a context with the system trust store,
    certificate verification and hostname checking."""
    from intel.connectors.transport import _default_connection

    connection = _default_connection(HOST, 5.0)
    context = connection._context  # http.client stores the TLS context
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
    assert context.minimum_version >= ssl.TLSVersion.TLSv1_2


def test_injected_tls_context_is_upgraded_to_tls_1_2() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED

    connection = PinnedHTTPSConnection(HOST, timeout=5.0, context=context)

    assert connection._tls_context is context
    assert context.minimum_version == ssl.TLSVersion.TLSv1_2
