"""Fail-closed HTTPS transport for intelligence connectors.

The transport is the only component that touches the network. It enforces the
registry contract's security section so a connector can never become a
generic HTTP client:

- https only, exact host match against the per-source policy, path prefixes,
  GET/HEAD only (write methods are rejected before any socket exists);
- DNS is resolved first, every address is checked to be public, and the
  connection is then pinned to a validated address with SNI/certificate
  verification for the original hostname (DNS-rebinding safe): loopback,
  private, link-local (including cloud metadata), ULA, multicast and
  unspecified addresses never receive a connection;
- redirects are never followed: a 3xx is a typed DESTINATION_CHANGED error and
  the Location header is data, never a destination;
- response size is capped up front (Content-Length) and while streaming;
- Content-Type must be declared by the policy;
- per-host bounded rate pacing applied before every network attempt —
  retries included — with each concurrent caller reserving its own interval
  slot under a per-host lock, bounded retries on transient failures only
  (a retry that cannot be spaced inside the local pacing bound surfaces the
  provider failure that triggered it and still counts as a circuit
  failure), a per-host circuit breaker, and
  bounded concurrency.

URLs or content coming from documents, models or remote responses are data:
they cannot widen the allowlist or change any policy.
"""
from __future__ import annotations

import http.client
import ipaddress
import posixpath
import socket
import ssl
import threading
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping
from urllib.parse import unquote, urlsplit

from .contract import (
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

MAX_RATE_WAIT_SECONDS = 10.0
_READ_CHUNK = 65536

Resolver = Callable[..., list[tuple[Any, ...]]]
SocketConnector = Callable[..., socket.socket]


class TransportError(Exception):
    """Typed transport failure; ``code`` is part of the connector contract.

    ``location`` carries the raw ``Location`` header of a refused redirect as
    *data* (never a followed destination) so callers that legitimately need to
    chase a multi-hop download can re-validate each reported destination
    against their own allowlist before requesting it explicitly.
    """

    def __init__(self, code: str, message: str, *, status: int | None = None,
                 retryable: bool = False, location: str | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        self.retryable = retryable
        self.location = location


def ip_is_public(address: str) -> bool:
    """True only for globally routable unicast addresses."""
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        return False
    return bool(parsed.is_global and not parsed.is_multicast
                and not parsed.is_unspecified)


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection that only ever dials a validated public address.

    DNS is resolved once per connection; addresses that are not globally
    routable are dropped; the socket connects to the validated address while
    TLS keeps SNI and certificate verification bound to the original
    hostname, so a rebinding answer cannot redirect the request to an
    internal listener.
    """

    def __init__(
        self, host: str, *, timeout: float,
        context: ssl.SSLContext | None = None,
        resolver: Resolver | None = None,
        socket_connector: SocketConnector | None = None,
    ) -> None:
        # Delegate verified default-context creation to HTTPSConnection itself.
        # Apply the explicit TLS floor before the connection can be opened.
        super().__init__(host, port=443, timeout=timeout, context=context)
        tls_context = getattr(self, "_context", None)
        if tls_context is None:
            raise RuntimeError("HTTPSConnection did not initialize a TLS context")
        if isinstance(tls_context, ssl.SSLContext):
            if tls_context.minimum_version < ssl.TLSVersion.TLSv1_2:
                tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
        self._tls_context = tls_context
        self._resolver: Resolver = resolver or socket.getaddrinfo
        self._socket_connector: SocketConnector = (
            socket_connector or socket.create_connection)

    def connect(self) -> None:
        addrinfos = self._resolver(
            self.host, self.port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
        candidates: list[tuple[int, tuple[Any, ...]]] = []
        for info in addrinfos:
            family, _kind, _proto, _canonname, sockaddr = info
            if ip_is_public(str(sockaddr[0])):
                candidates.append((family, sockaddr))
        if not candidates:
            raise TransportError(
                PRIVATE_ADDRESS_BLOCKED,
                f"host {self.host!r} resolves only to non-public addresses")
        _family, sockaddr = candidates[0]
        sock = self._socket_connector(sockaddr, timeout=self.timeout)
        try:
            self.sock = self._tls_context.wrap_socket(
                sock, server_hostname=self.host)
        except Exception:
            sock.close()
            raise


@dataclass(frozen=True)
class HostPolicy:
    """Network capabilities granted to exactly one host."""

    host: str
    allowed_paths: tuple[str, ...]
    allowed_content_types: tuple[str, ...]
    response_max_bytes: int
    timeout_seconds: float
    max_retries: int
    min_request_interval_seconds: float
    circuit_failure_threshold: int
    circuit_cooldown_seconds: float
    max_concurrent_requests: int = 1
    allowed_methods: frozenset[str] = frozenset({"GET", "HEAD"})


@dataclass(frozen=True)
class TransportResponse:
    """A fully validated response body."""

    url: str
    status: int
    content_type: str
    body: bytes
    retrieved_at: str
    elapsed_seconds: float


@dataclass
class _CircuitState:
    consecutive_failures: int = 0
    open_until: float = 0.0


class SafeTransport:
    """Bounded, allowlisted HTTPS transport shared by every connector."""

    def __init__(
        self, policies: Mapping[str, HostPolicy], *,
        clock: Callable[[], float] = time.monotonic,
        sleeper: Callable[[float], None] = time.sleep,
        connection_factory: Callable[[str, float], Any] | None = None,
    ) -> None:
        self._policies = dict(policies)
        self._clock = clock
        self._sleeper = sleeper
        self._connection_factory = connection_factory or _default_connection
        self._circuits: dict[str, _CircuitState] = {
            host: _CircuitState() for host in self._policies
        }
        self._last_request: dict[str, float] = {}
        self._circuit_locks: dict[str, threading.Lock] = {
            host: threading.Lock() for host in self._policies
        }
        self._pace_locks: dict[str, threading.Lock] = {
            host: threading.Lock() for host in self._policies
        }
        self._locks: dict[str, threading.Semaphore] = {
            host: threading.Semaphore(policy.max_concurrent_requests)
            for host, policy in self._policies.items()
        }

    # ------------------------------------------------------------- guards
    def policy_for(self, url: str) -> HostPolicy:
        """Resolve the policy for a URL; raise HOST_NOT_ALLOWED otherwise."""
        try:
            parts = urlsplit(url)
        except ValueError:
            raise TransportError(
                HOST_NOT_ALLOWED,
                f"URL {url!r} is malformed and cannot be validated") from None
        if parts.scheme != "https":
            raise TransportError(HOST_NOT_ALLOWED, "only https URLs are allowed")
        host = parts.hostname
        if not host:
            raise TransportError(HOST_NOT_ALLOWED, "URL has no hostname")
        if parts.username or parts.password:
            raise TransportError(HOST_NOT_ALLOWED, "URLs with credentials are rejected")
        try:
            port = parts.port
        except ValueError:
            raise TransportError(
                HOST_NOT_ALLOWED,
                f"URL {url!r} has an invalid port; fail-closed") from None
        if port not in (None, 443):
            raise TransportError(HOST_NOT_ALLOWED, "only the default https port is allowed")
        if parts.fragment:
            raise TransportError(HOST_NOT_ALLOWED, "URL fragments are rejected")
        policy = self._policies.get(host.lower())
        if policy is None:
            raise TransportError(
                HOST_NOT_ALLOWED, f"host {host!r} is not in the connector allowlist")
        return policy

    def validate_request(self, method: str, url: str) -> HostPolicy:
        """Validate method+URL against the policy without touching the network."""
        policy = self.policy_for(url)
        if method.upper() not in policy.allowed_methods:
            raise TransportError(
                HOST_NOT_ALLOWED,
                f"method {method.upper()!r} is not read-only; allowed: "
                f"{sorted(policy.allowed_methods)}")
        path = urlsplit(url).path or "/"
        # Validate the DECODED, normalized path: a server following RFC 3986
        # would resolve dot segments (or decode %2e/%2f) before routing, so
        # an allowlist comparison on the raw string is escapable. Anything
        # that is not already a clean path under a prefix is rejected.
        decoded = unquote(path)
        if "\\" in decoded:
            raise TransportError(
                HOST_NOT_ALLOWED,
                f"path {path!r} contains a backslash after decoding; back "
                "slashes are not path separators in a URI and some backends "
                "treat them as one, so they are rejected outright")
        segments = decoded.split("/")
        if ".." in segments or "." in segments:
            raise TransportError(
                HOST_NOT_ALLOWED,
                f"path {path!r} contains dot segments after decoding; the "
                "allowlist is checked on the resolved path")
        if posixpath.normpath(decoded) != decoded:
            raise TransportError(
                HOST_NOT_ALLOWED,
                f"path {path!r} is not a normalized path (redundant "
                "separators or encoded slashes are rejected)")
        if not any(decoded == prefix or decoded.startswith(prefix.rstrip("/") + "/")
                   for prefix in policy.allowed_paths):
            raise TransportError(
                HOST_NOT_ALLOWED,
                f"path {decoded!r} is outside the allowed prefixes for {policy.host!r}")
        return policy

    # ------------------------------------------------------------ request
    def request(self, method: str, url: str,
                headers: Mapping[str, str] | None = None) -> TransportResponse:
        """Perform one bounded, allowlisted, read-only HTTPS request."""
        policy = self.validate_request(method, url)
        self._check_circuit(policy)
        with self._locks[policy.host]:
            attempts = max(1, policy.max_retries + 1)
            last_error: TransportError | None = None
            for attempt in range(1, attempts + 1):
                try:
                    # Pacing runs before every network attempt, retries
                    # included: each attempt must respect the host interval.
                    self._pace(policy)
                except TransportError as pace_error:
                    if last_error is None:
                        raise
                    # A retry cannot be spaced inside the local pacing
                    # bound: the request still failed on the provider, so
                    # the failure counts toward the circuit breaker (a
                    # host whose interval exceeds the bound could otherwise
                    # never open its circuit) and the provider failure that
                    # triggered the retry is surfaced instead of masking it
                    # with a local rate refusal.
                    self._record_failure(policy)
                    raise last_error from pace_error
                try:
                    response = self._request_once(method, url, policy, headers)
                except TransportError as exc:
                    last_error = exc
                    if exc.code == DESTINATION_CHANGED:
                        # A 3xx is a valid response from a reachable host. The
                        # redirect destination is deliberately not followed here;
                        # callers must validate it independently before a new
                        # request. Do not poison the host breaker with redirects.
                        self._record_success(policy)
                        raise
                    if not exc.retryable or attempt == attempts:
                        self._record_failure(policy)
                        raise
                else:
                    self._record_success(policy)
                    return response
        raise TransportError(HOST_NOT_ALLOWED, "unreachable")  # pragma: no cover

    # ------------------------------------------------------------- pieces
    def _request_once(
        self, method: str, url: str, policy: HostPolicy,
        headers: Mapping[str, str] | None,
    ) -> TransportResponse:
        started = self._clock()
        path = _request_target(url)
        connection = self._connection_factory(policy.host, policy.timeout_seconds)
        try:
            connection.request(method.upper(), path, headers=dict(headers or {}))
            response = connection.getresponse()
            status = int(getattr(response, "status", 0))
            if 300 <= status < 400:
                location = _header(response, "Location")
                raise TransportError(
                    DESTINATION_CHANGED,
                    f"{policy.host} answered {status}; redirects are never followed "
                    f"(reported destination: {location or 'unknown'})",
                    location=location)
            rate_limited = (
                status == 429
                or (
                    status == 403
                    and (
                        _header(response, "X-RateLimit-Remaining") == "0"
                        or _header(response, "Retry-After") is not None
                    )
                )
            )
            if rate_limited:
                raise TransportError(
                    RATE_LIMITED,
                    f"provider rate limit reached (HTTP {status}); retry later",
                    status=status)
            if status >= 400:
                retryable = status in (502, 503, 504)
                raise TransportError(
                    PROVIDER_HTTP_ERROR,
                    f"provider answered HTTP {status}",
                    status=status, retryable=retryable)
            content_type = _content_type(response)
            if content_type not in policy.allowed_content_types:
                raise TransportError(
                    UNSUPPORTED_CONTENT_TYPE,
                    f"unexpected content type {content_type!r}; allowed: "
                    f"{list(policy.allowed_content_types)}")
            body = _read_bounded(response, policy.response_max_bytes)
        except (socket.timeout, TimeoutError) as exc:
            raise TransportError(
                TIMEOUT, f"request to {policy.host} timed out", retryable=True) from exc
        except (OSError, http.client.HTTPException) as exc:
            raise TransportError(
                PROVIDER_UNAVAILABLE,
                f"connection to {policy.host} failed: {exc}", retryable=True) from exc
        finally:
            _close_quietly(connection)
        elapsed = self._clock() - started
        return TransportResponse(
            url=url, status=status, content_type=content_type, body=body,
            retrieved_at=_utc_now_iso(), elapsed_seconds=elapsed)

    def _check_circuit(self, policy: HostPolicy) -> None:
        # The breaker state is shared by concurrent callers (a host may
        # allow parallel requests), so every read/advance happens under a
        # per-host lock: the threshold opens exactly when it is reached.
        with self._circuit_locks[policy.host]:
            state = self._circuits[policy.host]
            if state.consecutive_failures >= policy.circuit_failure_threshold:
                if self._clock() < state.open_until:
                    raise TransportError(
                        CIRCUIT_OPEN,
                        f"circuit for {policy.host} is open after "
                        f"{state.consecutive_failures} consecutive failures; retry after "
                        f"the cooldown")

    def _record_success(self, policy: HostPolicy) -> None:
        with self._circuit_locks[policy.host]:
            state = self._circuits[policy.host]
            state.consecutive_failures = 0
            state.open_until = 0.0

    def _record_failure(self, policy: HostPolicy) -> None:
        with self._circuit_locks[policy.host]:
            state = self._circuits[policy.host]
            state.consecutive_failures += 1
            if state.consecutive_failures >= policy.circuit_failure_threshold:
                state.open_until = self._clock() + policy.circuit_cooldown_seconds

    def _pace(self, policy: HostPolicy) -> None:
        """Reserve the next per-host interval slot before a network attempt.

        The reservation is atomic per host: concurrent callers each get
        their own slot (previous reservation + interval) instead of racing
        to share one interval, and the sleep happens outside the lock so a
        sleeper never blocks the other callers. A required wait beyond the
        local bound is a typed refusal (LOCAL_RATE_LIMITED).
        """
        interval = policy.min_request_interval_seconds
        if interval <= 0:
            return
        with self._pace_locks[policy.host]:
            now = self._clock()
            last = self._last_request.get(policy.host)
            if last is None or now - last >= interval:
                self._last_request[policy.host] = now
                return
            wait = last + interval - now
            if wait > MAX_RATE_WAIT_SECONDS:
                raise TransportError(
                    LOCAL_RATE_LIMITED,
                    f"local rate pacing for {policy.host} requires waiting "
                    f"{wait:.1f}s; retry later")
            # Reserve the slot now so the next caller queues behind us.
            self._last_request[policy.host] = last + interval
        self._sleeper(wait)


def _default_connection(host: str, timeout: float) -> http.client.HTTPConnection:
    return PinnedHTTPSConnection(host, timeout=timeout)


def _request_target(url: str) -> str:
    parts = urlsplit(url)
    target = parts.path or "/"
    if parts.query:
        target = f"{target}?{parts.query}"
    return target


def _header(response: Any, name: str) -> str | None:
    getter = getattr(response, "headers", None)
    if getter is None:
        return None
    value = getter.get(name)
    return str(value) if value is not None else None


def _content_type(response: Any) -> str:
    value = _header(response, "Content-Type") or ""
    return value.split(";", 1)[0].strip().lower()


def _read_bounded(response: Any, max_bytes: int) -> bytes:
    length_header = _header(response, "Content-Length")
    if length_header is not None:
        try:
            declared = int(length_header)
        except ValueError as exc:
            raise TransportError(
                RESPONSE_TOO_LARGE, "invalid Content-Length header") from exc
        if declared > max_bytes:
            raise TransportError(
                RESPONSE_TOO_LARGE,
                f"declared response size {declared} exceeds the {max_bytes} byte cap")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = response.read(_READ_CHUNK)
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise TransportError(
                RESPONSE_TOO_LARGE,
                f"response exceeded the {max_bytes} byte cap while streaming")
        chunks.append(chunk)
    return b"".join(chunks)


def _close_quietly(connection: Any) -> None:
    closer = getattr(connection, "close", None)
    if closer is None:
        return
    try:
        closer()
    except Exception:  # noqa: S110 - closing a failed connection must never mask the primary transport error; there is nothing actionable to log in a library transport
        pass


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()
