"""Defensive, read-only VirusTotal hash lookup.

This module deliberately exposes only hash lookups. It never accepts file bytes,
paths, or upload operations. The API key is read at call time from the runtime
environment and is never included in cached values, records, or errors.
"""
from __future__ import annotations

import http.client
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Protocol

_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_DEFAULT_ENDPOINT = "https://www.virustotal.com/api/v3/files"
_DEFAULT_API_KEY_ENV = "VIRUSTOTAL_API_KEY"
_MAX_RESPONSE_BYTES = 128 * 1024


class VirusTotalTransport(Protocol):
    """Minimal injectable transport used by the connector and offline tests."""

    def get(self, url: str, *, headers: Mapping[str, str], timeout: float) -> Any:
        """Perform one bounded HTTPS GET and return a response-like object."""


@dataclass(frozen=True)
class VirusTotalResult:
    """Stable result envelope for a single normalized hash lookup."""

    status: str  # malicious, clean, unknown
    hash: str
    hash_algorithm: str
    source: str
    retrieved_at: str
    cached: bool = False
    error: str | None = None
    stats: Mapping[str, int] | None = None
    provenance: Mapping[str, str] | None = None

    def as_dict(self) -> dict[str, Any]:
        """Return a JSON-safe representation without credentials or raw bodies."""
        result: dict[str, Any] = {
            "status": self.status,
            "hash": self.hash,
            "hash_algorithm": self.hash_algorithm,
            "source": self.source,
            "retrieved_at": self.retrieved_at,
            "cached": self.cached,
        }
        if self.error is not None:
            result["error"] = self.error
        if self.stats is not None:
            result["stats"] = dict(self.stats)
        if self.provenance is not None:
            result["provenance"] = dict(self.provenance)
        return result


@dataclass(frozen=True)
class _CacheEntry:
    expires_at: float
    result: VirusTotalResult


class _HTTPClientResponse:
    """Tie the bounded HTTP response lifetime to its HTTPS connection."""

    def __init__(self, response: Any, connection: http.client.HTTPSConnection) -> None:
        self._response = response
        self._connection = connection
        self.status = int(response.status)

    def read(self, size: int = -1) -> bytes:
        return self._response.read(size)

    def close(self) -> None:
        try:
            self._response.close()
        finally:
            self._connection.close()


class _UrllibTransport:
    """Single-request HTTPS transport; http.client never follows redirects."""

    def get(self, url: str, *, headers: Mapping[str, str], timeout: float) -> Any:
        parsed = urllib.parse.urlsplit(url)
        if (
            parsed.scheme != "https"
            or parsed.hostname != "www.virustotal.com"
            or parsed.port not in (None, 443)
            or parsed.query
            or parsed.fragment
            or parsed.username
            or parsed.password
        ):
            raise ValueError("VirusTotal transport accepts only the official HTTPS API origin")
        connection = http.client.HTTPSConnection("www.virustotal.com", timeout=timeout)
        try:
            connection.request("GET", parsed.path, headers=dict(headers))
            return _HTTPClientResponse(connection.getresponse(), connection)
        except Exception:
            connection.close()
            raise


class VirusTotalHashConnector:
    """Bounded VirusTotal v3 file-report lookup, never an upload client."""

    def __init__(
        self,
        *,
        api_key_env: str = _DEFAULT_API_KEY_ENV,
        endpoint: str = _DEFAULT_ENDPOINT,
        transport: VirusTotalTransport | None = None,
        timeout_seconds: float = 10.0,
        min_request_interval_seconds: float = 1.0,
        cache_ttl_seconds: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        self._validate_endpoint(endpoint)
        if timeout_seconds <= 0 or min_request_interval_seconds < 0 or cache_ttl_seconds < 0:
            raise ValueError("timeout, rate interval, and TTL must be non-negative (timeout positive)")
        if not isinstance(api_key_env, str) or not api_key_env.strip():
            raise ValueError("api_key_env must be non-empty text")
        self._api_key_env = api_key_env
        self._endpoint = endpoint.rstrip("/")
        self._transport = transport or _UrllibTransport()
        self._timeout = float(timeout_seconds)
        self._interval = float(min_request_interval_seconds)
        self._ttl = float(cache_ttl_seconds)
        self._clock = clock
        self._now = now or (lambda: datetime.now(timezone.utc))
        self._last_request: float | None = None
        self._cache: dict[str, _CacheEntry] = {}
        self._lock = threading.Lock()

    @staticmethod
    def _validate_endpoint(endpoint: str) -> None:
        if not isinstance(endpoint, str):
            raise ValueError("VirusTotal endpoint must be the official HTTPS API URL")
        try:
            parsed = urllib.parse.urlsplit(endpoint)
            port = parsed.port
        except ValueError:
            raise ValueError("VirusTotal endpoint is invalid") from None
        if (
            parsed.scheme != "https"
            or parsed.hostname != "www.virustotal.com"
            or port not in (None, 443)
            or parsed.username
            or parsed.password
            or parsed.path.rstrip("/") != "/api/v3/files"
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("VirusTotal endpoint must use the official HTTPS API origin and path")

    def lookup_hash(self, file_hash: str) -> VirusTotalResult:
        """Look up one MD5, SHA-1, or SHA-256; inputs are never uploaded."""
        normalized = _normalize_hash(file_hash)
        if normalized is None:
            return _error_result(str(file_hash), "invalid_hash")
        algorithm = {32: "md5", 40: "sha1", 64: "sha256"}[len(normalized)]
        api_key = os.environ.get(self._api_key_env, "").strip()
        if not api_key:
            return _error_result(normalized, "credential_required", algorithm=algorithm)

        cached_or_limited = self._cached_result_or_reserve(normalized, algorithm)
        if cached_or_limited is not None:
            return cached_or_limited

        result = self._fetch_report(normalized, algorithm, api_key)
        if result.error is None and self._ttl > 0:
            with self._lock:
                self._cache[normalized] = _CacheEntry(self._clock() + self._ttl, result)
        return result

    def _cached_result_or_reserve(
        self, normalized: str, algorithm: str
    ) -> VirusTotalResult | None:
        now_mono = self._clock()
        with self._lock:
            cached = self._cache.get(normalized)
            if cached is not None and cached.expires_at > now_mono:
                return _copy_result(cached.result, cached=True)
            if cached is not None:
                del self._cache[normalized]
            if self._last_request is not None:
                if self._interval - (now_mono - self._last_request) > 0:
                    return _error_result(normalized, "local_rate_limited", algorithm=algorithm)
            self._last_request = now_mono
        return None

    def _fetch_report(self, digest: str, algorithm: str, api_key: str) -> VirusTotalResult:
        url = f"{self._endpoint}/{digest}"
        try:
            response = self._transport.get(
                url,
                headers={"x-apikey": api_key, "accept": "application/json"},
                timeout=self._timeout,
            )
            try:
                body = response.read(_MAX_RESPONSE_BYTES + 1)
            finally:
                close = getattr(response, "close", None)
                if callable(close):
                    close()
            if len(body) > _MAX_RESPONSE_BYTES:
                return _error_result(digest, "response_too_large", algorithm=algorithm)
            status_code = int(getattr(response, "status", 200))
            if status_code == 404:
                return _error_result(digest, "not_found", algorithm=algorithm)
            if status_code < 200 or status_code >= 300:
                return _error_result(digest, _http_error_name(status_code), algorithm=algorithm)
            return self._parse(digest, algorithm, body, url)
        except urllib.error.HTTPError as exc:
            return _error_result(digest, _http_error_name(exc.code), algorithm=algorithm)
        except (TimeoutError, urllib.error.URLError, OSError, ValueError, TypeError):
            return _error_result(digest, "provider_unavailable", algorithm=algorithm)

    def _parse(self, digest: str, algorithm: str, body: bytes, url: str) -> VirusTotalResult:
        try:
            payload = json.loads(body)
            data = payload["data"]
            attrs = data["attributes"]
            stats_raw = attrs["last_analysis_stats"]
            if str(data["id"]).lower() != digest or not isinstance(stats_raw, dict):
                raise ValueError("incoherent response")
            stats = {str(key): int(value) for key, value in stats_raw.items()}
            if any(value < 0 for value in stats.values()):
                raise ValueError("negative analysis count")
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            return _error_result(digest, "malformed_response", algorithm=algorithm)
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        if malicious and not harmless:
            status = "malicious"
        elif harmless and not malicious and not suspicious:
            status = "clean"
        else:
            status = "unknown"
        retrieved = self._now().astimezone(timezone.utc).isoformat()
        return VirusTotalResult(
            status=status,
            hash=digest,
            hash_algorithm=algorithm,
            source="VirusTotal",
            retrieved_at=retrieved,
            stats=stats,
            provenance={"url": url, "operation": "hash_lookup", "read_only": "true"},
        )


def _http_error_name(status_code: int) -> str:
    if status_code == 404:
        return "not_found"
    if status_code in (401, 403):
        return "provider_auth_failed"
    if status_code == 429:
        return "provider_rate_limited"
    return "provider_http_error"


def lookup_virus_total_hash(file_hash: str, **kwargs: Any) -> dict[str, Any]:
    """Public convenience function; returns a JSON-safe, read-only result."""
    return VirusTotalHashConnector(**kwargs).lookup_hash(file_hash).as_dict()


def _normalize_hash(value: str) -> str | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip().lower()
    return candidate if _HASH_RE.fullmatch(candidate) else None


def _error_result(value: str, error: str, *, algorithm: str = "unknown") -> VirusTotalResult:
    normalized = value.strip().lower() if error != "invalid_hash" and isinstance(value, str) else ""
    return VirusTotalResult(
        status="unknown",
        hash=normalized,
        hash_algorithm=algorithm,
        source="VirusTotal",
        retrieved_at=datetime.now(timezone.utc).isoformat(),
        error=error,
    )


def _copy_result(result: VirusTotalResult, *, cached: bool) -> VirusTotalResult:
    return VirusTotalResult(
        status=result.status,
        hash=result.hash,
        hash_algorithm=result.hash_algorithm,
        source=result.source,
        retrieved_at=result.retrieved_at,
        cached=cached,
        error=result.error,
        stats=result.stats,
        provenance=result.provenance,
    )
