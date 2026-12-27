from __future__ import annotations

import io
import json
import urllib.error
import urllib.request

from integrations.live_tool_catalog import plan_live_operation
from integrations.virus_total import (
    VirusTotalHashConnector,
    _NoRedirectHandler,
    lookup_virus_total_hash,
)


class FakeResponse:
    def __init__(self, status: int, payload: dict) -> None:
        self.status = status
        self._body = json.dumps(payload).encode()

    def read(self, size: int = -1) -> bytes:
        return self._body if size < 0 else self._body[:size]


class FakeTransport:
    def __init__(self, response: FakeResponse) -> None:
        self.response = response
        self.calls: list[tuple[str, dict[str, str], float]] = []

    def get(self, url: str, *, headers: dict[str, str], timeout: float) -> FakeResponse:
        self.calls.append((url, headers, timeout))
        return self.response


def payload(digest: str, *, malicious: int = 0, harmless: int = 0) -> dict:
    return {"data": {"id": digest, "attributes": {"last_analysis_stats": {
        "malicious": malicious, "harmless": harmless, "suspicious": 0,
        "undetected": 10,
    }}}}


def test_lookup_is_normalized_read_only_and_cached(monkeypatch) -> None:
    digest = "A" * 64
    transport = FakeTransport(FakeResponse(200, payload(digest.lower(), malicious=2)))
    monkeypatch.setenv("VT_TEST_KEY", "runtime-secret")
    connector = VirusTotalHashConnector(
        api_key_env="VT_TEST_KEY", transport=transport,
        cache_ttl_seconds=60, min_request_interval_seconds=0,
        clock=lambda: 100.0, now=lambda: __import__("datetime").datetime(2026, 1, 1),
    )
    first = connector.lookup_hash(f"  {digest} ")
    second = connector.lookup_hash(digest)
    assert first.status == "malicious"
    assert second.cached is True
    assert len(transport.calls) == 1
    url, headers, timeout = transport.calls[0]
    assert url.endswith("/" + digest.lower())
    assert headers["x-apikey"] == "runtime-secret"
    assert timeout == 10.0
    assert "runtime-secret" not in json.dumps(first.as_dict())


def test_invalid_hash_never_calls_transport(monkeypatch) -> None:
    transport = FakeTransport(FakeResponse(200, payload("a" * 64)))
    monkeypatch.setenv("VT_TEST_KEY", "secret")
    connector = VirusTotalHashConnector(api_key_env="VT_TEST_KEY", transport=transport)
    result = connector.lookup_hash("not-a-hash")
    assert result.status == "unknown"
    assert result.error == "invalid_hash"
    assert result.hash == ""
    assert not transport.calls


def test_missing_credential_is_unknown_and_no_network(monkeypatch) -> None:
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    transport = FakeTransport(FakeResponse(200, payload("a" * 64)))
    result = VirusTotalHashConnector(transport=transport, min_request_interval_seconds=0).lookup_hash("a" * 64)
    assert result.status == "unknown"
    assert result.error == "credential_required"
    assert not transport.calls


def test_conflicting_engine_counts_are_unknown(monkeypatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    digest = "b" * 64
    connector = VirusTotalHashConnector(
        transport=FakeTransport(FakeResponse(200, payload(digest, malicious=1, harmless=1))),
        min_request_interval_seconds=0,
    )
    result = connector.lookup_hash(digest)
    assert result.status == "unknown"
    assert result.error is None


def test_local_rate_limit_and_malformed_response_fail_closed(monkeypatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    transport = FakeTransport(FakeResponse(200, {"unexpected": True}))
    connector = VirusTotalHashConnector(
        transport=transport, min_request_interval_seconds=5, clock=lambda: 10.0)
    first = connector.lookup_hash("c" * 64)
    second = connector.lookup_hash("d" * 64)
    assert first.error == "malformed_response"
    assert first.status == "unknown"
    assert second.error == "local_rate_limited"
    assert len(transport.calls) == 1


def test_public_function_returns_json_safe_envelope(monkeypatch) -> None:
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    result = lookup_virus_total_hash("e" * 64, min_request_interval_seconds=0)
    assert result["status"] == "unknown"
    assert result["error"] == "credential_required"



def test_redirects_are_rejected_before_credentials_can_cross_origins() -> None:
    handler = _NoRedirectHandler()
    request = urllib.request.Request("https://www.virustotal.com/api/v3/files/" + "a" * 64)
    assert handler.redirect_request(
        request, None, 302, "Found", {}, "https://attacker.example/collect"
    ) is None


def test_non_official_endpoint_is_rejected() -> None:
    import pytest

    with pytest.raises(ValueError, match="official HTTPS API"):
        VirusTotalHashConnector(endpoint="https://attacker.example/api/v3/files")


def test_http_errors_are_classified_without_losing_provider_status(monkeypatch) -> None:
    class ErrorTransport:
        def __init__(self, status_code: int) -> None:
            self.status_code = status_code

        def get(self, url: str, *, headers: dict[str, str], timeout: float):
            raise urllib.error.HTTPError(
                url, self.status_code, "provider error", {}, io.BytesIO(b"ignored")
            )

    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    cases = {
        404: "not_found",
        401: "provider_auth_failed",
        429: "provider_rate_limited",
        503: "provider_http_error",
    }
    for status_code, expected_error in cases.items():
        connector = VirusTotalHashConnector(
            transport=ErrorTransport(status_code),
            min_request_interval_seconds=0,
        )
        result = connector.lookup_hash("f" * 64)
        assert result.status == "unknown"
        assert result.error == expected_error


def test_oversized_provider_response_is_rejected(monkeypatch) -> None:
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "secret")
    connector = VirusTotalHashConnector(
        transport=FakeTransport(FakeResponse(200, {"extra": "x" * (129 * 1024)})),
        min_request_interval_seconds=0,
    )
    result = connector.lookup_hash("1" * 64)
    assert result.status == "unknown"
    assert result.error == "response_too_large"


def test_virustotal_is_plannable_as_an_implemented_hash_only_connector() -> None:
    plan = plan_live_operation(
        "virustotal-hash",
        scope={"scope_id": "lab-read-only"},
        target={"hash": "a" * 64},
    )
    assert plan["status"] == "approval_required"
    assert plan["uploads_data"] is False
    assert plan["mutates_target"] is False
    assert plan["authorization_payload"]["adapter"] == "virustotal-hash"
