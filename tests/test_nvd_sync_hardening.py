"""Adversarial hardening tests for intel/nvd_index/sync.py (2026-11 remediation).

Covers the mission's FASE 2 fixture list with fully synthetic, offline data:
malicious URLs, non-allowlisted hosts and redirects, digest mismatch, missing
digest, truncated archives, decompression bombs, record caps, concurrent
synchronisation and interrupted publication. No real feed is contacted.
"""
from __future__ import annotations

import fcntl
import gzip
import hashlib
import json
import lzma
import os
from pathlib import Path

import pytest

from intel.connectors.contract import DESTINATION_CHANGED, RATE_LIMITED
from intel.connectors.transport import TransportError
from intel.nvd_index import sync as sync_module
from intel.nvd_index.sync import (
    FeedValidationError,
    SyncLimits,
    _api_headers,
    _decompress_gzip_bounded,
    _decompress_xz_bounded,
    _fetch_feed,
    _validate_feed_url,
    _verify_digest,
    parse_nvd,
)


class FakeTransport:
    """Offline transport stub: maps URLs to bytes; redirects are typable."""

    def __init__(self, routes, redirects=None):
        self.routes = dict(routes)
        self.redirects = dict(redirects or {})
        self.requested: list[str] = []

    def request(self, method, url, headers=None):
        from types import SimpleNamespace

        self.requested.append(url)
        if url in self.redirects:
            raise TransportError(
                DESTINATION_CHANGED,
                f"{url} answered 302; redirects are never followed",
                location=self.redirects[url])
        if url not in self.routes:
            raise AssertionError(f"unexpected URL in offline test: {url}")
        return SimpleNamespace(body=self.routes[url])



def test_release_manifest_auth_uses_github_token_not_nvd_api_key(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "github-token")
    monkeypatch.setenv("GH_TOKEN", "fallback-token")
    monkeypatch.setenv("NVD_API_KEY", "nvd-only-key")

    headers = _api_headers()

    assert headers["Authorization"] == "Bearer github-token"
    assert headers["Accept"] == "application/vnd.github+json"
    assert "nvd-only-key" not in str(headers)


def test_sync_cli_returns_retryable_status_only_for_transient_transport_failures(
    monkeypatch, capsys,
):
    def raise_rate_limit(**kwargs):
        raise TransportError(RATE_LIMITED, "provider rate limit reached (HTTP 403)", status=403)

    monkeypatch.setattr(sync_module, "sync", raise_rate_limit)
    assert sync_module.main([]) == 75
    assert "[RATE_LIMITED]" in capsys.readouterr().err

    def raise_digest_error(**kwargs):
        raise FeedValidationError("digest mismatch; refusing to publish")

    monkeypatch.setattr(sync_module, "sync", raise_digest_error)
    assert sync_module.main([]) == 1
    assert "non-retryable" in capsys.readouterr().err


def test_sync_transport_accepts_epss_vendor_binary_content_type():
    from intel.nvd_index.sync import _build_transport

    policy = _build_transport(SyncLimits()).policy_for(sync_module.EPSS_URL)
    assert "binary/octet-stream" in policy.allowed_content_types


@pytest.mark.parametrize("url", [
    "http://api.github.com/repos/fkie-cad/nvd-json-data-feeds/releases/latest",
    "https://evil.example/CVE-2099.json.xz",
    "https://user:secret@api.github.com/repos/fkie-cad/nvd-json-data-feeds/releases/latest",
    "https://api.github.com:8443/repos/fkie-cad/nvd-json-data-feeds/releases/latest",
    "https://api.github.com/repos/fkie-cad/nvd-json-data-feeds/releases/latest#fragment",
    "https://objects.githubusercontent.com/../../etc/passwd",
])
def test_validate_feed_url_rejects_malicious_destinations(url):
    with pytest.raises(FeedValidationError):
        _validate_feed_url(url)


@pytest.mark.parametrize("url", [
    "https://api.github.com/repos/fkie-cad/nvd-json-data-feeds/releases/latest",
    "https://objects.githubusercontent.com/runway/asset/name?sig=abc&X-Amz-x=1",
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
])
def test_validate_feed_url_accepts_pinned_endpoints(url):
    _validate_feed_url(url)


def test_verify_digest_rejects_mismatch_and_missing():
    payload = b"payload"
    good = "sha256:" + hashlib.sha256(payload).hexdigest()
    _verify_digest(payload, good, what="test")
    with pytest.raises(FeedValidationError, match="digest mismatch"):
        _verify_digest(payload, "sha256:" + "0" * 64, what="test")
    with pytest.raises(FeedValidationError, match="digest"):
        _verify_digest(payload, "", what="test")
    with pytest.raises(FeedValidationError, match="digest"):
        _verify_digest(payload, "md5:abc", what="test")
    with pytest.raises(FeedValidationError, match="digest"):
        _verify_digest(payload, "sha256:short", what="test")


def test_decompress_xz_bounded_rejects_truncated_payload():
    full = lzma.compress(b"hello world" * 100)
    truncated = full[: len(full) // 2]
    with pytest.raises((FeedValidationError, lzma.LZMAError)):
        _decompress_xz_bounded(truncated, 1 << 20, what="test")


def test_decompress_gzip_bounded_stops_decompression_bombs():
    bomb = gzip.compress(b"\0" * (8 * 1024 * 1024))
    with pytest.raises(FeedValidationError, match="cap"):
        _decompress_gzip_bounded(bomb, 1 << 20, what="test")


def test_decompress_gzip_bounded_roundtrip():
    payload = gzip.compress(b"cve,epss\nCVE-2099-0001,0.5\n" * 10)
    assert _decompress_gzip_bounded(payload, 1 << 20, what="test").startswith(b"cve,epss")


def test_parse_nvd_enforces_record_cap(tmp_path):
    items = [{"cve": {"id": f"CVE-2099-{i:04d}", "descriptions": []}} for i in range(11)]
    payload = lzma.compress(b'{"cve_items": ' + json.dumps(items).encode() + b"}")
    with pytest.raises(FeedValidationError, match="record cap"):
        parse_nvd(payload, "2099-01-01", max_records=10, max_decompressed_bytes=1 << 30)
    assert len(parse_nvd(payload, "2099-01-01", max_records=100)) == 11


def test_fetch_feed_follows_allowlisted_redirect_only():
    asset = "https://objects.githubusercontent.com/runway/asset/CVE-2099.json.xz"
    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    transport = FakeTransport(
        {asset: b"yearly"},
        redirects={entry: asset},
    )
    limits = SyncLimits(max_redirects=2)
    assert _fetch_feed(transport, limits, entry, max_bytes=1024) == b"yearly"
    assert transport.requested == [entry, asset]


def test_fetch_feed_resolves_relative_https_redirects():
    entry = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    destination = "https://epss.empiricalsecurity.com/epss_scores-2026-11-27.csv.gz"
    payload = b"cve,epss,percentile\\n"
    transport = FakeTransport(
        {destination: payload},
        redirects={entry: "epss_scores-2026-11-27.csv.gz"},
    )

    assert _fetch_feed(transport, SyncLimits(), entry, max_bytes=1024) == payload
    assert transport.requested == [entry, destination]


def test_fetch_feed_rejects_relative_redirect_path_traversal():
    entry = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
    transport = FakeTransport({}, redirects={entry: "../private/feed.csv.gz"})
    with pytest.raises(FeedValidationError, match="path traversal"):
        _fetch_feed(transport, SyncLimits(), entry, max_bytes=1024)


def test_fetch_feed_refuses_non_allowlisted_redirect_target():
    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    transport = FakeTransport({}, redirects={entry: "https://evil.example/CVE-2099.json.xz"})
    with pytest.raises(FeedValidationError, match="allowlist"):
        _fetch_feed(transport, SyncLimits(), entry, max_bytes=1024)


def test_fetch_feed_refuses_redirect_to_plaintext():
    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    transport = FakeTransport({}, redirects={entry: "http://objects.githubusercontent.com/x"})
    with pytest.raises(FeedValidationError, match="https"):
        _fetch_feed(transport, SyncLimits(), entry, max_bytes=1024)


def test_fetch_feed_refuses_redirect_chains_beyond_the_cap():
    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    hop2 = "https://objects.githubusercontent.com/a"
    hop3 = "https://release-assets.githubusercontent.com/b"
    transport = FakeTransport({}, redirects={entry: hop2, hop2: hop3, hop3: hop2})
    with pytest.raises(FeedValidationError, match="redirects"):
        _fetch_feed(transport, SyncLimits(max_redirects=2), entry, max_bytes=1024)


def test_fetch_feed_enforces_max_bytes_on_the_received_body():
    """Second-round hardening: an injected transport with NO size guarantees
    (a stub, a misconfigured policy) cannot push an oversized body through:
    `_fetch_feed` itself rejects it, regardless of the transport."""
    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    oversized = b"x" * (1024 + 1)
    transport = FakeTransport({entry: oversized})
    with pytest.raises(FeedValidationError, match="exceeds the 1024 byte cap"):
        _fetch_feed(transport, SyncLimits(), entry, max_bytes=1024)


def test_fetch_feed_enforces_max_bytes_after_redirect_resolution():
    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    asset = "https://objects.githubusercontent.com/runway/asset/CVE-2099.json.xz"
    transport = FakeTransport({asset: b"y" * 2049}, redirects={entry: asset})
    with pytest.raises(FeedValidationError, match="exceeds the 2048 byte cap"):
        _fetch_feed(transport, SyncLimits(max_redirects=2), entry, max_bytes=2048)


def test_fetch_feed_accepts_body_exactly_at_the_cap():
    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    exact = b"z" * 1024
    transport = FakeTransport({entry: exact})
    assert _fetch_feed(transport, SyncLimits(), entry, max_bytes=1024) == exact


def test_fetch_feed_enforces_max_bytes_even_if_transport_does_not():
    """Follow-up regression (handoff 2026-11-26): a transport that returns an
    oversized body with no size validation of its own is still capped here."""
    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    transport = FakeTransport({entry: b"x" * 1025})
    with pytest.raises(FeedValidationError, match="1024 byte cap"):
        _fetch_feed(transport, SyncLimits(), entry, max_bytes=1024)


def test_fetch_feed_rejects_non_bytes_transport_body():
    """Follow-up regression (handoff 2026-11-26): a malformed transport that
    returns a non-bytes body fails closed with the typed validation error
    instead of an unhandled TypeError deeper in the caller."""

    class InvalidTransport:
        def request(self, method, url, headers=None):
            from types import SimpleNamespace

            return SimpleNamespace(body="not-bytes")

    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    with pytest.raises(FeedValidationError, match="non-bytes"):
        _fetch_feed(InvalidTransport(), SyncLimits(), entry, max_bytes=1024)


def test_fetch_feed_rejects_non_integer_max_bytes():
    """A bool or negative cap is a configuration error, not a smaller cap."""
    entry = "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz"
    transport = FakeTransport({entry: b"ok"})
    for bad_cap in (True, -1, "1024"):
        with pytest.raises(FeedValidationError, match="non-negative integer"):
            _fetch_feed(transport, SyncLimits(), entry, max_bytes=bad_cap)


def test_release_assets_drops_undigested_assets():
    transport = FakeTransport({})
    limits = SyncLimits()
    manifest = {
        "tag_name": "v1",
        "assets": [
            {"name": "CVE-2099.json.xz", "browser_download_url":
                "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2099.json.xz",
             "digest": "sha256:" + "a" * 64},
            {"name": "CVE-2098.json.xz", "browser_download_url":
                "https://github.com/fkie-cad/nvd-json-data-feeds/releases/download/v1/CVE-2098.json.xz"},
        ],
    }
    transport.routes["https://api.github.com/repos/fkie-cad/nvd-json-data-feeds/releases/latest"] = (
        json.dumps(manifest).encode())
    _release, assets = sync_module._release_assets(transport, limits)
    assert set(assets) == {2099}


def test_sync_refuses_concurrent_execution(tmp_path):
    tmp_path.chmod(0o700)
    target = tmp_path / "nvd.sqlite"
    lock = tmp_path / "nvd.sqlite.lock"
    descriptor = os.open(lock, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(RuntimeError, match="lock"):
            sync_module.sync(db_path=target)
    finally:
        os.close(descriptor)
    assert not target.exists()


def test_sync_digest_mismatch_refuses_to_publish(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    target = tmp_path / "nvd.sqlite"
    asset_url = (
        "https://github.com/fkie-cad/nvd-json-data-feeds/releases/"
        "download/v1/CVE-2099.json.xz"
    )
    good_payload = lzma.compress(b'{"cve_items": [{"cve": {"id": "CVE-2099-0001"}}]}')
    kev = b'{"vulnerabilities": []}'
    epss = gzip.compress(
        b"cve,epss,percentile,model_version\nCVE-2099-0001,0.4,0.7,2026-11-20\n")
    wrong_digest = "sha256:" + "0" * 64
    monkeypatch.setattr(
        sync_module, "_release_assets",
        lambda transport, limits: ("v1", {2099: (asset_url, wrong_digest)}))
    transport = FakeTransport({asset_url: good_payload, sync_module.KEV_URL: kev,
                               sync_module.EPSS_URL: epss})
    with pytest.raises(FeedValidationError, match="digest mismatch"):
        sync_module.sync(db_path=target, years=[2099], transport=transport)
    assert not target.exists()
    assert not Path(str(target) + ".tmp").exists()
    # The lock file is persistent by design; no temporary artefacts remain.
    assert sorted(p.name for p in tmp_path.iterdir()) == ["nvd.sqlite.lock"]


def test_sync_malformed_kev_refuses_to_publish(tmp_path, monkeypatch):
    tmp_path.chmod(0o700)
    target = tmp_path / "nvd.sqlite"
    asset_url = (
        "https://github.com/fkie-cad/nvd-json-data-feeds/releases/"
        "download/v1/CVE-2099.json.xz"
    )
    fixture = Path(__file__).parent / "fixtures" / "nvd" / "tiny-feed.xz"
    fixture_digest = "sha256:" + hashlib.sha256(fixture.read_bytes()).hexdigest()
    monkeypatch.setattr(
        sync_module, "_release_assets",
        lambda transport, limits: ("v1", {2099: (asset_url, fixture_digest)}))
    transport = FakeTransport({
        asset_url: fixture.read_bytes(),
        sync_module.KEV_URL: b"not-json-at-all",
        sync_module.EPSS_URL: gzip.compress(
            b"cve,epss,percentile,model_version\nCVE-2099-0001,0.4,0.7,2026-11-20\n"),
    })
    with pytest.raises(json.JSONDecodeError):
        sync_module.sync(db_path=target, years=[2099], transport=transport)
    assert not target.exists()
    assert not Path(str(target) + ".tmp").exists()


@pytest.mark.parametrize("epss_csv", [
    # Header dropped entirely: the first data row is consumed as the header.
    b"CVE-2099-0001,0.4,0.7,2026-11-20\n",
    # Header renamed: no `cve`/`epss`/`percentile` columns.
    b"cve_id,score,pct,model_version\nCVE-2099-0001,0.4,0.7,2026-11-20\n",
    # Comments only: no header row at all.
    b"#model\n",
])
def test_sync_malformed_epss_header_refuses_to_publish(tmp_path, monkeypatch, epss_csv):
    """Second-round adversarial A-1: a structurally invalid EPSS header would
    silently parse ZERO rows and blank every stored epss_score. The header
    validation must refuse BEFORE the NULL reset."""
    tmp_path.chmod(0o700)
    target = tmp_path / "nvd.sqlite"
    asset_url = (
        "https://github.com/fkie-cad/nvd-json-data-feeds/releases/"
        "download/v1/CVE-2099.json.xz"
    )
    fixture = Path(__file__).parent / "fixtures" / "nvd" / "tiny-feed.xz"
    fixture_digest = "sha256:" + hashlib.sha256(fixture.read_bytes()).hexdigest()
    kev = b'{"vulnerabilities": []}'
    monkeypatch.setattr(
        sync_module, "_release_assets",
        lambda transport, limits: ("v1", {2099: (asset_url, fixture_digest)}))
    transport = FakeTransport({
        asset_url: fixture.read_bytes(),
        sync_module.KEV_URL: kev,
        sync_module.EPSS_URL: gzip.compress(epss_csv),
    })
    with pytest.raises(FeedValidationError, match="missing required column"):
        sync_module.sync(db_path=target, years=[2099], transport=transport)
    assert not target.exists()

