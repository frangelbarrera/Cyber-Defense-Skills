from __future__ import annotations

import gzip
import json
import os
import sqlite3
import threading
import urllib.parse
from pathlib import Path

import pytest

from intel.connectors.transport import TransportError
from intel.nvd_index import remote
from intel.nvd_index.search import lookup_cve, search_cves
from intel.nvd_index.source import active_source, cve_source_status, set_cve_source


def _nvd_cve(cve_id: str = "CVE-2026-1234") -> dict:
    return {
        "id": cve_id,
        "published": "2026-01-01T00:00:00.000",
        "lastModified": "2026-01-02T00:00:00.000",
        "descriptions": [{"lang": "en", "value": "A" * 900}],
        "metrics": {
            "cvssMetricV31": [{
                "cvssData": {
                    "baseScore": 9.8,
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                },
                "baseSeverity": "CRITICAL",
            }]
        },
        "configurations": [{
            "nodes": [{
                "cpeMatch": [
                    {"criteria": f"cpe:2.3:a:vendor:product:{index}:*:*:*:*:*:*:*"}
                    for index in range(52)
                ]
            }]
        }],
    }


def _set_test_paths(monkeypatch, tmp_path):
    monkeypatch.setenv("CDS_INTEL_DB", str(tmp_path / "var" / "intel" / "nvd.sqlite"))
    monkeypatch.delenv("CDS_CVE_SOURCE", raising=False)


class _StubTransport:
    """Offline SafeTransport stub: handler(url) -> bytes for the pinned hosts."""

    def __init__(self, handler):
        self._handler = handler
        self.headers = []
        self.urls = []

    def request(self, method, url, headers=None):
        from types import SimpleNamespace

        self.headers.append(dict(headers or {}))
        self.urls.append(url)
        return SimpleNamespace(body=self._handler(url))


def _patch_transport(monkeypatch, transport):
    monkeypatch.setattr(remote, "_transport", lambda: transport)


def test_remote_epss_policy_accepts_vendor_binary_content_type():
    policy = remote._transport().policy_for(remote.EPSS_URL)
    assert "binary/octet-stream" in policy.allowed_content_types


def test_remote_lookup_dispatch_returns_shared_bounded_shape_and_caches_metadata(
    monkeypatch, tmp_path
):
    _set_test_paths(monkeypatch, tmp_path)
    monkeypatch.setenv("NVD_API_KEY", "test-only-key")
    calls = {"nvd": 0, "kev": 0, "epss": 0}
    nvd_payload = json.dumps({"vulnerabilities": [{"cve": _nvd_cve()}]}).encode()
    kev_payload = json.dumps({"vulnerabilities": [{
        "cveID": "CVE-2026-1234", "dateAdded": "2026-01-03"
    }]}).encode()
    epss_payload = gzip.compress(
        b"cve,epss,percentile,model_version\nCVE-2026-1234,0.75,0.99,2026-01-01\n"
    )

    def handler(url):
        if url.startswith(remote.NVD_API_URL):
            calls["nvd"] += 1
            return nvd_payload
        if url == remote.KEV_URL:
            calls["kev"] += 1
            return kev_payload
        if url == remote.EPSS_URL:
            calls["epss"] += 1
            return epss_payload
        raise AssertionError(f"unexpected URL in offline test: {url}")

    transport = _StubTransport(handler)
    _patch_transport(monkeypatch, transport)
    result = lookup_cve("cve-2026-1234")
    assert result["cve_id"] == "CVE-2026-1234"
    assert len(result["description"]) == 800
    assert result["cvss_base_score"] == 9.8
    assert result["kev"] is True
    assert result["kev_date_added"] == "2026-01-03"
    assert result["epss_score"] == 0.75
    assert result["epss_percentile"] == 0.99
    assert len(json.loads(result["cpes_json"])) == 50
    assert result["cpes_truncated"] == 1
    assert result["source"] == "nvd-api-2.0"
    assert "test-only-key" in str(transport.headers[0])

    second = lookup_cve("CVE-2026-1234")
    assert second["epss_score"] == 0.75
    assert calls == {"nvd": 2, "kev": 1, "epss": 1}
    cache = tmp_path / "var" / "intel" / "cache"
    assert (cache / "cisa-kev.json").is_file()
    assert (cache / "epss_scores-current.csv.gz").is_file()
    assert (cache / "epss-index.sqlite").is_file()


def test_source_defaults_to_remote(monkeypatch, tmp_path):
    _set_test_paths(monkeypatch, tmp_path)
    assert active_source() == "remote"


def test_local_selection_persists_without_download_and_reports_missing_index(
    monkeypatch, tmp_path
):
    _set_test_paths(monkeypatch, tmp_path)

    def no_network(url):
        raise AssertionError("selecting local mode must not access the network")

    _patch_transport(monkeypatch, _StubTransport(no_network))
    result = set_cve_source("local")
    assert result["mode"] == "local"
    assert active_source() == "local"
    missing = lookup_cve("CVE-2026-1234")
    assert missing == {
        "error": "INDEX_MISSING",
        "command": "python -m intel.nvd_index.sync",
    }
    assert cve_source_status() == {
        "mode": "local",
        "error": "INDEX_MISSING",
        "command": "python -m intel.nvd_index.sync",
    }


def test_remote_rate_limit_is_typed_and_never_fabricates_a_result(monkeypatch, tmp_path):
    _set_test_paths(monkeypatch, tmp_path)

    def rate_limited(url):
        raise TransportError("RATE_LIMITED", "provider answered HTTP 429", status=429)

    _patch_transport(monkeypatch, _StubTransport(rate_limited))
    assert lookup_cve("CVE-2026-1234") == {
        "error": "NVD_RATELIMIT",
        "message": "NVD rate limit reached; wait and retry.",
    }


def test_remote_search_uses_nvd_keyword_api_and_caps_results_at_20(monkeypatch, tmp_path):
    _set_test_paths(monkeypatch, tmp_path)
    monkeypatch.setenv("CDS_CVE_SOURCE", "remote")
    items = [
        {"cve": {**_nvd_cve(f"CVE-2026-{index:04d}"), "descriptions": [
            {"lang": "en", "value": f"remote query result {index}"}
        ]}}
        for index in range(1, 26)
    ]
    def handler(url):
        if url.startswith(remote.NVD_API_URL):
            return json.dumps({"vulnerabilities": items}).encode()
        raise TransportError("PROVIDER_HTTP_ERROR", "provider answered HTTP 503", status=503)

    transport = _StubTransport(handler)
    _patch_transport(monkeypatch, transport)
    result = search_cves("remote query", limit=500)
    assert result["count"] == 20
    assert len(result["results"]) == 20
    query = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(transport.urls[0]).query))
    assert query == {"keywordSearch": "remote query", "resultsPerPage": "20"}


def test_remote_network_failure_is_typed(monkeypatch, tmp_path):
    _set_test_paths(monkeypatch, tmp_path)

    def offline(url):
        raise TransportError("PROVIDER_UNAVAILABLE", "connection failed: offline")

    _patch_transport(monkeypatch, _StubTransport(offline))
    assert lookup_cve("CVE-2026-1234") == {
        "error": "NVD_UNAVAILABLE",
        "message": "NVD API is unavailable; check connectivity and retry.",
    }


def test_invalid_cve_id_does_not_call_nvd(monkeypatch, tmp_path):
    _set_test_paths(monkeypatch, tmp_path)

    def no_network(url):
        raise AssertionError("invalid CVE ids must be rejected before HTTP")

    _patch_transport(monkeypatch, _StubTransport(no_network))
    assert lookup_cve("not-a-cve") == {
        "error": "INVALID_CVE_ID",
        "cve_id": "NOT-A-CVE",
    }


# ---------------------------------------------------------------------------
# Second-round hardening (2026-11-27): bounded EPSS index builds.
# ---------------------------------------------------------------------------

def _epss_gzip(csv_text: bytes) -> bytes:
    return gzip.compress(csv_text)


def _install_stale_index(cache: Path) -> float:
    """Pre-populate a small, older-but-valid index and return its mtime."""
    cache.mkdir(parents=True, exist_ok=True)
    stale = cache / "epss-index.sqlite"
    conn = sqlite3.connect(stale)
    conn.execute("CREATE TABLE epss(cve_id TEXT PRIMARY KEY, score REAL, percentile REAL)")
    conn.execute("INSERT INTO epss VALUES('CVE-2026-9999', 0.5, 0.5)")
    conn.commit()
    conn.close()
    older = stale.stat().st_mtime - 3600
    os.utime(stale, (older, older))
    return older


def test_epss_gzip_bomb_is_rejected_and_stale_index_survives(monkeypatch, tmp_path):
    """A small compressed payload that expands beyond the decompression cap
    must fail closed: no fresh index is published and the stale one stays."""
    _set_test_paths(monkeypatch, tmp_path)
    cache = tmp_path / "var" / "intel" / "cache"
    stale_mtime = _install_stale_index(cache)
    bomb = _epss_gzip(b"#model\n" + b"CVE-2099-0001,0.1,0.1,2026-01-01\n" * 1_000_000)
    assert len(bomb) < 256 * 1024  # tiny compressed (~31.5 MiB decompressed)

    def handler(url):
        if url == remote.EPSS_URL:
            return bomb
        raise AssertionError(f"unexpected URL in offline test: {url}")

    _patch_transport(monkeypatch, _StubTransport(handler))
    monkeypatch.setattr(remote, "_MAX_EPSS_DECOMPRESSED_BYTES", 4096)
    index = remote._epss_index()
    # Fail closed: the stale index is returned, the bomb is never published.
    assert index is not None and index.stat().st_mtime == stale_mtime
    conn = sqlite3.connect(f"file:{index.resolve()}?mode=ro", uri=True)
    assert conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0] == 1
    assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    conn.close()
    # No partial staging databases linger in the cache directory; the lock
    # file is persistent by design (mirrors the sync lock-file policy).
    leftovers = [p.name for p in cache.iterdir()
                 if p.name.startswith(".epss-index-") and not p.name.endswith("build.lock")]
    assert leftovers == []


@pytest.mark.skipif(
    not hasattr(os, "O_NOFOLLOW"),
    reason="O_NOFOLLOW is unavailable on this platform; see the supported-platform note in the hardening report",
)
def test_epss_source_symlink_swap_between_check_and_read_is_refused(monkeypatch, tmp_path):
    """Handoff blocker (EPSS source-swap TOCTOU): the downloaded feed source
    can be swapped between the freshness metadata check and the gzip read.
    The bounded reader opens through ``O_NOFOLLOW`` and verifies identity via
    ``os.fstat`` before decompressing, so a swapped path is refused even when
    the swap target is a perfectly valid feed. Fail closed: the stale index
    survives with its original content and nothing is published over it."""
    _set_test_paths(monkeypatch, tmp_path)
    cache = tmp_path / "var" / "intel" / "cache"
    stale_mtime = _install_stale_index(cache)

    source = tmp_path / "epss-source.csv.gz"
    target = tmp_path / "attacker-feed.csv.gz"
    good = _epss_gzip(
        b"#model\ncve,epss,percentile,model_version\nCVE-2099-0001,0.1,0.1,2026-01-01\n"
    )
    source.write_bytes(good)
    target.write_bytes(good)

    monkeypatch.setattr(remote, "_cached_file", lambda name, url: source)
    original_fresh = remote._epss_fresh

    def swapping_fresh(index, fresh_source):
        result = original_fresh(index, fresh_source)
        # The swap happens exactly in the window this test targets: after
        # the freshness metadata check, before the bounded reader opens.
        if not source.is_symlink():
            source.unlink()
            source.symlink_to(target)
        return result

    monkeypatch.setattr(remote, "_epss_fresh", swapping_fresh)

    index = remote._epss_index()
    assert source.is_symlink(), "the simulated swap must have taken place"
    assert index is not None and index.stat().st_mtime == stale_mtime
    conn = sqlite3.connect(f"file:{index.resolve()}?mode=ro", uri=True)
    # The stale index content is intact: the attacker feed was never staged.
    assert conn.execute(
        "SELECT COUNT(*) FROM epss WHERE cve_id='CVE-2026-9999'"
    ).fetchone()[0] == 1
    assert conn.execute(
        "SELECT COUNT(*) FROM epss WHERE cve_id='CVE-2099-0001'"
    ).fetchone()[0] == 0
    conn.close()
    leftovers = [p.name for p in cache.iterdir()
                 if p.name.startswith(".epss-index-") and not p.name.endswith("build.lock")]
    assert leftovers == []


def test_epss_oversized_line_is_rejected(monkeypatch, tmp_path):
    _set_test_paths(monkeypatch, tmp_path)
    cache = tmp_path / "var" / "intel" / "cache"
    _install_stale_index(cache)
    long_row = b"CVE-2099-0001,0.1,0.1," + b"A" * 4096 + b"\n"
    payload = _epss_gzip(b"#model\n" + long_row)

    def handler(url):
        return payload

    _patch_transport(monkeypatch, _StubTransport(handler))
    monkeypatch.setattr(remote, "_MAX_EPSS_LINE_BYTES", 64)
    index = remote._epss_index()
    assert index is not None  # stale index survives
    assert [p.name for p in cache.iterdir()
            if p.name.startswith(".epss-index-") and not p.name.endswith("build.lock")] == []


def test_epss_record_cap_is_enforced(monkeypatch, tmp_path):
    """More records than the configured cap fails the build (no partial index)."""
    _set_test_paths(monkeypatch, tmp_path)
    cache = tmp_path / "var" / "intel" / "cache"
    _install_stale_index(cache)
    rows = b"".join(b"CVE-2099-%04d,0.1,0.1,2026-01-01\n" % n for n in range(50))
    payload = _epss_gzip(b"#model\n" + rows)

    def handler(url):
        return payload

    _patch_transport(monkeypatch, _StubTransport(handler))
    monkeypatch.setattr(remote, "_MAX_EPSS_RECORDS", 10)
    index = remote._epss_index()
    assert index is not None  # stale index survives
    conn = sqlite3.connect(f"file:{index.resolve()}?mode=ro", uri=True)
    assert conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0] == 1
    conn.close()


def test_epss_index_build_succeeds_within_limits_and_is_reused(monkeypatch, tmp_path):
    _set_test_paths(monkeypatch, tmp_path)
    csv_text = b"#model\ncve,epss,percentile,model_version\n"
    for n in range(25):
        csv_text += b"CVE-2099-%04d,0.%02d,0.99,2026-01-01\n" % (n, n)
    payload = _epss_gzip(csv_text)

    def handler(url):
        return payload

    _patch_transport(monkeypatch, _StubTransport(handler))
    first = remote._epss_index()
    assert first is not None and first.is_file()
    conn = sqlite3.connect(f"file:{first.resolve()}?mode=ro", uri=True)
    assert conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0] == 25
    conn.close()
    # Second call reuses the fresh index without contacting the network.
    def no_network(url):
        raise AssertionError("network hit on reused index")

    _patch_transport(monkeypatch, _StubTransport(no_network))
    assert remote._epss_index() == first


def test_epss_concurrent_builds_are_serialised(monkeypatch, tmp_path):
    """Two threads racing on a cold cache must not corrupt the index: the
    exclusive lock serialises the builds and every observed index is valid."""
    _set_test_paths(monkeypatch, tmp_path)
    csv_text = b"#model\ncve,epss,percentile,model_version\n" + b"".join(
        b"CVE-2099-%04d,0.1,0.9,2026-01-01\n" % n for n in range(200)
    )
    payload = _epss_gzip(csv_text)

    def handler(url):
        return payload

    _patch_transport(monkeypatch, _StubTransport(handler))
    builds = {"count": 0}
    original_build = remote._build_epss_index

    def counting_build(source, index):
        builds["count"] += 1
        original_build(source, index)

    monkeypatch.setattr(remote, "_build_epss_index", counting_build)
    results: list = []
    errors: list = []

    def worker():
        try:
            results.append(remote._epss_index())
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(3)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert errors == []
    assert len(results) == 3
    for result in results:
        assert result is not None and result.is_file()
        conn = sqlite3.connect(f"file:{result.resolve()}?mode=ro", uri=True)
        assert conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0] == 200
        conn.close()
    assert builds["count"] >= 1


def test_epss_staging_swap_race_is_refused(monkeypatch, tmp_path):
    """A staging database replaced by a different file during the build is
    never published (inode identity check)."""
    _set_test_paths(monkeypatch, tmp_path)
    payload = _epss_gzip(
        b"#model\ncve,epss,percentile,model_version\nCVE-2099-0001,0.1,0.1,2026-01-01\n"
    )

    def handler(url):
        return payload

    _patch_transport(monkeypatch, _StubTransport(handler))
    cache = tmp_path / "var" / "intel" / "cache"
    cache.mkdir(parents=True, exist_ok=True)

    original_mkstemp = remote.tempfile.mkstemp

    def swapped_mkstemp(*args, **kwargs):
        fd, name = original_mkstemp(*args, **kwargs)
        os.close(fd)
        # Simulate a racing local process: replace the staging file with a
        # fresh, attacker-controlled file (new inode, same path).
        os.unlink(name)
        attacker_file = os.open(name, os.O_CREAT | os.O_WRONLY, 0o600)
        os.write(attacker_file, b"poisoned")
        os.close(attacker_file)
        fd = os.open(name, os.O_RDWR)
        return fd, name

    monkeypatch.setattr(remote.tempfile, "mkstemp", swapped_mkstemp)
    index = remote._epss_index()
    # Fail closed: nothing is published over the index path.
    assert index is None
    assert not (cache / "epss-index.sqlite").exists()


def test_epss_staging_path_swap_mid_build_is_refused(monkeypatch, tmp_path):
    """Adversarial D-1: a racing process swaps the staging PATH for a VALID
    sqlite file DURING the build (after mkstemp). The fd-anchored identity
    check must refuse the publication even though the swapped file is a
    perfectly valid database."""
    _set_test_paths(monkeypatch, tmp_path)
    payload = _epss_gzip(
        b"#model\ncve,epss,percentile,model_version\nCVE-2099-0001,0.1,0.1,2026-01-01\n"
    )

    def handler(url):
        return payload

    _patch_transport(monkeypatch, _StubTransport(handler))
    cache = tmp_path / "var" / "intel" / "cache"
    cache.mkdir(parents=True, exist_ok=True)

    original_stage = remote._stage_epss_rows

    def swapping_stage(conn, source):
        # The swap happens while the build is running, on the staging PATH.
        result = original_stage(conn, source)
        staging_path = getattr(conn, "_swapped_path", None)
        if staging_path is None:
            # Find the staging path from the connection's database filename.
            staging_path = conn.execute("PRAGMA database_list").fetchall()
            staging_path = [row for row in staging_path if row[1] == "main"][0][2]
        # Replace the path with a DIFFERENT, VALID sqlite database.
        valid = sqlite3.connect(staging_path + ".attacker")
        valid.execute("CREATE TABLE attacker(x)")
        valid.commit()
        valid.close()
        os.unlink(staging_path)
        os.rename(staging_path + ".attacker", staging_path)
        return result

    monkeypatch.setattr(remote, "_stage_epss_rows", swapping_stage)
    index = remote._epss_index()
    # Fail closed: the swapped-in valid database is NOT published.
    assert index is None
    assert not (cache / "epss-index.sqlite").exists()


def _patch_source(monkeypatch, tmp_path, payload: bytes, stale_index: Path | None = None):
    """Bypass the TTL cache: patch _cached_file to return a fresh source file
    with the given payload, and (optionally) make an existing index look older
    than that source so the build is attempted."""
    source = tmp_path / "epss-source.csv.gz"
    source.write_bytes(payload)
    monkeypatch.setattr(remote, "_cached_file", lambda name, url: source)
    if stale_index is not None and stale_index.is_file():
        older = stale_index.stat().st_mtime - 3600
        os.utime(stale_index, (older, older))


def test_epss_header_missing_or_renamed_is_refused(monkeypatch, tmp_path):
    """Adversarial A-1: a dropped or renamed CSV header parses ZERO records;
    the build must fail closed instead of publishing an empty index over a
    good one."""
    _set_test_paths(monkeypatch, tmp_path)
    cache = tmp_path / "var" / "intel" / "cache"
    stale_mtime = _install_stale_index(cache)
    cases = {
        "missing": _epss_gzip(b"#model\nCVE-2099-0001,0.1,0.1,2026-01-01\n"),
        "renamed": _epss_gzip(
            b"#model\ncve_id,score,pct,model_version\nCVE-2099-0001,0.1,0.1,2026-01-01\n"
        ),
        "empty_body": _epss_gzip(b"#model\n"),
    }
    for label, payload in cases.items():
        _patch_source(monkeypatch, tmp_path, payload)
        index = remote._epss_index()
        # Fail closed: stale index survives with its original row intact.
        assert index is not None and index.stat().st_mtime == stale_mtime, label
        conn = sqlite3.connect(f"file:{index.resolve()}?mode=ro", uri=True)
        assert conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0] == 1, label
        conn.close()


def test_epss_record_cap_boundary(monkeypatch, tmp_path):
    """Adversarial D-2: the record cap boundary is exact (rows == cap passes,
    rows == cap + 1 is refused)."""
    _set_test_paths(monkeypatch, tmp_path)

    def rows_payload(count: int) -> bytes:
        rows = b"".join(b"CVE-2099-%04d,0.1,0.1,2026-01-01\n" % n for n in range(count))
        return _epss_gzip(b"#model\ncve,epss,percentile,model_version\n" + rows)

    monkeypatch.setattr(remote, "_MAX_EPSS_RECORDS", 10)
    _patch_source(monkeypatch, tmp_path, rows_payload(10))
    ok_index = remote._epss_index()
    assert ok_index is not None and ok_index.is_file()
    conn = sqlite3.connect(f"file:{ok_index.resolve()}?mode=ro", uri=True)
    assert conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0] == 10
    conn.close()

    # Refuse at cap + 1: the previous good index must survive untouched.
    _patch_source(monkeypatch, tmp_path, rows_payload(11), stale_index=ok_index)
    stale_mtime = ok_index.stat().st_mtime
    refused = remote._epss_index()
    assert refused == ok_index and refused.stat().st_mtime == stale_mtime


def test_epss_line_cap_boundary(monkeypatch, tmp_path):
    """Adversarial D-2: the line cap boundary is exact (len == cap passes)."""
    _set_test_paths(monkeypatch, tmp_path)
    padding = b"A" * 24
    line_at_cap = b"CVE-2099-0001,0.1,0.1," + padding + b"\n"

    def payload_for(line_bytes: bytes) -> bytes:
        return _epss_gzip(b"#model\ncve,epss,percentile,model_version\n" + line_bytes)

    monkeypatch.setattr(remote, "_MAX_EPSS_LINE_BYTES", len(line_at_cap))
    _patch_source(monkeypatch, tmp_path, payload_for(line_at_cap))
    ok_index = remote._epss_index()
    assert ok_index is not None and ok_index.is_file()
    conn = sqlite3.connect(f"file:{ok_index.resolve()}?mode=ro", uri=True)
    assert conn.execute("SELECT COUNT(*) FROM epss").fetchone()[0] == 1
    conn.close()

    # One byte over the cap: refused, the good index survives untouched.
    over = b"CVE-2099-0001,0.1,0.1," + padding + b"B\n"
    _patch_source(monkeypatch, tmp_path, payload_for(over), stale_index=ok_index)
    monkeypatch.setattr(remote, "_MAX_EPSS_LINE_BYTES", len(over) - 1)
    stale_mtime = ok_index.stat().st_mtime
    refused = remote._epss_index()
    assert refused == ok_index and refused.stat().st_mtime == stale_mtime
