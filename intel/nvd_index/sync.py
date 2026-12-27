"""Bulk NVD/KEV/EPSS synchronizer for the local SQLite index.

Hardening (2026-11 remediation, mission FASE 2):

- every outbound URL is validated against a pinned https host allowlist with
  no embedded credentials, no fragments and no non-default ports, and EVERY
  redirect hop is re-validated the same way (a redirect Location is data,
  never a destination);
- downloads go through the shared ``intel.connectors.transport`` SafeTransport
  (DNS resolved and pinned to public addresses, https-only, bounded streaming
  reads, per-host pacing, bounded retries and a circuit breaker) instead of
  raw ``urllib.request.urlopen``;
- NVD release assets are accepted only with a verifiable ``sha256:...``
  provider digest, which is checked against the downloaded bytes before
  parsing and before any metadata is written to the index;
- xz/gzip decompression is streaming and bounded, record counts are capped,
  and every limit is configurable via :class:`SyncLimits`;
- the working database is created ``O_EXCL`` under an exclusive lock file so
  two concurrent syncs cannot corrupt each other, the parent directory must
  not be group/world-writable, and publication is an fsynced ``os.replace``.

Integrity note (documented limitation): CISA KEV and FIRST EPSS publish no
provider digests. For those feeds the explicit trust alternative is the
pinned https host itself plus strict structural payload validation (JSON
shape / CSV schema) and the size caps; no simulated digest is stored.
"""
from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import hmac
import io
import json
import lzma
import os
import re
import sqlite3
import stat
import sys
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote, urljoin, urlsplit

from intel.connectors.contract import RATE_LIMITED
from intel.connectors.transport import TransportError
from intel.common import EPSS_URL, KEV_URL

from .db import connect, ensure_schema, get_meta, rebuild_fts, set_meta, update_counts, upsert_records
from .db import db_path as configured_db_path

# The pinned feed URLs live in the dependency-free leaf module ``intel.common``
# so the connectors package can consume them without importing this package
# (R-17); they are re-exported here for the synchroniser and for every
# existing ``intel.nvd_index.sync`` import path.
RELEASE_API = "https://api.github.com/repos/fkie-cad/nvd-json-data-feeds/releases/latest"

# Pinned https hosts for every outbound download of this synchronizer. The
# NVD release asset URLs come from the GitHub release API response, i.e. from
# an external payload: they are data and can never widen this allowlist.
ALLOWED_DOWNLOAD_HOSTS = frozenset({
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
    "www.cisa.gov",
    "epss.empiricalsecurity.com",
})

_SHA256_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_DOWNLOAD_CHUNK = 1 << 20


class FeedValidationError(RuntimeError):
    """A feed, URL or artifact failed a hardening check; nothing is indexed."""


@dataclass(frozen=True)
class SyncLimits:
    """Configurable, documented resource limits for one synchronisation."""

    max_download_bytes: int = 512 * 1024 * 1024
    """Cap on any single compressed download (release assets, KEV, EPSS)."""
    max_release_api_bytes: int = 32 * 1024 * 1024
    max_decompressed_bytes: int = 2 * 1024 * 1024 * 1024
    """Cap on the expanded yearly NVD feed before parsing."""
    max_epss_decompressed_bytes: int = 256 * 1024 * 1024
    max_records_per_year: int = 1_000_000
    request_timeout_seconds: float = 180.0
    max_redirects: int = 4
    max_retries: int = 2


def _validate_feed_url(url: str) -> None:
    """Reject any URL that is not a pinned, clean https endpoint.

    Fail-closed on scheme, host, port, credentials and fragments; the
    allowlist is module-level and cannot be widened by feed content.
    """
    try:
        parts = urlsplit(str(url))
        port = parts.port
    except ValueError as exc:
        raise FeedValidationError(f"feed URL {url!r} is malformed: {exc}") from exc
    if parts.scheme != "https":
        raise FeedValidationError(f"feed URL {url!r} must use https")
    host = (parts.hostname or "").lower()
    if not host or host not in ALLOWED_DOWNLOAD_HOSTS:
        raise FeedValidationError(f"feed URL host {host!r} is not in the pinned allowlist")
    if parts.username or parts.password:
        raise FeedValidationError(f"feed URL {url!r} embeds credentials; rejected")
    if parts.fragment:
        raise FeedValidationError(f"feed URL {url!r} contains a fragment; rejected")
    if port not in (None, 443):
        raise FeedValidationError(f"feed URL {url!r} uses a non-default port; rejected")
    decoded_path = unquote(parts.path or "/")
    if ".." in decoded_path.split("/") or "." in decoded_path.split("/") or "\\" in decoded_path:
        # Dot segments can escape a path-prefix allowlist once the server
        # normalises them; reject instead of comparing on the raw string.
        raise FeedValidationError(f"feed URL {url!r} contains path traversal segments; rejected")


def _verify_digest(payload: bytes, digest: str, *, what: str) -> None:
    """Verify a provider ``sha256:<hex>`` digest over the downloaded bytes."""
    normalized = digest.strip().lower() if isinstance(digest, str) else ""
    if not _SHA256_DIGEST.fullmatch(normalized):
        raise FeedValidationError(
            f"{what}: the provider digest {digest!r} is missing or is not a "
            "sha256:<hex> value; refusing to index unverified bytes"
        )
    expected = normalized.split(":", 1)[1]
    actual = hashlib.sha256(payload).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise FeedValidationError(
            f"{what}: sha256 digest mismatch (expected {expected}, got {actual}); "
            "refusing to index"
        )


def _decompress_xz_bounded(payload: bytes, max_bytes: int, *, what: str) -> bytes:
    """Stream-decompress xz payload with an expanded-size cap."""
    decompressor = lzma.LZMADecompressor()
    output = bytearray()
    view = memoryview(payload)
    position = 0
    while not decompressor.eof:
        if decompressor.needs_input and position < len(view):
            step = min(_DOWNLOAD_CHUNK, len(view) - position)
            chunk = decompressor.decompress(view[position:position + step], _DOWNLOAD_CHUNK)
            position += step
        else:
            chunk = decompressor.decompress(b"", _DOWNLOAD_CHUNK)
        output.extend(chunk)
        if len(output) > max_bytes:
            raise FeedValidationError(
                f"{what}: decompressed feed exceeds the {max_bytes} byte cap"
            )
        if not chunk and decompressor.needs_input and position >= len(view):
            raise FeedValidationError(f"{what}: truncated xz payload")
    return bytes(output)


def _decompress_gzip_bounded(payload: bytes, max_bytes: int, *, what: str) -> bytes:
    """Stream-decompress gzip payload with an expanded-size cap."""
    output = bytearray()
    with gzip.GzipFile(fileobj=io.BytesIO(payload)) as stream:
        while True:
            chunk = stream.read(_DOWNLOAD_CHUNK)
            if not chunk:
                break
            output.extend(chunk)
            if len(output) > max_bytes:
                raise FeedValidationError(
                    f"{what}: decompressed feed exceeds the {max_bytes} byte cap"
                )
    return bytes(output)


def _build_transport(limits: SyncLimits) -> Any:
    """Build the shared SafeTransport with the pinned per-host policies.

    Imported lazily: the synchroniser needs the connectors package only at
    call time, and module import of this package must stay free of
    import-time coupling in either direction (the shared feed URLs live in
    the ``intel.common`` leaf module). At call time the package is fully
    initialised.
    """
    from intel.connectors.transport import HostPolicy, SafeTransport

    asset_types = ("application/octet-stream",)
    json_types = ("application/json", "application/octet-stream")
    epss_types = (
        "application/octet-stream", "binary/octet-stream", "application/gzip",
        "application/x-gzip", "text/csv", "text/plain",
    )

    def policy(host: str, paths: tuple[str, ...], types: tuple[str, ...],
               max_bytes: int, timeout: float) -> HostPolicy:
        return HostPolicy(
            host=host, allowed_paths=paths, allowed_content_types=types,
            response_max_bytes=max_bytes, timeout_seconds=timeout,
            max_retries=limits.max_retries, min_request_interval_seconds=0.0,
            circuit_failure_threshold=3, circuit_cooldown_seconds=120.0,
        )

    policies = {
        "api.github.com": policy(
            "api.github.com", ("/repos/fkie-cad/nvd-json-data-feeds/",), json_types,
            limits.max_release_api_bytes, min(limits.request_timeout_seconds, 60.0)),
        "github.com": policy(
            "github.com", ("/fkie-cad/nvd-json-data-feeds/releases/download/",), asset_types,
            limits.max_download_bytes, limits.request_timeout_seconds),
        "objects.githubusercontent.com": policy(
            "objects.githubusercontent.com", ("/",), asset_types,
            limits.max_download_bytes, limits.request_timeout_seconds),
        "release-assets.githubusercontent.com": policy(
            "release-assets.githubusercontent.com", ("/",), asset_types,
            limits.max_download_bytes, limits.request_timeout_seconds),
        "www.cisa.gov": policy(
            "www.cisa.gov", ("/sites/default/files/feeds/",), json_types,
            limits.max_download_bytes, limits.request_timeout_seconds),
        "epss.empiricalsecurity.com": policy(
            "epss.empiricalsecurity.com", ("/",), epss_types,
            limits.max_download_bytes, limits.request_timeout_seconds),
    }
    return SafeTransport(policies)


def _api_headers() -> dict[str, str]:
    headers = {
        "User-Agent": "cyber-defense-skills-intel/1",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _fetch_feed(transport: Any, limits: SyncLimits, url: str, *,
                max_bytes: int, headers: dict[str, str] | None = None) -> bytes:
    """Fetch one feed URL through the transport, validating every redirect hop.

    The transport never follows redirects itself (typed ``DESTINATION_CHANGED``
    with the Location header as data); each reported destination is
    re-validated against the same pinned allowlist before being requested
    explicitly, up to ``limits.max_redirects`` hops.
    """
    from intel.connectors.contract import DESTINATION_CHANGED

    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise FeedValidationError("max_bytes must be a non-negative integer")
    _validate_feed_url(url)
    current = url
    hops = 0
    while True:
        try:
            response = transport.request("GET", current, headers=headers)
        except Exception as exc:
            if getattr(exc, "code", None) != DESTINATION_CHANGED:
                raise
            hops += 1
            if hops > limits.max_redirects:
                raise FeedValidationError(
                    f"{url}: exceeded {limits.max_redirects} redirects") from exc
            location = getattr(exc, "location", None)
            if not location:
                raise FeedValidationError(
                    f"{current}: redirect without a Location header; refusing") from exc
            raw_location = str(location)
            raw_path = unquote(urlsplit(raw_location).path or "")
            if any(part in (".", "..") for part in raw_path.split("/")) or "\\" in raw_path:
                raise FeedValidationError(
                    f"{current}: redirect Location contains path traversal; refusing") from exc
            # EPSS currently returns a relative Location for its date-stamped
            # daily feed. Resolve it against the current pinned HTTPS URL, then
            # revalidate the fully-qualified destination before any new request.
            destination = urljoin(current, raw_location)
            _validate_feed_url(destination)
            current = destination
        else:
            # Second-round hardening (2026-11-27): the cap is enforced HERE,
            # on the received body, regardless of any guarantees the injected
            # transport may or may not provide. A transport that does not
            # bound its own reads (a stub, a misconfigured policy or a future
            # replacement) can no longer balloon the synchroniser's memory.
            # The body itself must still be bytes-like: a malformed transport
            # object fails closed with a typed error, never with an
            # unhandled TypeError deep inside the caller.
            body = getattr(response, "body", None)
            if not isinstance(body, (bytes, bytearray, memoryview)):
                raise FeedValidationError(
                    f"{current}: transport returned a non-bytes response body")
            if len(body) > max_bytes:
                raise FeedValidationError(
                    f"{current}: response body of {len(body)} bytes exceeds the "
                    f"{max_bytes} byte cap; refusing regardless of transport guarantees"
                )
            return bytes(body)


def _release_assets(transport: Any, limits: SyncLimits) -> tuple[str, dict[int, tuple[str, str]]]:
    """Fetch the release manifest; only sha256-digested year assets survive."""
    response = _fetch_feed(
        transport, limits, RELEASE_API,
        max_bytes=limits.max_release_api_bytes, headers=_api_headers())
    payload = json.loads(response)
    if not isinstance(payload, dict):
        raise FeedValidationError("release API response is not a JSON object")
    release = str(payload["tag_name"])
    assets: dict[int, tuple[str, str]] = {}
    for asset in payload.get("assets", []):
        name = str(asset.get("name", ""))
        if name.startswith("CVE-") and name.endswith(".json.xz"):
            year_text = name.removeprefix("CVE-").removesuffix(".json.xz")
            if year_text.isdigit():
                digest = str(asset.get("digest") or "")
                if not _SHA256_DIGEST.fullmatch(digest.strip().lower()):
                    # Fail closed: an asset without a verifiable digest is
                    # never eligible, selecting its year surfaces the error.
                    continue
                url = str(asset["browser_download_url"])
                _validate_feed_url(url)
                assets[int(year_text)] = (url, digest)
    return release, assets


def _cvss(metrics: dict[str, Any]) -> tuple[str | None, float | None, str | None, str | None]:
    for version, key in (("4.0", "cvssMetricV40"), ("3.1", "cvssMetricV31"),
                         ("3.0", "cvssMetricV30"), ("2.0", "cvssMetricV2")):
        entries = metrics.get(key) or []
        if entries:
            data = entries[0].get("cvssData", entries[0])
            return version, data.get("baseScore"), data.get("vectorString"), data.get("baseSeverity") or entries[0].get("baseSeverity")
    return None, None, None, None


def parse_nvd(payload: bytes, retrieved_at: str, *,
              max_records: int = 1_000_000,
              max_decompressed_bytes: int = 2 * 1024 * 1024 * 1024) -> list[dict[str, Any]]:
    """Parse one bounded, digest-verified yearly feed into index records."""
    decompressed = _decompress_xz_bounded(
        payload, max_decompressed_bytes, what="nvd yearly feed")
    del payload
    data = json.loads(decompressed)
    del decompressed
    records: list[dict[str, Any]] = []
    # The community feed uses `cve_items`; accept NVD API's `vulnerabilities`
    # envelope as well for synthetic fixtures and compatible feed variants.
    items = data.get("cve_items", data.get("vulnerabilities", []))
    for item in items:
        cve = item.get("cve", item)
        cve_id = cve.get("id")
        if not cve_id:
            continue
        if len(records) >= max_records:
            raise FeedValidationError(
                f"nvd yearly feed exceeds the {max_records} record cap; refusing")
        descriptions = [d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"]
        version, score, vector, severity = _cvss(cve.get("metrics", {}))
        cpes: list[str] = []
        cpe_seen: set[str] = set()
        cpes_truncated = False
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    criteria = match.get("criteria")
                    if criteria and criteria not in cpe_seen:
                        if len(cpes) == 50:
                            cpes_truncated = True
                            break
                        cpe_seen.add(criteria)
                        cpes.append(criteria)
                if cpes_truncated:
                    break
            if cpes_truncated:
                break
        records.append({
            "cve_id": cve_id.upper(), "published": cve.get("published"),
            "last_modified": cve.get("lastModified"), "description_en": " ".join(descriptions),
            "cvss_version": version, "cvss_base_score": score, "cvss_vector": vector,
            "severity": severity, "kev": 0, "kev_date_added": None,
            "epss_score": None, "epss_percentile": None, "cpes_json": json.dumps(cpes),
            "cpes_truncated": int(cpes_truncated), "source": "nvd-fkie",
            "source_retrieved_at": retrieved_at,
        })
    del items, data
    return records


def _join_kev(records: list[dict[str, Any]], payload: bytes) -> int:
    document = json.loads(payload)
    if not isinstance(document, dict) or not isinstance(document.get("vulnerabilities", []), list):
        raise FeedValidationError("KEV payload is not the expected JSON object shape")
    by_id = {r["cve_id"]: r for r in records}
    for item in document["vulnerabilities"]:
        row = by_id.get(str(item.get("cveID", "")).upper())
        if row:
            row["kev"] = 1
            row["kev_date_added"] = item.get("dateAdded")
    return sum(r["kev"] for r in records)


def _refresh_global_flags(conn: sqlite3.Connection, kev_payload: bytes, epss_payload: bytes,
                          *, max_epss_decompressed_bytes: int) -> str | None:
    """Refresh KEV/EPSS values for all stored rows using one bounded staging pass."""
    kev_rows = json.loads(kev_payload).get("vulnerabilities", [])
    conn.execute("UPDATE cves SET kev=0,kev_date_added=NULL")
    conn.executemany(
        "UPDATE cves SET kev=1,kev_date_added=? WHERE cve_id=?",
        [(item.get("dateAdded"), str(item.get("cveID", "")).upper()) for item in kev_rows],
    )
    text = _decompress_gzip_bounded(
        epss_payload, max_epss_decompressed_bytes, what="epss feed").decode("utf-8", errors="replace")
    rows = csv.DictReader(line for line in text.splitlines() if not line.startswith("#"))
    # Structural floor (second-round adversarial A-1): a renamed or dropped
    # header would silently parse ZERO rows. Validating the header BEFORE the
    # NULL reset prevents a structurally invalid feed from blanking every
    # stored epss_score without any error.
    missing = [column for column in ("cve", "epss", "percentile")
               if column not in (rows.fieldnames or [])]
    if missing:
        raise FeedValidationError(
            f"epss feed header is missing required column(s) {missing}; "
            "refusing to reset scores with a structurally invalid feed")
    conn.execute("UPDATE cves SET epss_score=NULL,epss_percentile=NULL")
    conn.execute("CREATE TEMP TABLE IF NOT EXISTS epss_stage (cve_id TEXT PRIMARY KEY,score REAL,percentile REAL,model_version TEXT)")
    conn.execute("DELETE FROM epss_stage")
    batch: list[tuple[str, float, float, str | None]] = []
    epss_date = None
    for row in rows:
        cve_id = str(row.get("cve", "")).upper()
        if not cve_id:
            continue
        version = row.get("model_version")
        epss_date = version or epss_date
        try:
            batch.append((cve_id, float(row["epss"]), float(row["percentile"]), version))
        except (KeyError, TypeError, ValueError):
            continue
        if len(batch) >= 10000:
            conn.executemany("INSERT OR REPLACE INTO epss_stage VALUES(?,?,?,?)", batch)
            batch.clear()
    if batch:
        conn.executemany("INSERT OR REPLACE INTO epss_stage VALUES(?,?,?,?)", batch)
    conn.execute(
        "UPDATE cves SET epss_score=(SELECT score FROM epss_stage WHERE cve_id=cves.cve_id),"
        "epss_percentile=(SELECT percentile FROM epss_stage WHERE cve_id=cves.cve_id) "
        "WHERE cve_id IN (SELECT cve_id FROM epss_stage)"
    )
    return epss_date


@contextmanager
def _sync_lock(target: Path) -> Iterator[None]:
    """Hold an exclusive inter-process lock for the whole synchronisation."""
    lock_path = target.with_name(target.name + ".lock")
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            if os.name == "nt":
                import msvcrt

                os.lseek(descriptor, 0, os.SEEK_SET)
                # typeshed on POSIX exposes the msvcrt module without its
                # locking API; the call is Windows-only at runtime.
                msvcrt.locking(descriptor, msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
            else:
                import fcntl

                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise RuntimeError(
                "another NVD index sync holds the lock "
                f"({lock_path}); refusing concurrent execution") from exc
        yield
    finally:
        os.close(descriptor)


def _ensure_private_parent(target: Path) -> None:
    """Create and validate the database directory before opening its lock."""
    parent = target.parent
    try:
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        dir_stat = parent.lstat()
    except OSError as exc:
        raise FeedValidationError(f"cannot prepare NVD index directory {parent}: {exc}") from exc
    if not stat.S_ISDIR(dir_stat.st_mode):
        raise FeedValidationError(f"refusing non-directory NVD index parent: {parent}")
    if dir_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise FeedValidationError(
            f"refusing to build the index in a group/world-writable directory: "
            f"{parent}; tighten its permissions first")


def _prepare_working_db(target: Path, temporary: Path) -> None:
    """Create the working copy as a fresh regular file (no symlink reuse)."""
    _ensure_private_parent(target)
    for suffix in ("-wal", "-shm"):
        Path(str(temporary) + suffix).unlink(missing_ok=True)
    temporary.unlink(missing_ok=True)
    # O_EXCL never follows an existing symlink: if an attacker planted one
    # after our unlink, creation fails loudly instead of writing through it.
    descriptor = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600)
    os.close(descriptor)
    created = temporary.lstat()
    if not stat.S_ISREG(created.st_mode) or created.st_nlink != 1:
        temporary.unlink(missing_ok=True)
        raise FeedValidationError(f"working database is not a clean regular file: {temporary}")
    if target.is_file():
        source = sqlite3.connect(f"file:{target.resolve()}?mode=ro", uri=True)
        destination = sqlite3.connect(temporary)
        try:
            source.backup(destination)
        finally:
            destination.close()
            source.close()


def _atomic_finish(conn: sqlite3.Connection) -> None:
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.commit()
    conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    conn.execute("PRAGMA journal_mode=DELETE")


def _fsync_file(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _fsync_directory(path: Path) -> None:
    descriptor = os.open(path, os.O_RDONLY)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def sync(*, db_path=None, years: list[int] | None = None, full: bool = False,
         limits: SyncLimits | None = None, transport: Any = None) -> dict[str, Any]:
    """Synchronise the local index; fail closed on any hardening violation."""
    limits = limits or SyncLimits()
    target = Path(db_path) if db_path is not None else configured_db_path()
    if not target.is_absolute():
        target = (Path.cwd() / target).resolve()
    temporary = target.with_name(target.name + ".tmp")
    # The lock file is created beside the database, so prepare and validate
    # its parent before _sync_lock() opens it.
    _ensure_private_parent(target)
    with _sync_lock(target):
        _prepare_working_db(target, temporary)
        conn = None
        try:
            if transport is None:
                transport = _build_transport(limits)
            release, assets = _release_assets(transport, limits)
            current_year = datetime.now(timezone.utc).year
            with connect(temporary) as conn:
                conn.execute("PRAGMA synchronous=OFF")
                conn.execute("PRAGMA temp_store=MEMORY")
                conn.execute("PRAGMA cache_size=-204800")
                ensure_schema(conn)
                prior_release = get_meta(conn, "feed_release")
                if years is not None:
                    selected_years = sorted(set(years))
                elif full or not prior_release:
                    selected_years = list(range(1999, current_year + 1))
                else:
                    selected_years = [current_year]
                    for year in range(1999, current_year + 1):
                        digest = assets.get(year, ("", ""))[1]
                        if digest and get_meta(conn, f"feed_digest_{year}") != digest:
                            selected_years.append(year)
                    selected_years = sorted(set(selected_years))
                missing = [year for year in selected_years if year not in assets]
                if missing:
                    raise FeedValidationError(
                        f"NVD release {release} has no digest-verified asset for year(s): {missing}")
                kev_response = _fetch_feed(
                    transport, limits, KEV_URL, max_bytes=limits.max_download_bytes)
                _join_kev([], kev_response)  # structural validation before any write
                epss_response = _fetch_feed(
                    transport, limits, EPSS_URL, max_bytes=limits.max_download_bytes)
                _decompress_gzip_bounded(
                    epss_response, limits.max_epss_decompressed_bytes, what="epss feed")
                retrieved_at = datetime.now(timezone.utc).isoformat()
                for year in selected_years:
                    url, digest = assets[year]
                    asset = _fetch_feed(transport, limits, url, max_bytes=limits.max_download_bytes)
                    _verify_digest(asset, digest, what=f"nvd {year} feed")
                    records = parse_nvd(
                        asset, retrieved_at,
                        max_records=limits.max_records_per_year,
                        max_decompressed_bytes=limits.max_decompressed_bytes)
                    del asset
                    _join_kev(records, kev_response)
                    upsert_records(conn, records)
                    rebuild_fts(conn)
                    # Metadata is only written after the bytes were digest-
                    # verified and parsed successfully.
                    set_meta(conn, f"feed_digest_{year}", digest)
                    conn.commit()
                    del records
                epss_date = _refresh_global_flags(
                    conn, kev_response, epss_response,
                    max_epss_decompressed_bytes=limits.max_epss_decompressed_bytes)
                set_meta(conn, "feed_release", release)
                update_counts(conn, feed_release=release, epss_date=epss_date)
                conn.commit()
                built_at = get_meta(conn, "built_at")
                cve_count = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
                kev_count = conn.execute("SELECT COUNT(*) FROM cves WHERE kev=1").fetchone()[0]
                _atomic_finish(conn)
            conn.close()
            _fsync_file(temporary)
            os.replace(temporary, target)
            _fsync_directory(target.parent)
            for suffix in ("-wal", "-shm"):
                Path(str(temporary) + suffix).unlink(missing_ok=True)
            return {"cve_count": cve_count, "kev_count": kev_count, "built_at": built_at}
        except Exception:
            if conn is not None:
                conn.close()
            for suffix in ("-wal", "-shm"):
                Path(str(temporary) + suffix).unlink(missing_ok=True)
            temporary.unlink(missing_ok=True)
            raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--year", action="append", type=int, dest="years", help="Sync only this year (repeatable)")
    parser.add_argument("--full", action="store_true", help="Refresh every yearly feed")
    parser.add_argument("--timeout-seconds", type=float, default=180.0,
                        help="Per-request timeout (default 180)")
    parser.add_argument("--max-download-mb", type=int, default=512,
                        help="Cap on a single compressed download in MiB (default 512)")
    parser.add_argument("--max-records", type=int, default=1_000_000,
                        help="Cap on records parsed per yearly feed (default 1000000)")
    args = parser.parse_args(argv)
    limits = SyncLimits(
        request_timeout_seconds=args.timeout_seconds,
        max_download_bytes=args.max_download_mb * 1024 * 1024,
        max_records_per_year=args.max_records,
    )
    try:
        result = sync(years=args.years, full=args.full, limits=limits)
    except TransportError as exc:
        print(f"NVD index sync failed [{exc.code}]: {exc}", file=sys.stderr)
        if exc.retryable or exc.code == RATE_LIMITED:
            return 75  # EX_TEMPFAIL: workflow may retry bounded transient failures
        return 1
    except Exception as exc:
        print(f"NVD index sync failed (non-retryable): {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
