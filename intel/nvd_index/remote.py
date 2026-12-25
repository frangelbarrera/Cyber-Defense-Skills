"""Live NVD 2.0 lookups with bounded CISA KEV and FIRST EPSS caches."""
from __future__ import annotations

import csv
import gzip
import json
import os
import re
import sqlite3
import stat
import tempfile
import time
import urllib.error
import urllib.parse
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

# The pinned feed URLs and the canonical NVD CVE API 2.0 normalizer live in
# the dependency-free leaf module ``intel.common`` so the connectors package
# can share them without importing this package (R-17). ``_first_cvss`` is
# unused here after the move but is re-exported so the historical
# ``intel.nvd_index.remote._first_cvss`` attribute keeps resolving.
from intel.common import EPSS_URL, KEV_URL, _first_cvss, _to_record  # noqa: F401

from .db import db_path
from .sync import SyncLimits

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_CACHE_TTL_SECONDS = 24 * 60 * 60
_CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
# Bounded response caps for the three pinned hosts (2026-11 hardening): the
# remote lookups are small, but a compromised or misbehaving host can no
# longer balloon the MCP process memory.
_MAX_NVD_RESPONSE_BYTES = 32 * 1024 * 1024
_MAX_FEED_RESPONSE_BYTES = 128 * 1024 * 1024
_REMOTE_TRANSPORT = None
# EPSS index build limits (second-round hardening, 2026-11-27). The transport
# already caps the COMPRESSED download, but the decompressed stream was not
# bounded: a gzip bomb could expand beyond any memory budget. These caps are
# checked while streaming, before any record reaches the staging database.
# Derived from sync.SyncLimits so the two implementations cannot diverge
# (adversarial C-2); tests may monkeypatch these module-level names.
_MAX_EPSS_DECOMPRESSED_BYTES = SyncLimits().max_epss_decompressed_bytes
_MAX_EPSS_LINE_BYTES = 1024 * 1024
_MAX_EPSS_RECORDS = SyncLimits().max_records_per_year
# Cross-process build serialisation: bounded wait, then fail closed onto the
# stale index instead of blocking the MCP process indefinitely.
_EPSS_LOCK_POLL_SECONDS = 0.2
_EPSS_LOCK_MAX_WAIT_SECONDS = 5.0


def _transport():
    """Shared SafeTransport for remote lookups (lazy, call-time only).

    The connectors transport is only needed at call time, so module import
    of this package stays free of the connectors package.

    Every lookup inherits the connector transport's controls: https-only with
    an exact host allowlist and path prefixes, DNS resolution pinned to public
    addresses (DNS-rebinding safe), redirects refused as typed errors, bounded
    streaming reads, pacing, retries and a per-host circuit breaker.
    """
    global _REMOTE_TRANSPORT
    if _REMOTE_TRANSPORT is None:
        from intel.connectors.transport import HostPolicy, SafeTransport

        def policy(host, paths, types, max_bytes, timeout):
            return HostPolicy(
                host=host, allowed_paths=paths, allowed_content_types=types,
                response_max_bytes=max_bytes, timeout_seconds=timeout,
                max_retries=1, min_request_interval_seconds=0.0,
                circuit_failure_threshold=3, circuit_cooldown_seconds=60.0,
            )

        _REMOTE_TRANSPORT = SafeTransport({
            "services.nvd.nist.gov": policy(
                "services.nvd.nist.gov", ("/rest/json/cves/",), ("application/json",),
                _MAX_NVD_RESPONSE_BYTES, 15.0),
            "www.cisa.gov": policy(
                "www.cisa.gov", ("/sites/default/files/feeds/",), ("application/json",),
                _MAX_FEED_RESPONSE_BYTES, 30.0),
            "epss.empiricalsecurity.com": policy(
                "epss.empiricalsecurity.com", ("/",),
                ("application/octet-stream", "binary/octet-stream", "application/gzip",
                 "application/x-gzip", "text/csv", "text/plain"),
                _MAX_FEED_RESPONSE_BYTES, 30.0),
        })
    return _REMOTE_TRANSPORT


def cache_dir() -> Path:
    """Return the ignored per-install metadata cache directory."""
    return db_path().expanduser().parent / "cache"


def _request_bytes(url: str, *, nvd: bool = False) -> bytes:
    """Fetch one pinned-https intel URL through the shared SafeTransport."""
    headers = {"User-Agent": "cyber-defense-skills-mcp/0.1"}
    if nvd:
        api_key = os.environ.get("NVD_API_KEY")
        if api_key:
            headers["apiKey"] = api_key
    return _transport().request("GET", url, headers=headers).body


def _atomic_cache_write(target: Path, payload: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=f".{target.name}-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(payload)
        os.replace(temporary_name, target)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass


def _is_regular_cache_file(path: Path) -> bool:
    """Return true only for an existing regular cache file, never a symlink."""
    try:
        metadata = path.lstat()
    except OSError:
        return False
    return stat.S_ISREG(metadata.st_mode) and not stat.S_ISLNK(metadata.st_mode)


def _cached_file(name: str, url: str) -> Path | None:
    target = cache_dir() / name
    try:
        if (_is_regular_cache_file(target)
                and time.time() - target.stat().st_mtime < _CACHE_TTL_SECONDS):
            return target
    except OSError:
        pass
    try:
        payload = _request_bytes(url)
        _atomic_cache_write(target, payload)
        return target
    except Exception:
        # TransportError (typed transport failure) and the classic network
        # error families: a stale cache is still better metadata than
        # silently inventing a value. The stale fallback keeps the same
        # regular-file contract: a symlinked or vanished cache path is
        # refused instead of followed.
        return target if _is_regular_cache_file(target) else None


def _kev_entries() -> dict[str, str | None]:
    path = _cached_file("cisa-kev.json", KEV_URL)
    if path is None:
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        entries = payload.get("vulnerabilities", [])
        return {
            str(item.get("cveID", "")).upper(): item.get("dateAdded")
            for item in entries
            if item.get("cveID")
        }
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, AttributeError, TypeError):
        return {}


class _EpssBuildError(Exception):
    """A bounded EPSS index build failed; nothing is published.

    Covers decompression bombs, oversized lines, record-cap overruns, races
    on the staging database and cross-process lock contention. Callers fall
    back to a previous index, never to a partial or poisoned one.
    """


@contextmanager
def _exclusive_build_lock(lock_path: Path) -> Iterator[None]:
    """Serialise concurrent index builds across processes.

    Blocking-waits in short polls up to a bounded budget so a concurrent
    builder finishes instead of failing, but a wedged holder cannot hang the
    MCP process: after the budget the lock fails closed. Mirrors the
    fcntl/msvcrt pattern already used by ``intel.nvd_index.sync._sync_lock``.
    """
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    acquired = False
    try:
        deadline = time.monotonic() + _EPSS_LOCK_MAX_WAIT_SECONDS
        while True:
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
                acquired = True
                break
            except OSError:
                if time.monotonic() >= deadline:
                    raise _EpssBuildError(
                        f"another process holds the EPSS index build lock ({lock_path}); "
                        "refusing to build concurrently"
                    ) from None
                time.sleep(_EPSS_LOCK_POLL_SECONDS)
        yield
    finally:
        if acquired and os.name == "nt":
            import msvcrt

            try:
                os.lseek(descriptor, 0, os.SEEK_SET)
                msvcrt.locking(descriptor, msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
            except OSError:
                pass
        os.close(descriptor)


def _epss_fresh(index: Path, source: Path) -> bool:
    """True when the built index is at least as new as the downloaded feed.

    The index must be a clean regular file: a symlinked ``epss-index.sqlite``
    is never accepted as a usable index, whichever branch returns it.
    """
    try:
        return (_is_regular_cache_file(index)
                and index.stat().st_mtime >= source.stat().st_mtime)
    except OSError:
        return False


def _epss_staging_file(directory: Path) -> tuple[Path, int, os.stat_result]:
    """Create a private, randomly-named staging database (mkstemp, 0600).

    A predictable name would let a racing process pre-create, symlink or
    truncate the staging file; mkstemp removes that race at creation. The
    descriptor is returned OPEN and stays the anchor of the file's identity:
    ``os.fstat(fd)`` cannot be fooled by later path swaps, so publication
    re-checks both our fd and the public path (adversarial A-2/D-1). The
    caller owns closing the descriptor.
    """
    descriptor, staging_name = tempfile.mkstemp(
        prefix=".epss-index-", suffix=".sqlite", dir=directory
    )
    staging = Path(staging_name)
    created = os.fstat(descriptor)
    if not stat.S_ISREG(created.st_mode) or created.st_nlink != 1:
        os.close(descriptor)
        raise _EpssBuildError(
            f"EPSS staging database is not a clean regular file: {staging}"
        )
    return staging, descriptor, created


_EPSS_REQUIRED_COLUMNS = ("cve", "epss", "percentile")


def _epss_bounded_lines(source: Path) -> Iterator[str]:
    """Stream the gzip feed with hard decompression and line caps.

    Module-level (not a closure) so ruff measures its branch cost separately
    from ``_stage_epss_rows``.

    The source is opened through a descriptor with ``O_NOFOLLOW`` and its
    identity (regular file, single link) is verified via ``os.fstat`` before
    a single byte is decompressed: the file streamed is exactly the file
    whose existence the freshness metadata described, closing the window in
    which the cache path could be swapped for a symlink (or another file)
    between the metadata check and ``gzip.open`` (TOCTOU guard).
    """
    total = 0
    try:
        descriptor = os.open(source, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError as exc:
        raise _EpssBuildError(
            f"EPSS feed source could not be opened safely (regular file, "
            f"no symlinks): {source}"
        ) from exc
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode) or opened.st_nlink != 1:
            raise _EpssBuildError(
                f"EPSS feed source is not a clean regular file: {source}"
            )
        with os.fdopen(descriptor, "rb") as raw, gzip.GzipFile(fileobj=raw) as stream:
            for raw_line in stream:
                total += len(raw_line)
                if total > _MAX_EPSS_DECOMPRESSED_BYTES:
                    raise _EpssBuildError(
                        f"EPSS feed decompressed size exceeds the "
                        f"{_MAX_EPSS_DECOMPRESSED_BYTES} byte cap"
                    )
                if len(raw_line) > _MAX_EPSS_LINE_BYTES:
                    raise _EpssBuildError(
                        f"EPSS feed line exceeds the {_MAX_EPSS_LINE_BYTES} byte cap"
                    )
                yield raw_line.decode("utf-8", errors="replace")
    except _EpssBuildError:
        raise
    except OSError as exc:
        # Truncated archives and corrupted gzip members fail closed with the
        # same error type as every other bounded-ingest failure.
        raise _EpssBuildError(
            f"EPSS feed source could not be streamed safely: {source}"
        ) from exc


def _epss_batches(rows: csv.DictReader) -> Iterator[tuple[str, float, float]]:
    """Yield parsed (cve, epss, percentile) tuples from a bounded CSV reader."""
    for row in rows:
        cve_id = str(row.get("cve", "")).upper()
        if not cve_id:
            continue
        try:
            yield cve_id, float(row["epss"]), float(row["percentile"])
        except (KeyError, TypeError, ValueError):
            continue


def _stage_epss_rows(conn: sqlite3.Connection, source: Path) -> None:
    """Stream the bounded gzip CSV into the staging database.

    The decompressed stream is consumed incrementally: a total-size cap (gzip
    bombs fail closed before memory balloons), a per-line cap and a record
    cap are all enforced while streaming, before any record reaches SQLite.
    Structural floor (adversarial A-1): the header MUST carry the required
    columns and at least one record must parse — a renamed/dropped header
    must never publish a silently empty index over a good one.
    """
    rows = csv.DictReader(
        line for line in _epss_bounded_lines(source) if not line.startswith("#")
    )
    fieldnames = rows.fieldnames or []
    missing = [column for column in _EPSS_REQUIRED_COLUMNS if column not in fieldnames]
    if missing:
        raise _EpssBuildError(
            f"EPSS feed header is missing required column(s) {missing}; "
            "refusing to stage a structurally invalid feed"
        )
    batch: list[tuple[str, float, float]] = []
    records = 0
    for cve_id, score, percentile in _epss_batches(rows):
        records += 1
        if records > _MAX_EPSS_RECORDS:
            raise _EpssBuildError(
                f"EPSS feed exceeds the {_MAX_EPSS_RECORDS} record cap"
            )
        batch.append((cve_id, score, percentile))
        if len(batch) >= 10000:
            conn.executemany("INSERT OR REPLACE INTO epss VALUES(?,?,?)", batch)
            conn.commit()
            batch.clear()
    if batch:
        conn.executemany("INSERT OR REPLACE INTO epss VALUES(?,?,?)", batch)
    conn.commit()
    if records == 0:
        raise _EpssBuildError(
            "EPSS feed parsed zero records; refusing to publish an empty index"
        )


def _publish_epss_index(
    staging: Path, descriptor: int, index: Path, created: os.stat_result
) -> None:
    """Atomically publish the staging database after an identity re-check.

    Both anchors must agree before ``os.replace``: our still-open descriptor
    (``os.fstat`` cannot be fooled by path swaps) and the public path itself
    (``os.lstat`` must still resolve to OUR inode — a racing process that
    replaced the path with a different file is detected even when the swap
    happened during the build). The file content is fsynced through the same
    descriptor before publication.
    """
    ours = os.fstat(descriptor)
    if (
        not stat.S_ISREG(ours.st_mode)
        or ours.st_nlink != 1
        or ours.st_ino != created.st_ino
        or ours.st_dev != created.st_dev
    ):
        raise _EpssBuildError(
            f"EPSS staging database identity changed during the build: {staging}"
        )
    try:
        public = os.lstat(staging)
    except OSError as exc:
        raise _EpssBuildError(
            f"EPSS staging database path vanished during the build: {staging}"
        ) from exc
    if public.st_ino != ours.st_ino or public.st_dev != ours.st_dev:
        raise _EpssBuildError(
            f"EPSS staging database path was replaced during the build: {staging}"
        )
    os.fsync(descriptor)
    os.replace(staging, index)


def _build_epss_index(source: Path, index: Path) -> None:
    """Build the bounded EPSS SQLite index and publish it atomically.

    Hardening (second round, 2026-11-27):

    - the decompressed stream is consumed incrementally with a total-size cap
      (gzip bombs fail closed before memory balloons), a per-line cap and a
      record-count cap, plus a structural floor: the CSV header must carry
      the required columns and at least one record must parse (an empty or
      renamed-header feed is never published over a good index);
    - the staging database is created with ``tempfile.mkstemp`` (random name,
      owner-only permissions) and its OPEN descriptor anchors the identity:
      publication re-checks both the descriptor and the path (symlink,
      hard-link and path-swap resistance);
    - the parent directory must not remain group/world-writable;
    - publication is an fsynced ``os.replace`` of the fully committed file;
    - cleanup is exception-safe: a failing close can never skip the staging
      removal (adversarial A-3).
    """
    directory = index.parent
    try:
        directory_stat = os.stat(directory)
    except OSError as exc:
        raise _EpssBuildError(f"EPSS cache directory is unusable: {directory}") from exc
    if directory_stat.st_uid != os.getuid():
        raise _EpssBuildError(
            f"refusing to build the EPSS index in a directory owned by another "
            f"user: {directory}"
        )
    if directory_stat.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        # The cache directory belongs to us: tighten an over-permissive umask
        # (e.g. Ubuntu's default 0002) instead of refusing, which would
        # silently degrade EPSS enrichment. If we cannot tighten it, fail
        # closed — never build into a group/world-writable directory.
        try:
            os.chmod(directory, directory_stat.st_mode & ~(stat.S_IWGRP | stat.S_IWOTH))
        except OSError as exc:
            raise _EpssBuildError(
                f"refusing to build the EPSS index in a group/world-writable "
                f"directory that cannot be tightened: {directory}"
            ) from exc

    staging, descriptor, created = _epss_staging_file(directory)
    published = False
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(staging)
        conn.execute(
            "CREATE TABLE epss(cve_id TEXT PRIMARY KEY, score REAL, percentile REAL)"
        )
        _stage_epss_rows(conn, source)
        conn.close()
        conn = None
        _publish_epss_index(staging, descriptor, index, created)
        published = True
    finally:
        # Exception-safe cleanup (adversarial A-3): closing the connection and
        # removing the staging files must never be skipped because a previous
        # close raised, and cleanup errors must not mask the original failure.
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
        try:
            os.close(descriptor)
        except OSError:
            pass
        if not published:
            for suffix in ("", "-journal", "-wal", "-shm"):
                Path(str(staging) + suffix).unlink(missing_ok=True)


def _epss_index() -> Path | None:
    source = _cached_file("epss_scores-current.csv.gz", EPSS_URL)
    if source is None:
        return None
    index = cache_dir() / "epss-index.sqlite"
    if _epss_fresh(index, source):
        return index

    cache_dir().mkdir(parents=True, exist_ok=True)
    try:
        with _exclusive_build_lock(cache_dir() / ".epss-index-build.lock"):
            # Double-checked freshness: another process may have finished a
            # compliant build while this one waited for the lock.
            if _epss_fresh(index, source):
                return index
            _build_epss_index(source, index)
    except (OSError, EOFError, sqlite3.Error, gzip.BadGzipFile, csv.Error, _EpssBuildError):
        # Fail closed: a poisoned or partial build is never published; a
        # previous index (if any) remains the best available metadata.
        return index if _is_regular_cache_file(index) else None
    return index if _is_regular_cache_file(index) else None


def _score_for(index: Path | None, cve_id: str) -> tuple[float | None, float | None]:
    if index is None:
        return None, None
    try:
        conn = sqlite3.connect(f"file:{index.resolve()}?mode=ro", uri=True)
        try:
            row = conn.execute(
                "SELECT score,percentile FROM epss WHERE cve_id=?", (cve_id,)
            ).fetchone()
        finally:
            conn.close()
        return (None, None) if row is None else (float(row[0]), float(row[1]))
    except sqlite3.Error:
        return None, None


def _enrich(records: list[dict[str, Any]]) -> None:
    kev = _kev_entries()
    epss_index = _epss_index()
    for record in records:
        cve_id = record["cve_id"]
        record["kev_date_added"] = kev.get(cve_id)
        record["kev"] = cve_id in kev
        record["epss_score"], record["epss_percentile"] = _score_for(epss_index, cve_id)


def _nvd_json(url: str) -> tuple[dict[str, Any] | None, dict[str, str] | None]:
    try:
        raw = _request_bytes(url, nvd=True)
        value = json.loads(raw)
        if not isinstance(value, dict):
            raise ValueError("NVD response is not an object")
        return value, None
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 429):
            return None, {
                "error": "NVD_RATELIMIT",
                "message": "NVD rate limit reached; wait and retry.",
            }
        return None, {
            "error": "NVD_UNAVAILABLE",
            "message": "NVD API request failed; check connectivity and retry.",
        }
    except Exception as exc:
        # Typed transport failures (RATE_LIMITED / PROVIDER_HTTP_ERROR /
        # PROVIDER_UNAVAILABLE / TIMEOUT / ...) and the classic network error
        # families are all mapped onto the same two user-facing states; a
        # failed lookup never fabricates a result.
        status = getattr(exc, "status", None)
        if getattr(exc, "code", None) == "RATE_LIMITED" or (
                isinstance(exc, urllib.error.HTTPError) and exc.code in (403, 429)) or status in (403, 429):
            return None, {
                "error": "NVD_RATELIMIT",
                "message": "NVD rate limit reached; wait and retry.",
            }
        return None, {
            "error": "NVD_UNAVAILABLE",
            "message": "NVD API is unavailable; check connectivity and retry.",
        }


def lookup_remote_cve(cve_id: str) -> dict[str, Any]:
    """Fetch exactly one NVD CVE and add cached CISA KEV/FIRST EPSS metadata."""
    normalized = str(cve_id).strip().upper()
    if not _CVE_ID.fullmatch(normalized):
        return {"error": "INVALID_CVE_ID", "cve_id": normalized}
    url = f"{NVD_API_URL}?{urllib.parse.urlencode({'cveId': normalized})}"
    payload, error = _nvd_json(url)
    if error:
        return error
    vulnerabilities = payload.get("vulnerabilities", []) if payload else []
    if not vulnerabilities:
        return {"error": "NOT_FOUND", "cve_id": normalized}
    item = vulnerabilities[0]
    cve = item.get("cve", item) if isinstance(item, dict) else {}
    record = _to_record(cve, datetime.now(timezone.utc).isoformat())
    if record is None:
        return {"error": "NOT_FOUND", "cve_id": normalized}
    _enrich([record])
    return record


def search_remote_cves(
    q: str,
    limit: int = 20,
    min_cvss: float | None = None,
    kev_only: bool = False,
) -> dict[str, Any]:
    """Search public NVD metadata; the response is always capped at 20 rows."""
    query = str(q).strip()
    if not query:
        return {"count": 0, "results": []}
    if len(query) > 200:
        return {"error": "QUERY_TOO_LONG", "message": "Search query must be 200 characters or fewer."}
    try:
        bounded_limit = max(1, min(int(limit), 20))
    except (TypeError, ValueError):
        bounded_limit = 20
    params = urllib.parse.urlencode({"keywordSearch": query, "resultsPerPage": bounded_limit})
    payload, error = _nvd_json(f"{NVD_API_URL}?{params}")
    if error:
        return error
    retrieved_at = datetime.now(timezone.utc).isoformat()
    records = []
    for item in (payload or {}).get("vulnerabilities", []):
        cve = item.get("cve", item) if isinstance(item, dict) else {}
        record = _to_record(cve, retrieved_at)
        if record is not None:
            records.append(record)
    _enrich(records)
    filtered = [
        record for record in records
        if (min_cvss is None or (record["cvss_base_score"] is not None and record["cvss_base_score"] >= float(min_cvss)))
        and (not kev_only or record["kev"])
    ]
    filtered = filtered[:bounded_limit]
    return {"count": len(filtered), "results": filtered}
