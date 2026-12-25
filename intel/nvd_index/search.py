"""Read-only local search operations for the NVD index."""
from __future__ import annotations

import os
import threading
from pathlib import Path
from typing import Any

from . import ATTRIBUTION
from .db import age_hours, connect, db_path, get_meta

_REFRESH_LOCK = threading.Lock()
_REFRESH_STARTED = False
_REFRESH_COMMAND = "python -m intel.nvd_index.sync"
_DESCRIPTION_LIMIT = 800
LOCAL_INDEX_FRESHNESS_HOURS = 36


def _target(path: Path | str | None) -> Path:
    return Path(path or db_path()).expanduser()


def _start_background_sync() -> None:
    global _REFRESH_STARTED
    if os.environ.get("CDS_INTEL_AUTO_SYNC") != "1":
        return
    with _REFRESH_LOCK:
        if _REFRESH_STARTED:
            return
        _REFRESH_STARTED = True
    def run() -> None:
        try:
            from .sync import sync
            sync()
        except Exception:  # noqa: S110  # cache freshness stat is best-effort; an unreadable cache is handled as a miss
            # Queries remain read-only and return their current stale status.
            pass
    threading.Thread(target=run, name="nvd-index-auto-sync", daemon=True).start()


def _missing() -> dict[str, Any]:
    return {"error": "INDEX_MISSING", "command": _REFRESH_COMMAND}


def _stale(conn) -> bool:
    age = age_hours(conn)
    return age is None or age > LOCAL_INDEX_FRESHNESS_HOURS


def _stale_result(*, allow_auto_sync: bool = True) -> dict[str, Any]:
    """Typed stale result; background sync ONLY when explicitly allowed.

    MAS passes ``allow_auto_sync=False`` so a read-only consumer can never
    spawn the writer thread, even if CDS_INTEL_AUTO_SYNC=1 (phase 3, A2).
    """
    if allow_auto_sync:
        _start_background_sync()
    return {"error": "INDEX_STALE", "command": _REFRESH_COMMAND}


def _row_dict(row) -> dict[str, Any]:
    result = dict(row)
    result["description"] = str(result.pop("description_en", "") or "")[:_DESCRIPTION_LIMIT]
    result["kev"] = bool(result.get("kev"))
    return result


def _lookup_cve_local(
    cve_id: str,
    path: Path | str | None = None,
    *,
    allow_auto_sync: bool = True,
) -> dict[str, Any]:
    """Return one locally indexed CVE, or a typed freshness/not-found result.

    ``allow_auto_sync`` is a PER-OPERATION choice: read-only consumers (MAS)
    pass False so the staleness race between the outer freshness check and
    this inner check can never trigger the background sync thread.
    """
    target = _target(path)
    if not target.is_file():
        return _missing()
    with connect(target, read_only=True) as conn:
        if _stale(conn):
            return _stale_result(allow_auto_sync=allow_auto_sync)
        row = conn.execute("SELECT * FROM cves WHERE cve_id=?", (str(cve_id).upper(),)).fetchone()
        if row is None:
            return {"error": "NOT_FOUND", "cve_id": str(cve_id).upper()}
        return _row_dict(row)


def lookup_cve(cve_id: str, path: Path | str | None = None) -> dict[str, Any]:
    """Look up a CVE using the active source; an explicit path selects local mode."""
    if path is None:
        from .source import active_source

        if active_source() == "remote":
            from .remote import lookup_remote_cve

            return lookup_remote_cve(cve_id)
    return _lookup_cve_local(cve_id, path=path)


def _search_cves_local(
    q: str, limit: int = 20, min_cvss: float | None = None,
    kev_only: bool = False, path: Path | str | None = None,
) -> dict[str, Any]:
    """Search the local FTS index with bounded, parameterized SQL."""
    target = _target(path)
    if not target.is_file():
        return _missing()
    try:
        bounded_limit = max(1, min(int(limit), 20))
    except (TypeError, ValueError):
        bounded_limit = 20
    filters: list[str] = []
    params: list[Any] = []
    if min_cvss is not None:
        filters.append("c.cvss_base_score >= ?")
        params.append(float(min_cvss))
    if kev_only:
        filters.append("c.kev=1")
    condition = " AND ".join(filters)
    suffix = f" AND {condition}" if condition else ""
    with connect(target, read_only=True) as conn:
        if _stale(conn):
            return _stale_result()
        try:
            sql = (
                "SELECT c.* FROM cves_fts f JOIN cves c ON c.cve_id=f.cve_id "  # noqa: S608  # SQL text concatenates only static filter fragments; every dynamic value is passed as a bound parameter
                "WHERE cves_fts MATCH ?" + suffix + " ORDER BY c.cve_id LIMIT ?"
            )
            rows = conn.execute(sql, [str(q), *params, bounded_limit]).fetchall()
        except Exception as exc:
            # FTS5 raises OperationalError for malformed MATCH syntax. Treat
            # punctuation-heavy input as literal text rather than failing.
            import sqlite3
            if not isinstance(exc, sqlite3.OperationalError):
                raise
            sql = "SELECT c.* FROM cves c WHERE c.description_en LIKE ?" + suffix + " ORDER BY c.cve_id LIMIT ?"  # noqa: S608  # SQL text concatenates only static filter fragments; every dynamic value is passed as a bound parameter
            rows = conn.execute(sql, [f"%{q}%", *params, bounded_limit]).fetchall()
    results = [_row_dict(row) for row in rows]
    return {"count": len(results), "results": results}


def search_cves(
    q: str, limit: int = 20, min_cvss: float | None = None,
    kev_only: bool = False, path: Path | str | None = None,
) -> dict[str, Any]:
    """Search public CVE metadata using the active source; at most 20 rows."""
    if path is None:
        from .source import active_source

        if active_source() == "remote":
            from .remote import search_remote_cves

            return search_remote_cves(q, limit=limit, min_cvss=min_cvss, kev_only=kev_only)
    return _search_cves_local(
        q, limit=limit, min_cvss=min_cvss, kev_only=kev_only, path=path
    )


def intel_sync_status(path: Path | str | None = None) -> dict[str, Any]:
    """Read index metadata without initiating a download or refresh."""
    target = _target(path)
    if not target.is_file():
        return _missing()
    with connect(target, read_only=True) as conn:
        built_at = get_meta(conn, "built_at")
        return {
            "built_at": built_at,
            "cve_count": int(get_meta(conn, "cve_count") or 0),
            "kev_count": int(get_meta(conn, "kev_count") or 0),
            "age_hours": age_hours(conn),
            "attribution": get_meta(conn, "attribution") or ATTRIBUTION,
        }
