"""SQLite storage and freshness primitives for the local vulnerability index."""
from __future__ import annotations

import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from . import ATTRIBUTION

SCHEMA_VERSION = "1"
DEFAULT_DB = Path(__file__).resolve().parents[2] / "var" / "intel" / "nvd.sqlite"

SCHEMA = """
CREATE TABLE IF NOT EXISTS cves (
    cve_id TEXT PRIMARY KEY, published TEXT, last_modified TEXT,
    description_en TEXT NOT NULL DEFAULT '', cvss_version TEXT,
    cvss_base_score REAL, cvss_vector TEXT, severity TEXT,
    kev INTEGER NOT NULL DEFAULT 0, kev_date_added TEXT,
    epss_score REAL, epss_percentile REAL, cpes_json TEXT NOT NULL DEFAULT '[]',
    cpes_truncated INTEGER NOT NULL DEFAULT 0, source TEXT NOT NULL,
    source_retrieved_at TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS cves_fts USING fts5(
    cve_id UNINDEXED, description_en
);
CREATE TABLE IF NOT EXISTS intel_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def db_path() -> Path:
    return Path(os.environ.get("CDS_INTEL_DB", str(DEFAULT_DB))).expanduser()


def connect(path: Path | str | None = None, *, read_only: bool = False) -> sqlite3.Connection:
    target = Path(path or db_path()).expanduser()
    if read_only:
        if not target.is_file():
            raise FileNotFoundError(str(target))
        conn = sqlite3.connect(f"file:{target.resolve()}?mode=ro", uri=True)
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(target)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    conn.row_factory = sqlite3.Row
    return conn


def ensure_schema(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    if get_meta(conn, "fts_rowid_version") != "1":
        conn.execute("DELETE FROM cves_fts")
        conn.execute(
            "INSERT INTO cves_fts(rowid,cve_id,description_en) "
            "SELECT rowid,cve_id,substr(description_en,1,800) FROM cves"
        )
        set_meta(conn, "fts_rowid_version", "1")
    set_meta(conn, "schema_version", SCHEMA_VERSION)
    set_meta(conn, "attribution", ATTRIBUTION)
    conn.commit()


def set_meta(conn: sqlite3.Connection, key: str, value: Any) -> None:
    conn.execute(
        "INSERT INTO intel_meta(key,value) VALUES(?,?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, str(value)),
    )


def get_meta(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM intel_meta WHERE key=?", (key,)).fetchone()
    return None if row is None else str(row[0])


def age_hours(conn: sqlite3.Connection, now: datetime | None = None) -> float | None:
    built = get_meta(conn, "built_at")
    if not built:
        return None
    timestamp = datetime.fromisoformat(built.replace("Z", "+00:00"))
    current = now or datetime.now(timezone.utc)
    return max(0.0, (current - timestamp).total_seconds() / 3600)


def upsert_records(conn: sqlite3.Connection, records: Iterable[dict[str, Any]]) -> None:
    """Insert or update CVEs in bounded batches; rebuild FTS separately."""
    fields = (
        "cve_id", "published", "last_modified", "description_en", "cvss_version",
        "cvss_base_score", "cvss_vector", "severity", "kev", "kev_date_added",
        "epss_score", "epss_percentile", "cpes_json", "cpes_truncated", "source",
        "source_retrieved_at",
    )
    placeholders = ",".join("?" for _ in fields)
    updates = ",".join(
        f"{field}=excluded.{field}" for field in fields if field != "cve_id" and field != "kev"
    )
    sql = (
        f"INSERT INTO cves({','.join(fields)}) VALUES({placeholders}) "
        "ON CONFLICT(cve_id) DO UPDATE SET "
        f"{updates},kev=MAX(cves.kev,excluded.kev)"
    )
    batch: list[tuple[Any, ...]] = []
    for record in records:
        values = [record.get(field) for field in fields]
        values[0] = str(values[0]).upper()
        batch.append(tuple(values))
        if len(batch) == 5000:
            conn.executemany(sql, batch)
            conn.commit()
            batch.clear()
    if batch:
        conn.executemany(sql, batch)
        conn.commit()


def rebuild_fts(conn: sqlite3.Connection) -> None:
    """Rebuild the bounded FTS projection in two set-based SQL statements."""
    conn.execute("DELETE FROM cves_fts")
    conn.execute(
        "INSERT INTO cves_fts(rowid,cve_id,description_en) "
        "SELECT rowid,cve_id,substr(description_en,1,800) FROM cves"
    )
    conn.commit()


def update_counts(
    conn: sqlite3.Connection, feed_release: str, epss_date: str | None
) -> None:
    """Refresh build metadata using the committed database contents."""
    built_at = datetime.now(timezone.utc).isoformat()
    cve_count = conn.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
    kev_count = conn.execute("SELECT COUNT(*) FROM cves WHERE kev=1").fetchone()[0]
    for key, value in (
        ("built_at", built_at), ("cve_count", cve_count),
        ("kev_count", kev_count), ("feed_release", feed_release),
        ("epss_date", epss_date or ""), ("schema_version", SCHEMA_VERSION),
        ("attribution", ATTRIBUTION),
    ):
        set_meta(conn, key, value)
