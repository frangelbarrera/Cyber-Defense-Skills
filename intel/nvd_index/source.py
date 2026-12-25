"""Runtime selection for remote and local CVE metadata sources."""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any

from .db import db_path

_VALID_SOURCES = frozenset({"remote", "local"})
_SYNC_COMMAND = "python -m intel.nvd_index.sync"


def source_path() -> Path:
    """Return the persisted mode file beside the configured local database."""
    return db_path().expanduser().parent / "source.json"


def active_source() -> str:
    """Return the env override, saved choice, or safe zero-download default."""
    env_source = os.environ.get("CDS_CVE_SOURCE", "").strip().lower()
    if env_source in _VALID_SOURCES:
        return env_source
    try:
        saved = json.loads(source_path().read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return "remote"
    mode = saved.get("mode") if isinstance(saved, dict) else None
    return mode if mode in _VALID_SOURCES else "remote"


def set_cve_source(mode: str) -> dict[str, Any]:
    """Persist a source choice without contacting NVD or starting a local sync."""
    selected = str(mode).strip().lower()
    if selected not in _VALID_SOURCES:
        return {"error": "INVALID_CVE_SOURCE", "allowed": ["remote", "local"]}
    target = source_path()
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".source-", suffix=".json", dir=target.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump({"mode": selected}, stream)
            stream.write("\n")
        os.replace(temporary_name, target)
    finally:
        try:
            os.unlink(temporary_name)
        except FileNotFoundError:
            pass
    return {"mode": selected, "active_mode": active_source()}


def cve_source_status() -> dict[str, Any]:
    """Report the chosen source and local index state without downloading data."""
    mode = active_source()
    if mode == "remote":
        return {"mode": mode}
    from .search import intel_sync_status

    status = intel_sync_status()
    if status.get("error") == "INDEX_MISSING":
        return {"mode": mode, **status}
    return {
        "mode": mode,
        "cve_count": status.get("cve_count", 0),
        "age_hours": status.get("age_hours"),
        "command": _SYNC_COMMAND,
    }
