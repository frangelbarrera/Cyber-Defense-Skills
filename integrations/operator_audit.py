"""Append-only local audit log for operator MCP tool calls.

Every operator tool call appends one JSON line to
``<workspace>/var/audit/mcp-operator-audit.jsonl`` (``var/`` is git-ignored)
recording: UTC timestamp, tool name, the scope summary (id, SHA-256 digest,
mode, target/port counts — never the raw scope payload), the outcome or a
typed error code, and bounded counters. Secret-shaped material is redacted
before writing, and no tool ever logs request bodies, file contents or
credential values, so a secret cannot reach the audit file through a
counter or scope field.

The file is append-only by construction (opened with O_APPEND and
O_NOFOLLOW via ``engine.execution.securefs``); this module never rewrites,
rotates or truncates it. ``audit_tail`` re-reads only a bounded tail window
and re-redacts every returned entry so a record written by an older, looser
version cannot leak through a read path.

Audit writing is best-effort by contract: a full disk or a read-only
workspace must never break the underlying tool result, so callers get a
boolean and the tool's own counters stay authoritative.
"""
from __future__ import annotations

import json
import os
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from engine.execution.securefs import open_regular_file_append
from engine.redaction import redact_structure, redact_text

AUDIT_SCHEMA = "cds.operator-audit/1"
AUDIT_DIR = "var/audit"
AUDIT_FILENAME = "mcp-operator-audit.jsonl"
_MAX_TAIL_WINDOW_BYTES = 128 * 1024
_MAX_COUNTER_VALUE_CHARS = 256


class OperatorAuditLog:
    """Append-only JSONL audit log bound to one workspace."""

    def __init__(self, workspace_root: Path) -> None:
        self.path = Path(workspace_root) / AUDIT_DIR / AUDIT_FILENAME
        # Counting failed appends keeps the best-effort contract observable:
        # a full disk or a read-only workspace must not break tool results,
        # but the loss must not be invisible either.
        self.failed_writes = 0

    def record(
        self,
        *,
        tool: str,
        scope_view: dict[str, Any] | None = None,
        outcome: str = "ok",
        error_code: str | None = None,
        counters: dict[str, Any] | None = None,
    ) -> bool:
        """Append one audit entry; returns False when the write failed."""
        entry: dict[str, Any] = {
            "schema": AUDIT_SCHEMA,
            "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
            "tool": str(tool)[:128],
            "scope": scope_view or None,
            "outcome": outcome if outcome in ("ok", "error") else "error",
            "error_code": error_code,
            "counters": _bounded_counters(counters or {}),
        }
        line = redact_text(
            json.dumps(entry, ensure_ascii=False, allow_nan=False, sort_keys=True)
        )
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            stream = open_regular_file_append(self.path)
            try:
                stream.write((line + "\n").encode("utf-8"))
                stream.flush()
                os.fsync(stream.fileno())
            finally:
                stream.close()
        except (OSError, ValueError):
            self.failed_writes += 1
            return False
        return True

    def tail(self, n: int) -> dict[str, Any]:
        """Return the last ``n`` entries, re-redacted, oldest first.

        Reads only a bounded window at the end of the file; a file larger
        than the window reports ``read_window_truncated`` instead of silently
        pretending to show the whole history.
        """
        window, truncated = self._tail_window(_MAX_TAIL_WINDOW_BYTES)
        entries: list[dict[str, Any]] = []
        corrupt_lines = 0
        for raw_line in window.splitlines():
            candidate = raw_line.strip()
            if not candidate:
                continue
            try:
                record = json.loads(candidate)
            except (json.JSONDecodeError, ValueError):
                corrupt_lines += 1
                continue
            if isinstance(record, dict):
                entries.append(record)
        selected = entries[max(0, len(entries) - n):]
        return {
            "schema": AUDIT_SCHEMA,
            "count": len(selected),
            "requested": n,
            "entries": [redact_structure(record) for record in selected],
            "read_window_truncated": truncated,
            "corrupt_lines_skipped": corrupt_lines,
            "write_failures_observed": self.failed_writes,
            "append_only_note": (
                "entries are appended with O_APPEND|O_NOFOLLOW; this log is a "
                "local operator audit trail, not an immutable attestation"
            ),
        }

    def _tail_window(self, window_bytes: int) -> tuple[str, bool]:
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(self.path, flags)
        except OSError:
            return "", False
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode):
                return "", False
            start = max(0, info.st_size - window_bytes)
            os.lseek(descriptor, start, os.SEEK_SET)
            data = os.read(descriptor, window_bytes)
        except OSError:
            return "", False
        finally:
            os.close(descriptor)
        text = data.decode("utf-8", errors="replace")
        truncated = start > 0
        if start > 0 and "\n" in text:
            # Drop the first (possibly partial) line of the window.
            text = text.split("\n", 1)[1]
        return text, truncated


def _bounded_counters(counters: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in list(counters.items())[:32]:
        safe_key = str(key)[:_MAX_COUNTER_VALUE_CHARS]
        if isinstance(value, bool) or isinstance(value, int):
            result[safe_key] = value
        elif isinstance(value, float):
            result[safe_key] = value
        else:
            result[safe_key] = redact_text(str(value))[:_MAX_COUNTER_VALUE_CHARS]
    return result
