"""Append-only JSONL audit log with a strict SHA-256 hash chain."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# The POSIX-hardened file primitives were extracted to ``securefs`` during the
# 2026-11 hardening so the LLM transfer audit (engine/llm_privacy.py) shares
# ONE mechanism instead of a diverging copy. The underscore aliases keep this
# module's internal call sites and the tests that import the private names
# here unchanged.
from engine.execution.securefs import (
    lock_open_file as _lock_open_file,
)
from engine.execution.securefs import (
    open_regular_file_append as _open_regular_file_append,
)
from engine.execution.securefs import (
    read_open_file_bytes as _read_open_file_bytes,
)
from engine.execution.securefs import (
    read_regular_bytes as _read_regular_bytes,
)
from engine.execution.securefs import (
    verify_open_file_path as _verify_open_file_path,
)

_FIELDS = {"ts", "seq", "event", "payload", "prev_hash", "hash"}
_MAX_AUDIT_LOG_BYTES = 64 * 1024 * 1024
_MAX_AUDIT_RECORDS = 100_000
_MAX_AUDIT_RECORD_BYTES = 256 * 1024
_MAX_ARTIFACT_BYTES = 50 * 1024 * 1024


def _digest(record: dict[str, Any]) -> str:
    base = {key: record[key] for key in ("ts", "seq", "event", "payload", "prev_hash")}
    canonical = json.dumps(base, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return hashlib.sha256(canonical).hexdigest()


def _validate_payload(payload: bytes) -> tuple[int, dict[str, Any] | None]:
    """Validate a bounded JSONL chain without retaining every decoded event."""
    record_count = 0
    previous = ""
    final_record = None
    for line_no, raw_line in enumerate(io.BytesIO(payload), start=1):
        if len(raw_line) > _MAX_AUDIT_RECORD_BYTES + 2:
            raise ValueError(
                f"record {line_no}: exceeds {_MAX_AUDIT_RECORD_BYTES} bytes"
            )
        line = raw_line.rstrip(b"\r\n")
        if not line.strip():
            continue
        if len(line) > _MAX_AUDIT_RECORD_BYTES:
            raise ValueError(
                f"record {line_no}: exceeds {_MAX_AUDIT_RECORD_BYTES} bytes"
            )
        if record_count >= _MAX_AUDIT_RECORDS:
            raise ValueError(f"audit log exceeds {_MAX_AUDIT_RECORDS} records")
        try:
            record = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
            raise ValueError(f"record {line_no}: invalid JSON") from exc
        if not isinstance(record, dict):
            raise ValueError(f"record {line_no}: expected JSON object")
        if set(record) != _FIELDS:
            raise ValueError(
                f"record {line_no}: invalid fields "
                f"(missing={sorted(_FIELDS-set(record))}, extra={sorted(set(record)-_FIELDS)})"
            )
        if type(record["seq"]) is not int or record["seq"] != record_count:
            raise ValueError(f"record {line_no}: sequence mismatch")
        if (
            not isinstance(record["ts"], str)
            or not isinstance(record["event"], str)
            or not record["event"]
            or not isinstance(record["payload"], dict)
            or not isinstance(record["prev_hash"], str)
            or not isinstance(record["hash"], str)
        ):
            raise ValueError(f"record {line_no}: invalid field types")
        if record["prev_hash"] != previous:
            raise ValueError(f"record {line_no}: broken chain (prev_hash mismatch)")
        try:
            expected = _digest(record)
        except (TypeError, ValueError, RecursionError) as exc:
            raise ValueError(
                f"record {line_no}: malformed record ({type(exc).__name__})"
            ) from exc
        if not hmac.compare_digest(record["hash"], expected):
            raise ValueError(f"record {line_no}: hash mismatch (record was modified)")
        previous = record["hash"]
        final_record = record
        record_count += 1
    return record_count, final_record


def _load_and_validate(path: Path) -> tuple[int, dict[str, Any] | None]:
    try:
        raw = _read_regular_bytes(path, max_bytes=_MAX_AUDIT_LOG_BYTES)
    except (OSError, ValueError) as exc:
        raise ValueError(f"cannot read audit log: {type(exc).__name__}") from exc
    return _validate_payload(raw)


class AuditLog:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._prev_hash = 0, ""
        self._log_bytes = 0
        self._fh = None
        try:
            self._fh = _open_regular_file_append(self.path)
            _lock_open_file(self._fh)
            raw = _read_open_file_bytes(
                self.path, self._fh, max_bytes=_MAX_AUDIT_LOG_BYTES
            )
            self._seq, final_record = _validate_payload(raw)
            if final_record is not None:
                self._prev_hash = final_record["hash"]
            self._log_bytes = len(raw)
        except Exception:
            self.close()
            raise

    def append(self, event_type: str, payload: dict[str, Any]) -> str:
        if not isinstance(event_type, str) or not event_type or not isinstance(payload, dict):
            raise ValueError("audit event must be a non-empty string and payload a mapping")
        if self._seq >= _MAX_AUDIT_RECORDS:
            raise ValueError(f"audit log exceeds {_MAX_AUDIT_RECORDS} records")

        record = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "seq": self._seq,
            "event": event_type,
            "payload": payload,
            "prev_hash": self._prev_hash,
        }
        record["hash"] = _digest(record)
        encoded = json.dumps(
            record, sort_keys=True, allow_nan=False
        ).encode("utf-8")
        if len(encoded) > _MAX_AUDIT_RECORD_BYTES:
            raise ValueError(
                f"audit record exceeds {_MAX_AUDIT_RECORD_BYTES} bytes"
            )
        line = encoded + b"\n"

        if self._fh is None:
            raise ValueError("audit log is not open")
        _verify_open_file_path(self.path, self._fh)
        current_size = os.fstat(self._fh.fileno()).st_size
        if current_size != self._log_bytes:
            raise ValueError("audit log changed while writer lock was held")
        if self._log_bytes + len(line) > _MAX_AUDIT_LOG_BYTES:
            raise ValueError(f"audit log exceeds {_MAX_AUDIT_LOG_BYTES} bytes")

        written = self._fh.write(line)
        if written != len(line):
            raise OSError("incomplete audit record write")
        self._fh.flush()
        _verify_open_file_path(self.path, self._fh)
        expected_size = self._log_bytes + len(line)
        if os.fstat(self._fh.fileno()).st_size != expected_size:
            raise ValueError("audit log changed during append")

        self._log_bytes = expected_size
        self._seq += 1
        self._prev_hash = str(record["hash"])
        return self._prev_hash

    @property
    def head_hash(self) -> str:
        return self._prev_hash

    def close(self) -> None:
        if self._fh is not None and not self._fh.closed:
            try:
                self._fh.flush()
                # #171: the chain claims durability, so the final state must
                # reach stable storage before the handle drops. A failure
                # here raises and is disclosed by the run's close handling.
                os.fsync(self._fh.fileno())
            finally:
                self._fh.close()

    def __enter__(self) -> AuditLog:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


def verify_report_attestation(
    audit_path: str | Path,
    report_bytes: bytes,
    report_file_name: str,
    markdown_path: str | Path,
    anchor_hash: str,
) -> bool:
    """Verify the final audit event attests the exact report and Markdown bytes."""
    if not isinstance(report_bytes, bytes):
        raise ValueError("report content must be supplied as bytes")
    if not isinstance(report_file_name, str) or Path(report_file_name).name != report_file_name:
        raise ValueError("report file name must be a basename")
    markdown_path = Path(markdown_path)
    if not isinstance(anchor_hash, str):
        raise ValueError("report audit anchor must be a string")

    _record_count, record = _load_and_validate(Path(audit_path))
    if record is None or record["event"] != "report_written":
        raise ValueError("audit chain is missing its final report_written attestation")
    payload = record["payload"]
    expected_fields = {
        "anchor_hash",
        "report_file",
        "report_sha256",
        "report_size_bytes",
        "markdown_file",
        "markdown_sha256",
        "markdown_size_bytes",
    }
    if set(payload) != expected_fields:
        raise ValueError("report_written attestation has invalid fields")
    if (
        payload["anchor_hash"] != record["prev_hash"]
        or payload["anchor_hash"] != anchor_hash
    ):
        raise ValueError("report audit anchor does not match the attestation chain")
    if (
        payload["report_file"] != report_file_name
        or payload["markdown_file"] != markdown_path.name
    ):
        raise ValueError("report attestation file names do not match the artifacts")

    markdown_bytes = _read_regular_bytes(
        markdown_path, max_bytes=_MAX_ARTIFACT_BYTES
    )
    for key, raw in (
        ("report", report_bytes),
        ("markdown", markdown_bytes),
    ):
        digest = hashlib.sha256(raw).hexdigest()
        if (
            type(payload[f"{key}_size_bytes"]) is not int
            or payload[f"{key}_size_bytes"] != len(raw)
            or not isinstance(payload[f"{key}_sha256"], str)
            or not hmac.compare_digest(payload[f"{key}_sha256"], digest)
        ):
            raise ValueError(f"{key} artifact does not match its audit attestation")
    return True


def verify_audit_log(path: str | Path) -> tuple[bool, str]:
    target = Path(path)
    try:
        target.lstat()
    except FileNotFoundError:
        return False, "audit log not found"
    try:
        count, _final_record = _load_and_validate(target)
    except (OSError, ValueError) as exc:
        return False, str(exc)
    return True, f"verified {count} records; chain intact"
