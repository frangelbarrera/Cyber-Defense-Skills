"""Persistent, tamper-evident JSONL evidence records for scenario runs."""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from engine.agent.safe_file import (
    lock_open_file,
    open_regular_file_append,
    read_open_file_bytes,
    read_regular_file_bytes,
    verify_open_file_path,
)

_FIELDS = {
    "ts", "seq", "run_id", "scenario_id", "node_id", "action",
    "status", "payload", "prev_hash", "hash",
}
_MAX_STORE_BYTES = 64 * 1024 * 1024
_MAX_RECORDS = 100_000
_MAX_RECORD_BYTES = 256 * 1024


def _digest(record: Mapping[str, Any]) -> str:
    unsigned = {key: value for key, value in record.items() if key != "hash"}
    canonical = json.dumps(
        unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _validate_payload(payload: bytes) -> tuple[int, str]:
    """Validate a bounded JSONL snapshot without retaining every decoded record."""
    record_count = 0
    previous = ""
    for line_no, raw_line in enumerate(io.BytesIO(payload), start=1):
        if len(raw_line) > _MAX_RECORD_BYTES + 2:
            raise ValueError(
                f"evidence line {line_no}: record exceeds {_MAX_RECORD_BYTES} bytes"
            )
        line = raw_line.rstrip(b"\r\n")
        if not line.strip():
            continue
        if len(line) > _MAX_RECORD_BYTES:
            raise ValueError(
                f"evidence line {line_no}: record exceeds {_MAX_RECORD_BYTES} bytes"
            )
        if record_count >= _MAX_RECORDS:
            raise ValueError(f"evidence store exceeds {_MAX_RECORDS} records")
        try:
            record = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"evidence line {line_no}: invalid JSON") from exc
        if not isinstance(record, dict) or set(record) != _FIELDS:
            raise ValueError(f"evidence line {line_no}: invalid record schema")
        if type(record["seq"]) is not int or record["seq"] != record_count:
            raise ValueError(f"evidence line {line_no}: sequence mismatch")
        for field in (
            "ts", "run_id", "scenario_id", "node_id", "action", "status",
            "prev_hash", "hash",
        ):
            if not isinstance(record[field], str):
                raise ValueError(f"evidence line {line_no}: {field} must be a string")
        if not isinstance(record["payload"], dict):
            raise ValueError(f"evidence line {line_no}: payload must be an object")
        if record["prev_hash"] != previous:
            raise ValueError(f"evidence line {line_no}: broken chain")
        try:
            expected = _digest(record)
        except (TypeError, ValueError) as exc:
            raise ValueError(
                f"evidence line {line_no}: invalid hash input "
                f"({exc.__class__.__name__})"
            ) from exc
        if not hmac.compare_digest(record["hash"], expected):
            raise ValueError(f"evidence line {line_no}: hash mismatch")
        previous = record["hash"]
        record_count += 1
    return record_count, previous


def _validate(path: Path) -> tuple[int, str]:
    try:
        payload = read_regular_file_bytes(
            path, max_bytes=_MAX_STORE_BYTES, label="evidence store"
        )
    except ValueError:
        raise
    except OSError as exc:
        raise ValueError(
            f"cannot read evidence store: {exc.__class__.__name__}"
        ) from exc
    return _validate_payload(payload)


class EvidenceStore:
    """Append to one validated chain under an exclusive, lifetime writer lock.

    A second writer for the same file is rejected rather than being allowed
    to append from a stale sequence/hash snapshot. Validation and append use
    the same open descriptor, closing the path-reopen race.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.seq = 0
        self.prev_hash = ""
        self._store_bytes = 0
        self._fh = None
        try:
            self._fh = open_regular_file_append(
                self.path, label="evidence store"
            )
            lock_open_file(self._fh, label="evidence store")
            payload = read_open_file_bytes(
                self.path,
                self._fh,
                max_bytes=_MAX_STORE_BYTES,
                label="evidence store",
            )
            self.seq, self.prev_hash = _validate_payload(payload)
            self._store_bytes = len(payload)
        except Exception:
            self.close()
            raise

    def append(self, payload: Mapping[str, Any]) -> str:
        normalized = json.loads(json.dumps(
            dict(payload), ensure_ascii=False, allow_nan=False
        ))
        for field in ("run_id", "scenario_id", "node_id", "action", "status"):
            if not isinstance(normalized.get(field), str) or not normalized[field]:
                raise ValueError(f"evidence payload requires non-empty {field}")
        if self.seq >= _MAX_RECORDS:
            raise ValueError(f"evidence store exceeds {_MAX_RECORDS} records")

        record: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "seq": self.seq,
            "run_id": normalized["run_id"],
            "scenario_id": normalized["scenario_id"],
            "node_id": normalized["node_id"],
            "action": normalized["action"],
            "status": normalized["status"],
            "payload": normalized,
            "prev_hash": self.prev_hash,
        }
        digest = _digest(record)
        record["hash"] = digest
        encoded = json.dumps(
            record, sort_keys=True, ensure_ascii=False, allow_nan=False
        ).encode("utf-8")
        if len(encoded) > _MAX_RECORD_BYTES:
            raise ValueError(
                f"evidence record exceeds {_MAX_RECORD_BYTES} bytes"
            )
        line = encoded + b"\n"

        if self._fh is None:
            raise ValueError("evidence store is not open")
        verify_open_file_path(self.path, self._fh, label="evidence store")
        current_size = os.fstat(self._fh.fileno()).st_size
        if current_size != self._store_bytes:
            raise ValueError("evidence store changed while writer lock was held")
        if self._store_bytes + len(line) > _MAX_STORE_BYTES:
            raise ValueError(f"evidence store exceeds {_MAX_STORE_BYTES} bytes")

        written = self._fh.write(line)
        if written != len(line):
            raise OSError("incomplete evidence record write")
        self._fh.flush()
        verify_open_file_path(self.path, self._fh, label="evidence store")
        expected_size = self._store_bytes + len(line)
        if os.fstat(self._fh.fileno()).st_size != expected_size:
            raise ValueError("evidence store changed during append")

        self._store_bytes = expected_size
        self.seq += 1
        self.prev_hash = digest
        return digest

    @property
    def head_hash(self) -> str:
        return self.prev_hash

    def close(self) -> None:
        if self._fh is not None and not self._fh.closed:
            try:
                self._fh.flush()
                # #171: mirror the audit chain — the store claims durability,
                # so the final state must reach stable storage before the
                # handle drops. A failure here raises and is disclosed by the
                # run's close handling.
                os.fsync(self._fh.fileno())
            finally:
                self._fh.close()

    def __enter__(self) -> EvidenceStore:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()


def verify_evidence_store(path: str | Path) -> tuple[bool, str]:
    target = Path(path)
    try:
        target.lstat()
    except FileNotFoundError:
        return False, "evidence store not found"
    try:
        count, _previous = _validate(target)
    except (OSError, ValueError) as exc:
        return False, str(exc)
    return True, f"verified {count} evidence records; chain intact"
