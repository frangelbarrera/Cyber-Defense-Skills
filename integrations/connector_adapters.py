"""Bounded, read-only connector adapters for operator-supplied exports.

These adapters are deliberately useful without pretending to provide physical
USB, radio, router, autopilot or industrial access. Live transports must be
added separately behind the signed-approval contract.
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from engine.redaction import redact_structure
from integrations.android_adapter import ANDROID_OPERATIONS

_CONNECTOR_SCHEMAS: dict[str, dict[str, Any]] = {
    "android": {"transport": "offline-export", "operations": ["device-inventory", "app-manifest", "logs"]},
    "ios": {"transport": "offline-export", "operations": ["device-inventory", "app-manifest", "diagnostics"]},
    "wifi": {"transport": "offline-export", "operations": ["network-inventory", "router-inventory"]},
    "scada-ot": {"transport": "offline-export", "operations": ["asset-inventory", "protocol-metadata", "diagnostics"]},
    "drone": {"transport": "offline-export", "operations": ["flight-controller-version", "event-log", "firmware-metadata"]},
    "endpoint": {"transport": "offline-export", "operations": ["software-inventory", "security-log", "sbom"]},
}
_MAX_EXPORT_BYTES = 4 * 1024 * 1024
_MAX_FACTS = 500
_MAX_STRING = 4096


class ConnectorAdapterError(ValueError):
    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def _safe_open_flags() -> tuple[int, int]:
    if (
        not hasattr(os, "O_NOFOLLOW")
        or not hasattr(os, "O_DIRECTORY")
        or os.open not in getattr(os, "supports_dir_fd", set())
        or not hasattr(os, "O_NONBLOCK")
    ):
        raise ConnectorAdapterError(
            "CONNECTOR_EXPORT_UNAVAILABLE",
            "platform lacks safe workspace-file open primitives",
        )

    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    file_flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | getattr(os, "O_CLOEXEC", 0)
    return directory_flags, file_flags


def _relative_export_path(root: Path, export_path: str) -> Path:
    requested = Path(export_path)
    if requested.is_absolute():
        try:
            relative = requested.relative_to(root)
        except ValueError as exc:
            raise ConnectorAdapterError(
                "CONNECTOR_EXPORT_OUT_OF_SCOPE", "export must remain inside the workspace"
            ) from exc
    else:
        relative = requested
    parts = relative.parts
    if not parts or any(part in {"", ".", ".."} for part in parts):
        raise ConnectorAdapterError("CONNECTOR_EXPORT_OUT_OF_SCOPE", "export path is not a safe workspace-relative path")
    return relative


def _open_workspace_root(root: Path, directory_flags: int) -> int:
    root_before = root.stat()
    root_fd = os.open(root, directory_flags)
    try:
        root_opened = os.fstat(root_fd)
    except OSError:
        os.close(root_fd)
        raise
    if (root_before.st_dev, root_before.st_ino) != (root_opened.st_dev, root_opened.st_ino):
        os.close(root_fd)
        raise ConnectorAdapterError(
            "CONNECTOR_EXPORT_UNAVAILABLE", "workspace changed while opening the export root"
        )
    return root_fd


def _open_workspace_export(root: Path, export_path: str) -> tuple[int, str]:
    """Open an export relative to one anchored workspace descriptor."""
    directory_flags, file_flags = _safe_open_flags()
    relative = _relative_export_path(root, export_path)
    parts = relative.parts

    root_fd = _open_workspace_root(root, directory_flags)
    current_fd = root_fd
    try:
        for component in parts[:-1]:
            next_fd = os.open(component, directory_flags, dir_fd=current_fd)
            if current_fd != root_fd:
                os.close(current_fd)
            current_fd = next_fd
        info = os.stat(parts[-1], dir_fd=current_fd, follow_symlinks=False)
        if stat.S_ISLNK(info.st_mode):
            raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "export must not be a symbolic link")
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_EXPORT_BYTES:
            raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "export must be a bounded regular file")
        return os.open(parts[-1], file_flags, dir_fd=current_fd), relative.as_posix()
    finally:
        if current_fd != root_fd:
            os.close(current_fd)
        os.close(root_fd)


def connector_contracts() -> dict[str, dict[str, Any]]:
    contracts: dict[str, dict[str, Any]] = {
        connector_id: {
            "id": connector_id,
            "implemented_transport": definition["transport"],
            "implemented_operations": list(definition["operations"]),
            "live_transport": False,
            "writes": False,
            "requires_signed_authorization": False,
            "evidence_class": "operator_supplied_export",
        }
        for connector_id, definition in _CONNECTOR_SCHEMAS.items()
    }
    contracts["android"].update({
        "live_operations": list(ANDROID_OPERATIONS),
        "live_transport": "adb-read-only",
        "requires_signed_authorization": True,
    })
    return contracts


def _validate_export_request(connector_id: str, export_path: str, operation: str) -> None:
    if connector_id not in _CONNECTOR_SCHEMAS:
        raise ConnectorAdapterError("CONNECTOR_UNKNOWN", "connector_id is not in the reviewed adapter registry")
    definition = _CONNECTOR_SCHEMAS[connector_id]
    if operation and operation not in definition["operations"]:
        raise ConnectorAdapterError("CONNECTOR_OPERATION_UNSUPPORTED", "operation is not supported by this offline adapter")
    if not isinstance(export_path, str) or not export_path.strip():
        raise ConnectorAdapterError("CONNECTOR_EXPORT_REQUIRED", "an operator-supplied export path is required")


def _read_export_snapshot(root: Path, export_path: str) -> tuple[bytes, str]:
    try:
        root_path = root.resolve()
        descriptor, relative_path = _open_workspace_export(root_path, export_path)
        try:
            stream = os.fdopen(descriptor, "rb")
        except (OSError, ValueError) as exc:
            os.close(descriptor)
            raise ConnectorAdapterError("CONNECTOR_EXPORT_UNAVAILABLE", "export cannot be read") from exc
        with stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode) or before.st_size > _MAX_EXPORT_BYTES:
                raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "export must be a bounded regular file")
            raw = stream.read(_MAX_EXPORT_BYTES + 1)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise ConnectorAdapterError("CONNECTOR_EXPORT_UNAVAILABLE", "export cannot be read") from exc
    if (
        len(raw) > _MAX_EXPORT_BYTES
        or len(raw) != before.st_size
        or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
        != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
    ):
        raise ConnectorAdapterError(
            "CONNECTOR_EXPORT_INVALID", "export changed while being read or exceeded its size limit"
        )
    return raw, relative_path


def _parse_export_document(raw: bytes) -> dict[str, Any]:
    try:
        document = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "export must be valid UTF-8 JSON") from exc
    if not isinstance(document, dict):
        raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "export root must be a JSON object")
    return document


def _normalize_facts(facts: list[Any]) -> list[dict[str, Any]]:
    normalized_facts: list[dict[str, Any]] = []
    for index, fact in enumerate(facts):
        if not isinstance(fact, dict):
            raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", f"fact {index} must be an object")
        normalized: dict[str, Any] = {}
        for key, value in fact.items():
            if not isinstance(key, str) or len(key) > 128:
                raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", f"fact {index} has an invalid key")
            if isinstance(value, (str, int, float, bool)) or value is None:
                normalized[key] = value if not isinstance(value, str) else value[:_MAX_STRING]
            else:
                normalized[key] = "[BOUNDED_VALUE]"
        normalized_facts.append(normalized)
    return normalized_facts


def inspect_connector_export(root: Path, connector_id: str, export_path: str, operation: str = "") -> dict[str, Any]:
    _validate_export_request(connector_id, export_path, operation)
    raw, relative_path = _read_export_snapshot(root, export_path)
    document = _parse_export_document(raw)
    declared = document.get("connector_id", connector_id)
    if declared != connector_id:
        raise ConnectorAdapterError("CONNECTOR_ID_MISMATCH", "export connector_id does not match the selected adapter")
    asset = document.get("asset", {})
    facts = document.get("facts", [])
    if not isinstance(asset, dict) or not isinstance(facts, list) or len(facts) > _MAX_FACTS:
        raise ConnectorAdapterError("CONNECTOR_EXPORT_INVALID", "asset must be an object and facts a bounded list")
    normalized_facts = _normalize_facts(facts)
    result = {
        "status": "ok",
        "connector_id": connector_id,
        "operation": operation or "export-analysis",
        "transport": "offline-export",
        "live_connection": False,
        "device_write": False,
        "asset": asset,
        "facts": normalized_facts,
        "fact_count": len(normalized_facts),
        "evidence_class": "operator_supplied_export",
        "provenance": {
            "workspace_relative_path": relative_path,
            "source_kind": "operator_supplied_export",
            "sha256": hashlib.sha256(raw).hexdigest(),
        },
        "limitations": [
            "No physical connector, radio, USB, router, autopilot or industrial session was opened.",
            "The export is not independently authenticated by this adapter.",
            "Facts are not observations beyond the supplied file and remain subject to provenance review.",
        ],
    }
    return redact_structure(result)
