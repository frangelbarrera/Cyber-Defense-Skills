"""Bounded, offline MCP inventory documents and canonical snapshots.

Metadata is treated as untrusted input. This module never connects to servers
or invokes discovered tools. SHA-256 values provide comparison integrity only;
they do not authenticate the source.
"""
from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from pathlib import Path
from typing import Any, Mapping

from engine.agent.safe_file import read_regular_file_bytes
from engine.agent.telemetry import _reject_deep_nesting
from engine.assets.core import validate_rfc3339

INVENTORY_SCHEMA = "cds.mcp-inventory/1"
SNAPSHOT_SCHEMA = "cds.mcp-snapshot/1"
CANONICALIZATION_VERSION = "json-utf8-sorted-keys-compact-v1"
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_RECORDS_PER_COLLECTION = 10_000
MAX_TEXT_CHARS = 4096
MAX_ID_CHARS = 128

_TOP_LEVEL_FIELDS = {
    "schema", "source_label", "generated_at", "servers", "tools", "prompts",
    "resources", "dependencies", "permissions", "limitations",
}
_RECORD_FIELDS: dict[str, set[str]] = {
    "servers": {"server_id", "name", "version", "transport", "endpoint_ref", "owner_ref", "auth_scopes", "declared_capabilities", "source_ref"},
    "tools": {"tool_id", "server_id", "name", "description", "input_schema", "output_schema", "risk_tags", "requires_approval", "source_ref"},
    "prompts": {"prompt_id", "server_id", "name", "description", "arguments", "source_ref"},
    "resources": {"resource_id", "server_id", "name", "description", "uri_ref", "mime_type", "source_ref"},
    "dependencies": {"dependency_id", "server_id", "name", "version", "source_ref"},
    "permissions": {"permission_id", "server_id", "name", "scope", "risk_tags", "source_ref"},
}
_ID_FIELDS = {"servers": "server_id", "tools": "tool_id", "prompts": "prompt_id", "resources": "resource_id", "dependencies": "dependency_id", "permissions": "permission_id"}
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$")
_SHA256_REF = re.compile(r"^sha256:[0-9a-f]{64}$")
_SECRET_TEXT_PATTERNS = (
    re.compile(r"(?i)(\b(?:authorization\s*:\s*)?bearer\s+)[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)(\b(?:api[_-]?key|access[_-]?token|client[_-]?secret|password|passwd|private[_-]?key|secret)\b\s*[:=]\s*[\"']?)[^\s&\"',;}]+"),
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16})\b"),
)


class McpInventoryError(ValueError):
    """An MCP inventory or snapshot violates its bounded contract."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise McpInventoryError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise McpInventoryError(f"non-finite JSON number is not allowed: {value}")


def _canonical_bytes(value: Any) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise McpInventoryError("document contains a non-JSON value") from exc


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical_bytes(value)).hexdigest()


def _text(value: Any, context: str, *, required: bool = False, limit: int = MAX_TEXT_CHARS) -> str:
    if value is None and not required:
        return ""
    if not isinstance(value, str):
        raise McpInventoryError(f"{context} must be a string")
    if required and not value.strip():
        raise McpInventoryError(f"{context} must not be empty")
    if len(value) > limit:
        raise McpInventoryError(f"{context} exceeds the {limit}-character limit")
    normalized = value.replace("\r\n", "\n").replace("\r", "\n")
    for pattern in _SECRET_TEXT_PATTERNS:
        normalized = pattern.sub(r"\1<redacted>" if pattern is not _SECRET_TEXT_PATTERNS[-1] else "<redacted>", normalized)
    return normalized


def _id(value: Any, context: str) -> str:
    result = _text(value, context, required=True, limit=MAX_ID_CHARS)
    if not _ID_PATTERN.fullmatch(result):
        raise McpInventoryError(f"{context} contains unsupported characters")
    return result


def _string_list(value: Any, context: str, *, max_items: int = 256) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > max_items:
        raise McpInventoryError(f"{context} must be a list of at most {max_items} strings")
    output = [_text(item, f"{context}[{index}]", required=True, limit=MAX_ID_CHARS) for index, item in enumerate(value)]
    if len(set(output)) != len(output):
        raise McpInventoryError(f"{context} must not contain duplicates")
    return sorted(output)


def _json_object(value: Any, context: str, *, required: bool = False) -> dict[str, Any]:
    if value is None and not required:
        return {}
    if not isinstance(value, dict):
        raise McpInventoryError(f"{context} must be a JSON object")
    # Round-trip detaches caller-owned mappings and rejects values JSON cannot encode.
    try:
        detached = json.loads(_canonical_bytes(value).decode("utf-8"), parse_constant=_reject_constant)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise McpInventoryError(f"{context} is not valid JSON") from exc
    return _redact_json_strings(detached)


def _redact_json_strings(value: Any) -> Any:
    if isinstance(value, str):
        result = value
        for index, pattern in enumerate(_SECRET_TEXT_PATTERNS):
            result = pattern.sub(r"\1<redacted>" if index < 2 else "<redacted>", result)
        return result
    if isinstance(value, list):
        return [_redact_json_strings(item) for item in value]
    if isinstance(value, dict):
        return {key: _redact_json_strings(item) for key, item in value.items()}
    return value


def _json_value(value: Any, context: str) -> Any:
    try:
        detached = json.loads(_canonical_bytes(value).decode("utf-8"), parse_constant=_reject_constant)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise McpInventoryError(f"{context} is not valid JSON") from exc
    return _redact_json_strings(detached)


def _add_optional_text(item: dict[str, Any], result: dict[str, Any], collection: str, keys: tuple[str, ...]) -> None:
    for key in keys:
        if key in item:
            result[key] = _text(item[key], f"{collection}.{key}", limit=512)


def _hash_reference(value: Any, context: str) -> str:
    reference = _text(value, context, limit=2048)
    if not reference:
        return ""
    if _SHA256_REF.fullmatch(reference):
        return reference
    return f"sha256:{hashlib.sha256(reference.encode('utf-8')).hexdigest()}"


def _populate_server(item: dict[str, Any], result: dict[str, Any]) -> None:
    result["transport"] = _text(item.get("transport"), "servers.transport", required=True, limit=64).casefold()
    _add_optional_text(item, result, "servers", ("version", "owner_ref", "source_ref"))
    endpoint_ref = _hash_reference(item.get("endpoint_ref"), "servers.endpoint_ref")
    if endpoint_ref:
        result["endpoint_ref"] = endpoint_ref
    result["auth_scopes"] = _string_list(item.get("auth_scopes"), "servers.auth_scopes")
    result["declared_capabilities"] = _string_list(item.get("declared_capabilities"), "servers.declared_capabilities")


def _populate_tool(item: dict[str, Any], result: dict[str, Any]) -> None:
    result["description"] = _text(item.get("description"), "tools.description")
    result["input_schema"] = _json_object(item.get("input_schema"), "tools.input_schema")
    if "output_schema" in item:
        result["output_schema"] = _json_object(item["output_schema"], "tools.output_schema")
    result["risk_tags"] = _string_list(item.get("risk_tags"), "tools.risk_tags")
    approval = item.get("requires_approval", False)
    if type(approval) is not bool:
        raise McpInventoryError("tools.requires_approval must be a boolean")
    result["requires_approval"] = approval
    _add_optional_text(item, result, "tools", ("source_ref",))


def _populate_prompt(item: dict[str, Any], result: dict[str, Any]) -> None:
    result["description"] = _text(item.get("description"), "prompts.description")
    result["arguments"] = _json_value(item.get("arguments", []), "prompts.arguments")
    _add_optional_text(item, result, "prompts", ("source_ref",))


def _populate_resource(item: dict[str, Any], result: dict[str, Any]) -> None:
    result["description"] = _text(item.get("description"), "resources.description")
    uri_ref = _hash_reference(item.get("uri_ref"), "resources.uri_ref")
    if uri_ref:
        result["uri_ref"] = uri_ref
    _add_optional_text(item, result, "resources", ("mime_type", "source_ref"))


def _populate_dependency(item: dict[str, Any], result: dict[str, Any]) -> None:
    result["version"] = _text(item.get("version"), "dependencies.version", limit=256)
    _add_optional_text(item, result, "dependencies", ("source_ref",))


def _populate_permission(item: dict[str, Any], result: dict[str, Any]) -> None:
    result["scope"] = _string_list(item.get("scope"), "permissions.scope", max_items=128)
    result["risk_tags"] = _string_list(item.get("risk_tags"), "permissions.risk_tags")
    _add_optional_text(item, result, "permissions", ("source_ref",))


_RECORD_POPULATORS = {
    "servers": _populate_server, "tools": _populate_tool,
    "prompts": _populate_prompt, "resources": _populate_resource,
    "dependencies": _populate_dependency, "permissions": _populate_permission,
}


def _record(collection: str, item: Any, known_servers: set[str]) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise McpInventoryError(f"{collection} entries must be objects")
    unknown = sorted(set(item) - _RECORD_FIELDS[collection])
    if unknown:
        raise McpInventoryError(f"{collection} entry has unknown fields: {', '.join(unknown)}")
    identifier_field = _ID_FIELDS[collection]
    result: dict[str, Any] = {identifier_field: _id(item.get(identifier_field), f"{collection}.{identifier_field}")}
    server_id = _id(item.get("server_id"), f"{collection}.server_id")
    if collection != "servers" and server_id not in known_servers:
        raise McpInventoryError(f"{collection} entry references unknown server_id {server_id!r}")
    result["server_id"] = server_id
    result["name"] = _text(item.get("name"), f"{collection}.name", required=True, limit=256)
    _RECORD_POPULATORS[collection](item, result)
    return result


def normalize_inventory(value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and canonicalize one ``cds.mcp-inventory/1`` document."""
    if not isinstance(value, Mapping):
        raise McpInventoryError("inventory must be a JSON object")
    unknown = sorted(set(value) - _TOP_LEVEL_FIELDS)
    if unknown:
        raise McpInventoryError(f"inventory has unknown fields: {', '.join(unknown)}")
    if value.get("schema") != INVENTORY_SCHEMA:
        raise McpInventoryError(f"inventory schema must be {INVENTORY_SCHEMA!r}")
    source_label = _text(value.get("source_label"), "source_label", required=True, limit=256)
    generated_at = validate_rfc3339(value.get("generated_at"), "generated_at")
    raw_servers = value.get("servers")
    if not isinstance(raw_servers, list) or not raw_servers or len(raw_servers) > MAX_RECORDS_PER_COLLECTION:
        raise McpInventoryError(f"servers must be a non-empty list of at most {MAX_RECORDS_PER_COLLECTION} entries")
    servers = [_record("servers", item, set()) for item in raw_servers]
    server_ids = [item["server_id"] for item in servers]
    if len(set(server_ids)) != len(server_ids):
        raise McpInventoryError("servers contains duplicate server_id values")
    known_servers = set(server_ids)
    result: dict[str, Any] = {"schema": INVENTORY_SCHEMA, "source_label": source_label, "generated_at": generated_at}
    result["servers"] = sorted(servers, key=lambda item: item["server_id"])
    for collection in ("tools", "prompts", "resources", "dependencies", "permissions"):
        raw = value.get(collection, [])
        if not isinstance(raw, list) or len(raw) > MAX_RECORDS_PER_COLLECTION:
            raise McpInventoryError(f"{collection} must be a list of at most {MAX_RECORDS_PER_COLLECTION} entries")
        records = [_record(collection, item, known_servers) for item in raw]
        ids = [item[_ID_FIELDS[collection]] for item in records]
        if len(set(ids)) != len(ids):
            raise McpInventoryError(f"{collection} contains duplicate identifiers")
        result[collection] = sorted(records, key=lambda item: item[_ID_FIELDS[collection]])
    limitations = value.get("limitations", [])
    result["limitations"] = [_text(item, f"limitations[{index}]", required=True, limit=512) for index, item in enumerate(limitations)] if isinstance(limitations, list) and len(limitations) <= 128 else None
    if result["limitations"] is None:
        raise McpInventoryError("limitations must be a list of at most 128 strings")
    return result


def parse_inventory_text(text: str) -> dict[str, Any]:
    """Parse UTF-8 JSON with duplicate-key, depth, size and semantic guards."""
    if not isinstance(text, str):
        raise McpInventoryError("inventory text must be a string")
    encoded = text.encode("utf-8")
    if len(encoded) > MAX_DOCUMENT_BYTES:
        raise McpInventoryError(f"inventory exceeds the {MAX_DOCUMENT_BYTES}-byte limit")
    try:
        _reject_deep_nesting(text)
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
    except McpInventoryError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise McpInventoryError(f"inventory is not valid bounded JSON: {type(exc).__name__}") from exc
    except ValueError as exc:
        raise McpInventoryError(f"inventory is not valid bounded JSON: {type(exc).__name__}") from exc
    return normalize_inventory(value)


def load_inventory_file(path: str | Path, *, expected_identity: tuple[int, int] | None = None) -> dict[str, Any]:
    """Load a bounded regular file without following links; optionally bind to a prior stat."""
    source = Path(path)
    try:
        payload = read_regular_file_bytes(source, max_bytes=MAX_DOCUMENT_BYTES, label="MCP inventory")
        if expected_identity is not None:
            current = source.stat()
            if (current.st_dev, current.st_ino) != expected_identity:
                raise McpInventoryError("MCP inventory no longer matches the workspace-resolved file")
        text = payload.decode("utf-8")
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        if isinstance(exc, McpInventoryError):
            raise
        raise McpInventoryError(f"cannot load MCP inventory {source.name}: {type(exc).__name__}") from exc
    return parse_inventory_text(text)


def inventory_fingerprint(inventory: Mapping[str, Any]) -> str:
    canonical = normalize_inventory(inventory)
    return _digest(canonical)


def create_snapshot(inventory: Mapping[str, Any]) -> dict[str, Any]:
    """Create a deterministic snapshot. No file is written and no tool is run."""
    canonical = normalize_inventory(inventory)
    inventory_hash = _digest(canonical)
    snapshot: dict[str, Any] = {
        "schema": SNAPSHOT_SCHEMA,
        "snapshot_id": f"mcp-snapshot:{inventory_hash[:24]}",
        "inventory_ref": f"sha256:{inventory_hash}",
        "canonicalization_version": CANONICALIZATION_VERSION,
        "source_label": canonical["source_label"],
        "generated_at": canonical["generated_at"],
        "servers": canonical["servers"],
        "tools": canonical["tools"],
        "prompts": canonical["prompts"],
        "resources": canonical["resources"],
        "dependencies": canonical["dependencies"],
        "permissions": canonical["permissions"],
        "limitations": canonical["limitations"],
        "integrity_statement": "SHA-256 supports comparison integrity; it does not authenticate the source.",
    }
    snapshot["fingerprint"] = _digest(snapshot)
    return snapshot


def validate_snapshot(value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate snapshot shape, embedded inventory records, and its fingerprint."""
    if not isinstance(value, Mapping) or value.get("schema") != SNAPSHOT_SCHEMA:
        raise McpInventoryError(f"snapshot schema must be {SNAPSHOT_SCHEMA!r}")
    expected_fields = {"schema", "snapshot_id", "inventory_ref", "canonicalization_version", "source_label", "generated_at", "servers", "tools", "prompts", "resources", "dependencies", "permissions", "limitations", "integrity_statement", "fingerprint"}
    if set(value) != expected_fields:
        raise McpInventoryError("snapshot fields do not match the versioned contract")
    if value.get("canonicalization_version") != CANONICALIZATION_VERSION:
        raise McpInventoryError("snapshot canonicalization version is not supported")
    fingerprint = value.get("fingerprint")
    if not isinstance(fingerprint, str) or not re.fullmatch(r"[0-9a-f]{64}", fingerprint):
        raise McpInventoryError("snapshot fingerprint is malformed")
    unsigned = {key: deepcopy(item) for key, item in value.items() if key != "fingerprint"}
    if _digest(unsigned) != fingerprint:
        raise McpInventoryError("snapshot fingerprint does not match its contents")
    inventory = {key: deepcopy(value[key]) for key in ("schema", "source_label", "generated_at", "servers", "tools", "prompts", "resources", "dependencies", "permissions", "limitations")}
    inventory["schema"] = INVENTORY_SCHEMA
    canonical_inventory = normalize_inventory(inventory)
    if canonical_inventory != inventory:
        raise McpInventoryError("snapshot inventory records are not in canonical form")
    inventory_hash = _digest(canonical_inventory)
    if value.get("snapshot_id") != f"mcp-snapshot:{inventory_hash[:24]}":
        raise McpInventoryError("snapshot_id does not match the canonical inventory")
    if value.get("inventory_ref") != f"sha256:{inventory_hash}":
        raise McpInventoryError("inventory_ref is malformed")
    if value.get("integrity_statement") != "SHA-256 supports comparison integrity; it does not authenticate the source.":
        raise McpInventoryError("snapshot integrity statement is missing or unsupported")
    return deepcopy(dict(value))


def parse_snapshot_text(text: str) -> dict[str, Any]:
    if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        raise McpInventoryError(f"snapshot exceeds the {MAX_DOCUMENT_BYTES}-byte limit")
    try:
        _reject_deep_nesting(text)
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
    except McpInventoryError:
        raise
    except (json.JSONDecodeError, RecursionError) as exc:
        raise McpInventoryError(f"snapshot is not valid bounded JSON: {type(exc).__name__}") from exc
    except ValueError as exc:
        raise McpInventoryError(f"snapshot is not valid bounded JSON: {type(exc).__name__}") from exc
    return validate_snapshot(value)


def load_snapshot_file(path: str | Path, *, expected_identity: tuple[int, int] | None = None) -> dict[str, Any]:
    source = Path(path)
    try:
        payload = read_regular_file_bytes(source, max_bytes=MAX_DOCUMENT_BYTES, label="MCP snapshot")
        if expected_identity is not None:
            current = source.stat()
            if (current.st_dev, current.st_ino) != expected_identity:
                raise McpInventoryError("MCP snapshot no longer matches the workspace-resolved file")
        return parse_snapshot_text(payload.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        if isinstance(exc, McpInventoryError):
            raise
        raise McpInventoryError(f"cannot load MCP snapshot {source.name}: {type(exc).__name__}") from exc
