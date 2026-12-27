"""Bounded, read-only endpoint inventory contract.

The contract accepts operator-supplied JSON only. It never connects to an
endpoint, executes a command, opens SSH, or interprets inventory data as an
authorization to act. Canonical SHA-256 is an integrity/provenance binding,
not publisher authentication.
"""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping

from engine.agent.safe_file import read_regular_file_bytes
from engine.agent.telemetry import _reject_deep_nesting

SCHEMA = "cds.endpoint-inventory/1"
CANONICALIZATION = "json-utf8-sorted-keys-compact-v1"
MAX_DOCUMENT_BYTES = 2 * 1024 * 1024
MAX_ENDPOINTS = 10_000
MAX_TEXT_CHARS = 512
MAX_LIST_ITEMS = 64
_SHA256 = re.compile(r"^[0-9a-f]{64}$")

_TOP_LEVEL = {"schema", "generated_at", "provenance", "endpoints", "digest"}
_PROVENANCE = {"source_type", "source_label", "collector", "collected_at", "input_sha256"}
_ENDPOINT = {
    "endpoint_id", "hostname", "platform", "platform_version", "addresses",
    "status", "source_ref", "collected_at",
}
_STATUSES = frozenset({"active", "inactive", "unknown"})
_DANGEROUS = frozenset({
    "command", "commands", "exec", "execute", "execution", "shell", "ssh",
    "ssh_command", "password", "passwd", "token", "secret", "credential",
    "credentials", "private_key", "script", "payload", "write", "writes",
})


class EndpointInventoryError(ValueError):
    """Raised when an endpoint inventory violates its bounded contract."""


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EndpointInventoryError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise EndpointInventoryError(f"non-finite JSON number is not allowed: {value}")


def _canonical(value: Mapping[str, Any]) -> bytes:
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise EndpointInventoryError("document contains a non-JSON value") from exc


def _text(value: Any, context: str, *, required: bool = False, limit: int = MAX_TEXT_CHARS) -> str:
    if not isinstance(value, str):
        raise EndpointInventoryError(f"{context} must be a string")
    if required and not value.strip():
        raise EndpointInventoryError(f"{context} must not be empty")
    if len(value) > limit:
        raise EndpointInventoryError(f"{context} exceeds the {limit}-character limit")
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise EndpointInventoryError(f"{context} contains control characters")
    return value


def _sha256(value: Any, context: str) -> str:
    result = _text(value, context, required=True, limit=64).lower()
    if not _SHA256.fullmatch(result):
        raise EndpointInventoryError(f"{context} must be a lowercase SHA-256 digest")
    return result


def _string_list(value: Any, context: str) -> list[str]:
    if not isinstance(value, list) or len(value) > MAX_LIST_ITEMS:
        raise EndpointInventoryError(f"{context} must be a list of at most {MAX_LIST_ITEMS} strings")
    result = [_text(item, f"{context}[{index}]", required=True, limit=256) for index, item in enumerate(value)]
    if len(set(result)) != len(result):
        raise EndpointInventoryError(f"{context} must not contain duplicates")
    return sorted(result)


def _validate_provenance(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise EndpointInventoryError("provenance must be an object")
    unknown = sorted(set(value) - _PROVENANCE)
    if unknown:
        raise EndpointInventoryError(f"provenance has unknown fields: {', '.join(unknown)}")
    result = {
        "source_type": _text(value.get("source_type"), "provenance.source_type", required=True, limit=64),
        "source_label": _text(value.get("source_label"), "provenance.source_label", required=True),
        "collector": _text(value.get("collector"), "provenance.collector", required=True, limit=128),
        "collected_at": _text(value.get("collected_at"), "provenance.collected_at", required=True, limit=64),
    }
    if "input_sha256" in value:
        result["input_sha256"] = _sha256(value["input_sha256"], "provenance.input_sha256")
    return result


def _validate_endpoint(value: Any, index: int) -> dict[str, Any]:
    context = f"endpoints[{index}]"
    if not isinstance(value, Mapping):
        raise EndpointInventoryError(f"{context} must be an object")
    unknown = sorted(set(value) - _ENDPOINT)
    if unknown:
        raise EndpointInventoryError(f"{context} has unknown or dangerous fields: {', '.join(unknown)}")
    endpoint_id = _text(value.get("endpoint_id"), f"{context}.endpoint_id", required=True, limit=128)
    result: dict[str, Any] = {"endpoint_id": endpoint_id}
    for field in ("hostname", "platform", "platform_version", "status", "source_ref", "collected_at"):
        if field in value:
            result[field] = _text(value[field], f"{context}.{field}", required=field in {"hostname", "platform"})
    if "status" in result and result["status"] not in _STATUSES:
        raise EndpointInventoryError(f"{context}.status must be one of: {', '.join(sorted(_STATUSES))}")
    if "addresses" in value:
        result["addresses"] = _string_list(value["addresses"], f"{context}.addresses")
    return result


def _unsigned(value: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value[key] for key in value if key != "digest"}


def normalize_endpoint_inventory(value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate, canonicalize, and bind one endpoint inventory document."""
    if not isinstance(value, Mapping):
        raise EndpointInventoryError("endpoint inventory must be a JSON object")
    unknown = sorted(set(value) - _TOP_LEVEL)
    if unknown:
        dangerous = [item for item in unknown if item.casefold() in _DANGEROUS]
        label = "dangerous fields" if dangerous else "unknown fields"
        raise EndpointInventoryError(f"endpoint inventory has {label}: {', '.join(unknown)}")
    if value.get("schema") != SCHEMA:
        raise EndpointInventoryError(f"schema must be {SCHEMA!r}")
    generated_at = _text(value.get("generated_at"), "generated_at", required=True, limit=64)
    provenance = _validate_provenance(value.get("provenance"))
    raw_endpoints = value.get("endpoints")
    if not isinstance(raw_endpoints, list) or not raw_endpoints or len(raw_endpoints) > MAX_ENDPOINTS:
        raise EndpointInventoryError(f"endpoints must be a non-empty list of at most {MAX_ENDPOINTS} entries")
    endpoints = [_validate_endpoint(item, index) for index, item in enumerate(raw_endpoints)]
    ids = [item["endpoint_id"] for item in endpoints]
    if len(set(ids)) != len(ids):
        raise EndpointInventoryError("endpoints contains duplicate endpoint_id values")
    result: dict[str, Any] = {
        "schema": SCHEMA,
        "generated_at": generated_at,
        "provenance": provenance,
        "endpoints": sorted(endpoints, key=lambda item: item["endpoint_id"]),
    }
    expected = hashlib.sha256(_canonical(result)).hexdigest()
    supplied = value.get("digest")
    if supplied is not None:
        if not isinstance(supplied, Mapping) or set(supplied) != {"algorithm", "canonicalization", "sha256"}:
            raise EndpointInventoryError("digest must contain exactly algorithm, canonicalization, and sha256")
        if supplied.get("algorithm") != "sha256" or supplied.get("canonicalization") != CANONICALIZATION:
            raise EndpointInventoryError("unsupported digest algorithm or canonicalization")
        if _sha256(supplied.get("sha256"), "digest.sha256") != expected:
            raise EndpointInventoryError("digest does not match canonical inventory content")
    result["digest"] = {"algorithm": "sha256", "canonicalization": CANONICALIZATION, "sha256": expected}
    return result


def parse_endpoint_inventory_text(text: str) -> dict[str, Any]:
    """Parse bounded UTF-8 JSON with duplicate-key, depth, and semantic guards."""
    if not isinstance(text, str):
        raise EndpointInventoryError("inventory text must be a string")
    if len(text.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        raise EndpointInventoryError(f"inventory exceeds the {MAX_DOCUMENT_BYTES}-byte limit")
    try:
        _reject_deep_nesting(text)
        value = json.loads(text, object_pairs_hook=_reject_duplicate_keys, parse_constant=_reject_constant)
    except EndpointInventoryError:
        raise
    except ValueError as exc:
        raise EndpointInventoryError(str(exc)) from exc
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise EndpointInventoryError("inventory is not valid UTF-8 JSON") from exc
    return normalize_endpoint_inventory(value)


def load_endpoint_inventory_file(path: str | Path) -> dict[str, Any]:
    """Read and validate one local regular file; no network or command execution occurs."""
    try:
        payload = read_regular_file_bytes(path, max_bytes=MAX_DOCUMENT_BYTES, label="endpoint inventory")
        text = payload.decode("utf-8")
    except (UnicodeDecodeError, ValueError) as exc:
        raise EndpointInventoryError(str(exc)) from exc
    return parse_endpoint_inventory_text(text)


def inventory_digest(value: Mapping[str, Any]) -> str:
    """Return the verified canonical digest for an inventory document."""
    normalized = normalize_endpoint_inventory(value)
    return normalized["digest"]["sha256"]
