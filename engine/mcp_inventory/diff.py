"""Semantic, evidence-first comparison for validated MCP snapshots."""
from __future__ import annotations

from typing import Any, Mapping

from engine.mcp_inventory.core import (
    McpInventoryError,
    _digest,
    validate_snapshot,
)

_COLLECTION_IDS = {
    "servers": "server_id",
    "tools": "tool_id",
    "prompts": "prompt_id",
    "resources": "resource_id",
    "dependencies": "dependency_id",
    "permissions": "permission_id",
}


def _risk_class(collection: str, field_path: str) -> str:
    field = field_path.rsplit(".", 1)[-1]
    if collection == "servers":
        return {
            "endpoint_ref": "endpoint",
            "transport": "transport",
            "auth_scopes": "auth",
            "declared_capabilities": "permission",
        }.get(field, "metadata")
    if collection == "tools":
        return {
            "input_schema": "schema",
            "output_schema": "schema",
            "risk_tags": "permission",
            "requires_approval": "permission",
        }.get(field, "metadata")
    if collection == "permissions":
        return "permission"
    if collection == "dependencies":
        return "dependency"
    if collection == "resources":
        return "data_access" if field == "uri_ref" else "metadata"
    return "metadata"


def _subject(collection: str, record_id: str) -> dict[str, str]:
    return {"type": collection[:-1] if collection.endswith("s") else collection, "id": record_id}


def _change(
    *, collection: str, record_id: str, field_path: str, change_type: str,
    before: Any, after: Any,
) -> dict[str, Any]:
    before_digest = _digest(before) if before is not None else None
    after_digest = _digest(after) if after is not None else None
    identity = {"collection": collection, "record_id": record_id, "field_path": field_path,
                "change_type": change_type, "before_digest": before_digest, "after_digest": after_digest}
    return {
        "change_id": f"MCP-{_digest(identity)[:20]}",
        "evidence_ref": f"sha256:{_digest(identity)}",
        "subject": _subject(collection, record_id),
        "change_type": change_type,
        "field_path": field_path,
        "risk_class": _risk_class(collection, field_path),
        "before_digest": before_digest,
        "after_digest": after_digest,
        "status": "UNKNOWN",
        "limitations": ["A metadata change is evidence of drift, not proof of malicious intent."],
    }


def _empty_diff(status: str, reason: str, **fingerprints: str) -> dict[str, Any]:
    return {
        "schema": "cds.mcp-diff/1", "status": status, "change_count": 0,
        "changes": [], "limitations": [reason], **fingerprints,
    }


def _compare_collection(collection: str, id_field: str, before: Mapping[str, Any], after: Mapping[str, Any]) -> list[dict[str, Any]]:
    old = {item[id_field]: item for item in before[collection]}
    new = {item[id_field]: item for item in after[collection]}
    changes = []
    for record_id in sorted(set(old) | set(new)):
        if record_id not in old:
            changes.append(_change(collection=collection, record_id=record_id, field_path="$record", change_type="added", before=None, after=new[record_id]))
        elif record_id not in new:
            changes.append(_change(collection=collection, record_id=record_id, field_path="$record", change_type="removed", before=old[record_id], after=None))
        else:
            changes.extend(_compare_record(collection, record_id, old[record_id], new[record_id]))
    return changes


def _compare_record(collection: str, record_id: str, before: Mapping[str, Any], after: Mapping[str, Any]) -> list[dict[str, Any]]:
    changes = []
    for field in sorted(set(before) | set(after)):
        before_value, after_value = before.get(field), after.get(field)
        if before_value != after_value:
            changes.append(_change(collection=collection, record_id=record_id, field_path=f"{collection}.{record_id}.{field}", change_type="changed", before=before_value, after=after_value))
    return changes


def _compare_snapshots(baseline: Mapping[str, Any], current: Mapping[str, Any]) -> list[dict[str, Any]]:
    changes = []
    for collection, id_field in _COLLECTION_IDS.items():
        changes.extend(_compare_collection(collection, id_field, baseline, current))
    return sorted(changes, key=lambda item: (item["subject"]["type"], item["subject"]["id"], item["field_path"], item["change_type"]))


def _complete_diff(baseline: Mapping[str, Any], current: Mapping[str, Any], changes: list[dict[str, Any]]) -> dict[str, Any]:
    limitations = ["A metadata change is evidence of drift, not proof of malicious intent.",
                   "SHA-256 supports comparison integrity; it does not authenticate the source."]
    incomplete = bool(baseline["limitations"] or current["limitations"])
    if incomplete:
        limitations.append("One or both inventories declare coverage limitations; interpret this diff as incomplete evidence.")
    return {
        "schema": "cds.mcp-diff/1", "status": "INCOMPLETE" if incomplete else "UNKNOWN",
        "before_fingerprint": baseline["fingerprint"], "after_fingerprint": current["fingerprint"],
        "change_count": len(changes), "changes": changes, "limitations": limitations,
    }


def diff_snapshots(before: Mapping[str, Any] | None, after: Mapping[str, Any]) -> dict[str, Any]:
    """Compare two snapshots without declaring changed metadata safe or malicious."""
    try:
        current = validate_snapshot(after)
    except (McpInventoryError, TypeError, ValueError):
        return _empty_diff("INCOMPLETE", "The current snapshot is invalid or incomplete; no security conclusion is available.")
    if before is None:
        return _empty_diff("UNKNOWN", "No approved baseline was supplied; this is not a clean or safe result.", after_fingerprint=current["fingerprint"])
    try:
        baseline = validate_snapshot(before)
    except (McpInventoryError, TypeError, ValueError):
        return _empty_diff("INCOMPLETE", "The baseline snapshot is invalid; no security conclusion is available.", after_fingerprint=current["fingerprint"])
    if baseline["canonicalization_version"] != current["canonicalization_version"]:
        return _empty_diff("UNKNOWN", "Snapshots use different canonicalization versions and cannot be compared reliably.", before_fingerprint=baseline["fingerprint"], after_fingerprint=current["fingerprint"])
    return _complete_diff(baseline, current, _compare_snapshots(baseline, current))


def diff_snapshot_text(before_text: str | None, after_text: str) -> dict[str, Any]:
    """Parse and compare snapshot JSON, mapping malformed inputs to INCOMPLETE."""
    from engine.mcp_inventory.core import parse_snapshot_text

    try:
        current = parse_snapshot_text(after_text)
        baseline = parse_snapshot_text(before_text) if before_text is not None else None
    except (McpInventoryError, TypeError, ValueError):
        return {
            "schema": "cds.mcp-diff/1", "status": "INCOMPLETE", "change_count": 0, "changes": [],
            "limitations": ["One or more snapshot documents could not be parsed and validated."],
        }
    return diff_snapshots(baseline, current)
