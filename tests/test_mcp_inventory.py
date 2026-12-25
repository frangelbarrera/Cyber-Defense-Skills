from __future__ import annotations

import json
import os
from copy import deepcopy
from pathlib import Path

import pytest

from engine.mcp_inventory import (
    McpInventoryError,
    create_snapshot,
    diff_snapshots,
    inventory_fingerprint,
    normalize_inventory,
    parse_inventory_text,
    parse_snapshot_text,
)
from integrations.mcp_inventory import register_mcp_inventory_tools
from integrations.mcp_server import Workspace


def inventory(**overrides):
    value = {
        "schema": "cds.mcp-inventory/1",
        "source_label": "synthetic-fixture",
        "generated_at": "2026-12-06T15:00:00Z",
        "servers": [{
            "server_id": "server-1",
            "name": "Fixture Server",
            "transport": "stdio",
            "endpoint_ref": "https://user:secret@example.invalid/mcp?token=canary-secret",
            "auth_scopes": ["tools:read"],
            "declared_capabilities": ["tools"],
        }],
        "tools": [{
            "tool_id": "tool-1",
            "server_id": "server-1",
            "name": "lookup",
            "description": "Read-only lookup",
            "input_schema": {"type": "object", "properties": {"query": {"type": "string"}}},
            "risk_tags": ["read-only"],
            "requires_approval": False,
        }],
        "prompts": [],
        "resources": [],
        "dependencies": [],
        "permissions": [{
            "permission_id": "permission-1",
            "server_id": "server-1",
            "name": "read",
            "scope": ["catalog:read"],
            "risk_tags": ["data-access"],
        }],
        "limitations": [],
    }
    value.update(overrides)
    return value


def write_json(path: Path, value):
    path.write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")
    return str(path.relative_to(path.parents[1]))


def test_normalization_is_stable_and_redacts_endpoint_and_secret_values():
    source = inventory()
    source["tools"][0]["description"] = "Authorization: Bearer canary-token-value"
    canonical = normalize_inventory(source)
    reordered = deepcopy(source)
    reordered["tools"].reverse()
    reordered["servers"][0]["auth_scopes"].reverse()

    assert inventory_fingerprint(source) == inventory_fingerprint(reordered)
    endpoint_ref = canonical["servers"][0]["endpoint_ref"]
    assert endpoint_ref.startswith("sha256:")
    assert "secret" not in json.dumps(canonical).casefold()
    assert "canary-secret" not in json.dumps(canonical)
    assert "canary-token-value" not in json.dumps(canonical)


def test_parser_rejects_duplicate_keys_nonfinite_and_deep_json():
    with pytest.raises(McpInventoryError, match="duplicate"):
        parse_inventory_text('{"schema":"x","schema":"y"}')
    with pytest.raises(McpInventoryError, match="non-finite"):
        parse_inventory_text('{"value":NaN}')
    nested = "[" * 256 + "0" + "]" * 256
    with pytest.raises(McpInventoryError):
        parse_inventory_text(nested)


def test_parser_rejects_unknown_fields_dangling_references_and_oversized_document():
    bad = inventory()
    bad["tools"][0]["server_id"] = "missing"
    with pytest.raises(McpInventoryError, match="unknown server_id"):
        normalize_inventory(bad)
    bad = inventory()
    bad["unexpected"] = True
    with pytest.raises(McpInventoryError, match="unknown fields"):
        normalize_inventory(bad)
    with pytest.raises(McpInventoryError, match="byte limit"):
        parse_inventory_text(" " * (2 * 1024 * 1024 + 1))


def test_prompt_resource_and_dependency_records_are_canonicalized():
    source = inventory(
        prompts=[{
            "prompt_id": "prompt-1", "server_id": "server-1", "name": "summarize",
            "description": "Summarize provided text", "arguments": [{"name": "text", "required": True}],
        }],
        resources=[{
            "resource_id": "resource-1", "server_id": "server-1", "name": "document",
            "description": "Operator-provided document", "uri_ref": "file:///private/operator-data.json",
            "mime_type": "application/json",
        }],
        dependencies=[{
            "dependency_id": "dependency-1", "server_id": "server-1", "name": "example-package",
            "version": "1.2.3",
        }],
    )
    canonical = normalize_inventory(source)
    assert canonical["prompts"][0]["arguments"] == [{"name": "text", "required": True}]
    assert canonical["resources"][0]["uri_ref"].startswith("sha256:")
    assert "private/operator-data" not in json.dumps(canonical)
    assert canonical["dependencies"][0]["version"] == "1.2.3"


def test_snapshot_validates_embedded_inventory_and_fingerprint():
    snapshot = create_snapshot(inventory())
    assert parse_snapshot_text(json.dumps(snapshot)) == snapshot
    corrupt = deepcopy(snapshot)
    corrupt["tools"][0]["description"] = "changed without digest update"
    with pytest.raises(McpInventoryError, match="fingerprint"):
        parse_snapshot_text(json.dumps(corrupt))
    corrupt = deepcopy(snapshot)
    corrupt["integrity_statement"] = "authenticated"
    corrupt["fingerprint"] = "0" * 64
    with pytest.raises(McpInventoryError):
        parse_snapshot_text(json.dumps(corrupt))


def test_diff_reports_description_schema_auth_endpoint_transport_and_permission_changes():
    before_inventory = inventory()
    after_inventory = deepcopy(before_inventory)
    after_inventory["tools"][0]["description"] = "Updated description"
    after_inventory["tools"][0]["input_schema"]["properties"]["query"]["maxLength"] = 500
    after_inventory["servers"][0]["auth_scopes"] = ["tools:read", "secrets:read"]
    after_inventory["servers"][0]["endpoint_ref"] = "https://new.example.invalid/mcp"
    after_inventory["servers"][0]["transport"] = "http"
    after_inventory["permissions"][0]["scope"] = ["catalog:read", "users:read"]

    result = diff_snapshots(create_snapshot(before_inventory), create_snapshot(after_inventory))
    assert result["status"] == "UNKNOWN"
    assert result["change_count"] == 6
    classes = {change["field_path"].rsplit(".", 1)[-1]: change["risk_class"] for change in result["changes"]}
    assert classes["description"] == "metadata"
    assert classes["input_schema"] == "schema"
    assert classes["auth_scopes"] == "auth"
    assert classes["endpoint_ref"] == "endpoint"
    assert classes["transport"] == "transport"
    assert any(change["risk_class"] == "permission" for change in result["changes"])
    assert all(change["evidence_ref"].startswith("sha256:") for change in result["changes"])


def test_missing_baseline_is_unknown_and_corrupt_baseline_is_incomplete():
    current = create_snapshot(inventory())
    assert diff_snapshots(None, current)["status"] == "UNKNOWN"
    corrupt = deepcopy(current)
    corrupt["fingerprint"] = "f" * 64
    result = diff_snapshots(corrupt, current)
    assert result["status"] == "INCOMPLETE"
    assert "SAFE" not in json.dumps(result)


def test_tool_removal_is_reported_as_removed_without_execution():
    old = inventory()
    new = deepcopy(old)
    new["tools"] = []
    result = diff_snapshots(create_snapshot(old), create_snapshot(new))
    assert any(
        change["subject"] == {"type": "tool", "id": "tool-1"}
        and change["change_type"] == "removed"
        for change in result["changes"]
    )


class FakeServer:
    def __init__(self):
        self.tools = {}

    def tool(self):
        def register(function):
            self.tools[function.__name__] = function
            return function
        return register


def test_registered_tools_are_workspace_confined_and_operate_on_local_files(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    write_json(root / "inventory.json", inventory())
    workspace = Workspace(root)
    fake_server = FakeServer()
    register_mcp_inventory_tools(fake_server, workspace)

    listed = fake_server.tools["list_mcp_inventory"]("inventory.json", "tools", 0, 10)
    assert listed["count"] == 1
    assert listed["status"] == "UNKNOWN"
    assert "canary-secret" not in json.dumps(listed)
    assert fake_server.tools["list_mcp_inventory"]("inventory.json", offset=-1)["schema"] == "cds.mcp-inventory/1"
    assert fake_server.tools["list_mcp_inventory"]("inventory.json", limit=101)["status"] == "INCOMPLETE"

    created = fake_server.tools["create_mcp_snapshot"]("inventory.json")
    assert created["schema"] == "cds.mcp-snapshot/1"
    assert fake_server.tools["create_mcp_snapshot"]("../missing.json")["schema"] == "cds.mcp-snapshot/1"
    write_json(root / "snapshot.json", created)
    fetched = fake_server.tools["get_mcp_snapshot"]("snapshot.json")
    assert fetched["fingerprint"] == created["fingerprint"]
    assert fake_server.tools["get_mcp_snapshot"]("../missing.json")["status"] == "INCOMPLETE"
    diff = fake_server.tools["diff_mcp_snapshots"]("snapshot.json")
    assert diff["status"] == "UNKNOWN"
    assert fake_server.tools["diff_mcp_snapshots"]("../missing.json")["status"] == "INCOMPLETE"
    assert fake_server.tools["diff_mcp_snapshots"]("snapshot.json", "../missing.json")["status"] == "INCOMPLETE"
    outside = fake_server.tools["list_mcp_inventory"]("../outside.json")
    assert outside["status"] == "INCOMPLETE"


def test_inventory_tool_rejects_symlink_and_fifo_inputs(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.json"
    write_json(outside, inventory())
    link = root / "linked.json"
    workspace = Workspace(root)
    fake_server = FakeServer()
    register_mcp_inventory_tools(fake_server, workspace)

    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pass
    else:
        assert fake_server.tools["list_mcp_inventory"]("linked.json")["status"] == "INCOMPLETE"
    if hasattr(os, "mkfifo"):
        os.mkfifo(root / "pipe.json")
        assert fake_server.tools["list_mcp_inventory"]("pipe.json")["status"] == "INCOMPLETE"


def test_inventory_schemas_are_valid_json_schema_documents():
    jsonschema = pytest.importorskip("jsonschema")
    root = Path(__file__).resolve().parents[1] / "schemas"
    schemas = {}
    for filename in (
        "cds.mcp-inventory-1.schema.json",
        "cds.mcp-snapshot-1.schema.json",
        "cds.mcp-diff-1.schema.json",
    ):
        schema = json.loads((root / filename).read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(schema)
        schemas[filename.split("-")[1].split(".")[0]] = schema

    canonical = normalize_inventory(inventory())
    snapshot = create_snapshot(canonical)
    changed = inventory()
    changed["tools"][0]["description"] = "Changed description"
    diff = diff_snapshots(snapshot, create_snapshot(changed))
    jsonschema.validate(canonical, schemas["inventory"])
    jsonschema.validate(snapshot, schemas["snapshot"])
    jsonschema.validate(diff, schemas["diff"])
