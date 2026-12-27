"""Tests that require the optional MCP SDK (kept separate from Workspace tests)."""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

pytest.importorskip("mcp.server.fastmcp", reason="install the optional .[mcp] extra")


ROOT = Path(__file__).resolve().parent.parent


def test_mcp_server_factory_registers_optional_connector():
    from integrations.mcp_server import Workspace, create_server

    server = create_server(Workspace(ROOT))
    assert server is not None


def test_android_mcp_tools_expose_only_fixed_read_only_inputs(tmp_path):
    from integrations.mcp_server import Workspace, create_server

    server = create_server(Workspace(tmp_path))
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    operation_enum = [
        "device-identity", "app-manifest", "security-settings", "diagnostic-logs"
    ]
    forbidden = {"command", "shell", "argv", "script"}
    for name in ("prepare_android_operation", "execute_android_operation"):
        schema = tools[name].inputSchema
        properties = schema["properties"]
        assert not forbidden.intersection(properties)
        assert properties["operation"]["enum"] == operation_enum
        assert properties["max_bytes"]["type"] == "integer"
        assert properties["max_lines"]["type"] == "integer"
    assert "authorization_id" not in tools["prepare_android_operation"].inputSchema["properties"]
    assert "authorization_id" in tools["execute_android_operation"].inputSchema["properties"]


def test_mcp_connector_registers_expected_platform_cve_and_registry_tools(tmp_path):
    from integrations.mcp_server import Workspace, create_server

    # Verify the actual SDK registration surface, not merely Workspace helpers.
    # Platform, CVE, registry, scope-declared operator and approval workflow tools.
    server = create_server(Workspace(tmp_path))
    tools = asyncio.run(server.list_tools())
    assert {tool.name for tool in tools} == {
        "list_simulation_twins",
        "inspect_simulation_twin",
        "evaluate_operation_policy",
        "list_knowledge_records",
        "get_knowledge_record",
        "validate_scenario",
        "run_read_only_assessment",
        "ingest_evidence_file",
        "run_evidence_assessment",
        "list_evidence_capabilities",
        "list_skill_catalog",
        "list_intelligence_capabilities",
        "audit_tail",
        "credentials_list",
        "read_only_query",
        "http_head",
        "inspect_file",
        "discover_endpoints",
        "collect_host_facts",
        "plan_operator_workflow",
        "get_operator_workflow",
        "decide_operator_workflow",
        "execute_approved_operator_workflow",
        "list_connector_capabilities",
        "list_live_tool_catalog",
        "plan_live_operation",
        "analyze_hash_indicator",
        "analyze_url_indicator",
        "execute_live_operation",
        "lookup_virustotal_hash",
        "validate_endpoint_inventory",
        "load_endpoint_inventory",
        "plan_defensive_workflow",
        "run_defensive_workflow",
        "control_defensive_workflow",
        "create_remediation_proposal",
        "transition_remediation_proposal",
        "list_security_assessment_capabilities",
        "inspect_connector_export",
        "collect_local_endpoint_facts",
        "prepare_android_operation",
        "execute_android_operation",
        "lookup_cve",
        "search_cves",
        "intel_sync_status",
        "set_cve_source",
        "cve_source_status",
        "list_mcp_inventory",
        "create_mcp_snapshot",
        "get_mcp_snapshot",
        "diff_mcp_snapshots",
    }


def test_direct_discovery_mcp_tool_fails_closed_and_exposes_no_internal_token(tmp_path, monkeypatch):
    from integrations.mcp_server import Workspace, create_server

    server = create_server(Workspace(tmp_path))
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    schema = tools["discover_endpoints"].inputSchema
    assert set(schema["properties"]) == {"scope"}
    assert "_workflow_token" not in str(schema)
    calls = []
    monkeypatch.setattr(
        "integrations.mcp_server._discover_endpoints",
        lambda scope: calls.append(scope) or {"status": "ok"},
    )

    async def invoke():
        return await server.call_tool(
            "discover_endpoints",
            {"scope": {
                "scope_id": "sdk-test", "mode": "read-only",
                "targets": ["127.0.0.1"], "allowed_ports": [443],
                "max_seconds": 5, "max_concurrency": 1,
                "active_check": True, "active_check_targets": ["127.0.0.1"],
                "authorization_id": "injected-by-caller",
            }},
        )

    _, result = asyncio.run(invoke())
    assert result["error"]["code"] == "SIGNED_WORKFLOW_REQUIRED"
    assert calls == []


def test_mcp_security_assessment_capability_tool_is_descriptive_only(tmp_path):
    from integrations.mcp_server import Workspace, create_server

    server = create_server(Workspace(tmp_path))

    async def invoke():
        return await server.call_tool("list_security_assessment_capabilities", {})

    _, result = asyncio.run(invoke())
    assert result["schema"] == "cds.assessment-capabilities/1"
    assert [item["plugin_id"] for item in result["implemented"]] == ["network.tcp-exposure"]
    assert result["safety"]["collector_authorization_required"] is True
    assert result["safety"]["assessment_engine_performs_network_io"] is False


def test_mcp_policy_evaluator_is_metadata_only_and_redacts_secrets(tmp_path):
    from integrations.mcp_server import Workspace, create_server
    from integrations.policy_broker import POLICY_SCHEMA, PolicyStore

    workspace = Workspace(tmp_path)
    PolicyStore(tmp_path).install(
        {
            "schema": POLICY_SCHEMA,
            "policy_id": "mcp-lab",
            "version": "1.0.0",
            "default_decision": "deny",
            "rules": [
                {
                    "id": "read-lab-inventory",
                    "connector": "os.linux",
                    "operation": "read_inventory",
                    "target": "host-01",
                    "effect": "read",
                    "risk": "low",
                    "data_classes": ["inventory"],
                    "decision": "allow",
                }
            ],
            "approval_authorities": [],
        },
        activate=True,
    )
    result = workspace.operator_evaluate_operation_policy(
        {
            "request_id": "mcp-test-1",
            "connector": "os.linux",
            "operation": "read_inventory",
            "target": "host-01",
            "effect": "read",
            "data_classes": ["inventory"],
            "credential": "must-not-escape",
        }
    )
    assert result["decision"] == "unknown"
    assert result["execution_authority"] is False
    assert result["execution_status"] == "not_performed"
    assert "must-not-escape" not in str(result)

    server = create_server(workspace)
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    assert "evaluate_operation_policy" in tools
    assert "request" in tools["evaluate_operation_policy"].inputSchema["properties"]

    async def invoke():
        return await server.call_tool(
            "evaluate_operation_policy",
            {
                "request": {
                    "request_id": "mcp-call-1",
                    "connector": "os.linux",
                    "operation": "read_inventory",
                    "target": "host-01",
                    "effect": "read",
                    "data_classes": ["inventory"],
                }
            },
        )

    _, tool_result = asyncio.run(invoke())
    assert tool_result["decision"] == "allow"
    assert tool_result["execution_authority"] is False
    assert tool_result["execution_status"] == "not_performed"


def test_standalone_cve_mcp_registers_only_the_five_expected_tools():
    from intel.nvd_index.mcp import create_server

    server = create_server()
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    assert set(tools) == {
        "lookup_cve",
        "search_cves",
        "intel_sync_status",
        "set_cve_source",
        "cve_source_status",
    }
    source = tools["set_cve_source"]
    assert source.inputSchema["properties"]["mode"]["enum"] == ["remote", "local"]
    assert source.inputSchema.get("required") == ["mode"]


def test_evidence_format_enums_track_the_registered_supported_formats(tmp_path):
    """The hand-written tool Literals must stay in lockstep with
    SUPPORTED_FORMATS (derived from the capability registry), so a format
    promoted in the registry can never leave the advertised MCP surface
    stale."""
    from engine.ingest import SUPPORTED_FORMATS
    from integrations.mcp_server import Workspace, create_server

    server = create_server(Workspace(tmp_path))
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    ingest_enum = tools["ingest_evidence_file"].inputSchema["properties"][
        "evidence_format"
    ]["enum"]
    assert sorted(ingest_enum) == sorted(SUPPORTED_FORMATS)
    flow_enum = tools["run_evidence_assessment"].inputSchema["properties"][
        "flow_format"
    ]["enum"]
    assert set(flow_enum) <= set(SUPPORTED_FORMATS)


def test_mcp_ingest_evidence_tool_schema_is_bounded_and_read_only(tmp_path):
    from integrations.mcp_server import Workspace, create_server

    server = create_server(Workspace(tmp_path))
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    tool = tools["ingest_evidence_file"]
    assert tool.inputSchema["type"] == "object"
    properties = tool.inputSchema["properties"]
    assert set(properties) == {
        "evidence_path", "evidence_format", "max_claims",
        "claim_class", "claim_offset",
    }
    assert properties["evidence_format"]["enum"] == [
        "asset-inventory-json", "suricata-eve", "zeek-json",
        "syslog-text", "windows-evtx-json", "database-dump-sql",
        "database-select-export", "nmap-xml",
    ]
    assert properties["claim_class"]["enum"] == [
        "all", "observed", "matched", "inferred", "unknown"
    ]
    assert tool.inputSchema.get("required") == ["evidence_path"]


def test_mcp_run_evidence_assessment_tool_schema_is_bounded_and_read_only(tmp_path):
    from integrations.mcp_server import Workspace, create_server

    server = create_server(Workspace(tmp_path))
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    tool = tools["run_evidence_assessment"]
    assert tool.inputSchema["type"] == "object"
    properties = tool.inputSchema["properties"]
    assert set(properties) == {"inventory_path", "flow_path", "flow_format", "detail"}
    assert properties["flow_format"]["enum"] == ["suricata-eve", "zeek-json"]
    assert properties["detail"]["enum"] == ["summary", "full"]
    assert tool.inputSchema.get("required") == ["inventory_path"]


def test_endpoint_inventory_mcp_result_preserves_canonical_digest(tmp_path):
    import json

    from engine.endpoint_inventory import inventory_digest, normalize_endpoint_inventory
    from integrations.mcp_server import Workspace

    fixture = ROOT / "tests" / "fixtures" / "endpoint_inventory_read_only.json"
    raw = json.loads(fixture.read_text(encoding="utf-8"))
    workspace = Workspace(tmp_path)
    validation = workspace.validate_endpoint_inventory(raw)
    assert validation["schema"] == "cds.endpoint-inventory-result/1"
    assert validation["inventory"]["digest"]["sha256"] == inventory_digest(validation["inventory"])
    assert normalize_endpoint_inventory(validation["inventory"])["digest"] == validation["inventory"]["digest"]

    target = tmp_path / "inventory.json"
    target.write_text(json.dumps(raw), encoding="utf-8")
    loaded = workspace.load_endpoint_inventory("inventory.json")
    assert loaded["source"]["workspace_relative_path"] == "inventory.json"
    assert loaded["inventory"]["digest"]["sha256"] == inventory_digest(loaded["inventory"])
    assert "workspace_relative_path" not in loaded["inventory"]["provenance"]


def test_new_mcp_read_tools_are_audited(tmp_path, monkeypatch):
    import json

    from integrations.mcp_server import Workspace

    workspace = Workspace(tmp_path)
    calls = []
    monkeypatch.setattr(
        workspace, "record_tool_audit",
        lambda tool, **kwargs: calls.append((tool, kwargs)),
    )
    fixture = ROOT / "tests" / "fixtures" / "endpoint_inventory_read_only.json"
    raw = json.loads(fixture.read_text(encoding="utf-8"))
    workspace.validate_endpoint_inventory(raw)
    inventory_path = tmp_path / "inventory.json"
    inventory_path.write_text(json.dumps(raw), encoding="utf-8")
    workspace.load_endpoint_inventory("inventory.json")
    assert [entry[0] for entry in calls] == [
        "validate_endpoint_inventory", "load_endpoint_inventory"
    ]


def test_mcp_remediation_surface_cannot_forge_approvals_or_execution(tmp_path):
    from datetime import datetime, timedelta, timezone

    from integrations.mcp_server import Workspace

    workspace = Workspace(tmp_path)
    proposal = {
        "contract": "cds.remediation-proposal/1",
        "proposal_id": "mcp-proposal",
        "action": {"kind": "illustrative"},
        "preconditions": ["scope was reviewed"],
        "postconditions": ["operator verifies outcome"],
        "rollback": {"kind": "manual-review-only"},
        "expires_at": (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat(),
    }
    created = workspace.create_remediation_proposal(proposal)
    assert created["state"] == "proposed"
    reviewed = workspace.transition_remediation_proposal(
        "mcp-proposal", "review", {"reviewer_ref": "review-ref"}
    )
    assert reviewed["state"] == "reviewed"
    pending = workspace.transition_remediation_proposal("mcp-proposal", "request_confirmation_1")
    assert pending["state"] == "confirmation_1_pending"
    forged = workspace.transition_remediation_proposal(
        "mcp-proposal", "record_confirmation_1",
        {"confirmation_id": "fake", "actor_ref": "operator"},
    )
    assert "error" in forged
    assert forged["error"]["code"] == "REMEDIATION_PROPOSAL_TRANSITION_FAILED"
    assert workspace.transition_remediation_proposal(
        "mcp-proposal", "begin_execution"
    )["error"]["code"] == "REMEDIATION_PROPOSAL_TRANSITION_FAILED"



def test_new_defensive_tools_have_no_arbitrary_execution_inputs(tmp_path):
    from integrations.mcp_server import Workspace, create_server

    server = create_server(Workspace(tmp_path))
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    forbidden = {"shell", "argv", "command", "exec", "executable", "subprocess", "credential"}
    for name in (
        "lookup_virustotal_hash", "validate_endpoint_inventory", "load_endpoint_inventory",
        "plan_defensive_workflow", "run_defensive_workflow", "control_defensive_workflow",
        "create_remediation_proposal", "transition_remediation_proposal",
    ):
        assert not forbidden.intersection(tools[name].inputSchema["properties"])
    assert set(tools["lookup_virustotal_hash"].inputSchema["properties"]) == {
        "scope", "target", "approval_id"
    }
    assert tools["control_defensive_workflow"].inputSchema["properties"]["action"]["enum"] == [
        "pause", "cancel", "checkpoint"
    ]
    assert tools["transition_remediation_proposal"].inputSchema["properties"]["action"]["enum"] == [
        "review", "request_confirmation_1", "request_confirmation_2", "cancel", "expire"
    ]
