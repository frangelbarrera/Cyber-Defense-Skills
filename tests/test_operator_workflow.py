from __future__ import annotations

import json
import multiprocessing
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

import pytest

from integrations import operator_workflow as workflow_module
from integrations.mcp_server import Workspace
from integrations.operator_authorization import create_approval, initialize, payload_digest
from integrations.operator_policy import load_policy
from integrations.operator_policy import main as policy_main
from integrations.operator_workflow import OperatorWorkflow, WorkflowError


def _scope() -> dict:
    return {
        "scope_id": "workflow-test",
        "mode": "read-only",
        "targets": ["127.0.0.1"],
        "allowed_ports": [9, 10],
        "max_seconds": 2,
        "max_concurrency": 1,
    }


def _policy(root: Path) -> None:
    source = root / "policy.json"
    source.write_text(json.dumps({
        "schema": "htm.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [9, 10],
        "allowed_paths": [str(root)],
        "asset_domains": [],
        "note": "test-only policy",
    }), encoding="utf-8")
    assert policy_main(["--workspace", str(root), "set", str(source)]) == 0


def _signed_scope(root: Path, scope: dict, plan: dict, candidate_id: str) -> dict:
    initialize(root, "correct horse battery")
    candidate = next(item for item in plan["candidates"] if item["candidate_id"] == candidate_id)
    policy = load_policy(root)
    assert policy is not None
    payload = {
        "policy_digest": payload_digest(policy),
        "scope_digest": candidate["scope_digest"],
        "adapter": "network",
        "operation": "discover_endpoints",
        "target": candidate["target"],
        "port": candidate["port"],
        "transport": "tcp-connect",
    }
    token = create_approval(
        root, payload, "correct horse battery", "AUTHORIZE", "AUTHORIZE"
    )
    return dict(scope, authorization_id=token["approval_id"])


def _claim_in_process(arguments: tuple[str, str, str]) -> str:
    workspace, workflow_id, candidate_id = arguments
    try:
        OperatorWorkflow(workspace).claim(workflow_id, candidate_id)
        return "claimed"
    except WorkflowError as exc:
        return exc.code


def test_planning_only_creates_questions_and_never_accesses_targets(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    monkeypatch.setattr("integrations.mcp_server._discover_endpoints", lambda _scope: (_ for _ in ()).throw(AssertionError("planned")))
    result = workspace.operator_plan_workflow("demo", _scope())
    assert len(result["candidates"]) == 2
    assert all(item["accessed"] is False for item in result["candidates"])
    assert all(item["status"] == "pending" for item in result["questions"])


def test_signed_authorization_is_required_and_single_use(tmp_path, monkeypatch):
    _policy(tmp_path)
    workspace = Workspace(tmp_path)
    monkeypatch.setattr("integrations.mcp_server._discover_endpoints", lambda _scope: {
        "status": "ok", "results": [], "counts": {"open": 0, "closed": 0, "timeout": 0},
        "truncated": False, "addresses_considered": 1, "ports_considered": 1,
    })
    scope = _scope()
    plan = workspace.operator_plan_workflow("demo", scope)
    candidate_id = plan["candidates"][0]["candidate_id"]
    assert workspace.operator_execute_approved("demo", candidate_id, scope)["error"]["code"] == "APPROVAL_REQUIRED"
    workspace.operator_decide_workflow("demo", candidate_id, "approve")
    assert workspace.operator_execute_approved("demo", candidate_id, scope)["error"]["code"] == "AUTHORIZATION_REQUIRED"
    authorized_scope = _signed_scope(tmp_path, scope, plan, candidate_id)
    changed = dict(authorized_scope, allowed_ports=[10])
    assert workspace.operator_execute_approved("demo", candidate_id, changed)["error"]["code"] == "APPROVAL_SCOPE_MISMATCH"
    result = workspace.operator_execute_approved("demo", candidate_id, authorized_scope)
    assert result["status"] == "ok"
    assert result["security_assessment"]["status"] == "inconclusive"
    assert result["security_assessment"]["findings"] == []
    assert workspace.operator_execute_approved("demo", candidate_id, authorized_scope)["error"]["code"] == "APPROVAL_ALREADY_CONSUMED"


def test_tampered_candidate_target_is_rejected_before_authorization_or_collector(tmp_path, monkeypatch):
    _policy(tmp_path)
    workspace = Workspace(tmp_path)
    scope = _scope()
    plan = workspace.operator_plan_workflow("tamper-test", scope)
    candidate_id = plan["candidates"][0]["candidate_id"]
    workspace.operator_decide_workflow("tamper-test", candidate_id, "approve")
    workflow = OperatorWorkflow(tmp_path)
    path = workflow._path("tamper-test")
    data = json.loads(path.read_text(encoding="utf-8"))
    candidate = next(item for item in data["candidates"] if item["candidate_id"] == candidate_id)
    candidate["target"] = "10.9.8.7"
    path.write_text(json.dumps(data), encoding="utf-8")
    calls = []
    monkeypatch.setattr("integrations.mcp_server._discover_endpoints", lambda _: calls.append(True))

    result = workspace.operator_execute_approved("tamper-test", candidate_id, scope)
    assert result["error"]["code"] == "WORKFLOW_INVALID"
    assert calls == []
    assert not (tmp_path / "var" / "authorization" / "consumed").exists()


def test_rejected_objective_never_executes(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    monkeypatch.setattr("integrations.mcp_server._discover_endpoints", lambda _scope: (_ for _ in ()).throw(AssertionError("rejected")))
    scope = _scope()
    plan = workspace.operator_plan_workflow("demo", scope)
    candidate_id = plan["candidates"][0]["candidate_id"]
    workspace.operator_decide_workflow("demo", candidate_id, "reject", "server excluded by operator")
    assert workspace.operator_execute_approved("demo", candidate_id, scope)["error"]["code"] == "APPROVAL_REJECTED"


def test_workflow_claim_is_single_use_and_requires_approval(tmp_path):
    workflow = OperatorWorkflow(tmp_path)
    plan = workflow.plan("claim-test", _scope())
    candidate_id = plan["candidates"][0]["candidate_id"]
    with pytest.raises(WorkflowError, match="approval is required"):
        workflow.claim("claim-test", candidate_id)
    workflow.decide("claim-test", candidate_id, "approve")
    def attempt_claim():
        try:
            workflow.claim("claim-test", candidate_id)
            return "claimed"
        except WorkflowError as exc:
            return exc.code
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: attempt_claim(), range(2)))
    assert results.count("claimed") == 1
    assert results.count("APPROVAL_ALREADY_CONSUMED") == 1


def test_workflow_approval_expires_for_execute_and_claim(tmp_path, monkeypatch):
    workflow = OperatorWorkflow(tmp_path)
    scope = _scope()
    plan = workflow.plan("expiry-test", scope)
    candidate_id = plan["candidates"][0]["candidate_id"]
    decision = workflow.decide("expiry-test", candidate_id, "approve")["decisions"][candidate_id]
    monkeypatch.setattr(workflow_module.time, "time", lambda: decision["expires_at"])
    with pytest.raises(WorkflowError) as execute_error:
        workflow.execute("expiry-test", candidate_id, scope)
    assert execute_error.value.code == "APPROVAL_EXPIRED"
    with pytest.raises(WorkflowError) as claim_error:
        workflow.claim("expiry-test", candidate_id)
    assert claim_error.value.code == "APPROVAL_EXPIRED"


def test_legacy_approval_without_expiry_fails_closed(tmp_path):
    workflow = OperatorWorkflow(tmp_path)
    plan = workflow.plan("legacy-expiry", _scope())
    candidate_id = plan["candidates"][0]["candidate_id"]
    workflow.decide("legacy-expiry", candidate_id, "approve")
    path = workflow._path("legacy-expiry")
    data = json.loads(path.read_text(encoding="utf-8"))
    del data["decisions"][candidate_id]["expires_at"]
    path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(WorkflowError) as error:
        workflow.execute("legacy-expiry", candidate_id, _scope())
    assert error.value.code == "APPROVAL_EXPIRED"
    with pytest.raises(WorkflowError) as claim_error:
        workflow.claim("legacy-expiry", candidate_id)
    assert claim_error.value.code == "APPROVAL_EXPIRED"
    assert not (workflow.directory / "claims").exists()


def test_claim_fails_closed_if_claim_directory_cannot_be_synced(tmp_path, monkeypatch):
    workflow = OperatorWorkflow(tmp_path)
    plan = workflow.plan("sync-test", _scope())
    candidate_id = plan["candidates"][0]["candidate_id"]
    workflow.decide("sync-test", candidate_id, "approve")
    real_sync = workflow_module._fsync_directory

    def fail_claim_directory(path):
        if path.name == "claims":
            raise WorkflowError("WORKFLOW_DURABILITY_UNAVAILABLE", "injected sync failure")
        real_sync(path)

    monkeypatch.setattr(workflow_module, "_fsync_directory", fail_claim_directory)
    with pytest.raises(WorkflowError) as error:
        workflow.claim("sync-test", candidate_id)
    assert error.value.code == "WORKFLOW_DURABILITY_UNAVAILABLE"
    marker = workflow.directory / "claims" / f"sync-test-{workflow_module.digest(candidate_id)}.claim"
    assert marker.exists()


def test_workflow_claim_is_single_use_across_processes(tmp_path):
    workflow = OperatorWorkflow(tmp_path)
    plan = workflow.plan("process-claim", _scope())
    candidate_id = plan["candidates"][0]["candidate_id"]
    workflow.decide("process-claim", candidate_id, "approve")
    context = multiprocessing.get_context("fork")
    with ProcessPoolExecutor(max_workers=2, mp_context=context) as pool:
        results = list(pool.map(
            _claim_in_process,
            [(str(tmp_path), "process-claim", candidate_id)] * 2,
        ))
    assert results.count("claimed") == 1
    assert results.count("APPROVAL_ALREADY_CONSUMED") == 1


def test_http_head_requires_signed_exact_binding_and_consumes_once(tmp_path, monkeypatch):
    _policy(tmp_path)
    workspace = Workspace(tmp_path)
    scope = dict(_scope(), active_check=True, active_check_targets=["127.0.0.1"])
    initialize(tmp_path, "correct horse battery")
    binding = {**scope}
    approval_payload = {
        "policy_digest": payload_digest(load_policy(tmp_path)),
        "scope_digest": payload_digest(binding),
        "adapter": "network", "operation": "http-head", "target": "127.0.0.1",
        "port": 9, "method": "HEAD",
        "request_digest": payload_digest({"url": "http://127.0.0.1:9/"}),
    }
    token = create_approval(tmp_path, approval_payload, "correct horse battery", "AUTHORIZE", "AUTHORIZE")
    authorized = {**scope, "authorization_id": token["approval_id"]}
    calls = []
    monkeypatch.setattr("integrations.mcp_server._live_http_head", lambda _scope, _url: calls.append(_url) or {
        "status": "ok", "kind": "http-head", "observation": "http_response",
        "http_status": 204, "redirects_followed": 0, "body_read": False,
    })
    oversized_url = "http://127.0.0.1:9/" + "x" * 2048
    oversized_payload = {**approval_payload, "request_digest": payload_digest({"url": oversized_url})}
    oversized_token = create_approval(
        tmp_path, oversized_payload, "correct horse battery", "AUTHORIZE", "AUTHORIZE"
    )
    oversized_result = workspace.operator_http_head(
        {**scope, "authorization_id": oversized_token["approval_id"]},
        oversized_url, oversized_token["approval_id"],
    )
    assert oversized_result["error"]["code"] == "LIVE_URL_INVALID"
    assert not (tmp_path / "var" / "authorization" / "consumed" / f"{oversized_token['approval_id']}.json").exists()
    assert calls == []

    changed_url = workspace.operator_http_head(
        authorized, "http://127.0.0.1:9/other?x=1", token["approval_id"]
    )
    assert changed_url["error"]["code"] == "AUTH_BINDING_MISMATCH"
    assert calls == []
    assert workspace.operator_http_head(authorized, "http://127.0.0.1:9/", token["approval_id"])["http_status"] == 204
    replay = workspace.operator_http_head(authorized, "http://127.0.0.1:9/", token["approval_id"])
    assert replay["error"]["code"] == "AUTH_REPLAY"
    assert calls == ["http://127.0.0.1:9/"]


def test_http_head_rejects_out_of_scope_host_before_collector(tmp_path, monkeypatch):
    _policy(tmp_path)
    workspace = Workspace(tmp_path)
    initialize(tmp_path, "correct horse battery")
    scope = _scope()
    token = create_approval(tmp_path, {
        "policy_digest": payload_digest(load_policy(tmp_path)),
        "scope_digest": payload_digest(scope), "adapter": "network",
        "operation": "http-head", "target": "127.0.0.1", "port": 9, "method": "HEAD",
    }, "correct horse battery", "AUTHORIZE", "AUTHORIZE")
    monkeypatch.setattr("integrations.mcp_server._live_http_head", lambda *_: (_ for _ in ()).throw(AssertionError("collector called")))
    result = workspace.operator_http_head({**scope, "authorization_id": token["approval_id"]}, "http://localhost:9/", token["approval_id"])
    assert result["error"]["code"] == "SCOPE_TARGET_OUT_OF_SCOPE"


def test_http_head_requires_exact_active_target_approval_before_collector(tmp_path, monkeypatch):
    _policy(tmp_path)
    workspace = Workspace(tmp_path)
    initialize(tmp_path, "correct horse battery")
    scope = _scope()
    token = create_approval(tmp_path, {
        "policy_digest": payload_digest(load_policy(tmp_path)),
        "scope_digest": payload_digest(scope), "adapter": "network",
        "operation": "http-head", "target": "127.0.0.1", "port": 9, "method": "HEAD",
    }, "correct horse battery", "AUTHORIZE", "AUTHORIZE")
    calls = []
    monkeypatch.setattr("integrations.mcp_server._live_http_head", lambda *_: calls.append(True))
    result = workspace.operator_http_head({**scope, "authorization_id": token["approval_id"]}, "http://127.0.0.1:9/", token["approval_id"])
    assert result["error"]["code"] == "SCOPE_ACTIVE_DISCOVERY_APPROVAL_REQUIRED"
    assert calls == []
    assert not (tmp_path / "var" / "authorization" / "consumed" / f"{token['approval_id']}.json").exists()
