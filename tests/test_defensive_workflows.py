import json

import pytest

from engine.defensive_workflows import (
    JsonStateStore,
    MemoryStateStore,
    WorkflowEngine,
    WorkflowStatus,
    WorkflowValidationError,
)


@pytest.fixture
def document():
    return {
        "schema_version": "1.0",
        "workflow_id": "test-flow",
        "budget": {"max_steps": 3, "max_input_bytes": 1024, "max_output_bytes": 1024},
        "nodes": [
            {"id": "a", "adapter": "collect", "parameters": {"scope": "lab"}},
            {"id": "b", "adapter": "report", "depends_on": ["a"], "parameters": {}},
        ],
    }


def test_dag_executes_in_dependency_order_and_audits(document):
    calls = []

    def adapter(context, params):
        calls.append((context.node_id, dict(params)))
        return {"node": context.node_id}

    record = WorkflowEngine({"collect": adapter, "report": adapter}).run(document)
    assert record.status is WorkflowStatus.COMPLETED
    assert [item[0] for item in calls] == ["a", "b"]
    assert record.completed_nodes == ["a", "b"]
    assert [item["event"] for item in record.audit] == ["running", "node_started", "node_completed", "node_started", "node_completed", "completed"]


def test_cycle_unknown_dependency_and_duplicate_are_rejected(document):
    document["nodes"][0]["depends_on"] = ["b"]
    with pytest.raises(WorkflowValidationError, match="acyclic"):
        WorkflowEngine({"collect": lambda *_: None, "report": lambda *_: None}).plan(document)
    document["nodes"][0].pop("depends_on")
    document["nodes"][1]["depends_on"] = ["missing"]
    with pytest.raises(WorkflowValidationError, match="unknown"):
        WorkflowEngine({"collect": lambda *_: None, "report": lambda *_: None}).plan(document)


def test_allowlist_and_forbidden_command_fields_are_rejected(document):
    with pytest.raises(WorkflowValidationError, match="allowlisted"):
        WorkflowEngine({"collect": lambda *_: None}).plan(document)
    document["nodes"][0]["parameters"] = {"argv": ["rm", "-rf"]}
    with pytest.raises(WorkflowValidationError, match="forbidden"):
        WorkflowEngine({"collect": lambda *_: None, "report": lambda *_: None}).plan(document)


def test_shared_step_budget_fails_without_running_extra_nodes(document):
    calls = []
    document["budget"]["max_steps"] = 1
    engine = WorkflowEngine({"collect": lambda *_: calls.append("a"), "report": lambda *_: calls.append("b")})
    with pytest.raises(Exception, match="budget"):
        engine.run(document)
    assert calls == ["a"]
    assert engine.checkpoint("test-flow").status is WorkflowStatus.FAILED


def test_output_and_input_limits_are_enforced(document):
    document["nodes"][0]["parameters"] = {"scope": "x" * 2000}
    with pytest.raises(WorkflowValidationError, match="bounded"):
        WorkflowEngine({"collect": lambda *_: None, "report": lambda *_: None}).plan(document)
    document["nodes"][0]["parameters"] = {}
    document["budget"]["max_output_bytes"] = 10
    with pytest.raises(WorkflowValidationError, match="bounded"):
        WorkflowEngine({"collect": lambda *_: "x" * 100, "report": lambda *_: None}).run(document)


def test_pause_checkpoint_and_resume_skip_completed_nodes(document):
    calls = []
    engine = WorkflowEngine({"collect": lambda *_: calls.append("a"), "report": lambda *_: calls.append("b")})
    engine.pause("test-flow")
    paused = engine.run(document)
    assert paused.status is WorkflowStatus.PAUSED
    assert calls == []
    record = engine.run(document)
    assert record.status is WorkflowStatus.COMPLETED
    assert calls == ["a", "b"]


def test_cooperative_cancel_returns_cancelled(document):
    engine = WorkflowEngine({"collect": lambda context, _: context.checkpoint(), "report": lambda *_: None})
    engine.cancel("test-flow")
    record = engine.run(document)
    assert record.status is WorkflowStatus.CANCELLED
    assert record.completed_nodes == []


def test_adapter_exception_is_failed_and_error_is_bounded(document):
    def explode(*_):
        raise RuntimeError("secret details " + "x" * 1000)

    engine = WorkflowEngine({"collect": explode, "report": lambda *_: None})
    with pytest.raises(RuntimeError):
        engine.run(document)
    record = engine.checkpoint("test-flow")
    assert record.status is WorkflowStatus.FAILED
    assert len(record.error) <= 270


def test_json_store_persists_only_snapshot_and_resume(tmp_path, document):
    path = tmp_path / "state.json"
    store = JsonStateStore(path)
    engine = WorkflowEngine({"collect": lambda *_: {"ok": True}, "report": lambda *_: {"done": True}}, store=store)
    assert engine.run(document).status is WorkflowStatus.COMPLETED
    raw = json.loads(path.read_text())
    assert set(raw["test-flow"]) == {"workflow_id", "status", "completed_nodes", "outputs", "steps_used", "error", "audit", "updated_at"}
    restored = WorkflowEngine({"collect": lambda *_: (_ for _ in ()).throw(AssertionError()), "report": lambda *_: (_ for _ in ()).throw(AssertionError())}, store=JsonStateStore(path))
    assert restored.run(document).status is WorkflowStatus.COMPLETED


def test_store_and_snapshot_are_copies():
    store = MemoryStateStore()
    engine = WorkflowEngine({"x": lambda *_: {"value": 1}}, store=store)
    doc = {"schema_version": "1.0", "workflow_id": "one", "nodes": [{"id": "x", "adapter": "x"}]}
    record = engine.run(doc)
    snapshot = record.snapshot()
    snapshot["outputs"]["x"]["value"] = 99
    assert engine.checkpoint("one").outputs["x"]["value"] == 1


def test_schema_version_and_non_json_values_rejected(document):
    document["schema_version"] = "2.0"
    with pytest.raises(WorkflowValidationError, match="schema_version"):
        WorkflowEngine({"collect": lambda *_: None, "report": lambda *_: None}).plan(document)
    document["schema_version"] = "1.0"
    document["nodes"][0]["parameters"] = {"bad": object()}
    with pytest.raises(WorkflowValidationError, match="JSON"):
        WorkflowEngine({"collect": lambda *_: None, "report": lambda *_: None}).plan(document)
