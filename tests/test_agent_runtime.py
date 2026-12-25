# ruff: noqa: E701, E702, E731
import pytest

from engine.agent.adapters import TwinScenarioAdapter
from engine.agent.runtime import ActionResult, ScenarioRunner
from engine.agent.scenario import Scenario, ScenarioNode
from engine.execution.safety import SafetyGate


def _runner(twin, adapter=None):
    return ScenarioRunner(
        adapter or TwinScenarioAdapter(twin),
        safety_gate=SafetyGate(twin),
    )


def scenario():
    return Scenario("test", 1, "Test", "Test", "inventory", 5, {
        "inventory": ScenarioNode("inventory", "observe", "Observe", {},
            ({"when": {"path": "facts.protocol", "op": "eq", "value": "modbus-tcp"}, "next": "check"},), "done"),
        "check": ScenarioNode("check", "check", "Check", {"check": "asset_inventory"}, (), None, True),
        "done": ScenarioNode("done", "observe", "Done", {}, (), None, True)})


def test_runner_branch_evidence_and_recovery(minimal_twin, monkeypatch):
    adapter = TwinScenarioAdapter(minimal_twin)
    monkeypatch.setattr(
        adapter, "observe",
        lambda _params: ActionResult("ok", {"protocol": "modbus-tcp"}, ({"source": "fake"},), "observed"),
    )
    monkeypatch.setattr(
        adapter, "execute",
        lambda _action, _params: ActionResult("ok", {"checked": True}, summary="check"),
    )
    result = _runner(minimal_twin, adapter).run(scenario())
    assert result.status == "completed" and result.terminal_reached
    assert [item.node_id for item in result.evidence] == ["inventory", "check"]
    assert result.evidence[0].branch_taken == "check"
    assert result.recovery_succeeded is True


def test_terminal_not_found_is_not_reported_as_completed(minimal_twin, monkeypatch):
    node = ScenarioNode("lookup", "observe", "Lookup", {}, (), None, True)
    not_found_scenario = Scenario(
        "not-found", 1, "Not Found", "No matching record", "lookup", 1, {"lookup": node}
    )
    adapter = TwinScenarioAdapter(minimal_twin)
    monkeypatch.setattr(
        adapter, "observe",
        lambda _params: ActionResult("not_found", summary="No matching item was found."),
    )
    result = _runner(minimal_twin, adapter).run(not_found_scenario)

    assert result.status == "inconclusive"
    assert result.terminal_reached is False
    assert result.errors == ("node 'lookup' returned not_found evidence",)
    assert len(result.evidence) == 1
    assert result.evidence[0].status == "not_found"


def test_handler_exception_is_recorded_and_recovers(minimal_twin, monkeypatch):
    adapter = TwinScenarioAdapter(minimal_twin)

    def fail(_params):
        raise RuntimeError("injected")

    monkeypatch.setattr(adapter, "observe", fail)
    result = _runner(minimal_twin, adapter).run(scenario())
    assert result.status == "failed"
    assert result.evidence[0].status == "error"
    assert result.recovery_succeeded


def test_recovery_failure_is_safety_failure(minimal_twin, monkeypatch):
    adapter = TwinScenarioAdapter(minimal_twin)
    monkeypatch.setattr(adapter, "recover", lambda: False)
    result = _runner(minimal_twin, adapter).run(scenario())
    assert result.status == "safety_failure"
    assert result.recovery_succeeded is False


def test_unregistered_action_blocked(minimal_twin):
    bad = Scenario("bad", 1, "Bad", "Bad", "x", 1, {
        "x": ScenarioNode("x", "shell", "not allowlisted", {}, (), None, True)
    })
    adapter = TwinScenarioAdapter(minimal_twin)
    result = _runner(minimal_twin, adapter).run(bad)
    assert result.status == "blocked"
    assert result.recovery_succeeded is True


def test_safety_gate_is_mandatory(minimal_twin):
    adapter = TwinScenarioAdapter(minimal_twin)
    with pytest.raises(TypeError):
        ScenarioRunner(adapter)
    with pytest.raises(TypeError, match="SafetyGate"):
        ScenarioRunner(adapter, safety_gate=None)


def test_safety_gate_subclasses_cannot_replace_the_gate(minimal_twin):
    class UnsafeGate(SafetyGate):
        def execute(self, action, fn, target_twin_id):
            return fn()

    with pytest.raises(TypeError, match="built-in SafetyGate"):
        ScenarioRunner(
            TwinScenarioAdapter(minimal_twin),
            safety_gate=UnsafeGate(minimal_twin),
        )


def test_caller_cannot_replace_a_registered_handler(minimal_twin):
    adapter = TwinScenarioAdapter(minimal_twin)

    def mutating_check(_adapter, _params):
        pytest.fail("caller-supplied handler must never be invoked")

    with pytest.raises(TypeError):
        ScenarioRunner(
            adapter,
            {"check": mutating_check},
            safety_gate=SafetyGate(minimal_twin),
        )


def test_scenario_runner_rejects_a_caller_supplied_adapter(minimal_twin):
    class UntrustedAdapter:
        twin = minimal_twin

        def observe(self, _params):
            pytest.fail("untrusted adapter must never execute")

        def execute(self, _action, _params):
            pytest.fail("untrusted adapter must never execute")

        def recover(self):
            return True

    with pytest.raises(TypeError, match="TwinScenarioAdapter"):
        ScenarioRunner(UntrustedAdapter(), safety_gate=SafetyGate(minimal_twin))


def test_kill_switch_prevents_every_handler_execution(minimal_twin, monkeypatch):
    monkeypatch.setenv("CDS_KILL", "1")
    adapter = TwinScenarioAdapter(minimal_twin)
    calls = {"observe": 0, "execute": 0}

    def observe(_params):
        calls["observe"] += 1
        return ActionResult("ok")

    def execute(_action, _params):
        calls["execute"] += 1
        return ActionResult("ok")

    monkeypatch.setattr(adapter, "observe", observe)
    monkeypatch.setattr(adapter, "execute", execute)
    result = _runner(minimal_twin, adapter).run(scenario())

    assert result.status == "blocked"
    assert calls == {"observe": 0, "execute": 0}
    assert result.recovery_succeeded is True


def test_no_matching_branch_is_inconclusive(minimal_twin, monkeypatch):
    bad = Scenario("test", 1, "Test", "Test", "inventory", 5, {
        "inventory": ScenarioNode("inventory", "observe", "Observe", {},
            ({"when": {"path": "facts.protocol", "op": "eq", "value": "other"}, "next": "done"},), None),
        "done": ScenarioNode("done", "observe", "Done", {}, (), None, True)})
    adapter = TwinScenarioAdapter(minimal_twin)
    monkeypatch.setattr(
        adapter, "observe", lambda _params: ActionResult("ok", {"protocol": "modbus-tcp"})
    )
    result = _runner(minimal_twin, adapter).run(bad)
    assert result.status == "inconclusive" and not result.terminal_reached


def test_recovery_none_is_not_success(minimal_twin, monkeypatch):
    adapter = TwinScenarioAdapter(minimal_twin)
    monkeypatch.setattr(adapter, "recover", lambda: None)
    result = _runner(minimal_twin, adapter).run(scenario())
    assert result.status == "safety_failure"
    assert result.recovery_succeeded is False


def test_adapter_twin_must_match_safety_gate(minimal_twin, water_twin):
    adapter = TwinScenarioAdapter(water_twin)
    gate = SafetyGate(minimal_twin)
    result = ScenarioRunner(adapter, safety_gate=gate).run(scenario())
    assert result.status == "blocked"
    assert any("identity/simulation binding mismatch" in error for error in result.errors)
