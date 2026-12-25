"""SafetyGate tests: allowlist, twin binding, kill-switch, rate limiting."""

from __future__ import annotations

import pytest

from engine.execution.safety import (
    Action,
    ActionType,
    KillSwitchTriggered,
    SafetyGate,
    SafetyViolation,
)

ALLOWED = Action(type=ActionType.READ_TWIN_STATE, description="read inventory", detail={})


def test_gate_accepts_allowlisted_action(minimal_twin):
    gate = SafetyGate(minimal_twin)
    gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)


def test_gate_rejects_missing_target_identity(minimal_twin):
    # A missing target identity means the caller never declared WHICH twin it
    # believes it is addressing; the gate must fail closed instead of assuming
    # its own binding (plan Phase 1: SafetyGate requires a target twin ID in
    # all API calls).
    gate = SafetyGate(minimal_twin)
    with pytest.raises(SafetyViolation, match="missing target twin identity"):
        gate.validate(ALLOWED, target_twin_id=None)  # type: ignore[arg-type]
    with pytest.raises(SafetyViolation, match="missing target twin identity"):
        gate.validate(ALLOWED, target_twin_id="")
    with pytest.raises(SafetyViolation, match="missing target twin identity"):
        gate.execute(ALLOWED, lambda: 1, target_twin_id=None)  # type: ignore[arg-type]


def test_gate_refuses_undeclared_simulation():
    from twin.models import DigitalTwin

    twin = DigitalTwin.from_dict(
        {
            "meta": {"name": "Not Sim", "simulation": True},
            "zones": [{"id": "Z", "kind": "OT"}],
            "assets": [{"id": "A", "type": "PLC", "zone": "Z"}],
        }
    )
    # forge a "not simulation" twin to test the gate guard directly
    object.__setattr__(twin.meta, "simulation", False)
    with pytest.raises(SafetyViolation, match="not declared as a simulation"):
        SafetyGate(twin)


def test_unknown_action_type_rejected(minimal_twin):
    gate = SafetyGate(minimal_twin)
    with pytest.raises(SafetyViolation, match="not in the allowlist"):
        gate.validate(
            Action(type="run_exploit", description="x", detail={}),  # type: ignore[arg-type]
            target_twin_id=minimal_twin.meta.id,
        )


def test_twin_binding_enforced(minimal_twin):
    gate = SafetyGate(minimal_twin)
    with pytest.raises(SafetyViolation, match="twin binding"):
        gate.validate(ALLOWED, target_twin_id="some-other-twin")


def test_kill_switch_env(minimal_twin, monkeypatch):
    monkeypatch.setenv("CDS_KILL", "1")
    gate = SafetyGate(minimal_twin)
    with pytest.raises(KillSwitchTriggered):
        gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)


def test_kill_switch_file(minimal_twin, tmp_path):
    (tmp_path / "KILL_SWITCH").write_text("stop")
    gate = SafetyGate(minimal_twin, workdir=tmp_path)
    with pytest.raises(KillSwitchTriggered):
        gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)


def test_rate_limit(minimal_twin):
    gate = SafetyGate(minimal_twin, max_actions_per_second=3)
    for _ in range(3):
        gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)
    with pytest.raises(SafetyViolation, match="rate limit"):
        gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)


def test_total_budget(minimal_twin):
    gate = SafetyGate(minimal_twin, max_actions_total=2)
    gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)
    gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)
    with pytest.raises(SafetyViolation, match="budget"):
        gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)


def test_execute_returns_result_and_audits(minimal_twin, tmp_path):
    from engine.execution.audit import AuditLog, verify_audit_log

    audit = AuditLog(tmp_path / "audit.jsonl")
    gate = SafetyGate(minimal_twin, audit=audit)
    result = gate.execute(ALLOWED, lambda: 42, target_twin_id=minimal_twin.meta.id)
    assert result == 42
    audit.close()
    ok, msg = verify_audit_log(tmp_path / "audit.jsonl")
    assert ok, msg


def test_rate_limit_is_clock_driven_not_wall_clock_dependent(minimal_twin):
    # The rate window follows the injected clock: advancing it deterministically
    # proves the limiter logic instead of racing real time.
    now = [0.0]
    gate = SafetyGate(minimal_twin, max_actions_per_second=3, clock=lambda: now[0])
    for _ in range(3):
        gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)
    with pytest.raises(SafetyViolation, match="rate limit"):
        gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)
    now[0] += 1.1  # window slides; the same burst is allowed again
    gate.validate(ALLOWED, target_twin_id=minimal_twin.meta.id)
