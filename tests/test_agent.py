"""End-to-end orchestrator tests (v0.2 semantics)."""

from __future__ import annotations

import json
from types import SimpleNamespace

from engine.orchestrator.agent import Orchestrator
from engine.orchestrator.simulate import SimulatedTechnique, evaluate_detection
from engine.reporting.models import build_assessment
from twin.models import Monitoring


def _run(twin, kb, tmp_path, **kwargs):
    orchestrator = Orchestrator(
        twin=twin,
        kb=kb,
        report_dir=tmp_path / "report",
        **kwargs,
    )
    return orchestrator.run()


def test_full_assessment_water_lab(water_twin, knowledge, tmp_path):
    result = _run(water_twin, knowledge, tmp_path)
    assert result.exit_code == 0
    ctx = result.context

    assert (tmp_path / "report" / "report.md").exists()
    assert (tmp_path / "report" / "report.json").exists()
    assert ctx.audit_verified is True
    # state effects were applied and cleanly reverted
    assert sum(len(t.state_deltas) for t in ctx.technique_results) > 0
    assert ctx.reverted_cleanly is True

    ids = {f.id for f in ctx.findings}
    assert any(i.startswith("P-CONF-001") for i in ids)
    assert "P-NET-002" in ids
    assert len(ctx.technique_results) >= 12
    tech_ids = {t.technique_id for t in ctx.technique_results}
    assert "T0835" in tech_ids  # Manipulate I/O Image (successor of the revoked T0856)
    assert "T0832" in tech_ids  # view manipulation simulated
    assert "T1694" in tech_ids  # insecure credentials entry technique
    susceptible = [m for m in ctx.malware_results if m.susceptibility in ("partial", "full")]
    assert susceptible


def test_water_lab_paths_are_dmz_brokered_not_direct(water_twin, knowledge, tmp_path):
    """Every IT->OT path in the water lab transits the DMZ: P-NET-001 must NOT fire."""
    result = _run(water_twin, knowledge, tmp_path)
    ids = {f.id for f in result.context.findings}
    assert "P-NET-001" not in ids          # no direct path exists
    assert "P-NET-003" in ids              # DMZ-brokered finding does
    assessment = build_assessment(result.context, tool_version="test")
    assert assessment["executive_summary"]["attack_paths_it_to_ot_direct"] == 0
    assert assessment["executive_summary"]["attack_paths_it_to_ot_via_dmz"] >= 2


def test_duplicate_vulns_are_merged_not_repeated(water_twin, knowledge, tmp_path):
    result = _run(water_twin, knowledge, tmp_path)
    ctx = result.context
    ids = {f.id for f in ctx.findings}
    assert "VULN:VUL-MODBUS-NOAUTH" not in ids
    assert "VULN:VUL-DEFAULT-CREDS" not in ids
    merged = {m["vuln"] for m in ctx.merged_vulns}
    assert {"VUL-MODBUS-NOAUTH", "VUL-DEFAULT-CREDS", "VUL-FIRMWARE-EOL"} <= merged
    # corroboration evidence landed on the probe findings
    p_conf_001 = next(f for f in ctx.findings if f.id == "P-CONF-001:PLC-01")
    assert any("VUL-MODBUS-NOAUTH" in e for e in p_conf_001.evidence)


def test_chains_built_with_path_evidence(water_twin, knowledge, tmp_path):
    result = _run(water_twin, knowledge, tmp_path)
    chains = result.context.chains
    assert chains
    entry_chains = [c for c in chains if c.entry_technique == "T0859"]
    assert entry_chains  # valid accounts entry chain exists
    chain = entry_chains[0]
    assert chain.path_assets[0] in chain.entry_assets
    assert chain.evidence  # model evidence strings present
    # chain roles come from the KB, not from hardcoded ID lists
    entry_roles = {t.id for t in knowledge.techniques.values() if t.chain_role == "entry"}
    assert all(c.entry_technique in entry_roles for c in chains)


def test_assessment_json_structure(water_twin, knowledge, tmp_path):
    _run(water_twin, knowledge, tmp_path)
    data = json.loads((tmp_path / "report" / "report.json").read_text())
    assert data["report_schema"] == "cyber-defense-skills.v0.3"
    assert data["tool"]["name"] == "cyber-defense-skills"
    assert data["scope"]["simulation_only"] is True
    assert data["executive_summary"]["attack_paths_to_safety"] >= 1
    assert data["executive_summary"]["state_effects_applied"] > 0
    assert data["executive_summary"]["state_reverted_cleanly"] is True
    assert data["audit"]["chain_verified"] is True
    assert len(data["audit"]["head_hash"]) == 64
    # AI disclosure present and honest
    assert data["ai_disclosure"]["mode"] == "deterministic"
    assert data["ai_disclosure"]["status"] == "not_requested"
    # detection entries carry per-sensor detail
    tech = data["simulated_techniques"][0]
    det = tech["detection"][0]
    assert "sensors_needed" in det and "sensors_available" in det and "detected_by" in det


def test_markdown_contains_expected_sections(water_twin, knowledge, tmp_path):
    _run(water_twin, knowledge, tmp_path)
    md = (tmp_path / "report" / "report.md").read_text()
    for section in (
        "# Cyber Defense Skills - OT Attack Simulation Assessment",
        "## 1. Executive summary",
        "## 3. AI disclosure",
        "## 4. Findings",
        "## 5. Protocol posture (catalog)",
        "## 6. Attack paths",
        "## 7. Attack chains",
        "## 8. Simulated techniques",
        "## 9. Malware pathology comparison",
        "## 10. Purple-team summary",
        "## 11. Prioritized recommendations",
        "SIMULATION-ONLY ASSESSMENT",
        "State changes applied to the twin",
    ):
        assert section in md, section


def test_detection_is_sensor_aware(water_twin, knowledge, tmp_path):
    """Program-change and view-spoofing techniques are NOT detected by
    network_ids alone: each is an honest gap naming the exact missing sensor.

    Regression guard (TQ-3): the previous version asserted these on the
    substation twin behind ``if T0889 in by_id`` guards that never fired -
    neither technique's preconditions match any substation asset, so the
    whole test body was vacuously skipped. The water lab does match both
    (PLC-02 accepts remote logic download; HMI-01 has spoofable display
    values), and membership is now asserted unconditionally.
    """
    result = _run(water_twin, knowledge, tmp_path)
    ctx = result.context
    by_id = {t.technique_id: t for t in ctx.technique_results}
    assert "T0889" in by_id, "T0889 must remain applicable to the water lab (PLC-02)"
    t0889 = by_id["T0889"].detection
    assert t0889, "T0889 must produce detection outcomes for its matched assets"
    for outcome in t0889:
        assert outcome.detected is False
        assert "program_change_audit" in outcome.missing_sensors
    assert "T0832" in by_id, "T0832 must remain applicable to the water lab (HMI-01)"
    t0832 = by_id["T0832"].detection
    assert t0832, "T0832 must produce detection outcomes for its matched assets"
    for outcome in t0832:
        assert outcome.detected is False
        assert "process_anomaly" in outcome.missing_sensors


def test_water_lab_ot_zone_is_a_detection_gap(water_twin, knowledge, tmp_path):
    """Z-OT declares no sensors: techniques there must be honest gaps."""
    result = _run(water_twin, knowledge, tmp_path)
    by_id = {t.technique_id: t for t in result.context.technique_results}
    assert "T0835" in by_id
    for d in by_id["T0835"].detection:
        assert d.detected is False
        assert d.sensors_available == ()
        assert "protocol_logging" in d.missing_sensors


def test_fail_on_high_exit_code(water_twin, knowledge, tmp_path):
    result = _run(water_twin, knowledge, tmp_path, fail_on="high")
    assert result.exit_code == 2


def test_llm_not_configured_is_disclosed_not_silent(water_twin, knowledge, tmp_path, monkeypatch):
    monkeypatch.delenv("CDS_LLM_BASE_URL", raising=False)
    result = _run(water_twin, knowledge, tmp_path, planner="llm")
    assessment = build_assessment(result.context, tool_version="test")
    ai = assessment["ai_disclosure"]
    assert ai["mode"] == "llm"
    assert ai["status"] == "not_configured"
    assert "not configured" in ai["statement"].lower()


def test_kill_switch_aborts_mid_run(water_twin, knowledge, tmp_path, monkeypatch):
    monkeypatch.setenv("CDS_KILL", "1")
    result = _run(water_twin, knowledge, tmp_path)
    assert result.exit_code == 3
    assert result.context.aborted_reason
    assert "kill switch" in result.context.aborted_reason.lower()


def test_minimal_lab_smoke(minimal_twin, knowledge, tmp_path):
    result = _run(minimal_twin, knowledge, tmp_path)
    assert result.exit_code == 0
    assert (tmp_path / "report" / "report.md").exists()


def test_unexpected_failure_after_mutation_recovers_state(
    water_twin, knowledge, tmp_path, monkeypatch
):
    """An exception after a simulated mutation must not leave the twin dirty."""
    from engine.orchestrator.agent import Orchestrator

    asset_id = next(
        asset.id for asset in water_twin.assets.values() if asset.type in ("PLC", "RTU")
    )

    def fail_after_mutation(self, step, ctx):
        ctx.state.apply("TEST-FAILURE", "change_mode", asset_id, {"mode": "PROGRAM"})
        raise RuntimeError("injected failure after mutation")

    monkeypatch.setattr(Orchestrator, "_dispatch", fail_after_mutation)
    result = _run(water_twin, knowledge, tmp_path)

    assert result.exit_code == 3
    assert result.context.aborted_reason == "execution error: RuntimeError"
    assert result.context.reverted_cleanly is True
    assert result.context.audit_verified is True
    assert result.context.state.asset_state(asset_id).mode == "RUN"


def _sensor_test_twin(*enabled_sensors):
    enabled = set(enabled_sensors)
    monitoring = Monitoring(
        network_ids="network_ids" in enabled,
        protocol_logging="protocol_logging" in enabled,
        program_change_audit="program_change_audit" in enabled,
        process_anomaly="process_anomaly" in enabled,
        sis_monitoring="sis_monitoring" in enabled,
    )
    return SimpleNamespace(
        assets={"ASSET-1": SimpleNamespace(zone="ZONE-1")},
        zones={"ZONE-1": SimpleNamespace(id="ZONE-1", monitoring=monitoring)},
    )


def test_detection_requires_every_declared_sensor_class():
    technique = SimpleNamespace(
        detection_sensors=("network_ids", "program_change_audit")
    )
    twin = _sensor_test_twin("network_ids")

    outcome = evaluate_detection(technique, "ASSET-1", twin)

    assert outcome.detected is False
    assert outcome.sensors_available == ("network_ids",)
    assert outcome.detected_by == ()
    assert outcome.missing_sensors == ("program_change_audit",)
    simulated = SimulatedTechnique(
        technique_id="TEST-SENSORS",
        name="Mixed sensor coverage",
        tactic="test",
        matched_assets=("ASSET-1",),
        steps=(),
        effects=(),
        state_deltas=(),
        skipped_effects=(),
        impact_categories=(),
        detection=(outcome,),
        mitigations=(),
        references=(),
    )
    assert simulated.detection_gaps == 1
    assert simulated.detected_count == 0


def test_detection_is_covered_when_all_declared_sensor_classes_are_enabled():
    technique = SimpleNamespace(
        detection_sensors=("network_ids", "program_change_audit")
    )
    twin = _sensor_test_twin("network_ids", "program_change_audit")

    outcome = evaluate_detection(technique, "ASSET-1", twin)

    assert outcome.detected is True
    assert outcome.detected_by == (
        "network_ids",
        "program_change_audit",
    )
    assert outcome.missing_sensors == ()


def test_detection_without_any_required_sensor_is_a_gap():
    technique = SimpleNamespace(
        detection_sensors=("network_ids", "program_change_audit")
    )
    twin = _sensor_test_twin()

    outcome = evaluate_detection(technique, "ASSET-1", twin)

    assert outcome.detected is False
    assert outcome.sensors_available == ()
    assert outcome.missing_sensors == (
        "network_ids",
        "program_change_audit",
    )


def test_detection_with_no_declared_sensor_requirements_is_not_covered():
    technique = SimpleNamespace(detection_sensors=())
    twin = _sensor_test_twin(
        "network_ids",
        "protocol_logging",
        "program_change_audit",
        "process_anomaly",
        "sis_monitoring",
    )

    outcome = evaluate_detection(technique, "ASSET-1", twin)

    assert outcome.detected is False
    assert outcome.sensors_needed == ()
    assert outcome.missing_sensors == ()
    simulated = SimulatedTechnique(
        technique_id="TEST-NO-SENSORS",
        name="Undefined sensor coverage",
        tactic="test",
        matched_assets=("ASSET-1",),
        steps=(),
        effects=(),
        state_deltas=(),
        skipped_effects=(),
        impact_categories=(),
        detection=(outcome,),
        mitigations=(),
        references=(),
    )
    assert simulated.detection_gaps == 1
    assert simulated.detected_count == 0
