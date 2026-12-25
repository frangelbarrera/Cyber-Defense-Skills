"""Phase-2 integration tests: MAS inside the Orchestrator flow.

Covers mission §5: compatibility without MAS, embedded versioned section,
honest specialist coverage, intel missing/stale, audit chain and attestation
integrity, markdown rendering, tamper detection, no invented data and no
external calls. Timeout/cancellation semantics live in test_mas_scheduler.
"""
from __future__ import annotations

import hashlib
import json
import socket

import tests.conftest as conftest
from engine.execution.audit import verify_audit_log
from engine.kb import KnowledgeBase
from engine.orchestrator.agent import Orchestrator
from twin.adapters.yaml_loader import load_twin

WATER = conftest.WATER_LAB
ROOT = conftest.REPO_ROOT


def _run(tmp_path, *, multiagent=False, twin_source=None, monkeypatch=None):
    twin = load_twin(WATER)
    fingerprints = None
    if twin_source:
        from engine.assessment_manifest import fingerprint_inputs

        fingerprints = fingerprint_inputs([("simulation_twin", twin_source)])
    orchestrator = Orchestrator(
        twin=twin,
        kb=KnowledgeBase.load(ROOT / "knowledge"),
        report_dir=tmp_path,
        twin_source=twin_source,
        initial_input_fingerprints=fingerprints,
        multiagent=multiagent,
    )
    return orchestrator.run()


def _mas_section(report_path):
    report = json.loads(report_path.read_text(encoding="utf-8"))
    return report, report.get("multiagent")


def _audit_records(path):
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


# ------------------------------------------------- 1. compat without MAS
def test_orchestrator_without_mas_keeps_report_shape(tmp_path):
    result = _run(tmp_path / "off")
    report_path = tmp_path / "off" / "report.json"
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert "multiagent" not in report
    assert result.context.audit_verified is True
    assert result.exit_code in {0, 2, 3}


def test_orchestrator_exit_code_unchanged_by_mas(tmp_path):
    off = _run(tmp_path / "off")
    on = _run(tmp_path / "on", multiagent=True)
    assert on.exit_code == off.exit_code
    assert on.context.reverted_cleanly == off.context.reverted_cleanly


# ------------------------- 2/11/12. MAS section in JSON and Markdown
def test_mas_section_embedded_before_attestation(tmp_path):
    result = _run(tmp_path, multiagent=True)
    report, mas = _mas_section(tmp_path / "report.json")
    assert mas is not None
    for key in ("schema_version", "status", "complete", "specialist_coverage",
                "results", "objections", "not_covered", "disclosure",
                "limitations", "counters"):
        assert key in mas, key
    assert mas["schema_version"] == 1
    # Integrity: the JSON bytes match the audited report_written attestation.
    records = _audit_records(tmp_path / "audit-log.jsonl")
    written = [r for r in records if r["event"] == "report_written"]
    assert written and written[-1]["payload"]["report_sha256"] == hashlib.sha256(
        (tmp_path / "report.json").read_bytes()
    ).hexdigest()
    assert result.context.audit_verified is True


def test_mas_markdown_renders_coverage_and_limitations(tmp_path):
    _run(tmp_path, multiagent=True)
    md = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "## Multi-agent evaluation" in md
    assert "| Specialist | Disposition | Reason |" in md
    assert "Limitations" in md
    assert "Disclosure" in md


# ------------------------------------ 3/4/16. honest specialist coverage
def test_specialist_coverage_is_explicit_and_honest(tmp_path):
    _run(tmp_path, multiagent=True)
    _, mas = _mas_section(tmp_path / "report.json")
    coverage = mas["specialist_coverage"]
    assert set(coverage) == {"platforms", "evidence", "intelligence"}
    # The assess flow ingests no telemetry: evidence is not_applicable, and
    # that fact is VISIBLE rather than silently omitted.
    assert coverage["evidence"]["disposition"] == "not_applicable"
    assert coverage["platforms"]["disposition"] in {"completed", "partial"}
    # Claims never appear without evidence refs (nothing invented).
    counters = mas["counters"]
    assert counters["claims_unknown"] <= counters["claims_total"]
    for outcome in mas["results"]:
        for claim in (outcome.get("result") or {}).get("claims", []):
            if claim["epistemic_status"] != "unknown":
                assert claim["evidence_refs"]


def test_intel_index_missing_is_not_evaluable(tmp_path, monkeypatch):
    import engine.mas.integration as integration

    monkeypatch.setattr(integration, "intel_index_path_for", lambda: None)
    _run(tmp_path, multiagent=True)
    _, mas = _mas_section(tmp_path / "report.json")
    coverage = mas["specialist_coverage"]["intelligence"]
    assert coverage["disposition"] == "not_evaluable"
    assert "intel index" in coverage["reason"]
    assert mas["complete"] is False


def test_intel_index_stale_degrades_intelligence_to_partial(tmp_path, monkeypatch):
    import engine.mas.integration as integration
    import engine.mas.snapshot as snapshot_module

    fake_index = tmp_path / "stale-index.sqlite"
    fake_index.write_bytes(b"")  # exists as a file; never opened (stale gate)
    monkeypatch.setattr(integration, "intel_index_path_for", lambda: fake_index)
    monkeypatch.setattr(
        snapshot_module.IntelLocalIndex, "_check_stale", lambda self: True
    )
    _run(tmp_path, multiagent=True)
    _, mas = _mas_section(tmp_path / "report.json")
    coverage = mas["specialist_coverage"]["intelligence"]
    assert coverage["disposition"] == "partial"
    assert "intel_index_stale" in coverage["reason"] or mas["disclosure"]["intel_index"] == "stale"
    assert mas["complete"] is False


# ------------------------------------------------------- 14. audit chain
def test_mas_audit_events_are_in_the_single_chain(tmp_path):
    _run(tmp_path, multiagent=True)
    records = _audit_records(tmp_path / "audit-log.jsonl")
    mas_events = [r for r in records if r["event"].startswith("mas")]
    actors = {r["payload"].get("actor") for r in mas_events if "payload" in r}
    assert any(r["event"] == "mas:plan" for r in records)
    assert "mas:coordinator" in actors
    ok, message = verify_audit_log(tmp_path / "audit-log.jsonl")
    assert ok, message


# ----------------------------------- 7/8/9. degraded / failed / partial
def test_mas_internal_error_produces_failed_section_not_crash(tmp_path, monkeypatch):
    import engine.mas.integration as integration

    def boom(ctx, **kwargs):
        raise RuntimeError("mas exploded")

    monkeypatch.setattr(integration, "run_mas_for_context", boom)
    result = _run(tmp_path, multiagent=True)
    report, mas = _mas_section(tmp_path / "report.json")
    assert mas["status"] == "failed"
    assert mas["complete"] is False
    assert "mas exploded" in mas["error"]
    assert result.context.audit_verified is True


def test_high_objection_keeps_mas_incomplete(tmp_path, monkeypatch):
    """A high-severity objection keeps the MAS section incomplete."""
    import engine.mas.integration as integration
    from engine.mas.contracts import Claim, EvidenceRef, SpecialistResult

    real_factory = integration.MASCoordinator

    def factory(inputs, **kwargs):
        coordinator = real_factory(inputs, **kwargs)
        inner = coordinator._dispatch

        def dispatch(task, ctx):
            result = inner(task, ctx)
            if task.request.specialist_id != "platforms":
                return result
            claim = Claim(
                claim_id=f"{task.task_id}:cx",
                statement="asset observed in inventory",
                asset_ids=(task.request.scope_asset_ids[0],),
                epistemic_status="observed",
                confidence="medium",
                evidence_refs=(
                    EvidenceRef(
                        ref_type="cds.twin",
                        id=task.request.scope_asset_ids[0],
                        sha256="b" * 64,
                    ),
                ),
            )
            return SpecialistResult(
                task_id=result.task_id,
                specialist_id=result.specialist_id,
                engine_version=result.engine_version,
                status=result.status,
                claims=result.claims + (claim,),
                coverage=result.coverage,
                errors=result.errors,
                started_at=result.started_at,
                finished_at=result.finished_at,
            )

        coordinator._dispatch = dispatch  # type: ignore[method-assign]
        return coordinator

    monkeypatch.setattr(integration, "MASCoordinator", factory)
    _run(tmp_path, multiagent=True)
    _, mas = _mas_section(tmp_path / "report.json")
    assert any(o["objection_type"] == "overstatement" for o in mas["objections"])
    assert any(o["severity"] == "high" for o in mas["objections"])
    assert mas["complete"] is False


# ------------------------------- 13/15. manifest + tamper integrity
def test_manifest_fingerprints_unchanged_by_mas(tmp_path):
    """REAL verification (closure): the assessment manifest is present and
    self-consistent with MAS off AND on, its input fingerprints are identical
    (MAS adds no inputs), the whole report passes canonical-integrity
    verification in both runs, and each report's audited attestation covers
    the exact bytes written to disk."""
    from engine.assessment_manifest import (
        verify_manifest_digest,
        verify_report_integrity,
    )

    _run(tmp_path / "off", twin_source=WATER)
    _run(tmp_path / "on", multiagent=True, twin_source=WATER)
    reports = {}
    for name in ("off", "on"):
        report = json.loads(
            (tmp_path / name / "report.json").read_text(encoding="utf-8")
        )
        reports[name] = report
        manifest = report.get("assessment_manifest")
        assert isinstance(manifest, dict), name
        assert verify_manifest_digest(manifest) is True
        assert verify_report_integrity(report) is True
        roles = [entry["role"] for entry in manifest["inputs"]]
        assert roles == ["simulation_twin"]  # MAS adds no inputs
    # MAS neither adds nor alters fingerprints of the declared inputs.
    assert (
        reports["off"]["assessment_manifest"]["inputs"]
        == reports["on"]["assessment_manifest"]["inputs"]
    )
    # The audited attestation covers the exact bytes of BOTH reports.
    for name in ("off", "on"):
        records = _audit_records(tmp_path / name / "audit-log.jsonl")
        written = [r for r in records if r["event"] == "report_written"][-1]
        assert written["payload"]["report_sha256"] == hashlib.sha256(
            (tmp_path / name / "report.json").read_bytes()
        ).hexdigest()


def test_report_tampering_is_detected_by_attestation(tmp_path):
    _run(tmp_path, multiagent=True)
    report_path = tmp_path / "report.json"
    records = _audit_records(tmp_path / "audit-log.jsonl")
    written = [r for r in records if r["event"] == "report_written"][-1]
    original = report_path.read_bytes()
    assert written["payload"]["report_sha256"] == hashlib.sha256(original).hexdigest()
    report_path.write_bytes(original + b" ")
    tampered = hashlib.sha256(report_path.read_bytes()).hexdigest()
    assert tampered != written["payload"]["report_sha256"]


# -------------------------------------------- 17. no external calls
def test_no_network_sockets_during_mas_integration(tmp_path, monkeypatch):
    def denied(*args, **kwargs):
        raise AssertionError("external network call attempted")

    monkeypatch.setattr(socket, "socket", denied)
    monkeypatch.setattr(socket, "create_connection", denied)
    result = _run(tmp_path, multiagent=True)
    assert result.context.audit_verified is True


# ------------------------------------------------------- CLI surface
def test_cli_exposes_multiagent_flag():
    import inspect

    import ui.cli as cli

    assert "--multiagent" in inspect.getsource(cli)


# ----------------------------------- phase-3 B: real engine synthesis
def test_mas_represents_real_findings_without_fabrication(tmp_path):
    _run(tmp_path, multiagent=True)
    report = json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))
    mas = report["multiagent"]
    finding_ids = {f.get("id") for f in report.get("findings", [])}
    mas_finding_refs = [
        ref
        for outcome in mas["results"]
        for claim in (outcome.get("result") or {}).get("claims", [])
        for ref in claim["evidence_refs"]
        if ref["ref_type"] == "cds.finding"
    ]
    # Every MAS finding claim points at a REAL engine finding id.
    assert mas_finding_refs, "water twin produces findings; MAS must represent them"
    assert {ref["id"] for ref in mas_finding_refs} <= finding_ids
    # Engine synthesis is matched, never observed; telemetry stays absent.
    statuses = {
        claim["epistemic_status"]
        for outcome in mas["results"]
        for claim in (outcome.get("result") or {}).get("claims", [])
    }
    assert "observed" not in statuses
    assert mas["specialist_coverage"]["evidence"]["disposition"] == "not_applicable"


def test_mas_does_not_duplicate_or_alter_engine_findings(tmp_path):
    _run(tmp_path / "off")
    _run(tmp_path / "on", multiagent=True)
    off = json.loads((tmp_path / "off" / "report.json").read_text(encoding="utf-8"))
    on = json.loads((tmp_path / "on" / "report.json").read_text(encoding="utf-8"))
    assert off.get("findings") == on.get("findings")
    assert off.get("protocol_posture") == on.get("protocol_posture") or (
        "protocol_posture" not in off and "protocol_posture" not in on
    )
    assert on.get("aborted") == off.get("aborted")
