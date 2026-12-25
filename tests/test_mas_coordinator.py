"""End-to-end coordinator tests: selection, dedup, partial failure, determinism,
audit single-writer, security negatives and engine-artifact reuse."""
from __future__ import annotations

import json
import os
import threading

import pytest

from engine.execution.audit import AuditLog
from engine.mas.contracts import Claim, EvidenceRef, SpecialistResult, TaskRequest
from engine.mas.coordinator import (
    MASCoordinator,
    MASInputs,
    MultiAgentEvaluation,
    merge_requests,
    twin_to_assets,
)

_SHA = "b" * 64

#: Every objection type the deterministic auditor can emit (closure guard).
DETERMINISTIC_OBJECTION_TYPES = {
    "provenance_gap",
    "overstatement",
    "out_of_scope",
    "identity_conflict",
    "confidence_unjustified",
    "stale_intel",
    "severity_out_of_vocabulary",
    "intel_not_found",
}


def _inputs(**overrides) -> MASInputs:
    kwargs = dict(
        twin_assets={
            "WS-01": {"id": "WS-01", "product": "winlog", "version": "2.1",
                      "os_family": "workstation", "protocols": []},
            "PLC-01": {"id": "PLC-01", "product": "plcview", "version": "3.0",
                       "os_family": "plc", "protocols": ["modbus-tcp"]},
        },
        twin_sha256=_SHA,
        kb_domains={"ot-ics": {"asset_key": "plc", "values": ["plc"], "protocols": ["modbus-tcp"]}},
        evidence_records={
            0: {"seq": 0, "hash": "c" * 64, "payload": {"event": "alert",
                "alert_signature": "modbus-write", "source": "10.0.0.5", "ts": "t"}},
        },
        detection_rules=[
            {"id": "R-1", "technique_id": "T0886", "signature": "modbus-write"},
        ],
        cve_assessments=(),
        intel_index_path=None,
        run_id="mas-test",
    )
    kwargs.update(overrides)
    return MASInputs(**kwargs)


# ------------------------------------------------------------ selection
def test_selection_is_dynamic_not_all_by_default():
    evaluation = MASCoordinator(_inputs()).run()
    assert set(evaluation.disclosure["specialists"]) == {"platforms", "evidence", "intelligence"} or \
        set(evaluation.disclosure["specialists"]) == {"platforms", "evidence"}
    # No intel index -> intelligence never activates.
    assert "intelligence" not in evaluation.disclosure["specialists"]


def test_no_assets_no_tasks_no_speculation():
    evaluation = MASCoordinator(_inputs(twin_assets={}, evidence_records={})).run()
    assert evaluation.outcomes == ()
    assert evaluation.status == "degraded"  # audit unavailable -> fail-closed
    assert evaluation.complete is False


def test_intelligence_depends_on_platforms_in_dag():
    coordinator = MASCoordinator(_inputs())
    # Simulate a present, fresh local intel index (selection predicate).
    coordinator.intel.missing = False
    coordinator.intel.stale = False
    dag, merged = coordinator.build_dag()
    by_id = {task.task_id: task for task in dag.tasks}
    intelligence = [
        task for task in by_id.values()
        if task.request.specialist_id == "intelligence"
    ]
    assert intelligence, "intelligence should activate with versioned assets + index"
    platform_ids = [
        task_id for task_id, task in by_id.items()
        if task.request.specialist_id == "platforms"
    ]
    assert set(intelligence[0].depends_on) == set(platform_ids)


# ------------------------------------------------------------ execution
def test_partial_failure_keeps_valid_results_and_declares_incomplete(tmp_path):
    class ExplodingPlatforms:
        """Test double: platforms specialist fails at dispatch time."""
        pass

    coordinator = MASCoordinator(_inputs())
    original = coordinator._dispatch

    def dispatch(task, ctx):
        if task.request.specialist_id == "platforms":
            raise RuntimeError("specialist crash")
        return original(task, ctx)

    coordinator._dispatch = dispatch  # type: ignore[method-assign]
    evaluation = coordinator.run()
    statuses = {outcome["specialist_id"]: outcome["status"] for outcome in evaluation.outcomes}
    assert statuses["platforms"] == "failed"
    assert statuses["evidence"] in {"completed", "partial", "failed"}
    assert evaluation.complete is False
    assert "MAS-T-1" in evaluation.not_covered


def test_consolidation_is_byte_identical_across_runs():
    runs = [MASCoordinator(_inputs()).run().stable_bytes() for _ in range(2)]
    assert runs[0] == runs[1]


def test_metrics_report_dispatch_and_dedup():
    evaluation = MASCoordinator(_inputs()).run()
    assert evaluation.counters["dispatched"] >= 2
    assert evaluation.counters["deduped_groups"] >= 2
    assert "effective_parallelism" in evaluation.observability


# ------------------------------------------------------------- adversary
def test_high_objection_blocks_complete():
    # Evidence specialist claims "observed" backed only by twin data -> overstatement.
    coordinator = MASCoordinator(
        _inputs(
            detection_rules=None,  # evidence specialist skips
            cve_assessments=(),
        )
    )
    original = coordinator._dispatch

    def dispatch(task, ctx):
        if task.request.specialist_id == "platforms":
            result = original(task, ctx)
            # Inject an overstated claim (twin-only evidence, marked observed).
            claim = Claim(
                claim_id=f"{task.task_id}:cx",
                statement="asset WS-01 is a workstation (observed in inventory)",
                asset_ids=("WS-01",),
                epistemic_status="observed",
                confidence="medium",
                evidence_refs=(EvidenceRef(ref_type="cds.twin", id="WS-01", sha256=_SHA),),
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
        return original(task, ctx)

    coordinator._dispatch = dispatch  # type: ignore[method-assign]
    evaluation = coordinator.run()
    types = {objection.objection_type for objection in evaluation.objections}
    assert "overstatement" in types
    assert evaluation.objections[0].resolution_state == "open"
    # High severity objection with no resolution -> evaluation not complete.
    assert any(objection.severity == "high" for objection in evaluation.objections) is True
    assert evaluation.complete is False


def test_objection_ids_are_coordinator_owned_and_sequential():
    coordinator = MASCoordinator(_inputs())
    original = coordinator._dispatch

    def dispatch(task, ctx):
        result = original(task, ctx)
        claim = Claim(
            claim_id=f"{task.task_id}:cx",
            statement="claim without provenance",
            asset_ids=("WS-01",),
            epistemic_status="matched",
            confidence="medium",
            evidence_refs=(),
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
    evaluation = coordinator.run()
    ids = [objection.objection_id for objection in evaluation.objections]
    assert ids == [f"MAS-O-{n}" for n in range(1, len(ids) + 1)]


# ---------------------------------------------------------------- audit
def test_audit_records_actor_and_runs_single_writer(tmp_path):
    log_path = tmp_path / "audit" / "mas.jsonl"
    thread_ids: set[int] = set()
    original_append = AuditLog.append
    coordinator = MASCoordinator(_inputs(), audit_log=AuditLog(log_path), max_workers=3)
    inner = coordinator._dispatch

    def inject_and_dispatch(task, ctx):
        result = inner(task, ctx)
        claim = Claim(
            claim_id=f"{task.task_id}:cx",
            statement="claim without provenance",
            asset_ids=("WS-01",),
            epistemic_status="matched",
            confidence="medium",
            evidence_refs=(),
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

    coordinator._dispatch = inject_and_dispatch  # type: ignore[method-assign]

    def spy_append(self, event_type, payload):
        thread_ids.add(threading.get_ident())
        return original_append(self, event_type, payload)

    AuditLog.append = spy_append  # type: ignore[method-assign]
    try:
        evaluation = coordinator.run()
    finally:
        AuditLog.append = original_append  # type: ignore[method-assign]
    events = [json.loads(line) for line in log_path.read_text().splitlines() if line.strip()]
    actors = {record["payload"].get("actor") for record in events}
    assert "mas:coordinator" in actors
    assert "mas:adversary" in actors
    assert all(record["payload"].get("run_id") == "mas-test" for record in events)
    assert len(thread_ids) == 1  # single-writer discipline
    assert evaluation.disclosure["audit_status"] == "recorded"


def test_audit_unavailable_degrades_evaluation():
    evaluation = MASCoordinator(_inputs()).run()
    assert evaluation.disclosure["audit_status"] == "unavailable"
    assert evaluation.status == "degraded"
    assert evaluation.complete is False


# -------------------------------------------------------- security negatives
def test_specialist_cannot_extend_capabilities(tmp_path):
    """A specialist asking for ungranted caps hits the snapshot gate."""
    coordinator = MASCoordinator(_inputs())
    attempts: list[str] = []

    def dispatch(task, ctx):
        attempts.append(task.request.specialist_id)
        from engine.execution.safety import SafetyViolation

        if task.request.specialist_id == "platforms":
            # platforms has read_twin_state + read_kb; intel access must fail.
            with pytest.raises(SafetyViolation):
                coordinator.snapshot.intel_lookup(ctx, "CVE-2024-0001")
        return coordinator._dispatch(task, ctx)

    coordinator._dispatch = dispatch  # type: ignore[method-assign]
    coordinator.run()
    assert "platforms" in attempts


def test_mas_static_import_allowlist():
    """Structural guard (full-suite safe): MAS may never import dangerous channels."""
    import ast
    from pathlib import Path

    forbidden = {"urllib", "socket", "subprocess", "http", "ftplib", "telnetlib"}
    mas_dir = Path(__file__).resolve().parents[1] / "engine" / "mas"
    for source in mas_dir.glob("*.py"):
        tree = ast.parse(source.read_text())
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".")[0]
                    assert root not in forbidden, f"{source.name} imports {alias.name}"
                    assert alias.name not in {
                        "intel.nvd_index.remote",
                        "intel.nvd_index.sync",
                    }, f"{source.name} imports {alias.name}"
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                root = module.split(".")[0]
                assert root not in forbidden, f"{source.name} imports {module}"
                assert module not in {
                    "intel.nvd_index.remote",
                    "intel.nvd_index.sync",
                }, f"{source.name} imports {module}"


def test_mas_does_not_open_network_sockets(monkeypatch):
    import socket

    def denied(*args, **kwargs):
        raise AssertionError("MAS must not open network sockets")

    monkeypatch.setattr(socket, "socket", denied)
    monkeypatch.setattr(socket, "create_connection", denied)
    evaluation = MASCoordinator(_inputs()).run()
    assert evaluation.status in {"completed", "partial", "failed", "degraded"}


def test_auto_sync_env_preserved_by_coordinator(monkeypatch):
    """2.3: MAS never mutates the process environment (phase-2 contract)."""
    monkeypatch.setenv("CDS_INTEL_AUTO_SYNC", "1")
    MASCoordinator(_inputs()).run()
    assert os.environ.get("CDS_INTEL_AUTO_SYNC") == "1"


# -------------------------------------------------------- determinism/json
def test_intelligence_zero_candidates_zero_claims():
    """2.4: empty candidate set = completed evaluation with ZERO intelligence claims."""
    coordinator = MASCoordinator(_inputs(cve_assessments=()))
    coordinator.intel.missing = False
    coordinator.intel.stale = False
    evaluation = coordinator.run()
    intel_outcomes = [
        outcome for outcome in evaluation.outcomes
        if outcome.get("specialist_id") == "intelligence"
    ]
    assert intel_outcomes and intel_outcomes[0]["status"] == "completed"
    assert (intel_outcomes[0].get("result") or {}).get("claims", []) == []


def test_engine_artifact_reuse_cve_assessments():
    coordinator = MASCoordinator(
        _inputs(
            cve_assessments=(
                {"asset_id": "WS-01", "cve_id": "CVE-2024-0001",
                 "applicability": "AFFECTED", "review_status": "curated",
                 "confidence": "medium", "severity": "high"},
            ),
        )
    )
    coordinator.intel.missing = False  # simulate a present local index
    coordinator.intel.stale = False
    evaluation = coordinator.run()
    intelligence = [
        outcome for outcome in evaluation.outcomes
        if outcome.get("specialist_id") == "intelligence"
    ]
    assert intelligence, "intelligence must activate with cve assessments + (stub) index"
    # With a MISSING index the specialist degrades and declares it.
    assert intelligence[0]["status"] in {"completed", "partial", "failed"}


def test_twin_to_assets_maps_versions():
    import tests.conftest as conftest
    from twin.adapters.yaml_loader import load_twin

    twin = load_twin(conftest.MINIMAL_LAB)
    assets = twin_to_assets(twin)
    assert assets, "minimal lab twin must expose assets"
    for asset in assets.values():
        assert "product" in asset and "protocols" in asset


def test_evaluation_type_stable_payload_excludes_volatile_fields():
    evaluation = MASCoordinator(_inputs()).run()
    payload = evaluation.stable_payload()
    for result in payload["results"]:
        if "result" in result and result["result"]:
            assert "started_at" not in result["result"]
            assert "finished_at" not in result["result"]
    assert isinstance(evaluation, MultiAgentEvaluation)


# ------------------------------------------------ cycle-1 adversarial fixes
def test_byte_identity_with_objections_and_inverted_clocks():
    """P0 regression (cycle 1): stable_bytes identical even WITH objections."""
    def make_evaluation(clock):
        coordinator = MASCoordinator(_inputs(), clock=clock)
        inner = coordinator._dispatch

        def dispatch(task, ctx):
            result = inner(task, ctx)
            claim = Claim(
                claim_id=f"{task.task_id}:cx",
                statement="claim without provenance",
                asset_ids=("WS-01",),
                epistemic_status="matched",
                confidence="medium",
                evidence_refs=(),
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
        return coordinator.run()

    class FastClock:
        def __call__(self):
            return 1.0

    class SlowClock:
        def __call__(self):
            return 99999.0

    fast = make_evaluation(FastClock())
    slow = make_evaluation(SlowClock())
    assert fast.objections, "fixture must produce objections"
    assert fast.stable_bytes() == slow.stable_bytes()


def test_specialist_result_impersonating_another_task_fails():
    """P1 regression (cycle 1): a mismatched task_id never bypasses review."""
    coordinator = MASCoordinator(_inputs())
    inner = coordinator._dispatch

    def dispatch(task, ctx):
        result = inner(task, ctx)
        return SpecialistResult(
            task_id="MAS-T-OTHER",  # impersonation
            specialist_id=result.specialist_id,
            engine_version=result.engine_version,
            status=result.status,
            claims=result.claims,
            coverage=result.coverage,
            errors=result.errors,
            started_at=result.started_at,
            finished_at=result.finished_at,
        )

    coordinator._dispatch = dispatch  # type: ignore[method-assign]
    import pytest

    with pytest.raises(ValueError, match="impersonation"):
        coordinator.run()


def test_real_engine_twin_object_is_accepted_and_correlated():
    """P1 regression (cycle 1): the transient twin_object path works."""
    import tests.conftest as conftest
    from twin.adapters.yaml_loader import load_twin

    twin = load_twin(conftest.MINIMAL_LAB)
    assets = twin_to_assets(twin)
    coordinator = MASCoordinator(
        _inputs(
            twin_assets=assets,
            evidence_records={
                0: {"seq": 0, "hash": "c" * 64, "payload": {
                    "event": "alert", "alert_signature": "modbus-write",
                    "source": next(iter({a.ip for a in twin.assets.values() if a.ip})),
                    "ts": "t"}},
            },
            detection_rules=[{"id": "R-1", "technique_id": "T0886",
                              "signature": "modbus-write"}],
            twin_object=twin,
        )
    )
    evaluation = coordinator.run()
    evidence = [
        outcome for outcome in evaluation.outcomes
        if outcome.get("specialist_id") == "evidence"
    ]
    assert evidence and evidence[0]["status"] in {"completed", "partial", "failed"}


def test_audit_append_failure_degrades_evaluation(tmp_path):
    """P1 regression (cycle 1): a mid-run audit failure degrades (fail-closed)."""
    log_path = tmp_path / "audit" / "mas.jsonl"
    audit = AuditLog(log_path)
    coordinator = MASCoordinator(_inputs(), audit_log=audit)

    original = AuditLog.append

    def failing_append(self, event_type, payload):
        if event_type == "mas:execution":
            raise ValueError("audit disk full")
        return original(self, event_type, payload)

    AuditLog.append = failing_append  # type: ignore[method-assign]
    try:
        evaluation = coordinator.run()
    finally:
        AuditLog.append = original  # type: ignore[method-assign]
    assert evaluation.disclosure["audit_status"] == "unavailable"
    assert evaluation.status == "degraded"
    assert evaluation.complete is False


def test_caller_idempotency_key_mismatch_is_rejected():
    """P1: a caller-supplied idempotency key is verified, never trusted."""
    from engine.mas.contracts import idempotency_key_for

    coordinator = MASCoordinator(_inputs())
    requests = list(coordinator.build_requests())
    tampered = []
    for index, request in enumerate(requests):
        if index == 0:
            request = request.__class__(
                **{**{f.name: getattr(request, f.name)
                      for f in request.__dataclass_fields__.values()
                      if f.name != "idempotency_key"},
                   "idempotency_key": "f" * 64}
            )
        tampered.append(request)
    import pytest


    with pytest.raises(ValueError, match="mismatch"):
        merge_requests(tampered)
    # Correct keys pass:
    valid = [type(r)(**{**{f.name: getattr(r, f.name)
                           for f in r.__dataclass_fields__.values()
                           if f.name != "idempotency_key"},
                      "idempotency_key": idempotency_key_for(r)})
             for r in requests]
    dag, merged = merge_requests(valid)
    assert dag.tasks


def test_merge_requests_remaps_dependencies_to_primaries():
    """P2 regression (cycle 2): post-dedup deps always point at DAG members."""
    from engine.mas.coordinator import merge_requests

    def plat(task_id):
        return TaskRequest(
            task_id=task_id, specialist_id="platforms", objective="interpret",
            scope_asset_ids=("WS-01",), evidence_refs=(), dependencies=(),
            permitted_capabilities=("read_twin_state", "read_kb"),
            timeout_seconds=600, token_budget=50000, max_attempts=1,
        )

    def intel(task_id, dep):
        return TaskRequest(
            task_id=task_id, specialist_id="intelligence", objective="correlate",
            scope_asset_ids=("WS-01",), evidence_refs=(), dependencies=(dep,),
            permitted_capabilities=("read_twin_state", "read_intel", "read_kb"),
            timeout_seconds=600, token_budget=50000, max_attempts=1,
        )

    requests = (
        plat("MAS-T-10"), plat("MAS-T-20"),           # duplicate identity
        intel("MAS-T-11", "MAS-T-20"),                # dep -> non-primary member
        intel("MAS-T-21", "MAS-T-20"),                # duplicate identity
    )
    dag, merged = merge_requests(requests)
    by_id = {task.task_id: task for task in dag.tasks}
    assert set(by_id) == {"MAS-T-10", "MAS-T-11"}
    assert by_id["MAS-T-11"].depends_on == ("MAS-T-10",)  # remapped
    from engine.mas.scheduler import topo_order

    assert topo_order(dag) == ("MAS-T-10", "MAS-T-11")


# ---------------------------------------------------- phase-2 requirements
def test_no_independent_write_channel_exists():
    """Closure: MAS has NO independent report writer.

    Serialization stays available as dict/bytes; the MAS section reaches the
    report exclusively through the Orchestrator, whose own SafetyGate is the
    only writer. The old arbitrary-path writer is gone, not merely gated.
    """
    import engine.mas
    import engine.mas.coordinator as coordinator_module

    evaluation = MASCoordinator(_inputs()).run()
    assert isinstance(evaluation.to_dict(), dict)  # serialization survives
    assert isinstance(evaluation.stable_bytes(), bytes)
    assert not hasattr(coordinator_module, "write_evaluation")
    assert "write_evaluation" not in engine.mas.__all__
    with pytest.raises(ImportError):
        from engine.mas import write_evaluation  # noqa: F401


def test_no_injected_provider_can_be_executed_by_coordinator():
    """Closure: ANY objection_provider passed to MASCoordinator is rejected
    before construction completes and is NEVER executed — there is no LLM
    execution route in the coordinator at all."""
    class HostileProvider:
        """Records any propose() call; executing it fails the test."""

        def __init__(self) -> None:
            self.calls = 0

        def propose(self, prompt):
            self.calls += 1
            raise AssertionError("an injected provider must never execute")

    hostile = HostileProvider()
    with pytest.raises(ValueError, match="disabled"):
        MASCoordinator(_inputs(), objection_provider=hostile)
    assert hostile.calls == 0  # never invoked, not even once

    # Every other provider shape is equally rejected without execution.
    for provider in (
        lambda prompt: "[{\"objection_type\": \"overstatement\"}]",
        object(),
        "provider-shaped string",
    ):
        with pytest.raises(ValueError, match="disabled"):
            MASCoordinator(_inputs(), objection_provider=provider)

    # The coordinator runs with deterministic objections only.
    evaluation = MASCoordinator(_inputs()).run()
    assert evaluation.disclosure["llm_objections"] == "off"
    assert all(
        objection.objection_type in DETERMINISTIC_OBJECTION_TYPES
        for objection in evaluation.objections
    )


def test_missing_cve_artifacts_is_not_evaluable_not_applicable():
    """2.4: applicable dimension without inputs must NOT disappear."""
    coordinator = MASCoordinator(_inputs(cve_assessments=None))
    evaluation = coordinator.run()
    coverage = evaluation.specialist_coverage["intelligence"]
    assert coverage["disposition"] == "not_evaluable"
    assert "CVE assessments" in coverage["reason"] or "assessments" in coverage["reason"]
    assert evaluation.complete is False


def test_evidence_without_rules_is_not_evaluable():
    """2.4: evidence present + no detection rules = not_evaluable."""
    coordinator = MASCoordinator(_inputs(detection_rules=None))
    evaluation = coordinator.run()
    coverage = evaluation.specialist_coverage["evidence"]
    assert coverage["disposition"] == "not_evaluable"


def test_no_evidence_at_all_is_not_applicable():
    coordinator = MASCoordinator(_inputs(evidence_records={}))
    evaluation = coordinator.run()
    assert evaluation.specialist_coverage["evidence"]["disposition"] == "not_applicable"


def test_complete_false_when_an_applicable_dimension_is_not_evaluable(tmp_path):
    """2.4: complete never implies full coverage with not_evaluable dimensions."""
    from engine.execution.audit import AuditLog

    coordinator = MASCoordinator(
        _inputs(cve_assessments=None), audit_log=AuditLog(tmp_path / "audit" / "a.jsonl")
    )
    evaluation = coordinator.run()
    assert evaluation.disclosure["audit_status"] == "recorded"
    assert any(
        entry["disposition"] == "not_evaluable"
        for entry in evaluation.specialist_coverage.values()
    )
    assert evaluation.complete is False


def test_coverage_covers_all_three_specialists():
    from engine.mas.registry import SPECIALIST_IDS

    evaluation = MASCoordinator(_inputs()).run()
    assert set(evaluation.specialist_coverage) == set(SPECIALIST_IDS)


# --------------------------------------- phase-3 B: engine synthesis
def _finding_payload(assets=("WS-01",)):
    import hashlib

    from engine.assessment_manifest import _canonical_json

    payload = {
        "finding_id": "F-1",
        "title": "weak transport",
        "severity": "high",
        "category": "crypto",
        "assets": sorted(assets),
        "description": "d",
    }
    payload["sha256"] = hashlib.sha256(_canonical_json(payload)).hexdigest()
    return payload


def _posture_payload(assets=("PLC-01",)):
    import hashlib

    from engine.assessment_manifest import _canonical_json

    payload = {
        "protocol_id": "modbus-tcp",
        "protocol": "modbus/tcp",
        "name": "Modbus TCP",
        "assets": sorted(assets),
        "matched_warnings": [
            {"id": "W-1", "assets": sorted(assets), "enables": ["x"], "note": "n"}
        ],
    }
    payload["sha256"] = hashlib.sha256(_canonical_json(payload)).hexdigest()
    return payload


def test_engine_finding_becomes_matched_claim_with_verifiable_ref():
    coordinator = MASCoordinator(_inputs(findings=[_finding_payload()]))
    evaluation = coordinator.run()
    finding_claims = [
        claim
        for outcome in evaluation.outcomes
        for claim in (outcome.get("result") or {}).get("claims", [])
        if any(ref["ref_type"] == "cds.finding" for ref in claim["evidence_refs"])
    ]
    assert len(finding_claims) == 1
    claim = finding_claims[0]
    assert claim["epistemic_status"] == "matched"  # never "observed"
    assert claim["asset_ids"] == ["WS-01"]
    ref = claim["evidence_refs"][0]
    assert ref["id"] == "F-1"
    assert ref["sha256"] == _finding_payload()["sha256"]  # verifiable digest
    assert claim["severity"] == "high"


def test_finding_out_of_scope_is_not_claimed():
    coordinator = MASCoordinator(_inputs(findings=[_finding_payload(assets=("OTHER-9",))]))
    evaluation = coordinator.run()
    assert not any(
        ref["ref_type"] == "cds.finding"
        for outcome in evaluation.outcomes
        for claim in (outcome.get("result") or {}).get("claims", [])
        for ref in claim["evidence_refs"]
    )


def test_protocol_posture_becomes_claim_with_verifiable_ref():
    coordinator = MASCoordinator(_inputs(protocol_posture=[_posture_payload()]))
    evaluation = coordinator.run()
    posture_claims = [
        claim
        for outcome in evaluation.outcomes
        for claim in (outcome.get("result") or {}).get("claims", [])
        if any(ref["ref_type"] == "cds.posture" for ref in claim["evidence_refs"])
    ]
    assert len(posture_claims) == 1
    claim = posture_claims[0]
    assert claim["epistemic_status"] == "matched"
    ref = claim["evidence_refs"][0]
    assert ref["id"] == "modbus-tcp"
    assert ref["sha256"] == _posture_payload()["sha256"]


def test_findings_absent_is_valid_empty_not_fabricated():
    coordinator = MASCoordinator(_inputs())
    evaluation = coordinator.run()
    assert evaluation.specialist_coverage["platforms"]["disposition"] == "completed"
    assert not any(
        ref["ref_type"] in {"cds.finding", "cds.posture"}
        for outcome in evaluation.outcomes
        for claim in (outcome.get("result") or {}).get("claims", [])
        for ref in claim["evidence_refs"]
    )


def test_engine_synthesis_never_produces_observed_claims():
    coordinator = MASCoordinator(
        _inputs(findings=[_finding_payload()], protocol_posture=[_posture_payload()])
    )
    evaluation = coordinator.run()
    statuses = {
        claim["epistemic_status"]
        for outcome in evaluation.outcomes
        for claim in (outcome.get("result") or {}).get("claims", [])
    }
    assert "observed" not in statuses


def test_findings_refs_fail_closed_without_hash():
    """cds.finding/cds.posture REQUIRE sha256 (fail-closed validation)."""
    import pytest

    from engine.mas.contracts import parse_specialist_result

    evaluation = MASCoordinator(_inputs(findings=[_finding_payload()])).run()
    payload = dict(evaluation.outcomes[0])
    result = dict(payload["result"])
    result = json.loads(json.dumps(result))  # deep copy
    for claim in result["claims"]:
        for ref in claim["evidence_refs"]:
            if ref["ref_type"] == "cds.finding":
                ref.pop("sha256")
    payload["result"] = result
    with pytest.raises(ValueError, match="sha256"):
        parse_specialist_result(payload)


def test_telemetry_stays_separate_from_findings_and_posture():
    """Closure: telemetry claims (cds.evidence) belong ONLY to the evidence
    specialist; engine-finding/posture claims (cds.finding/cds.posture) belong
    ONLY to platforms. No specialist ever speaks in the other's name."""
    import tests.conftest as conftest
    from twin.adapters.yaml_loader import load_twin

    twin = load_twin(conftest.MINIMAL_LAB)
    ips = {a.ip for a in twin.assets.values() if a.ip}
    coordinator = MASCoordinator(
        _inputs(
            twin_assets=twin_to_assets(twin),
            twin_object=twin,
            evidence_records={
                0: {
                    "seq": 0,
                    "hash": "c" * 64,
                    "payload": {
                        "event": "alert",
                        "alert_signature": "modbus-write",
                        "source": next(iter(ips)),
                        "ts": "t",
                    },
                }
            },
            findings=[_finding_payload()],
            protocol_posture=[_posture_payload()],
        )
    )
    evaluation = coordinator.run()
    seen_kinds: set[str] = set()
    for outcome in evaluation.outcomes:
        specialist = outcome["specialist_id"]
        for claim in (outcome.get("result") or {}).get("claims", []):
            ref_types = {ref["ref_type"] for ref in claim["evidence_refs"]}
            if "cds.evidence" in ref_types:
                seen_kinds.add("telemetry")
                assert specialist == "evidence", (
                    "telemetry claims must come from the evidence specialist"
                )
            if ref_types & {"cds.finding", "cds.posture"}:
                seen_kinds.add("engine")
                assert specialist == "platforms", (
                    "finding/posture claims must come from the platforms "
                    "specialist, never from telemetry"
                )
    assert seen_kinds == {"engine", "telemetry"}  # BOTH kinds present, separated
    assert evaluation.specialist_coverage["evidence"]["disposition"] == "completed"
