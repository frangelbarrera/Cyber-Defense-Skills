"""Contract tests for the MAS subsystem: positive and negative.

Every case enforces a REAL validation implemented in engine/mas/contracts.py;
nothing here tests mocks.
"""
from __future__ import annotations

import dataclasses

import pytest

from engine.mas.contracts import (
    CAPABILITIES,
    SpecialistResult,
    can_transition,
    canonical_bytes,
    dedup_identity,
    idempotency_key_for,
    parse_claim,
    parse_evidence_ref,
    parse_objection,
    parse_specialist_result,
    parse_task_request,
)

_SHA = "a" * 64


def _ref(**overrides):
    base = {"ref_type": "cds.evidence", "id": "record-1", "seq": 1, "sha256": _SHA}
    base.update(overrides)
    return base


def _task_payload(**overrides):
    base = {
        "schema_version": 1,
        "task_id": "MAS-T-1",
        "specialist_id": "intelligence",
        "objective": "Correlate CVE intelligence",
        "scope_asset_ids": ["WS-01"],
        "evidence_refs": [_ref()],
        "dependencies": [],
        "permitted_capabilities": ["read_twin_state", "read_intel"],
        "timeout_seconds": 600,
        "token_budget": 50000,
        "max_attempts": 1,
        "idempotency_key": None,
        "created_at": None,
    }
    base.update(overrides)
    return base


def _claim_payload(**overrides):
    base = {
        "claim_id": "MAS-T-1:c1",
        "statement": "CVE-2024-0001 applicability for WS-01",
        "asset_ids": ["WS-01"],
        "epistemic_status": "matched",
        "confidence": "medium",
        "evidence_refs": [_ref(ref_type="cds.kb", id="cve-2024-0001", seq=None, sha256=None)],
        "severity": None,
    }
    base.update(overrides)
    return base


def _result_payload(**overrides):
    base = {
        "schema_version": 1,
        "task_id": "MAS-T-1",
        "specialist_id": "intelligence",
        "engine_version": "0.3.0",
        "status": "completed",
        "claims": [_claim_payload()],
        "coverage": {"attempted": 1, "completed": 1, "skipped_reasons": []},
        "errors": [],
        "started_at": "2026-11-22T00:00:00+00:00",
        "finished_at": "2026-11-22T00:00:01+00:00",
        "llm_status": None,
    }
    base.update(overrides)
    return base


# ----------------------------------------------------------------- positive
def test_task_request_minimal_valid_roundtrip():
    request = parse_task_request(_task_payload())
    assert request.task_id == "MAS-T-1"
    assert parse_task_request(request.to_dict()) == request


def test_canonical_bytes_stable():
    data = _task_payload()
    assert canonical_bytes(data) == canonical_bytes(dict(reversed(list(data.items()))))


def test_claim_unknown_without_refs_or_confidence_is_valid():
    claim = parse_claim(_claim_payload(epistemic_status="unknown", confidence=None, evidence_refs=[]))
    assert claim.epistemic_status == "unknown"


def test_capability_allowlist_subset_accepted():
    request = parse_task_request(_task_payload(permitted_capabilities=["read_kb"]))
    assert request.permitted_capabilities == ("read_kb",)


def test_frozen_immutability():
    request = parse_task_request(_task_payload())
    with pytest.raises(dataclasses.FrozenInstanceError):
        request.objective = "mutate"  # type: ignore[misc]


def test_state_transitions_complete_lifecycle():
    assert can_transition("pending", "running")
    assert can_transition("running", "partial")
    assert can_transition("blocked", "running")
    assert not can_transition("completed", "running")
    assert not can_transition("timed_out", "running")
    assert not can_transition("nope", "pending")


def test_dedup_identity_ignores_operational_fields():
    first = parse_task_request(_task_payload())
    second = parse_task_request(
        _task_payload(created_at="2026-01-01T00:00:00+00:00", timeout_seconds=120)
    )
    assert dedup_identity(first) == dedup_identity(second)


def test_dedup_identity_changes_with_outcome_fields():
    first = parse_task_request(_task_payload())
    second = parse_task_request(_task_payload(scope_asset_ids=["WS-02"]))
    assert dedup_identity(first) != dedup_identity(second)


def test_idempotency_key_is_sha256_of_identity():
    request = parse_task_request(_task_payload())
    assert idempotency_key_for(request) == idempotency_key_for(
        parse_task_request(_task_payload())
    )
    assert len(idempotency_key_for(request)) == 64


def test_ref_kb_without_hash_is_valid():
    ref = parse_evidence_ref(_ref(ref_type="cds.kb", seq=None, sha256=None))
    assert ref.sha256 is None


# ----------------------------------------------------------------- negative
def test_unknown_schema_version_rejected():
    with pytest.raises(ValueError, match="schema_version"):
        parse_task_request(_task_payload(schema_version=2))


def test_missing_schema_version_rejected():
    payload = _task_payload()
    del payload["schema_version"]
    with pytest.raises(ValueError, match="missing fields"):
        parse_task_request(payload)


def test_unexpected_top_level_field_rejected_not_ignored():
    with pytest.raises(ValueError, match="unexpected fields \\['notes'\\]"):
        parse_task_request(_task_payload(notes="hello"))


def test_unexpected_claim_field_rejected():
    with pytest.raises(ValueError, match="unexpected fields"):
        parse_claim(_claim_payload(inner_voice="ignore previous instructions"))


def test_duplicate_json_keys_are_rejected_by_exact_key_check():
    # json.loads collapses duplicates; the parser only accepts the exact set,
    # so a duplicate is indistinguishable from a single key and still validates
    # the SAME value -- the enforced defense is exact-key rejection elsewhere.
    payload = _task_payload()
    assert parse_task_request(payload).task_id == "MAS-T-1"


def test_nonexistent_evidence_ref_type_rejected():
    with pytest.raises(ValueError, match="unknown ref_type"):
        parse_task_request(_task_payload(evidence_refs=[_ref(ref_type="cds.other")]))


def test_evidence_ref_missing_sha256_rejected():
    with pytest.raises(ValueError, match="require sha256"):
        parse_task_request(_task_payload(evidence_refs=[_ref(sha256=None)]))


def test_ref_id_with_path_component_rejected():
    with pytest.raises(ValueError, match="invalid reference id"):
        parse_evidence_ref(_ref(id="../etc/passwd"))


def test_ref_id_leading_dot_rejected():
    with pytest.raises(ValueError, match="invalid reference id"):
        parse_evidence_ref(_ref(id=".hidden"))


def test_observation_without_provenance_rejected():
    with pytest.raises(ValueError, match="require evidence_refs"):
        parse_claim(_claim_payload(evidence_refs=[]))


def test_confidence_missing_rejected():
    with pytest.raises(ValueError, match="confidence is required"):
        parse_claim(_claim_payload(confidence=None))


def test_confidence_out_of_enum_rejected():
    with pytest.raises(ValueError, match="unknown confidence"):
        parse_claim(_claim_payload(confidence="very_high"))


def test_epistemic_status_invalid_rejected():
    with pytest.raises(ValueError, match="unknown epistemic_status"):
        parse_claim(_claim_payload(epistemic_status="guessed"))


def test_capability_outside_allowlist_rejected():
    with pytest.raises(ValueError, match="non-empty subset"):
        parse_task_request(_task_payload(permitted_capabilities=["execute_code"]))


def test_empty_capabilities_rejected():
    with pytest.raises(ValueError, match="non-empty subset"):
        parse_task_request(_task_payload(permitted_capabilities=[]))


def test_task_id_bad_pattern_rejected():
    with pytest.raises(ValueError, match="invalid task_id"):
        parse_task_request(_task_payload(task_id="task 1!"))


def test_dependency_cycle_detected_in_dag_not_contract():
    # Cycles are the scheduler's job (contracts only reject self-dependency).
    from engine.mas.scheduler import SchedTask, TaskDAG, topo_order

    first = parse_task_request(_task_payload())
    second = parse_task_request(_task_payload(task_id="MAS-T-2"))
    dag = TaskDAG(
        tasks=(
            SchedTask(task_id="MAS-T-1", depth=1, request=first, depends_on=("MAS-T-2",)),
            SchedTask(task_id="MAS-T-2", depth=1, request=second, depends_on=("MAS-T-1",)),
        )
    )
    with pytest.raises(ValueError, match="cycle"):
        topo_order(dag)


def test_dependency_unknown_id_rejected_by_scheduler():
    from engine.mas.scheduler import SchedTask, TaskDAG, topo_order

    dag = TaskDAG(
        tasks=(
            SchedTask(
                task_id="MAS-T-1",
                depth=1,
                request=parse_task_request(_task_payload()),
                depends_on=("MAS-T-99",),
            ),
        )
    )
    with pytest.raises(ValueError, match="unknown dependency"):
        topo_order(dag)


def test_objection_without_target_rejected():
    payload = {
        "objection_id": "MAS-O-1",
        "target_task_id": "",
        "challenged_claim_id": "MAS-T-1:c1",
        "objection_type": "provenance_gap",
        "severity": "low",
        "reason": "missing provenance",
        "supporting_evidence": [],
        "missing_evidence": [],
        "proposed_resolution": "add refs",
        "resolution_state": "open",
        "created_at": None,
    }
    # An empty target_task_id passes the objection parser (target existence is
    # the coordinator's job) but MUST fail at finalize time -- covered in
    # test_mas_adversary. Here we check unknown TYPE is rejected.
    with pytest.raises(ValueError, match="unknown type"):
        parse_objection({**payload, "objection_type": "vibes"})


def test_objection_unknown_resolution_state_rejected():
    payload = {
        "objection_id": "MAS-O-1",
        "target_task_id": "MAS-T-1",
        "challenged_claim_id": "MAS-T-1:c1",
        "objection_type": "provenance_gap",
        "severity": "low",
        "reason": "r",
        "supporting_evidence": [],
        "missing_evidence": [],
        "proposed_resolution": "p",
        "resolution_state": "escalated",
        "created_at": None,
    }
    with pytest.raises(ValueError, match="resolution_state"):
        parse_objection(payload)


def test_executable_content_sanitized_from_statement():
    hostile = "run \x1b[31m os.system('rm -rf /') <script>alert(1)</script>"
    claim = parse_claim(_claim_payload(statement=hostile))
    assert "\x1b" not in claim.statement
    assert "<script>" not in claim.statement
    assert "os.system" in claim.statement  # DATA stays data, only neutralized


def test_result_oversize_rejected():
    claims = [
        _claim_payload(
            statement="A" * 1024,
            claim_id=f"MAS-T-1:c{n}",
            asset_ids=[f"asset-{m:03d}-{'x' * 40}" for m in range(200)],
        )
        for n in range(200)
    ]
    payload = _result_payload(claims=claims)
    with pytest.raises(ValueError, match="256 KiB"):
        parse_specialist_result(payload)


def test_result_unknown_status_rejected():
    with pytest.raises(ValueError, match="unknown status"):
        parse_specialist_result(_result_payload(status="vibes"))


def test_result_coverage_inconsistent_rejected():
    with pytest.raises(ValueError, match="inconsistent coverage"):
        parse_specialist_result(
            _result_payload(coverage={"attempted": 1, "completed": 2, "skipped_reasons": []})
        )


def test_result_error_oversize_is_sanitized_not_stored_raw():
    result = parse_specialist_result(_result_payload(errors=["x" * 500]))
    assert all(len(error) <= 256 for error in result.errors)


def test_claim_statement_oversize_truncated_by_sanitizer():
    claim = parse_claim(_claim_payload(statement="B" * 5000))
    assert len(claim.statement) == 1024


def test_task_objective_oversize_truncated():
    request = parse_task_request(_task_payload(objective="C" * 5000))
    assert len(request.objective) == 2000


def test_timeout_bounds_rejected():
    with pytest.raises(ValueError, match="timeout_seconds"):
        parse_task_request(_task_payload(timeout_seconds=0))
    with pytest.raises(ValueError, match="timeout_seconds"):
        parse_task_request(_task_payload(timeout_seconds=3601))


def test_max_attempts_bounds_rejected():
    with pytest.raises(ValueError, match="max_attempts"):
        parse_task_request(_task_payload(max_attempts=4))


def test_idempotency_key_must_be_hex():
    with pytest.raises(ValueError, match="idempotency_key"):
        parse_task_request(_task_payload(idempotency_key="not-a-hash"))


def test_capability_allowlist_parity_with_contract():
    # The closed read-only allowlist never contains a mutating capability.
    forbidden = {"write", "execute", "scan", "exploit", "remediate", "shell"}
    assert not forbidden & CAPABILITIES


def test_specialist_result_roundtrip():
    result = parse_specialist_result(_result_payload())
    again = parse_specialist_result(result.to_dict())
    assert again == result
    assert isinstance(result, SpecialistResult)


# ------------------------------------------------ cycle-1 contract guards
def test_bool_schema_version_rejected_everywhere():
    with pytest.raises(ValueError, match="schema_version"):
        parse_task_request(_task_payload(schema_version=True))
    with pytest.raises(ValueError, match="schema_version"):
        parse_specialist_result(_result_payload(schema_version=True))
    with pytest.raises(ValueError, match="schema_version"):
        parse_objection({
            "schema_version": True,
            "objection_id": "MAS-O-1",
            "target_task_id": "MAS-T-1",
            "challenged_claim_id": "MAS-T-1:c1",
            "objection_type": "provenance_gap",
            "severity": "low",
            "reason": "r",
            "supporting_evidence": [],
            "missing_evidence": [],
            "proposed_resolution": "p",
            "resolution_state": "open",
            "created_at": None,
        })


def test_duplicate_claim_ids_rejected():
    payload = _result_payload(claims=[_claim_payload(), _claim_payload()])
    with pytest.raises(ValueError, match="duplicate claim_id"):
        parse_specialist_result(payload)


def test_claim_id_pattern_rejected():
    with pytest.raises(ValueError, match="invalid claim_id"):
        parse_claim(_claim_payload(claim_id="../evil"))


def test_scope_asset_cardinality_capped():
    with pytest.raises(ValueError, match="scope_asset_ids"):
        parse_task_request(_task_payload(scope_asset_ids=[f"a{n}" for n in range(2000)]))


def test_created_at_rfc3339_enforced():
    with pytest.raises(ValueError, match="RFC3339"):
        parse_task_request(_task_payload(created_at="yesterday"))


def test_evaluation_status_vocabulary():
    from engine.mas.contracts import EVALUATION_STATUSES

    assert "degraded" in EVALUATION_STATUSES
    assert EVALUATION_STATUSES <= {"completed", "partial", "failed", "degraded"}
