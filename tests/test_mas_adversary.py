"""Adversarial auditor tests: objection rules, append-only ledger, no LLM route."""
from __future__ import annotations

import pytest

from engine.mas.adversary import (
    DraftObjection,
    ObjectionLedger,
    finalize_objections,
    review_results,
)
from engine.mas.contracts import (
    Claim,
    Coverage,
    EvidenceRef,
    SpecialistResult,
    TaskRequest,
)

_SHA = "a" * 64


def _request(task_id: str, scope=("WS-01",)) -> TaskRequest:
    return TaskRequest(
        task_id=task_id,
        specialist_id="intelligence",
        objective="correlate",
        scope_asset_ids=tuple(scope),
        evidence_refs=(),
        dependencies=(),
        permitted_capabilities=("read_twin_state", "read_intel", "read_kb"),
        timeout_seconds=600,
        token_budget=50000,
        max_attempts=1,
    )


def _claim(claim_id: str, *, status="matched", confidence="medium", refs="kb",
           assets=("WS-01",), severity=None, statement="CVE-2024-0001 applicability") -> Claim:
    ref_map = {
        "kb": EvidenceRef(ref_type="cds.kb", id="cve-2024-0001"),
        "twin": EvidenceRef(ref_type="cds.twin", id="WS-01", sha256=_SHA),
        "evidence": EvidenceRef(ref_type="cds.evidence", id="record-0", seq=0, sha256=_SHA),
        "intel": EvidenceRef(ref_type="cds.intel", id="cve-2024-0001"),
        "none": None,
    }
    evidence = () if refs == "none" else (ref_map[refs],)
    return Claim(
        claim_id=claim_id,
        statement=statement,
        asset_ids=tuple(assets),
        epistemic_status=status,
        confidence=confidence if status != "unknown" else None,
        evidence_refs=evidence,
        severity=severity,
    )


def _result(task_id: str, claims) -> SpecialistResult:
    return SpecialistResult(
        task_id=task_id,
        specialist_id="intelligence",
        engine_version="0.3.0",
        status="completed",
        claims=tuple(claims),
        coverage=Coverage(attempted=len(tuple(claims)), completed=len(tuple(claims))),
        errors=(),
        started_at="t",
        finished_at="t",
    )


def _types(drafts) -> set[str]:
    return {draft.objection_type for draft in drafts}


# ---------------------------------------------------------------- rules
def test_rule1_provenance_gap_fires():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", refs="none")])
    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=None, intel_stale=False)
    assert "provenance_gap" in _types(drafts)


def test_rule2_overstatement_observed_with_twin_only_fires():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", status="observed", refs="twin")])
    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=None, intel_stale=False)
    assert "overstatement" in _types(drafts)


def test_rule2_observed_with_evidence_does_not_fire():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", status="observed", refs="evidence")])
    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=None, intel_stale=False)
    assert "overstatement" not in _types(drafts)


def test_rule3_out_of_scope_fires():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", assets=("OT-99",))])
    drafts = review_results({"MAS-T-1": _request("MAS-T-1", scope=("WS-01",))},
                            {"MAS-T-1": result}, intel_lookup=None, intel_stale=False)
    assert "out_of_scope" in _types(drafts)


def test_rule4_identity_conflict_fires():
    result = _result(
        "MAS-T-1", [_claim("MAS-T-1:c1", statement="CVE-2024-0007 applicability")]
    )
    drafts = review_results(
        {"MAS-T-1": _request("MAS-T-1")},
        {"MAS-T-1": result},
        intel_lookup=None,
        intel_stale=False,
        identity_conflicts=({"asset_id": "WS-01", "cve_id": "CVE-2024-0007"},),
    )
    assert "identity_conflict" in _types(drafts)


def test_rule5_high_confidence_without_observed_evidence_fires():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", confidence="high", refs="kb")])
    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=None, intel_stale=False)
    assert "confidence_unjustified" in _types(drafts)


def test_rule6_stale_intel_fires_for_intel_refs():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", refs="intel")])
    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=lambda cve: {"error": "INDEX_STALE"},
                            intel_stale=True)
    assert "stale_intel" in _types(drafts)


def test_rule8_intel_not_found_fires():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", refs="intel")])
    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=lambda cve: {"error": "NOT_FOUND"},
                            intel_stale=False)
    assert "intel_not_found" in _types(drafts)


def test_valid_matched_claim_produces_no_objections():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", refs="kb")])
    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=None, intel_stale=False)
    assert drafts == ()


def test_unknown_claim_without_refs_is_never_objected():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", status="unknown", refs="none")])
    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=None, intel_stale=False)
    assert drafts == ()


# --------------------------------------------------------------- ledger
def test_ledger_is_append_only_and_resolutions_never_mutate():
    ledger = ObjectionLedger()
    payload = {
        "objection_id": "MAS-O-1",
        "target_task_id": "MAS-T-1",
        "challenged_claim_id": "MAS-T-1:c1",
        "objection_type": "provenance_gap",
        "severity": "low",
        "reason": "missing refs",
        "supporting_evidence": [],
        "missing_evidence": [],
        "proposed_resolution": "add refs",
        "resolution_state": "open",
        "created_at": None,
    }
    from engine.mas.contracts import parse_objection

    objection = parse_objection(payload)
    ledger.add(objection)
    ledger.resolve("MAS-O-1", "accepted", "evidence provided")
    assert ledger.objections[0].resolution_state == "open"  # original untouched
    assert ledger.resolutions[0]["resolution_state"] == "accepted"
    with pytest.raises(ValueError, match="duplicate"):
        ledger.add(objection)
    with pytest.raises(ValueError, match="unknown objection"):
        ledger.resolve("MAS-O-9", "accepted", "x")
    with pytest.raises(ValueError, match="unknown resolution"):
        ledger.resolve("MAS-O-1", "escalated", "x")


# ------------------------------------------------------------ finalize
def test_finalize_rejects_hallucinated_targets():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1")])
    drafts = (
        DraftObjection(
            target_task_id="MAS-T-99",
            challenged_claim_id="MAS-T-1:c1",
            objection_type="provenance_gap",
            severity="low",
            reason="x",
        ),
    )
    with pytest.raises(ValueError, match="unknown task"):
        finalize_objections(drafts, results={"MAS-T-1": result})


def test_finalize_rejects_hallucinated_claims_and_assigns_ids():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1")])
    drafts = (
        DraftObjection(
            target_task_id="MAS-T-1",
            challenged_claim_id="MAS-T-1:hallucinated",
            objection_type="provenance_gap",
            severity="low",
            reason="x",
        ),
    )
    with pytest.raises(ValueError, match="unknown claim"):
        finalize_objections(drafts, results={"MAS-T-1": result})
    good = (
        DraftObjection(
            target_task_id="MAS-T-1",
            challenged_claim_id="MAS-T-1:c1",
            objection_type="provenance_gap",
            severity="low",
            reason="x",
        ),
    )
    finalized = finalize_objections(good, results={"MAS-T-1": result})
    assert finalized[0].objection_id == "MAS-O-1"
    assert finalized[0].resolution_state == "open"


# --------------------------------------------------- no-LLM-route closure

def test_mas_adversary_has_no_llm_provider_symbols():
    """Closure: the LLM objection route was REMOVED from the product.

    No provider protocol, no transport, no fence/prompt builder and no LLM
    draft pass exist in engine.mas.adversary: nothing an injected provider
    could flow through, and no privacy claim pinned to a class name or a
    boolean attribute remains.
    """
    import engine.mas.adversary as adversary

    for name in (
        "ObjectionProvider",
        "SimulatedLLMTransport",
        "PrivacySafeObjectionProvider",
        "llm_review_drafts",
        "fenced_prompt",
        "fence_untrusted",
        "privacy_guaranteed",
    ):
        assert not hasattr(adversary, name), name


def test_deterministic_objections_cover_the_closed_vocabulary():
    """With no LLM route, every objection the coordinator can receive comes
    from the deterministic rules over the CLOSED objection-type vocabulary."""
    from engine.mas.contracts import parse_objection

    valid_types = {
        "provenance_gap",
        "overstatement",
        "out_of_scope",
        "identity_conflict",
        "confidence_unjustified",
        "stale_intel",
        "severity_out_of_vocabulary",
        "intel_not_found",
    }
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", refs="none")])
    drafts = review_results(
        {"MAS-T-1": _request("MAS-T-1")},
        {"MAS-T-1": result},
        intel_lookup=None,
        intel_stale=False,
    )
    assert drafts and {d.objection_type for d in drafts} <= valid_types
    finalized = finalize_objections(
        drafts, results={"MAS-T-1": result}, created_at="t"
    )
    assert finalized and all(
        parse_objection(o.to_dict()).objection_type == o.objection_type
        for o in finalized
    )


# ------------------------------------------------ cycle-1 contract guards
def test_rule8_checks_every_intel_ref_and_skips_stale():
    from engine.mas.contracts import Claim, Coverage, EvidenceRef, SpecialistResult

    claim = Claim(
        claim_id="MAS-T-1:c1",
        statement="two CVEs correlated",
        asset_ids=("WS-01",),
        epistemic_status="matched",
        confidence="medium",
        evidence_refs=(
            EvidenceRef(ref_type="cds.intel", id="cve-2024-0001"),
            EvidenceRef(ref_type="cds.intel", id="cve-2024-0002"),
        ),
    )
    result = SpecialistResult(
        task_id="MAS-T-1", specialist_id="intelligence", engine_version="0.3.0",
        status="completed", claims=(claim,),
        coverage=Coverage(attempted=1, completed=1), errors=(),
        started_at="t", finished_at="t",
    )

    def lookup(cve_id):
        return {"error": None} if cve_id == "cve-2024-0001" else {"error": "NOT_FOUND"}

    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=lookup, intel_stale=False)
    assert [d.objection_type for d in drafts] == ["intel_not_found"]
    assert "cve-2024-0002" in drafts[0].reason

    # Stale index: rule 8 stays silent (rule 6 owns staleness) — no dupes.
    stale_lookup = {"cve-2024-0001": {"error": "INDEX_STALE"},
                    "cve-2024-0002": {"error": "INDEX_STALE"}}
    drafts = review_results({"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
                            intel_lookup=lambda cve: stale_lookup[cve],
                            intel_stale=True)
    assert {d.objection_type for d in drafts} == {"stale_intel"}


def test_rule4_requires_nonempty_cve_and_matches_words():
    result = _result("MAS-T-1", [_claim("MAS-T-1:c1", refs="kb")])
    # Empty cve_id conflicts never fire (old false-positive path).
    drafts = review_results(
        {"MAS-T-1": _request("MAS-T-1")}, {"MAS-T-1": result},
        intel_lookup=None, intel_stale=False,
        identity_conflicts=({"asset_id": "WS-01", "cve_id": ""},),
    )
    assert "identity_conflict" not in _types(drafts)


def test_ledger_rejects_double_resolution():
    ledger = ObjectionLedger()
    from engine.mas.contracts import parse_objection

    objection = parse_objection({
        "objection_id": "MAS-O-1", "target_task_id": "MAS-T-1",
        "challenged_claim_id": "MAS-T-1:c1", "objection_type": "provenance_gap",
        "severity": "low", "reason": "r", "supporting_evidence": [],
        "missing_evidence": [], "proposed_resolution": "p",
        "resolution_state": "open", "created_at": None,
    })
    ledger.add(objection)
    ledger.resolve("MAS-O-1", "accepted", "ok")
    with pytest.raises(ValueError, match="already resolved"):
        ledger.resolve("MAS-O-1", "rejected", "changed my mind")
    assert ledger.objections[0].resolution_state == "open"
