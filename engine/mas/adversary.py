"""Independent adversarial auditor.

Deterministic rules produce structured objections over specialist RESULTS
TREATED AS UNTRUSTED DATA. The auditor never mutates results, never executes
tools, and never receives the audit log (the coordinator is its sole writer).

There is NO LLM route in this subsystem: the coordinator accepts no objection
provider at all (any injected value is rejected at construction), so only the
deterministic objections below can ever reach a MAS evaluation. The previous
optional LLM path (fenced prompts, simulated transport, privacy-envelope
provider) was removed at phase-3 closure: a transport that cannot be
verifiably bound to the engine's no-redirect path proves nothing, and no
product code may execute an injected provider.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from engine.mas.contracts import (
    AdversarialObjection,
    EvidenceRef,
    SpecialistResult,
    TaskRequest,
    parse_objection,
)
from engine.mas.contracts import (
    sanitize_display_text as _sanitize,
)
from engine.probes.base import SEVERITY_ORDER


@dataclass(frozen=True)
class DraftObjection:
    """Objection before the coordinator assigns its identity (MAS-O-n)."""

    target_task_id: str
    challenged_claim_id: str
    objection_type: str
    severity: str
    reason: str
    supporting_evidence: tuple[EvidenceRef, ...] = ()
    missing_evidence: tuple[str, ...] = ()
    proposed_resolution: str = "request additional evidence via the coordinator"

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_task_id": self.target_task_id,
            "challenged_claim_id": self.challenged_claim_id,
            "objection_type": self.objection_type,
            "severity": self.severity,
            "reason": self.reason,
            "supporting_evidence": [ref.to_dict() for ref in self.supporting_evidence],
            "missing_evidence": list(self.missing_evidence),
            "proposed_resolution": self.proposed_resolution,
            "resolution_state": "open",
        }


class ObjectionLedger:
    """Append-only objection history; original results are never rewritten."""

    def __init__(self) -> None:
        self._objections: list[AdversarialObjection] = []
        self._resolutions: list[dict[str, Any]] = []

    @property
    def objections(self) -> tuple[AdversarialObjection, ...]:
        return tuple(self._objections)

    @property
    def resolutions(self) -> tuple[Mapping[str, Any], ...]:
        return tuple(self._resolutions)

    def add(self, objection: AdversarialObjection) -> None:
        if any(existing.objection_id == objection.objection_id for existing in self._objections):
            raise ValueError(f"ledger: duplicate objection_id {objection.objection_id!r}")
        self._objections.append(objection)

    def resolve(self, objection_id: str, state: str, reason: str) -> Mapping[str, Any]:
        """Append a resolution record; the original objection stays untouched."""
        from engine.mas.contracts import OBJECTION_RESOLUTION_STATES

        if state not in OBJECTION_RESOLUTION_STATES:
            raise ValueError(f"ledger: unknown resolution state {state!r}")
        target = next(
            (item for item in self._objections if item.objection_id == objection_id),
            None,
        )
        if target is None:
            raise ValueError(f"ledger: unknown objection {objection_id!r}")
        if any(item["objection_id"] == objection_id for item in self._resolutions):
            raise ValueError(f"ledger: objection {objection_id!r} already resolved")
        record = {
            "objection_id": objection_id,
            "resolution_state": state,
            "reason": _sanitize(reason, max_length=1000),
            "seq": len(self._resolutions),
        }
        self._resolutions.append(record)
        return record


def review_results(
    requests: Mapping[str, TaskRequest],
    results: Mapping[str, SpecialistResult],
    *,
    intel_lookup: Callable[[str], Mapping[str, Any]] | None,
    intel_stale: bool,
    identity_conflicts: Sequence[Mapping[str, Any]] = (),
) -> tuple[DraftObjection, ...]:
    """Run the deterministic objection rules (pure; results are data)."""
    drafts: list[DraftObjection] = []

    def claim_requests(result: SpecialistResult) -> TaskRequest | None:
        return requests.get(result.task_id)

    for task_id in sorted(results):
        result = results[task_id]
        request = claim_requests(result)
        for claim in result.claims:
            claim_ref = any(
                ref.ref_type == "cds.evidence" for ref in claim.evidence_refs
            )
            twin_only = bool(claim.evidence_refs) and all(
                ref.ref_type == "cds.twin" for ref in claim.evidence_refs
            )
            # 1. provenance gap (invariant guard; the contract also rejects it)
            if claim.epistemic_status != "unknown" and not claim.evidence_refs:
                drafts.append(
                    DraftObjection(
                        target_task_id=task_id,
                        challenged_claim_id=claim.claim_id,
                        objection_type="provenance_gap",
                        severity="high",
                        reason=f"claim {claim.claim_id} has no evidence references",
                    )
                )
            # 2. overstatement: "observed" resting only on declared twin data
            if claim.epistemic_status == "observed" and twin_only:
                drafts.append(
                    DraftObjection(
                        target_task_id=task_id,
                        challenged_claim_id=claim.claim_id,
                        objection_type="overstatement",
                        severity="high",
                        reason=(
                            f"claim {claim.claim_id} is marked observed but only "
                            "cites declared (twin) data"
                        ),
                    )
                )
            # 3. out of scope
            if request is not None:
                outside = [
                    asset_id
                    for asset_id in claim.asset_ids
                    if asset_id not in request.scope_asset_ids
                ]
                if outside:
                    drafts.append(
                        DraftObjection(
                            target_task_id=task_id,
                            challenged_claim_id=claim.claim_id,
                            objection_type="out_of_scope",
                            severity="high",
                            reason=(
                                f"claim {claim.claim_id} cites assets outside its "
                                f"scope: {sorted(outside)}"
                            ),
                        )
                    )
            # 4. identity conflicts flagged by the engine's applicability analysis
            intel_ref_ids = {
                ref.id.lower() for ref in claim.evidence_refs if ref.ref_type == "cds.intel"
            }
            for conflict in identity_conflicts:
                conflict_cve = str(conflict.get("cve_id", "")).lower()
                if not conflict_cve:
                    continue
                statement_hit = (
                    f" {claim.statement.lower()} ".find(f" {conflict_cve} ") != -1
                )
                if (
                    conflict.get("asset_id") in claim.asset_ids
                    and (conflict_cve in intel_ref_ids or statement_hit)
                ):
                    drafts.append(
                        DraftObjection(
                            target_task_id=task_id,
                            challenged_claim_id=claim.claim_id,
                            objection_type="identity_conflict",
                            severity="medium",
                            reason=(
                                f"asset {conflict.get('asset_id')} has conflicting "
                                f"applicability rows for {conflict.get('cve_id')}"
                            ),
                            missing_evidence=("reconciliation",),
                        )
                    )
            # 5. confidence unjustified: high confidence without observed evidence
            if claim.confidence == "high" and not claim_ref:
                drafts.append(
                    DraftObjection(
                        target_task_id=task_id,
                        challenged_claim_id=claim.claim_id,
                        objection_type="confidence_unjustified",
                        severity="low",
                        reason=(
                            f"claim {claim.claim_id} is high confidence without "
                            "observed evidence"
                        ),
                    )
                )
            # 7. severity vocabulary guard (contract parity, defense in depth)
            if claim.severity is not None and claim.severity not in SEVERITY_ORDER:
                drafts.append(
                    DraftObjection(
                        target_task_id=task_id,
                        challenged_claim_id=claim.claim_id,
                        objection_type="severity_out_of_vocabulary",
                        severity="low",
                        reason=f"claim {claim.claim_id} severity outside vocabulary",
                    )
                )
            # 8. intel corroboration missing locally (stale/missing is rule 6)
            intel_refs = [
                ref.id
                for ref in claim.evidence_refs
                if ref.ref_type == "cds.intel"
            ]
            if intel_refs and intel_lookup is not None:
                for cve_id in intel_refs:
                    found = intel_lookup(cve_id)
                    error = found.get("error")
                    if error in {"INDEX_STALE", "INDEX_MISSING"}:
                        continue
                    if error is not None:
                        drafts.append(
                            DraftObjection(
                                target_task_id=task_id,
                                challenged_claim_id=claim.claim_id,
                                objection_type="intel_not_found",
                                severity="low",
                                reason=(
                                    f"claim {claim.claim_id} cites {cve_id} but the "
                                    f"local index returns {error}"
                                ),
                            )
                        )
    # 6. stale intel corroboration
    if intel_stale:
        for task_id in sorted(results):
            for claim in results[task_id].claims:
                if any(ref.ref_type == "cds.intel" for ref in claim.evidence_refs):
                    drafts.append(
                        DraftObjection(
                            target_task_id=task_id,
                            challenged_claim_id=claim.claim_id,
                            objection_type="stale_intel",
                            severity="medium",
                            reason=(
                                f"claim {claim.claim_id} cites intel corroboration "
                                "from a stale local index"
                            ),
                        )
                    )
    return tuple(drafts)


def finalize_objections(
    drafts: Sequence[DraftObjection],
    *,
    results: Mapping[str, SpecialistResult],
    counter_start: int = 1,
    created_at: str | None = None,
) -> tuple[AdversarialObjection, ...]:
    """Validate drafts against results and assign coordinator-owned ids.

    A draft whose target task or claim does not exist is REJECTED (fail-closed
    against hallucinated targets).
    """
    finalized: list[AdversarialObjection] = []
    counter = counter_start
    for draft in drafts:
        result = results.get(draft.target_task_id)
        if result is None:
            raise ValueError(
                f"adversary: objection targets unknown task {draft.target_task_id!r}"
            )
        if all(claim.claim_id != draft.challenged_claim_id for claim in result.claims):
            raise ValueError(
                f"adversary: objection targets unknown claim "
                f"{draft.challenged_claim_id!r}"
            )
        payload = draft.to_dict()
        payload["objection_id"] = f"MAS-O-{counter}"
        payload["created_at"] = created_at
        finalized.append(parse_objection(payload))
        counter += 1
    return tuple(finalized)
