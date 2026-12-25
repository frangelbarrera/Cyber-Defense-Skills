"""Deterministic specialists for slice 1.

Each specialist is a PURE function that reuses existing engine capabilities
through the cap-checked snapshot. No LLM calls, no network, no writes. Empty
coverage is declared with ``skipped_reasons`` — never speculated.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone

from engine import __version__ as ENGINE_VERSION
from engine.mas.contracts import (
    Claim,
    Coverage,
    EvidenceRef,
    SpecialistResult,
    TaskRequest,
)
from engine.mas.scheduler import ExecutionContext
from engine.mas.snapshot import EnvironmentSnapshot


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _claim_id(task_id: str, index: int) -> str:
    # Coordinator-owned namespace: claims are renamed during consolidation.
    return f"{task_id}:c{index}"


def _ref_seq(refs: tuple[EvidenceRef, ...]) -> EvidenceRef | None:
    for ref in refs:
        if ref.ref_type == "cds.evidence" and ref.seq is not None:
            return ref
    return None


def intelligence_specialist(
    task: TaskRequest, ctx: ExecutionContext, snapshot: EnvironmentSnapshot
) -> SpecialistResult:
    """CVE/asset correlation reusing the engine's precomputed assessments.

    Claims come from the deterministic motor output (curated knowledge path);
    the local intel index corroborates them when fresh. A stale or missing
    index degrades the result to ``partial`` with an explicit reason.
    """
    errors: list[str] = []
    claims: list[Claim] = []
    attempted = 0
    skipped: list[str] = []
    if snapshot.intel_missing:
        skipped.append("intel_index_missing")
    elif snapshot.intel_stale:
        skipped.append("intel_index_stale")
    assessments = snapshot.motor_artifacts(ctx, "cve_assessments")
    twin_sha256 = snapshot.motor_artifacts(ctx, "twin_sha256")
    index = 0
    for assessment in assessments:
        attempted += 1
        if skipped:
            continue
        if index > 0 and ctx.deadline_expired():
            # Cooperative deadline: degrade explicitly, never silently finish.
            if "deadline_expired" not in skipped:
                skipped.append("deadline_expired")
            continue
        asset_id = str(assessment.get("asset_id", ""))
        cve_id = str(assessment.get("cve_id", ""))
        confidence = assessment.get("confidence")
        refs: list[EvidenceRef] = []
        kb_ref = EvidenceRef(ref_type="cds.kb", id=cve_id.lower())
        refs.append(kb_ref)
        if asset_id:
            refs.append(
                EvidenceRef(ref_type="cds.twin", id=asset_id, sha256=twin_sha256)
            )
        corroboration = snapshot.intel_lookup(ctx, cve_id)
        if corroboration.get("error") is None:
            refs.append(EvidenceRef(ref_type="cds.intel", id=cve_id.lower()))
        elif corroboration.get("error") == "NOT_FOUND":
            # The claim stays (curated path); the adversary reviews corroboration.
            errors.append(f"intel index lacks {cve_id}")
        statement = (
            f"{cve_id} applicability for {asset_id}: "
            f"{assessment.get('applicability', 'UNKNOWN')} "
            f"(review={assessment.get('review_status', 'unknown')})"
        )
        index += 1
        claims.append(
            Claim(
                claim_id=_claim_id(task.task_id, index),
                statement=statement,
                asset_ids=(asset_id,) if asset_id else (),
                epistemic_status="matched",
                confidence=confidence if confidence in {"high", "medium", "low"} else "low",
                evidence_refs=tuple(refs),
                severity=assessment.get("severity"),
            )
        )
    status = "completed"
    if skipped:
        # Explained incompleteness (stale index, deadline) is partial, never a
        # bare failure; "failed" stays for unexplained errors.
        status = "partial"
    completed = len(claims)
    return SpecialistResult(
        task_id=task.task_id,
        specialist_id="intelligence",
        engine_version=ENGINE_VERSION,
        status=status,
        claims=tuple(claims),
        coverage=Coverage(attempted=attempted, completed=completed, skipped_reasons=tuple(skipped)),
        errors=tuple(errors[: 32]),
        started_at=_now(),
        finished_at=_now(),
    )


def evidence_specialist(
    task: TaskRequest, ctx: ExecutionContext, snapshot: EnvironmentSnapshot
) -> SpecialistResult:
    """Passive telemetry correlation over ingested evidence (no discovery)."""
    errors: list[str] = []
    claims: list[Claim] = []
    skipped: list[str] = []
    records = snapshot.evidence_records(ctx, task.evidence_refs)
    attempted = 1
    if not snapshot.has_detection_rules:
        attempted = 0
        skipped.append("no_detection_rules")
    else:
        events = [
            (seq, dict(record.get("payload", {})))
            for seq, record in sorted(records.items())
        ]
        correlation = snapshot.correlate(
            ctx,
            events,
            telemetry_loaded=bool(events),
        )
        evidence_ref = _ref_seq(task.evidence_refs)
        if correlation.get("status") == "inconclusive":
            skipped.append("correlation_inconclusive")
        elif evidence_ref is None:
            skipped.append("correlation_without_evidence_ref")
        else:
            for rule_result in correlation.get("rules", []):
                if not rule_result.get("matched_alerts"):
                    continue
                asset_ids = tuple(rule_result.get("asset_ids", ()))
                if not asset_ids:
                    continue
                # Each matched rule is an analysis unit of its own; `index`
                # is re-derived from len(claims) so the later engine-finding
                # and posture blocks can never collide or hit an undefined
                # name when no rule matched (P1 fix, phase 3).
                attempted += 1
                index = len(claims) + 1
                claims.append(
                    Claim(
                        claim_id=_claim_id(task.task_id, index),
                        statement=(
                            f"rule {rule_result.get('rule_id', 'unknown')} "
                            f"(technique {rule_result.get('technique_id', 'unknown')}) "
                            f"matched {rule_result.get('matched_alerts')} observed "
                            "alert(s) linked to declared twin assets"
                        ),
                        asset_ids=asset_ids,
                        epistemic_status="observed",
                        confidence="high",
                        evidence_refs=(
                            EvidenceRef(
                                ref_type="cds.evidence",
                                id=evidence_ref.id,
                                seq=evidence_ref.seq,
                                sha256=evidence_ref.sha256,
                            ),
                        ),
                    )
                )
    status = "completed"
    if skipped:
        # Explained incompleteness (stale index, deadline) is partial, never a
        # bare failure; "failed" stays for unexplained errors.
        status = "partial"
    return SpecialistResult(
        task_id=task.task_id,
        specialist_id="evidence",
        engine_version=ENGINE_VERSION,
        status=status,
        claims=tuple(claims),
        coverage=Coverage(attempted=attempted, completed=len(claims), skipped_reasons=tuple(skipped)),
        errors=tuple(errors[:32]),
        started_at=_now(),
        finished_at=_now(),
    )


def platforms_specialist(
    task: TaskRequest, ctx: ExecutionContext, snapshot: EnvironmentSnapshot
) -> SpecialistResult:
    """Domain/protocol/platform interpretation from the knowledge base."""
    errors: list[str] = []
    claims: list[Claim] = []
    skipped: list[str] = []
    twin_sha256 = snapshot.motor_artifacts(ctx, "twin_sha256")
    assets = snapshot.assets(ctx, task.scope_asset_ids)
    domains = snapshot.kb_domains(ctx)
    attempted = len(task.scope_asset_ids)
    if not domains:
        skipped.append("kb_domains_empty")
    index = 0
    for asset_id, asset in sorted(assets.items()):
        if not isinstance(asset, Mapping):
            continue
        family = str(asset.get("os_family") or asset.get("domain") or "").lower()
        protocols = tuple(
            str(item).lower() for item in (asset.get("protocols") or ())
        )
        for domain_id, domain in sorted(domains.items()):
            if not isinstance(domain, Mapping):
                continue
            key = str(domain.get("asset_key", "")).lower()
            values = tuple(str(item).lower() for item in (domain.get("values") or ()))
            domain_protocols = tuple(
                str(item).lower() for item in (domain.get("protocols") or ())
            )
            applies = bool(
                (key and (family == key or family in values))
                or (domain_protocols and protocols and set(protocols) & set(domain_protocols))
            )
            if not applies:
                continue
            # Every applied (asset, domain) pair is an analysis unit: the
            # coverage invariant completed <= attempted must hold even when
            # one asset matches several domain profiles (P1 fix, phase 3).
            attempted += 1
            index += 1
            claims.append(
                Claim(
                    claim_id=_claim_id(task.task_id, index),
                    statement=(
                        f"asset {asset_id} matches domain profile {domain_id}"
                    ),
                    asset_ids=(asset_id,),
                    epistemic_status="matched",
                    confidence="medium",
                    evidence_refs=(
                        EvidenceRef(
                            ref_type="cds.twin", id=asset_id, sha256=twin_sha256
                        ),
                        EvidenceRef(ref_type="cds.kb", id=f"domain-{domain_id}"),
                    ),
                )
            )
    scope = set(task.scope_asset_ids)
    # Engine findings (phase 3): REAL, already-computed Orchestrator findings
    # represented with verifiable cds.finding refs. They are engine analysis
    # output — matched, never "observed telemetry" — and are NOT duplicated
    # into the deterministic report (the engine already owns that section).
    index = len(claims)
    if snapshot.findings_provided:
        for finding in snapshot.findings_snapshot(ctx):
            f_assets = tuple(str(a) for a in (finding.get("assets") or ()))
            scoped = tuple(a for a in f_assets if a in scope)
            if not scoped:
                continue
            # Each scoped engine finding is an analysis unit of its own:
            # attempted must count every unit so coverage stays honest.
            attempted += 1
            index += 1
            severity = str(finding.get("severity") or "").lower() or None
            claims.append(
                Claim(
                    claim_id=_claim_id(task.task_id, index),
                    statement=(
                        f"engine finding {finding.get('finding_id')}: "
                        f"{finding.get('title')} (severity {finding.get('severity')})"
                    ),
                    asset_ids=scoped,
                    epistemic_status="matched",
                    confidence="high",
                    evidence_refs=(
                        EvidenceRef(
                            ref_type="cds.finding",
                            id=str(finding.get("finding_id")),
                            sha256=str(finding.get("sha256")),
                        ),
                    ),
                    severity=severity,
                )
            )
    # Protocol posture (phase 3): real _protocol_posture() records with
    # verifiable cds.posture refs; matched engine analysis, not telemetry.
    index = len(claims)
    if snapshot.protocol_posture_provided:
        for record in snapshot.protocol_posture_snapshot(ctx):
            p_assets = tuple(str(a) for a in (record.get("assets") or ()))
            scoped = tuple(a for a in p_assets if a in scope)
            warnings = tuple(record.get("matched_warnings") or ())
            if not scoped and not warnings:
                continue
            attempted += 1
            index += 1
            claims.append(
                Claim(
                    claim_id=_claim_id(task.task_id, index),
                    statement=(
                        f"protocol {record.get('protocol_id')} posture: "
                        f"{len(warnings)} matched warning(s), "
                        f"{len(scoped)} asset(s) in scope"
                    ),
                    asset_ids=scoped,
                    epistemic_status="matched",
                    confidence="high",
                    evidence_refs=(
                        EvidenceRef(
                            ref_type="cds.posture",
                            id=str(record.get("protocol_id")),
                            sha256=str(record.get("sha256")),
                        ),
                    ),
                )
            )
    status = "completed"
    if skipped:
        # Explained incompleteness (stale index, deadline) is partial, never a
        # bare failure; "failed" stays for unexplained errors.
        status = "partial"
    return SpecialistResult(
        task_id=task.task_id,
        specialist_id="platforms",
        engine_version=ENGINE_VERSION,
        status=status,
        claims=tuple(claims),
        coverage=Coverage(attempted=attempted, completed=len(claims), skipped_reasons=tuple(skipped)),
        errors=tuple(errors[:32]),
        started_at=_now(),
        finished_at=_now(),
    )
