"""Deterministic multi-agent coordinator (slice 1).

Composes the closed specialist registry, the bounded scheduler and the
adversarial auditor. Reuses the engine's deterministic artifacts (findings,
CVE assessments, twin) instead of re-deriving them; it never grants
capabilities beyond the closed read-only allowlist, never writes anything
except the caller-provided append-only AuditLog (single-writer: this thread),
and never produces a falsely complete evaluation.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from engine import __version__ as ENGINE_VERSION
from engine.execution.audit import AuditLog
from engine.mas.adversary import (
    ObjectionLedger,
    finalize_objections,
    review_results,
)
from engine.mas.contracts import (
    AdversarialObjection,
    EvidenceRef,
    SpecialistResult,
    TaskRequest,
    canonical_bytes,
    dedup_identity,
    idempotency_key_for,
    parse_specialist_result,
)
from engine.mas.registry import (
    ROLE_CAPABILITIES,
    SPECIALIST_IDS,
    assets_with_versions,
    get_specialist,
    select_specialists,
    specialist_dispositions,
)
from engine.mas.scheduler import (
    ExecutionContext,
    PlanResult,
    SchedTask,
    TaskDAG,
    run_plan,
)
from engine.mas.snapshot import EnvironmentSnapshot, IntelLocalIndex

_MAX_TASKS = 64
_MAX_EVIDENCE_REFS_PER_TASK = 32


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass(frozen=True)
class MASInputs:
    """Everything the coordinator reads; claims never embed engine objects."""

    twin_assets: Mapping[str, Any]
    twin_sha256: str
    twin_object: Any = None  # handed transiently to the engine correlator only
    kb_domains: Mapping[str, Any] = field(default_factory=dict)
    evidence_records: Mapping[int, Mapping[str, Any]] = field(default_factory=dict)
    detection_rules: list[dict[str, Any]] | None = None
    cve_assessments: Sequence[Mapping[str, Any]] | None = None
    findings: Sequence[Mapping[str, Any]] | None = None
    protocol_posture: Sequence[Mapping[str, Any]] | None = None
    identity_conflicts: Sequence[Mapping[str, Any]] = ()
    intel_index_path: str | Path | None = None
    run_id: str = ""


@dataclass(frozen=True)
class MergedTask:
    """A deduplicated schedulable task with its provenance (requested_by)."""

    sched: SchedTask
    requested_by: tuple[str, ...]
    identity_sha256: str


@dataclass(frozen=True)
class MultiAgentEvaluation:
    """Traceable consolidation of specialist results and objections."""

    schema_version: int
    run_id: str
    status: str
    complete: bool
    not_covered: tuple[str, ...]
    outcomes: tuple[Mapping[str, Any], ...]
    objections: tuple[AdversarialObjection, ...]
    specialist_coverage: Mapping[str, Any]
    limitations: tuple[str, ...]
    disclosure: Mapping[str, Any]
    counters: Mapping[str, int]
    observability: Mapping[str, Any]

    def to_dict(self) -> dict[str, Any]:
        """Full serialization (includes volatile fields)."""
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "status": self.status,
            "complete": self.complete,
            "not_covered": list(self.not_covered),
            "results": [dict(outcome) for outcome in self.outcomes],
            "objections": [objection.to_dict() for objection in self.objections],
            "specialist_coverage": {k: dict(v) for k, v in self.specialist_coverage.items()},
            "limitations": list(self.limitations),
            "disclosure": dict(self.disclosure),
            "counters": dict(self.counters),
            "observability": dict(self.observability),
        }

    def stable_payload(self) -> dict[str, Any]:
        """Canonical subset WITHOUT volatile fields (byte-identical across runs)."""
        stable_results = []
        for outcome in self.outcomes:
            payload = dict(outcome)
            if "result" in payload:
                result_payload = dict(payload["result"])
                result_payload.pop("started_at", None)
                result_payload.pop("finished_at", None)
                payload["result"] = result_payload
            stable_results.append(payload)
        return {
            "schema_version": self.schema_version,
            "status": self.status,
            "complete": self.complete,
            "not_covered": sorted(self.not_covered),
            "results": stable_results,
            "objections": [
                {key: value for key, value in objection.to_dict().items() if key != "created_at"}
                for objection in self.objections
            ],
            "specialist_coverage": {k: dict(v) for k, v in self.specialist_coverage.items()},
            "limitations": list(self.limitations),
            "disclosure": dict(self.disclosure),
            "counters": dict(self.counters),
        }

    def stable_bytes(self) -> bytes:
        return canonical_bytes(self.stable_payload())


class MASCoordinator:
    """Owns planning, dispatch, audit and consolidation (single-writer)."""

    def __init__(
        self,
        inputs: MASInputs,
        *,
        audit_log: AuditLog | None = None,
        max_workers: int = 1,
        plan_deadline_seconds: float | None = None,
        clock: Callable[[], float] | None = None,
        objection_provider: Any | None = None,
    ) -> None:
        self.inputs = inputs
        self.audit_log = audit_log
        self.max_workers = max(1, int(max_workers))
        self.plan_deadline_seconds = plan_deadline_seconds
        self.clock = clock  # None -> scheduler default (time.monotonic)
        if objection_provider is not None:
            # Fail-closed (phase 3 closure): the LLM objections route is
            # DISABLED in the product. No provider — raw, privacy-wrapped or
            # otherwise — is accepted or ever executed: no transport can be
            # verifiably bound to the engine's no-redirect path, so the
            # coordinator uses ONLY the deterministic objections.
            raise ValueError(
                "coordinator: LLM objection providers are disabled; MAS uses "
                "only deterministic objections (no provider is accepted)"
            )
        self._audit_failed = False
        self.run_id = inputs.run_id or self._derive_run_id()
        self.intel = IntelLocalIndex(inputs.intel_index_path)
        self.snapshot = self._build_snapshot()
        self.ledger = ObjectionLedger()

    # ------------------------------------------------------------- planning
    def _derive_run_id(self) -> str:
        seed = canonical_bytes(
            {"assets": sorted(self.inputs.twin_assets), "engine": ENGINE_VERSION}
        )
        return f"mas-{hashlib.sha256(seed).hexdigest()[:16]}"

    def _build_snapshot(self) -> EnvironmentSnapshot:
        records = {
            seq: dict(record)
            for seq, record in sorted(self.inputs.evidence_records.items())
        }
        return EnvironmentSnapshot(
            twin_assets=self.inputs.twin_assets,
            kb_domains=self.inputs.kb_domains,
            evidence_records=records,
            intel=self.intel,
            motor_artifacts={
                "cve_assessments": tuple(self.inputs.cve_assessments or ()),
                "detection_rules": self.inputs.detection_rules,
                "twin_sha256": self.inputs.twin_sha256,
            },
            available_asset_ids=tuple(self.inputs.twin_assets),
            detection_rules=self.inputs.detection_rules,
            twin_object=self.inputs.twin_object,
            cve_assessments_provided=self.inputs.cve_assessments is not None,
            detection_rules_provided=self.inputs.detection_rules is not None,
            findings=self.inputs.findings,
            protocol_posture=self.inputs.protocol_posture,
        )

    def _twin_ref(self, asset_id: str) -> EvidenceRef:
        return EvidenceRef(
            ref_type="cds.twin", id=asset_id, sha256=self.inputs.twin_sha256
        )

    def _evidence_refs(
        self, limit: int = _MAX_EVIDENCE_REFS_PER_TASK
    ) -> tuple[EvidenceRef, ...]:
        refs: list[EvidenceRef] = []
        for seq in sorted(self.inputs.evidence_records):
            record_hash = str(self.inputs.evidence_records[seq].get("hash", ""))
            refs.append(
                EvidenceRef(
                    ref_type="cds.evidence",
                    id=f"record-{seq}",
                    seq=seq,
                    sha256=record_hash,
                )
            )
            if len(refs) >= limit:
                break
        return tuple(refs)

    def build_requests(self) -> tuple[TaskRequest, ...]:
        """Dynamic selection -> scoped, capability-bounded task requests."""
        selected = select_specialists(self.snapshot)
        requests: list[TaskRequest] = []

        def next_request(
            specialist_id: str,
            objective: str,
            *,
            scope: tuple[str, ...],
            refs: tuple[EvidenceRef, ...],
            dependencies: tuple[str, ...] = (),
        ) -> None:
            request = TaskRequest(
                task_id=f"MAS-T-{len(requests) + 1}",
                specialist_id=specialist_id,
                objective=objective,
                scope_asset_ids=scope,
                evidence_refs=refs,
                dependencies=dependencies,
                permitted_capabilities=ROLE_CAPABILITIES[specialist_id],
                timeout_seconds=600,
                token_budget=50_000,
                max_attempts=1,
                created_at=_now(),
            )
            request = replace(
                request, idempotency_key=idempotency_key_for(request)
            )
            requests.append(request)

        all_assets = tuple(sorted(self.inputs.twin_assets))
        if "platforms" in selected:
            next_request(
                "platforms",
                "Interpret platform/domain profiles for twin assets",
                scope=all_assets,
                refs=(),
            )
        if "evidence" in selected:
            next_request(
                "evidence",
                "Correlate ingested evidence against detection rules",
                scope=all_assets,
                refs=self._evidence_refs(),
            )
        if "intelligence" in selected:
            versioned = assets_with_versions(self.snapshot)
            twin_refs = tuple(self._twin_ref(asset_id) for asset_id in versioned)
            intel_refs = tuple(
                EvidenceRef(ref_type="cds.intel", id=str(item.get("cve_id", "")).lower())
                for item in (self.inputs.cve_assessments or ())
                if item.get("cve_id")
            )
            refs = (twin_refs + intel_refs)[:_MAX_EVIDENCE_REFS_PER_TASK]
            # Intelligence waits for platform normalization (issue §3).
            dependencies = tuple(
                request.task_id
                for request in requests
                if request.specialist_id == "platforms"
            )
            next_request(
                "intelligence",
                "Correlate local intelligence with asset identities",
                scope=tuple(versioned),
                refs=refs,
                dependencies=dependencies,
            )
        if len(requests) > _MAX_TASKS:
            raise ValueError("coordinator: task plan exceeds the 64-task limit")
        return tuple(requests)

    def build_dag(self) -> tuple[TaskDAG, dict[str, MergedTask]]:
        """Dedup by canonical identity and build the DAG."""
        return merge_requests(self.build_requests())

    # ------------------------------------------------------------ execution
    def _dispatch(self, task: SchedTask, ctx: ExecutionContext) -> SpecialistResult:
        specialist = get_specialist(task.request.specialist_id)
        result = specialist(task.request, ctx, self.snapshot)
        # Trust boundary: a result may never impersonate another task/specialist
        # (a mismatched id would silently bypass scope review in the adversary).
        if result.task_id != task.request.task_id:
            raise ValueError(
                f"coordinator: specialist returned task_id {result.task_id!r}, "
                f"expected {task.request.task_id!r}"
            )
        if result.specialist_id != task.request.specialist_id:
            raise ValueError(
                f"coordinator: specialist returned specialist_id "
                f"{result.specialist_id!r}, expected {task.request.specialist_id!r}"
            )
        # Defense in depth: even our own specialists pass the strict contract.
        return parse_specialist_result(result.to_dict())

    def _audit(self, event_type: str, payload: Mapping[str, Any]) -> None:
        if self.audit_log is None:
            return
        try:
            self.audit_log.append(
                "mas:" + event_type, {"run_id": self.run_id, **dict(payload)}
            )
        except Exception:
            # Fail-closed: the evaluation degrades instead of pretending the
            # audit trail is intact (contract §2.6).
            self._audit_failed = True

    def run(self) -> MultiAgentEvaluation:
        """Plan -> dispatch -> audit -> adversary -> deterministic consolidation."""
        dag, merged = self.build_dag()
        dispositions = specialist_dispositions(self.snapshot)
        self._audit(
            "plan",
            {
                "actor": "mas:coordinator",
                "tasks": [task.task_id for task in dag.tasks],
            },
        )
        scheduler_kwargs: dict[str, Any] = {}
        if self.clock is not None:
            scheduler_kwargs["clock"] = self.clock
        plan: PlanResult = run_plan(
            dag,
            self._dispatch,
            max_workers=self.max_workers,
            plan_deadline_seconds=self.plan_deadline_seconds,
            context_size_for=self._context_size,
            **scheduler_kwargs,
        )
        self._audit(
            "execution",
            {
                "actor": "mas:coordinator",
                "complete": plan.complete,
                "not_covered": list(plan.not_covered),
            },
        )
        results_by_task: dict[str, SpecialistResult] = {}
        for outcome in plan.outcomes:
            if outcome.result is None:
                continue
            task_info = merged.get(outcome.task_id)
            expected_task_id = (
                task_info.sched.request.task_id if task_info else outcome.task_id
            )
            expected_specialist = (
                task_info.sched.request.specialist_id
                if task_info
                else outcome.result.specialist_id
            )
            # Trust boundary at COLLECTION time (wrapper-proof): a result may
            # never impersonate another task or specialist.
            if (
                outcome.result.task_id != expected_task_id
                or outcome.result.specialist_id != expected_specialist
            ):
                raise ValueError(
                    "coordinator: specialist result impersonation detected "
                    f"(task {outcome.task_id} returned "
                    f"task_id={outcome.result.task_id!r}, "
                    f"specialist_id={outcome.result.specialist_id!r})"
                )
            results_by_task[outcome.task_id] = outcome.result
        requests_by_task: dict[str, TaskRequest] = {
            task.sched.task_id: task.sched.request for task in merged.values()
        }
        drafts = review_results(
            requests_by_task,
            results_by_task,
            intel_lookup=self._lookup_intel,
            intel_stale=self.intel.stale,
            identity_conflicts=tuple(self.inputs.identity_conflicts),
        )
        llm_status = "off"  # no LLM route exists: deterministic objections only
        objections = finalize_objections(
            drafts, results=results_by_task, created_at=_now()
        )
        for objection in objections:
            self.ledger.add(objection)
            self._audit(
                "objection",
                {
                    "actor": "mas:adversary",
                    "objection_id": objection.objection_id,
                    "target_task_id": objection.target_task_id,
                    "objection_type": objection.objection_type,
                    "severity": objection.severity,
                },
            )
        high_open = any(
            objection.severity == "high" and objection.resolution_state == "open"
            for objection in objections
        )
        # Honest specialist coverage: every specialist gets an explicit final
        # disposition; nothing applicable can silently vanish (phase 2, 2.4).
        coverage: dict[str, dict[str, str]] = {}
        for specialist_id in SPECIALIST_IDS:
            disposition, reason = dispositions[specialist_id]
            coverage[specialist_id] = {"disposition": disposition, "reason": reason}
        status_to_disposition = {
            "completed": "completed",
            "partial": "partial",
            "blocked": "blocked",
            "failed": "failed",
            "timed_out": "failed",
            "cancelled": "failed",
        }
        for outcome in plan.outcomes:
            task_info = merged.get(outcome.task_id)
            outcome_specialist = (
                task_info.sched.request.specialist_id if task_info else None
            )
            if outcome_specialist is None or outcome_specialist not in coverage:
                continue
            disposition = status_to_disposition.get(outcome.status, "failed")
            reason = outcome.reason or disposition
            coverage[outcome_specialist] = {"disposition": disposition, "reason": reason}
        if self.audit_log is None or self._audit_failed:
            audit_status = "unavailable"
        else:
            audit_status = "recorded"
        complete = (
            plan.complete
            and not high_open
            and audit_status == "recorded"
            and all(
                entry["disposition"] in {"completed", "not_applicable"}
                for entry in coverage.values()
            )
        )
        if all(
            outcome.status in {"failed", "cancelled"} for outcome in plan.outcomes
        ):
            status = "failed"
        elif complete:
            status = "completed"
        else:
            status = "partial"
        if audit_status == "unavailable":
            status = "degraded"
        not_covered = tuple(sorted(plan.not_covered))
        self._audit(
            "consolidation",
            {
                "actor": "mas:coordinator",
                "status": status,
                "complete": complete,
                "objections": len(objections),
            },
        )
        epistemic_counts = {"observed": 0, "matched": 0, "inferred": 0, "unknown": 0}
        claims_total = 0
        claims_with_refs = 0
        for outcome in plan.outcomes:
            if outcome.result is None:
                continue
            for claim in outcome.result.claims:
                claims_total += 1
                epistemic_counts[claim.epistemic_status] = (
                    epistemic_counts.get(claim.epistemic_status, 0) + 1
                )
                if claim.evidence_refs:
                    claims_with_refs += 1
        disposition_counts: dict[str, int] = {}
        for entry in coverage.values():
            disposition_counts[entry["disposition"]] = (
                disposition_counts.get(entry["disposition"], 0) + 1
            )
        counters = {
            "specialists_selected": disposition_counts.get("selected", 0),
            "specialists_completed": disposition_counts.get("completed", 0),
            "specialists_partial": disposition_counts.get("partial", 0),
            "specialists_blocked": disposition_counts.get("blocked", 0),
            "specialists_failed": disposition_counts.get("failed", 0),
            "specialists_not_applicable": disposition_counts.get("not_applicable", 0),
            "specialists_not_evaluable": disposition_counts.get("not_evaluable", 0),
            "claims_total": claims_total,
            "claims_with_refs": claims_with_refs,
            "claims_observed": epistemic_counts["observed"],
            "claims_matched": epistemic_counts["matched"],
            "claims_inferred": epistemic_counts["inferred"],
            "claims_unknown": epistemic_counts["unknown"],
            "dispatched": plan.metrics.dispatched,
            "retried": plan.metrics.retried,
            "blocked": plan.metrics.blocked,
            "cancelled": plan.metrics.cancelled,
            "timed_out": plan.metrics.timed_out,
            "abandoned": plan.metrics.abandoned,
            "objections": len(objections),
            "deduped_groups": len(merged),
        }
        observability = {
            "wall_time_s": round(plan.metrics.wall_time_s, 6),
            "busy_time_s": round(plan.metrics.busy_time_s, 6),
            "effective_parallelism": round(plan.metrics.effective_parallelism, 3),
            "per_task_attempts": dict(plan.metrics.per_task_attempts),
        }
        limitations: list[str] = [
            "specialists are deterministic; no LLM specialist runs in this slice",
            "analysis is limited to ingested offline evidence and local catalogs",
        ]
        if self.max_workers == 1:
            limitations.append("sequential execution (no parallel specialists)")
        intel_state = self._intel_state()
        if intel_state != "fresh":
            limitations.append(f"intel index {intel_state}: corroboration degraded")
        if len(self.inputs.evidence_records) > _MAX_EVIDENCE_REFS_PER_TASK:
            limitations.append(
                "evidence references truncated to the per-task cap"
            )
        disclosure = {
            "engine_version": ENGINE_VERSION,
            "mode": "deterministic",
            "llm_objections": llm_status,
            "intel_index": intel_state,
            "audit_status": audit_status,
            "specialists": sorted(
                {task.sched.request.specialist_id for task in merged.values()}
            ),
            "max_workers": self.max_workers,
            "evidence_refs_truncated": len(self.inputs.evidence_records)
            > _MAX_EVIDENCE_REFS_PER_TASK,
        }
        return MultiAgentEvaluation(
            schema_version=1,
            run_id=self.run_id,
            status=status,
            complete=complete,
            not_covered=not_covered,
            outcomes=self._outcome_payloads(plan, merged),
            objections=objections,
            specialist_coverage=coverage,
            limitations=tuple(limitations),
            disclosure=disclosure,
            counters=counters,
            observability=observability,
        )

    def _lookup_intel(self, cve_id: str) -> Mapping[str, Any]:
        if self.intel.missing:
            return {"error": "INDEX_MISSING"}
        if self.intel.stale:
            return {"error": "INDEX_STALE"}
        return dict(self.intel.lookup(cve_id))

    def _intel_state(self) -> str:
        if self.intel.missing:
            return "missing"
        return "stale" if self.intel.stale else "fresh"

    def _context_size(self, task: SchedTask) -> int:
        """Deterministic pre-flight estimate of the task's context size."""
        total = len(task.request.objective)
        for ref in task.request.evidence_refs:
            if ref.ref_type == "cds.evidence" and ref.seq is not None:
                record = self.inputs.evidence_records.get(ref.seq)
                if record is not None:
                    total += len(canonical_bytes(dict(record)))
        for asset_id in task.request.scope_asset_ids:
            asset = self.inputs.twin_assets.get(asset_id)
            if asset is not None:
                total += len(canonical_bytes(dict(asset)))
        return total

    def _outcome_payloads(
        self, plan: PlanResult, merged: Mapping[str, MergedTask]
    ) -> tuple[Mapping[str, Any], ...]:
        payloads: list[Mapping[str, Any]] = []
        for outcome in plan.outcomes:
            task_info = merged.get(outcome.task_id)
            payload: dict[str, Any] = {
                "task_id": outcome.task_id,
                "requested_by": list(task_info.requested_by) if task_info else [outcome.task_id],
                "status": outcome.status,
                "specialist_id": (
                    task_info.sched.request.specialist_id if task_info else None
                ),
                "attempts": outcome.attempts,
                "reason": outcome.reason,
                "identity_sha256": task_info.identity_sha256 if task_info else None,
            }
            if outcome.result is not None:
                payload["result"] = outcome.result.to_dict()
            payloads.append(payload)
        return tuple(payloads)


def merge_requests(
    requests: Sequence[TaskRequest],
) -> tuple[TaskDAG, dict[str, MergedTask]]:
    """Dedup by canonical identity; dependencies remap to primary task ids.

    Merging must never leave a dependency pointing at a non-primary member
    (that id no longer exists in the DAG). Caller-supplied idempotency keys
    are VERIFIED against the recomputed identity, never trusted.
    """
    for request in requests:
        if request.idempotency_key is not None and (
            request.idempotency_key != idempotency_key_for(request)
        ):
            raise ValueError(
                f"coordinator: idempotency_key mismatch for {request.task_id}"
            )
    groups: dict[bytes, list[TaskRequest]] = {}
    for request in requests:
        groups.setdefault(dedup_identity(request), []).append(request)
    primary_of: dict[str, str] = {}
    merged: dict[str, MergedTask] = {}
    dag_tasks: list[SchedTask] = []
    for identity in sorted(groups):
        members = sorted(groups[identity], key=lambda item: item.task_id)
        primary = members[0]
        for member in members:
            primary_of[member.task_id] = primary.task_id
        requested_by = tuple(member.task_id for member in members)
        sched = SchedTask(
            task_id=primary.task_id,
            depth=1,
            request=primary,
            depends_on=tuple(sorted({primary_of.get(dep, dep) for dep in primary.dependencies})),
        )
        merged[primary.task_id] = MergedTask(
            sched=sched,
            requested_by=requested_by,
            identity_sha256=hashlib.sha256(identity).hexdigest(),
        )
        dag_tasks.append(sched)
    # Second pass: remap deps of primaries that point to non-primary members.
    for sched in dag_tasks:
        sched = SchedTask(
            task_id=sched.task_id,
            depth=sched.depth,
            request=sched.request,
            depends_on=tuple(sorted({primary_of.get(dep, dep) for dep in sched.depends_on})),
        )
        merged[sched.task_id] = MergedTask(
            sched=sched,
            requested_by=merged[sched.task_id].requested_by,
            identity_sha256=merged[sched.task_id].identity_sha256,
        )
    dag_tasks = [
        SchedTask(
            task_id=task.task_id,
            depth=task.depth,
            request=task.request,
            depends_on=merged[task.task_id].sched.depends_on,
        )
        for task in dag_tasks
    ]
    return TaskDAG(tasks=tuple(dag_tasks)), merged


def twin_to_assets(twin: Any) -> dict[str, dict[str, Any]]:
    """Convert an engine DigitalTwin into the JSON-able asset snapshot MAS uses."""
    assets: dict[str, dict[str, Any]] = {}
    for asset_id, asset in getattr(twin, "assets", {}).items():
        assets[str(asset_id)] = {
            "id": str(getattr(asset, "id", asset_id)),
            "name": str(getattr(asset, "name", "")),
            "vendor": str(getattr(asset, "vendor", "")),
            "product": str(getattr(asset, "product", "")),
            "version": str(
                getattr(asset, "software_version", None)
                or getattr(asset, "firmware", None)
                or ""
            ),
            "os_family": str(getattr(asset, "type", "") or ""),
            "protocols": [str(item) for item in (getattr(asset, "protocols", ()) or ())],
        }
    return assets


def run_multiagent_evaluation(inputs: MASInputs, **kwargs: Any) -> MultiAgentEvaluation:
    """Convenience entry point used by callers and tests."""
    return MASCoordinator(inputs, **kwargs).run()
