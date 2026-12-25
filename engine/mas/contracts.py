"""Versioned contracts for the deterministic multi-agent subsystem.

All dataclasses are frozen; every parser is fail-closed: unexpected fields are
REJECTED (never ignored), bounds are enforced, text is sanitized, and the
canonical JSON form is byte-stable. The vocabulary (epistemic classes,
confidence levels, severities, execution statuses) is reused verbatim from the
existing engine modules instead of being reinvented here.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

from engine.agent.telemetry import _MAX_DEPTH
from engine.assessment_manifest import _canonical_json
from engine.llm_output import sanitize_display_text
from engine.probes.base import SEVERITY_ORDER

SCHEMA_VERSION = 1

#: Epistemic vocabulary reused verbatim from the engine (issue wording maps:
#: "correlacionado" -> "matched").
EMISSION_CLASSES: tuple[str, ...] = ("observed", "matched", "inferred", "unknown")
CONFIDENCE_LEVELS: tuple[str, ...] = ("high", "medium", "low")

#: Closed read-only capability allowlist. ``read_intel`` means "local index
#: with an explicitly pinned path"; ``read_evidence`` means "records resolved
#: through the coordinator's evidence index, never raw file paths".
CAPABILITIES: frozenset[str] = frozenset(
    {
        "read_twin_state",
        "read_kb",
        "read_evidence",
        "read_intel",
        "correlate_local",
        "read_findings",
        "read_protocol_posture",
    }
)

#: Closed plan-level execution states and the allowed transitions between them.
EXECUTION_STATUSES: tuple[str, ...] = (
    "pending",
    "running",
    "completed",
    "partial",
    "blocked",
    "failed",
    "cancelled",
    "timed_out",
)
EXECUTION_TRANSITIONS: frozenset[tuple[str, str]] = frozenset(
    {
        ("pending", "running"),
        ("pending", "blocked"),
        ("pending", "cancelled"),
        ("blocked", "running"),
        ("running", "completed"),
        ("running", "partial"),
        ("running", "failed"),
        ("running", "cancelled"),
        ("running", "timed_out"),
    }
)
TERMINAL_STATUSES: frozenset[str] = frozenset(
    {"completed", "failed", "cancelled", "timed_out"}
)

#: Specialist-facing result statuses (a subset of the execution vocabulary).
SPECIALIST_STATUSES: frozenset[str] = frozenset(
    {"completed", "partial", "failed", "timed_out"}
)

#: Evaluation-level statuses (degraded = audit unavailable: fail-closed).
EVALUATION_STATUSES: frozenset[str] = frozenset(
    {"completed", "partial", "failed", "degraded"}
)

OBJECTION_TYPES: frozenset[str] = frozenset(
    {
        "provenance_gap",
        "overstatement",
        "out_of_scope",
        "identity_conflict",
        "confidence_unjustified",
        "stale_intel",
        "severity_out_of_vocabulary",
        "intel_not_found",
    }
)
OBJECTION_SEVERITIES: frozenset[str] = frozenset({"low", "medium", "high"})
OBJECTION_RESOLUTION_STATES: frozenset[str] = frozenset(
    {"open", "accepted", "rejected"}
)

REF_TYPES: frozenset[str] = frozenset(
    {"cds.evidence", "cds.twin", "cds.kb", "cds.intel", "cds.finding", "cds.posture"}
)
REF_TYPES_REQUIRE_HASH: frozenset[str] = frozenset(
    {"cds.evidence", "cds.twin", "cds.finding", "cds.posture"}
)

_TASK_ID_RE = re.compile(r"^MAS-T-[0-9]{1,32}$")
_OBJECTION_ID_RE = re.compile(r"^MAS-O-[0-9]{1,32}$")
_REF_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_TASK_MAX_OBJECTIVE = 2000
_TASK_MAX_REFS = 32
_TASK_MAX_DEPS = 16
_TASK_MAX_SCOPE_ASSETS = 1024
_CLAIM_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
_RFC3339_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$")
_RESULT_MAX_CLAIMS = 200
_RESULT_MAX_ERRORS = 32
_RESULT_MAX_ERROR_CHARS = 256
_RESULT_MAX_BYTES = 256 * 1024
_CLAIM_MAX_STATEMENT = 1024
_CLAIM_MAX_ASSETS = 256
_OBJECTION_MAX_REASON = 2000
_OBJECTION_MAX_MISSING = 16


def _require_exact_keys(data: Mapping[str, Any], expected: set[str], label: str) -> None:
    received = set(data)
    if received != expected:
        unexpected = sorted(received - expected)
        missing = sorted(expected - received)
        raise ValueError(
            f"{label}: unexpected fields {unexpected} / missing fields {missing}"
        )


def _require_keys(
    data: Mapping[str, Any], required: set[str], optional: set[str], label: str
) -> None:
    """Reject unexpected fields; allow optional keys to be absent or None."""
    received = set(data)
    unexpected = received - required - optional
    missing = required - received
    if unexpected or missing:
        raise ValueError(
            f"{label}: unexpected fields {sorted(unexpected)} / "
            f"missing fields {sorted(missing)}"
        )


def _check_nesting_depth(value: Any, label: str) -> None:
    stack = [(value, 0)]
    while stack:
        current, depth = stack.pop()
        if depth > _MAX_DEPTH:
            raise ValueError(f"{label}: nesting exceeds {_MAX_DEPTH} levels")
        if isinstance(current, Mapping):
            stack.extend((item, depth + 1) for item in current.values())
        elif isinstance(current, (list, tuple)):
            stack.extend((item, depth + 1) for item in current)


def can_transition(current: str, target: str) -> bool:
    """Whether an execution-state transition is allowed (fail-closed)."""
    if current not in EXECUTION_STATUSES or target not in EXECUTION_STATUSES:
        return False
    return (current, target) in EXECUTION_TRANSITIONS


@dataclass(frozen=True)
class EvidenceRef:
    """Stable reference into the coordinator's read-only evidence index."""

    ref_type: str
    id: str
    seq: int | None = None
    sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {"ref_type": self.ref_type, "id": self.id}
        if self.seq is not None:
            data["seq"] = self.seq
        if self.sha256 is not None:
            data["sha256"] = self.sha256
        return data


@dataclass(frozen=True)
class Claim:
    """A single specialist assertion with mandatory epistemic provenance."""

    claim_id: str
    statement: str
    asset_ids: tuple[str, ...]
    epistemic_status: str
    confidence: str | None = None
    evidence_refs: tuple[EvidenceRef, ...] = ()
    severity: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "claim_id": self.claim_id,
            "statement": self.statement,
            "asset_ids": list(self.asset_ids),
            "epistemic_status": self.epistemic_status,
            "evidence_refs": [ref.to_dict() for ref in self.evidence_refs],
        }
        if self.confidence is not None:
            data["confidence"] = self.confidence
        if self.severity is not None:
            data["severity"] = self.severity
        return data


@dataclass(frozen=True)
class Coverage:
    """Declared coverage of a specialist run; incompleteness must be explicit."""

    attempted: int
    completed: int
    skipped_reasons: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "attempted": self.attempted,
            "completed": self.completed,
            "skipped_reasons": list(self.skipped_reasons),
        }


@dataclass(frozen=True)
class TaskRequest:
    """A single unit of specialist work with scoped capabilities and limits."""

    task_id: str
    specialist_id: str
    objective: str
    scope_asset_ids: tuple[str, ...]
    evidence_refs: tuple[EvidenceRef, ...]
    dependencies: tuple[str, ...]
    permitted_capabilities: tuple[str, ...]
    timeout_seconds: int
    token_budget: int
    max_attempts: int
    schema_version: int = SCHEMA_VERSION
    idempotency_key: str | None = None
    created_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema_version": self.schema_version,
            "task_id": self.task_id,
            "specialist_id": self.specialist_id,
            "objective": self.objective,
            "scope_asset_ids": list(self.scope_asset_ids),
            "evidence_refs": [ref.to_dict() for ref in self.evidence_refs],
            "dependencies": list(self.dependencies),
            "permitted_capabilities": list(self.permitted_capabilities),
            "timeout_seconds": self.timeout_seconds,
            "token_budget": self.token_budget,
            "max_attempts": self.max_attempts,
        }
        if self.idempotency_key is not None:
            data["idempotency_key"] = self.idempotency_key
        if self.created_at is not None:
            data["created_at"] = self.created_at
        return data


@dataclass(frozen=True)
class SpecialistResult:
    """Validated specialist output; LLM text never carries authority here."""

    task_id: str
    specialist_id: str
    engine_version: str
    status: str
    claims: tuple[Claim, ...]
    coverage: Coverage
    errors: tuple[str, ...]
    started_at: str
    finished_at: str
    schema_version: int = SCHEMA_VERSION
    llm_status: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema_version": self.schema_version,
            "task_id": self.task_id,
            "specialist_id": self.specialist_id,
            "engine_version": self.engine_version,
            "status": self.status,
            "claims": [claim.to_dict() for claim in self.claims],
            "coverage": self.coverage.to_dict(),
            "errors": list(self.errors),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
        }
        if self.llm_status is not None:
            data["llm_status"] = self.llm_status
        return data

    def canonical_bytes(self) -> bytes:
        return canonical_bytes(self.to_dict())


@dataclass(frozen=True)
class AdversarialObjection:
    """Structured adversarial objection; results are never mutated by it."""

    objection_id: str
    target_task_id: str
    challenged_claim_id: str
    objection_type: str
    severity: str
    reason: str
    supporting_evidence: tuple[EvidenceRef, ...]
    missing_evidence: tuple[str, ...]
    proposed_resolution: str
    resolution_state: str
    created_at: str | None = None
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "schema_version": self.schema_version,
            "objection_id": self.objection_id,
            "target_task_id": self.target_task_id,
            "challenged_claim_id": self.challenged_claim_id,
            "objection_type": self.objection_type,
            "severity": self.severity,
            "reason": self.reason,
            "supporting_evidence": [ref.to_dict() for ref in self.supporting_evidence],
            "missing_evidence": list(self.missing_evidence),
            "proposed_resolution": self.proposed_resolution,
            "resolution_state": self.resolution_state,
        }
        if self.created_at is not None:
            data["created_at"] = self.created_at
        return data


def canonical_bytes(value: Mapping[str, Any]) -> bytes:
    """Byte-stable canonical JSON (reuses the engine's canonical form)."""
    return _canonical_json(value)


def dedup_identity(request: TaskRequest) -> bytes:
    """Canonical identity used for task deduplication.

    Computed from EVERY field that can change the outcome; operational fields
    (task_id, created_at, timeout, attempts, the caller-supplied key) are
    deliberately excluded because they do not affect the result.
    """
    payload = {
        "specialist_id": request.specialist_id,
        "schema_version": request.schema_version,
        "objective": request.objective,
        "scope_asset_ids": sorted(request.scope_asset_ids),
        "evidence_refs": sorted(
            (canonical_bytes(ref.to_dict()).decode("utf-8") for ref in request.evidence_refs)
        ),
        "dependencies": sorted(request.dependencies),
        "permitted_capabilities": sorted(request.permitted_capabilities),
        "token_budget": request.token_budget,
    }
    return canonical_bytes(payload)


def idempotency_key_for(request: TaskRequest) -> str:
    """SHA-256 of the dedup identity; also the verified idempotency key."""
    return hashlib.sha256(dedup_identity(request)).hexdigest()


def _parse_evidence_ref(data: Mapping[str, Any], label: str) -> EvidenceRef:
    _require_keys(data, {"ref_type", "id"}, {"seq", "sha256"}, label)
    ref_type = data["ref_type"]
    if ref_type not in REF_TYPES:
        raise ValueError(f"{label}: unknown ref_type {ref_type!r}")
    ref_id = data["id"]
    if not isinstance(ref_id, str) or not _REF_ID_RE.fullmatch(ref_id):
        raise ValueError(f"{label}: invalid reference id")
    seq = data.get("seq")
    if seq is not None and (type(seq) is not int or seq < 0):
        raise ValueError(f"{label}: seq must be a non-negative integer")
    sha256 = data.get("sha256")
    if sha256 is not None and not (isinstance(sha256, str) and _SHA256_RE.fullmatch(sha256)):
        raise ValueError(f"{label}: sha256 must be a 64-hex digest")
    if ref_type in REF_TYPES_REQUIRE_HASH and sha256 is None:
        raise ValueError(f"{label}: {ref_type} references require sha256")
    return EvidenceRef(ref_type=ref_type, id=ref_id, seq=seq, sha256=sha256)


def _parse_refs(raw: Any, label: str, limit: int) -> tuple[EvidenceRef, ...]:
    if not isinstance(raw, list) or len(raw) > limit:
        raise ValueError(f"{label}: expected a list of at most {limit} refs")
    return tuple(_parse_evidence_ref(item, f"{label}[{i}]") for i, item in enumerate(raw))


def parse_evidence_ref(data: Mapping[str, Any]) -> EvidenceRef:
    """Public fail-closed parser for a single evidence reference."""
    return _parse_evidence_ref(data, "evidence_ref")


def parse_claim(data: Mapping[str, Any], label: str = "claim") -> Claim:
    expected = {
        "claim_id",
        "statement",
        "asset_ids",
        "epistemic_status",
        "evidence_refs",
        "confidence",
        "severity",
    }
    _require_keys(data, expected - {"confidence", "severity"}, {"confidence", "severity"}, label)
    claim_id = data["claim_id"]
    if not isinstance(claim_id, str) or not _CLAIM_ID_RE.fullmatch(claim_id):
        raise ValueError(f"{label}: invalid claim_id")
    status = data["epistemic_status"]
    if status not in EMISSION_CLASSES:
        raise ValueError(f"{label}: unknown epistemic_status {status!r}")
    statement = data["statement"]
    if not isinstance(statement, str) or not statement:
        raise ValueError(f"{label}: statement must be a non-empty string")
    statement = sanitize_display_text(statement, max_length=_CLAIM_MAX_STATEMENT)
    assets = data["asset_ids"]
    if (
        not isinstance(assets, list)
        or len(assets) > _CLAIM_MAX_ASSETS
        or not all(isinstance(item, str) and item for item in assets)
    ):
        raise ValueError(f"{label}: asset_ids must be non-empty strings")
    if len(set(assets)) != len(assets):
        raise ValueError(f"{label}: asset_ids contains duplicates")
    refs = _parse_refs(data["evidence_refs"], f"{label}.evidence_refs", _TASK_MAX_REFS)
    confidence = data.get("confidence")
    severity = data.get("severity")
    if status == "unknown":
        if confidence is not None or refs:
            raise ValueError(f"{label}: unknown claims carry no confidence or refs")
    else:
        if confidence is None:
            raise ValueError(f"{label}: confidence is required for {status!r} claims")
        if confidence not in CONFIDENCE_LEVELS:
            raise ValueError(f"{label}: unknown confidence {confidence!r}")
        if not refs:
            raise ValueError(f"{label}: {status!r} claims require evidence_refs")
    if status == "observed" and not assets:
        raise ValueError(f"{label}: observed claims must name at least one asset")
    if severity is not None and severity not in SEVERITY_ORDER:
        raise ValueError(f"{label}: severity {severity!r} outside the closed vocabulary")
    return Claim(
        claim_id=claim_id,
        statement=statement,
        asset_ids=tuple(assets),
        epistemic_status=status,
        confidence=confidence,
        evidence_refs=refs,
        severity=severity,
    )


def parse_task_request(data: Mapping[str, Any]) -> TaskRequest:
    expected = {
        "schema_version",
        "task_id",
        "specialist_id",
        "objective",
        "scope_asset_ids",
        "evidence_refs",
        "dependencies",
        "permitted_capabilities",
        "timeout_seconds",
        "token_budget",
        "max_attempts",
        "idempotency_key",
        "created_at",
    }
    _require_keys(
        data,
        expected - {"idempotency_key", "created_at"},
        {"idempotency_key", "created_at"},
        "task_request",
    )
    if type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION:
        raise ValueError(
            f"task_request: unsupported schema_version {data['schema_version']!r}"
        )
    task_id = data["task_id"]
    if not isinstance(task_id, str) or not _TASK_ID_RE.fullmatch(task_id):
        raise ValueError("task_request: invalid task_id")
    objective = data["objective"]
    if not isinstance(objective, str) or not objective:
        raise ValueError("task_request: objective must be a non-empty string")
    objective = sanitize_display_text(objective, max_length=_TASK_MAX_OBJECTIVE)
    scope = data["scope_asset_ids"]
    if (
        not isinstance(scope, list)
        or len(scope) > _TASK_MAX_SCOPE_ASSETS
        or not all(isinstance(item, str) and item for item in scope)
        or len(set(scope)) != len(scope)
    ):
        raise ValueError("task_request: scope_asset_ids must be unique strings")
    caps = data["permitted_capabilities"]
    if (
        not isinstance(caps, list)
        or not caps
        or not all(isinstance(item, str) and item in CAPABILITIES for item in caps)
    ):
        raise ValueError("task_request: permitted_capabilities must be a non-empty subset")
    if len(set(caps)) != len(caps):
        raise ValueError("task_request: permitted_capabilities contains duplicates")
    deps = data["dependencies"]
    if (
        not isinstance(deps, list)
        or len(deps) > _TASK_MAX_DEPS
        or not all(isinstance(item, str) and item and item != task_id for item in deps)
    ):
        raise ValueError("task_request: invalid dependencies")
    timeout = data["timeout_seconds"]
    if type(timeout) is not int or not 1 <= timeout <= 3600:
        raise ValueError("task_request: timeout_seconds must be 1..3600")
    budget = data["token_budget"]
    if type(budget) is not int or not 1 <= budget <= 200_000:
        raise ValueError("task_request: token_budget must be 1..200000")
    attempts = data["max_attempts"]
    if type(attempts) is not int or not 1 <= attempts <= 3:
        raise ValueError("task_request: max_attempts must be 1..3")
    key = data.get("idempotency_key")
    if key is not None and not (isinstance(key, str) and _SHA256_RE.fullmatch(key)):
        raise ValueError("task_request: idempotency_key must be a 64-hex digest")
    created_at = data.get("created_at")
    if created_at is not None and (
        not isinstance(created_at, str)
        or len(created_at) > 40
        or not _RFC3339_RE.fullmatch(created_at)
    ):
        raise ValueError("task_request: created_at must be an RFC3339 timestamp")
    return TaskRequest(
        task_id=task_id,
        specialist_id=data["specialist_id"],
        objective=objective,
        scope_asset_ids=tuple(scope),
        evidence_refs=_parse_refs(data["evidence_refs"], "task_request.evidence_refs", _TASK_MAX_REFS),
        dependencies=tuple(deps),
        permitted_capabilities=tuple(caps),
        timeout_seconds=timeout,
        token_budget=budget,
        max_attempts=attempts,
        idempotency_key=key,
        created_at=created_at,
    )


def parse_specialist_result(data: Mapping[str, Any]) -> SpecialistResult:
    expected = {
        "schema_version",
        "task_id",
        "specialist_id",
        "engine_version",
        "status",
        "claims",
        "coverage",
        "errors",
        "started_at",
        "finished_at",
        "llm_status",
    }
    _require_keys(data, expected - {"llm_status"}, {"llm_status"}, "specialist_result")
    if type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION:
        raise ValueError(
            f"specialist_result: unsupported schema_version {data['schema_version']!r}"
        )
    for field_name in ("task_id", "specialist_id", "engine_version"):
        if not isinstance(data[field_name], str) or not data[field_name]:
            raise ValueError(f"specialist_result: {field_name} must be a non-empty string")
    status = data["status"]
    if status not in SPECIALIST_STATUSES:
        raise ValueError(f"specialist_result: unknown status {status!r}")
    claims_raw = data["claims"]
    if not isinstance(claims_raw, list) or len(claims_raw) > _RESULT_MAX_CLAIMS:
        raise ValueError(f"specialist_result: claims must be a list of at most {_RESULT_MAX_CLAIMS}")
    claims = tuple(
        parse_claim(item, f"specialist_result.claims[{i}]") for i, item in enumerate(claims_raw)
    )
    claim_ids = [claim.claim_id for claim in claims]
    if len(set(claim_ids)) != len(claim_ids):
        raise ValueError("specialist_result: duplicate claim_id")
    errors = data["errors"]
    if (
        not isinstance(errors, list)
        or len(errors) > _RESULT_MAX_ERRORS
        or not all(isinstance(item, str) and item for item in errors)
    ):
        raise ValueError("specialist_result: errors must be non-empty strings")
    errors = tuple(sanitize_display_text(e, max_length=_RESULT_MAX_ERROR_CHARS) for e in errors)
    coverage_raw = data["coverage"]
    if not isinstance(coverage_raw, Mapping):
        raise ValueError("specialist_result: coverage must be a mapping")
    _require_exact_keys(
        coverage_raw, {"attempted", "completed", "skipped_reasons"}, "coverage"
    )
    attempted, completed = coverage_raw["attempted"], coverage_raw["completed"]
    if type(attempted) is not int or type(completed) is not int:
        raise ValueError("specialist_result: coverage counters must be integers")
    if attempted < 0 or completed < 0 or completed > attempted:
        raise ValueError("specialist_result: inconsistent coverage counters")
    skipped = coverage_raw["skipped_reasons"]
    if (
        not isinstance(skipped, list)
        or not all(isinstance(item, str) and item for item in skipped)
        or len(set(skipped)) != len(skipped)
    ):
        raise ValueError("specialist_result: skipped_reasons must be unique strings")
    result = SpecialistResult(
        task_id=data["task_id"],
        specialist_id=data["specialist_id"],
        engine_version=data["engine_version"],
        status=status,
        claims=claims,
        coverage=Coverage(
            attempted=attempted, completed=completed, skipped_reasons=tuple(skipped)
        ),
        errors=tuple(errors),
        started_at=data["started_at"],
        finished_at=data["finished_at"],
        llm_status=data.get("llm_status"),
    )
    _check_nesting_depth(result.to_dict(), "specialist_result")
    if len(result.canonical_bytes()) > _RESULT_MAX_BYTES:
        raise ValueError("specialist_result: result exceeds the 256 KiB limit")
    return result


def parse_objection(data: Mapping[str, Any]) -> AdversarialObjection:
    expected = {
        "schema_version",
        "objection_id",
        "target_task_id",
        "challenged_claim_id",
        "objection_type",
        "severity",
        "reason",
        "supporting_evidence",
        "missing_evidence",
        "proposed_resolution",
        "resolution_state",
        "created_at",
    }
    _require_keys(
        data,
        expected - {"created_at"} - {"schema_version"},
        {"created_at", "schema_version"},
        "objection",
    )
    if "schema_version" in data and (
        type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION
    ):
        raise ValueError(f"objection: unsupported schema_version {data['schema_version']!r}")
    objection_id = data["objection_id"]
    if not isinstance(objection_id, str) or not _OBJECTION_ID_RE.fullmatch(objection_id):
        raise ValueError("objection: invalid objection_id")
    objection_type = data["objection_type"]
    if objection_type not in OBJECTION_TYPES:
        raise ValueError(f"objection: unknown type {objection_type!r}")
    severity = data["severity"]
    if severity not in OBJECTION_SEVERITIES:
        raise ValueError(f"objection: unknown severity {severity!r}")
    resolution = data["resolution_state"]
    if resolution not in OBJECTION_RESOLUTION_STATES:
        raise ValueError(f"objection: unknown resolution_state {resolution!r}")
    reason = data["reason"]
    if not isinstance(reason, str) or not reason:
        raise ValueError("objection: reason must be a non-empty string")
    reason = sanitize_display_text(reason, max_length=_OBJECTION_MAX_REASON)
    proposed = data["proposed_resolution"]
    if not isinstance(proposed, str) or not proposed:
        raise ValueError("objection: proposed_resolution must be a non-empty string")
    proposed = sanitize_display_text(proposed, max_length=_OBJECTION_MAX_REASON)
    missing = data["missing_evidence"]
    if (
        not isinstance(missing, list)
        or len(missing) > _OBJECTION_MAX_MISSING
        or not all(isinstance(item, str) and item for item in missing)
    ):
        raise ValueError("objection: invalid missing_evidence")
    created_at = data.get("created_at")
    if created_at is not None and not isinstance(created_at, str):
        raise ValueError("objection: created_at must be a string")
    return AdversarialObjection(
        schema_version=data.get("schema_version", SCHEMA_VERSION),
        objection_id=objection_id,
        target_task_id=data["target_task_id"],
        challenged_claim_id=data["challenged_claim_id"],
        objection_type=objection_type,
        severity=severity,
        reason=reason,
        supporting_evidence=_parse_refs(
            data["supporting_evidence"], "objection.supporting_evidence", _TASK_MAX_REFS
        ),
        missing_evidence=tuple(missing),
        proposed_resolution=proposed,
        resolution_state=resolution,
        created_at=created_at,
    )


def claims_to_dicts(claims: Mapping[str, Claim]) -> dict[str, dict[str, Any]]:
    """Helper for adversary/coordinator bookkeeping (id -> claim dict)."""
    return {claim_id: claim.to_dict() for claim_id, claim in claims.items()}


def _json_dumps_debug(value: Any) -> str:  # pragma: no cover - diagnostics only
    return json.dumps(value, sort_keys=True, default=str)
