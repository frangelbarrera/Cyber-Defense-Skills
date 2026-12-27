"""Proposal-only state machine for defensive remediation.

This module records intent and approval evidence only.  It deliberately has no
executor, adapter, subprocess, network, MCP, or filesystem-change primitive.
The two confirmations are external attestations: this model records bounded
references, but does not authenticate the people or systems that supplied them.
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from typing import Any, Mapping

CONTRACT_VERSION = "cds.remediation-proposal/1"
_MAX_ID = 128
_MAX_TEXT = 512
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_SENSITIVE = re.compile(r"(?i)(password|secret|token|api[_-]?key|credential|private[_-]?key)")


class ProposalError(ValueError):
    """Base error for invalid proposal operations."""


class ProposalValidationError(ProposalError):
    """The proposal or contract is malformed."""


class ProposalStateError(ProposalError):
    """The requested transition is invalid or has already been consumed."""


class ProposalState(StrEnum):
    PROPOSED = "proposed"
    REVIEWED = "reviewed"
    CONFIRMATION_1_PENDING = "confirmation_1_pending"
    CONFIRMATION_1_RECORDED = "confirmation_1_recorded"
    CONFIRMATION_2_PENDING = "confirmation_2_pending"
    APPROVED_ONCE = "approved_once"
    EXECUTING = "executing"
    VERIFICATION_REQUIRED = "verification_required"
    VERIFIED = "verified"
    FAILED = "failed"
    ROLLED_BACK = "rolled_back"
    EXPIRED = "expired"
    CANCELLED = "cancelled"

_TERMINAL = frozenset({ProposalState.VERIFIED, ProposalState.FAILED, ProposalState.ROLLED_BACK, ProposalState.EXPIRED, ProposalState.CANCELLED})


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _timestamp(value: datetime) -> str:
    if value.tzinfo is None:
        raise ProposalValidationError("timestamps must include a timezone")
    return value.astimezone(timezone.utc).isoformat()


def _parse_timestamp(value: Any, field_name: str) -> datetime:
    if not isinstance(value, str):
        raise ProposalValidationError(f"{field_name} must be an ISO-8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ProposalValidationError(f"{field_name} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ProposalValidationError(f"{field_name} must include a timezone")
    return parsed.astimezone(timezone.utc)


def _identifier(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise ProposalValidationError(f"{field_name} must be a bounded identifier")
    return value


def _bounded_text(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value or len(value) > _MAX_TEXT:
        raise ProposalValidationError(f"{field_name} must be non-empty bounded text")
    return value


def _jsonable(value: Any, field_name: str) -> Any:
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        return json.loads(encoded)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise ProposalValidationError(f"{field_name} must be canonical JSON data") from exc


def _canonical(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _redact(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): ("[REDACTED]" if _SENSITIVE.search(str(key)) else _redact(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, str) and _SENSITIVE.search(value):
        return "[REDACTED]"
    return value


@dataclass(frozen=True)
class RemediationProposal:
    proposal_id: str
    action: Mapping[str, Any]
    preconditions: tuple[str, ...]
    postconditions: tuple[str, ...]
    rollback: Mapping[str, Any]
    expires_at: datetime
    proposal_hash: str = ""
    contract: str = CONTRACT_VERSION

    def __post_init__(self) -> None:
        _identifier(self.proposal_id, "proposal_id")
        if self.contract != CONTRACT_VERSION:
            raise ProposalValidationError("unsupported proposal contract")
        if not self.preconditions or any(not isinstance(item, str) or not item for item in self.preconditions):
            raise ProposalValidationError("preconditions must be non-empty text")
        if not self.postconditions or any(not isinstance(item, str) or not item for item in self.postconditions):
            raise ProposalValidationError("postconditions must be non-empty text")
        if not isinstance(self.action, Mapping) or not isinstance(self.rollback, Mapping):
            raise ProposalValidationError("action and rollback must be declarative objects")
        if self.expires_at.tzinfo is None:
            raise ProposalValidationError("expires_at must include a timezone")
        _jsonable(self.action, "action")
        _jsonable(self.rollback, "rollback")
        expected = self.compute_hash()
        if self.proposal_hash and self.proposal_hash != expected:
            raise ProposalValidationError("proposal_hash does not match proposal content")
        object.__setattr__(self, "proposal_hash", expected)

    def unsigned_mapping(self) -> dict[str, Any]:
        return {
            "contract": self.contract,
            "proposal_id": self.proposal_id,
            "action": _jsonable(self.action, "action"),
            "preconditions": list(self.preconditions),
            "postconditions": list(self.postconditions),
            "rollback": _jsonable(self.rollback, "rollback"),
            "expires_at": _timestamp(self.expires_at),
        }

    def compute_hash(self) -> str:
        return hashlib.sha256(_canonical(self.unsigned_mapping())).hexdigest()

    @classmethod
    def from_mapping(cls, document: Mapping[str, Any]) -> "RemediationProposal":
        if not isinstance(document, Mapping):
            raise ProposalValidationError("proposal must be an object")
        required = {"contract", "proposal_id", "action", "preconditions", "postconditions", "rollback", "expires_at"}
        if set(document) - required - {"proposal_hash"} or not required.issubset(document):
            raise ProposalValidationError("proposal fields do not match the versioned contract")
        preconditions, postconditions = document["preconditions"], document["postconditions"]
        if not isinstance(preconditions, list) or not isinstance(postconditions, list):
            raise ProposalValidationError("preconditions and postconditions must be lists")
        return cls(
            proposal_id=_identifier(document["proposal_id"], "proposal_id"),
            action=_jsonable(document["action"], "action"),
            preconditions=tuple(_bounded_text(item, "precondition") for item in preconditions),
            postconditions=tuple(_bounded_text(item, "postcondition") for item in postconditions),
            rollback=_jsonable(document["rollback"], "rollback"),
            expires_at=_parse_timestamp(document["expires_at"], "expires_at"),
            proposal_hash=document.get("proposal_hash", ""),
            contract=document["contract"],
        )

    def to_mapping(self) -> dict[str, Any]:
        result = self.unsigned_mapping()
        result["proposal_hash"] = self.proposal_hash
        return result


@dataclass
class ProposalRecord:
    proposal: RemediationProposal
    state: ProposalState = ProposalState.PROPOSED
    audit: list[dict[str, Any]] = field(default_factory=list)
    consumed_confirmation_ids: set[str] = field(default_factory=set)
    confirmation_actors: list[str] = field(default_factory=list)

    def snapshot(self) -> dict[str, Any]:
        return {
            "proposal": self.proposal.to_mapping(),
            "state": self.state.value,
            "audit": copy.deepcopy(self.audit),
            "consumed_confirmation_ids": sorted(self.consumed_confirmation_ids),
            "confirmation_actors": list(self.confirmation_actors),
        }


class ProposalMachine:
    """Offline state machine; every method records intent and never performs changes."""

    def __init__(self, proposal: RemediationProposal, *, clock=_now) -> None:
        self.record = ProposalRecord(proposal)
        self._clock = clock
        self._audit("proposed", {"proposal_hash": proposal.proposal_hash})

    @property
    def state(self) -> ProposalState:
        return self.record.state

    @property
    def proposal_hash(self) -> str:
        return self.record.proposal.proposal_hash

    def review(self, reviewer_ref: str) -> ProposalRecord:
        self._transition(ProposalState.REVIEWED, {ProposalState.PROPOSED}, {"reviewer_ref": _identifier(reviewer_ref, "reviewer_ref")})
        return self.record

    def request_confirmation_1(self) -> ProposalRecord:
        self._transition(ProposalState.CONFIRMATION_1_PENDING, {ProposalState.REVIEWED}, {})
        return self.record

    def record_confirmation_1(self, confirmation_id: str, actor_ref: str) -> ProposalRecord:
        return self._record_confirmation(1, confirmation_id, actor_ref, ProposalState.CONFIRMATION_1_PENDING, ProposalState.CONFIRMATION_1_RECORDED)

    def request_confirmation_2(self) -> ProposalRecord:
        self._transition(ProposalState.CONFIRMATION_2_PENDING, {ProposalState.CONFIRMATION_1_RECORDED}, {})
        return self.record

    def record_confirmation_2(self, confirmation_id: str, actor_ref: str) -> ProposalRecord:
        if actor_ref in self.record.confirmation_actors:
            raise ProposalStateError("the second confirmation must be independent")
        return self._record_confirmation(2, confirmation_id, actor_ref, ProposalState.CONFIRMATION_2_PENDING, ProposalState.APPROVED_ONCE)

    def begin_execution(self) -> ProposalRecord:
        self._ensure_not_expired()
        self._transition(ProposalState.EXECUTING, {ProposalState.APPROVED_ONCE}, {})
        return self.record

    def require_verification(self) -> ProposalRecord:
        self._transition(ProposalState.VERIFICATION_REQUIRED, {ProposalState.EXECUTING}, {})
        return self.record

    def verify(self) -> ProposalRecord:
        self._transition(ProposalState.VERIFIED, {ProposalState.VERIFICATION_REQUIRED}, {})
        return self.record

    def fail(self, reason: str) -> ProposalRecord:
        self._transition(ProposalState.FAILED, {ProposalState.EXECUTING, ProposalState.VERIFICATION_REQUIRED}, {"reason": _bounded_text(reason, "reason")})
        return self.record

    def rollback(self, reason: str) -> ProposalRecord:
        self._transition(ProposalState.ROLLED_BACK, {ProposalState.EXECUTING, ProposalState.VERIFICATION_REQUIRED, ProposalState.FAILED}, {"reason": _bounded_text(reason, "reason")})
        return self.record

    def cancel(self, reason: str = "cancelled by operator") -> ProposalRecord:
        self._transition(ProposalState.CANCELLED, set(ProposalState) - _TERMINAL, {"reason": _bounded_text(reason, "reason")})
        return self.record

    def expire(self) -> ProposalRecord:
        if self.state in _TERMINAL:
            raise ProposalStateError("terminal proposals cannot expire")
        self._transition(ProposalState.EXPIRED, set(ProposalState) - {ProposalState.EXECUTING, ProposalState.VERIFICATION_REQUIRED}, {})
        return self.record

    def _record_confirmation(self, number: int, confirmation_id: str, actor_ref: str, source: ProposalState, target: ProposalState) -> ProposalRecord:
        confirmation_id = _identifier(confirmation_id, "confirmation_id")
        actor_ref = _identifier(actor_ref, "actor_ref")
        if confirmation_id in self.record.consumed_confirmation_ids:
            raise ProposalStateError("confirmation replay rejected")
        self._ensure_not_expired()
        self._transition(target, {source}, {"confirmation_number": number, "confirmation_id": confirmation_id, "actor_ref": actor_ref})
        self.record.consumed_confirmation_ids.add(confirmation_id)
        self.record.confirmation_actors.append(actor_ref)
        return self.record

    def _ensure_not_expired(self) -> None:
        if self._clock() >= self.record.proposal.expires_at:
            if self.state not in _TERMINAL:
                self.record.state = ProposalState.EXPIRED
                self._audit("expired", {})
            raise ProposalStateError("proposal expired")

    def _transition(self, target: ProposalState, allowed: set[ProposalState] | frozenset[ProposalState], details: Mapping[str, Any]) -> None:
        if self.state not in allowed:
            raise ProposalStateError(f"invalid transition from {self.state.value} to {target.value}")
        self.record.state = target
        self._audit(target.value, details)

    def _audit(self, event: str, details: Mapping[str, Any]) -> None:
        self.record.audit.append({"event": event, "proposal_id": self.record.proposal.proposal_id, "proposal_hash": self.record.proposal.proposal_hash, "details": _redact(dict(details))})


__all__ = ["CONTRACT_VERSION", "ProposalError", "ProposalValidationError", "ProposalStateError", "ProposalState", "RemediationProposal", "ProposalRecord", "ProposalMachine"]
