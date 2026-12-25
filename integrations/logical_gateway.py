"""Metadata-only logical gateway for deterministic policy decisions.

The gateway never forwards operations, opens sockets, invokes MCP tools, or
consumes external approvals. It returns a bounded decision envelope for a
separate, future integration to review.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

from engine.redaction import redact_structure
from integrations.operator_audit import OperatorAuditLog
from integrations.policy_broker import PolicyStore


class LogicalGateway:
    """Evaluate normalized operation metadata against the active policy."""

    def __init__(
        self,
        workspace: str | Path,
        *,
        audit: OperatorAuditLog | None = None,
    ) -> None:
        self.store = PolicyStore(workspace)
        self.audit = audit

    def evaluate(
        self,
        request: Any,
        *,
        approval_attestation: Any = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Return a deterministic decision; never run or dispatch the request."""
        try:
            result = self.store.evaluate(
                request,
                approval_attestation=approval_attestation,
                now=now,
            )
        except Exception:
            # An unexpected evaluator or storage failure is not permission.
            result = {
                "schema": "cds.logical-gateway-decision/1",
                "decision": "unknown",
                "policy_permits": False,
                "execution_authority": False,
                "execution_status": "not_performed",
                "reason_code": "GATEWAY_EVALUATION_FAILED",
                "request_digest": None,
                "policy": None,
                "matched_rule_ids": [],
                "approval_status": "unverified",
                "approval_reference_digest": None,
                "approval_authority": None,
                "approval_id": None,
            }
        safe_result = redact_structure(result)
        if self.audit is not None:
            policy_view = safe_result.get("policy") or {}
            self.audit.record(
                tool="logical_gateway.evaluate",
                outcome="ok",
                error_code=safe_result.get("reason_code"),
                counters={
                    "decision": safe_result.get("decision", "unknown"),
                    "policy_id": policy_view.get("policy_id", "unavailable"),
                    "policy_version": policy_view.get("version", "unavailable"),
                    "policy_digest": policy_view.get("digest", "unavailable"),
                    "request_digest": safe_result.get("request_digest", "unavailable"),
                    "execution_performed": False,
                },
            )
        return safe_result


def evaluate_operation(
    workspace: str | Path,
    request: Any,
    *,
    approval_attestation: Any = None,
    now: int | None = None,
    audit: OperatorAuditLog | None = None,
) -> dict[str, Any]:
    """Convenience entry point for offline, metadata-only policy evaluation."""
    return LogicalGateway(workspace, audit=audit).evaluate(
        request,
        approval_attestation=approval_attestation,
        now=now,
    )
