"""Technology-agnostic assessment primitives for bounded security evidence.

Collectors acquire evidence under their own authorization and safety contracts.
This module evaluates already-collected, normalized evidence only; it never
opens sockets, executes files, queries targets or grants permissions.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, cast

ASSESSMENT_SCHEMA = "cds.security-assessment/1"
CAPABILITIES_SCHEMA = "cds.assessment-capabilities/1"
_MAX_ENDPOINTS = 16_384


class AssessmentInputError(ValueError):
    """Raised when a collector result does not match the normalized contract."""


class AssessmentPlugin(Protocol):
    """A deterministic evaluator for one normalized evidence family."""

    plugin_id: str
    evidence_kind: str

    def evaluate(self, evidence: dict[str, Any]) -> list[dict[str, Any]]:
        """Return findings supported by this evidence, without collecting more."""


@dataclass(frozen=True)
class TcpExposurePlugin:
    """Convert successful TCP connects into observations, never CVE claims."""

    plugin_id: str = "network.tcp-exposure"
    evidence_kind: str = "tcp-endpoint-results"

    def evaluate(self, evidence: dict[str, Any]) -> list[dict[str, Any]]:
        if evidence.get("kind") != self.evidence_kind:
            return []
        findings: list[dict[str, Any]] = []
        for item in evidence["results"]:
            if item["state"] != "open":
                continue
            host = item["host"]
            port = item["port"]
            findings.append({
                "id": f"network.tcp-open:{host}:{port}",
                "rule_id": self.plugin_id,
                "category": "network-exposure",
                "severity": "info",
                "status": "observed",
                "confidence": "high",
                "asset": {"identity": host, "port": port, "protocol": "tcp"},
                "title": "TCP endpoint accepted a connection",
                "description": (
                    "A TCP connection completed to this in-scope endpoint. "
                    "The service identity, version, configuration and vulnerability "
                    "status were not assessed by this check."
                ),
                "evidence": [{
                    "source": "bounded-tcp-connect",
                    "host": host,
                    "port": port,
                    "result": "open",
                }],
                "recommendation": (
                    "Confirm that the endpoint is expected and review it with an "
                    "approved protocol-specific assessment."
                ),
                "limitations": [
                    "Reachability is not proof of a vulnerability or misconfiguration.",
                    "No application payload, banner or authentication was used.",
                ],
            })
        return findings


class SecurityAssessmentEngine:
    """Run an allowlisted set of deterministic evidence evaluators."""

    def __init__(self, plugins: tuple[AssessmentPlugin, ...] | None = None) -> None:
        if plugins is None:
            plugin_set: tuple[AssessmentPlugin, ...] = (cast(AssessmentPlugin, TcpExposurePlugin()),)
        else:
            plugin_set = plugins
        ids = [plugin.plugin_id for plugin in plugin_set]
        if len(ids) != len(set(ids)):
            raise ValueError("assessment plugin identifiers must be unique")
        self._plugins = plugin_set

    def assess_tcp_discovery(self, discovery: dict[str, Any]) -> dict[str, Any]:
        normalized = _normalize_discovery(discovery)
        evidence = {"kind": "tcp-endpoint-results", "results": normalized["results"]}
        findings: list[dict[str, Any]] = []
        for plugin in self._plugins:
            if plugin.evidence_kind == evidence["kind"]:
                findings.extend(plugin.evaluate(evidence))

        counts = {state: 0 for state in ("open", "closed", "timeout")}
        for item in normalized["results"]:
            counts[item["state"]] += 1
        truncated = normalized["truncated"]
        status = "partial" if truncated else "observations_available" if findings else "inconclusive"
        return {
            "schema": ASSESSMENT_SCHEMA,
            "assessment_type": "authorized-network-surface",
            "status": status,
            "collection": {
                "source": "discover_endpoints",
                "method": "bounded-tcp-connect",
                "payload_sent": False,
                "banner_read": False,
            },
            "coverage": {
                "addresses_considered": normalized["addresses_considered"],
                "ports_considered": normalized["ports_considered"],
                "results_received": len(normalized["results"]),
                "open": counts["open"],
                "closed": counts["closed"],
                "timeout": counts["timeout"],
                "truncated": truncated,
                "service_identification": "not_performed",
                "vulnerability_applicability": "not_assessed",
            },
            "findings": findings,
            "unknowns": [
                "Service identity and software version were not collected.",
                "Vulnerability applicability and configuration were not assessed.",
                "Closed or timed-out endpoints do not establish that an asset is secure.",
            ],
            "limitations": [
                "This report describes only the explicitly scoped TCP connect results.",
                "An open port is an exposure observation, not a confirmed vulnerability.",
            ],
        }


def _normalize_endpoint(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise AssessmentInputError("each endpoint result must be an object")
    host = item.get("host")
    port = item.get("port")
    state = item.get("state")
    if not isinstance(host, str) or not host.strip() or len(host) > 253:
        raise AssessmentInputError("endpoint host is invalid")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise AssessmentInputError("endpoint port is invalid")
    if not isinstance(state, str) or state not in {"open", "closed", "timeout"}:
        raise AssessmentInputError("endpoint state is invalid")
    return {"host": host, "port": port, "state": state}


def _normalize_discovery(discovery: Any) -> dict[str, Any]:
    if not isinstance(discovery, dict) or discovery.get("status") != "ok":
        raise AssessmentInputError("discovery result must be a successful object")
    raw_results = discovery.get("results")
    if not isinstance(raw_results, list) or len(raw_results) > _MAX_ENDPOINTS:
        raise AssessmentInputError("discovery results are missing or exceed the assessment limit")
    results = [_normalize_endpoint(item) for item in raw_results]
    addresses = discovery.get("addresses_considered", 0)
    ports = discovery.get("ports_considered", 0)
    for name, value in (("addresses_considered", addresses), ("ports_considered", ports)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise AssessmentInputError(f"{name} must be a non-negative integer")
    truncated = discovery.get("truncated", False)
    if not isinstance(truncated, bool):
        raise AssessmentInputError("truncated must be a boolean")
    return {
        "results": results,
        "addresses_considered": addresses,
        "ports_considered": ports,
        "truncated": truncated,
    }


def assess_tcp_discovery(discovery: dict[str, Any]) -> dict[str, Any]:
    """Create a normalized security assessment from bounded TCP evidence."""
    return SecurityAssessmentEngine().assess_tcp_discovery(discovery)


def list_assessment_capabilities() -> dict[str, Any]:
    """Describe implemented and absent assessment engines without implying coverage."""
    return {
        "schema": CAPABILITIES_SCHEMA,
        "mission": (
            "Extensible defensive assessment of authorized systems and networks; "
            "offline evidence is one mode, not the product boundary."
        ),
        "implemented": [{
            "plugin_id": "network.tcp-exposure",
            "evidence_family": "tcp-endpoint-results",
            "mode": "authorized-active",
            "output": "observed reachability; not vulnerability confirmation",
        }],
        "not_implemented": [
            "service-version-fingerprinting",
            "general-host-vulnerability-scanning",
            "software-composition-analysis-for-imported-projects",
            "malware-detection-engine",
            "data-loss-or-secret-exposure-scanning",
            "process-anomaly-detection",
            "cloud-control-plane-assessment",
        ],
        "safety": {
            "collector_authorization_required": True,
            "assessment_engine_performs_network_io": False,
            "exploitation_or_state_change": False,
        },
    }
