"""Catalog and planning primitives for live defensive security tooling.

This module deliberately separates capability discovery and planning from
execution. It never executes a shell, contacts a target, uploads a sample, or
turns an installed binary into authorization. Concrete adapters must consume
an exact plan through the existing operator workflow and policy broker.
"""
from __future__ import annotations

import hashlib
import shutil
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class LiveTool:
    """A bounded description of a tool or external intelligence connector."""

    tool_id: str
    name: str
    category: str
    purpose: str
    transport: str
    execution_mode: str
    binary_names: tuple[str, ...] = ()
    implemented: bool = False
    requires_approval: bool = True
    mutates_target: bool = False
    uploads_data: bool = False
    supported_inputs: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()

    def as_dict(self, *, availability: dict[str, Any] | None = None) -> dict[str, Any]:
        result: dict[str, Any] = {
            "id": self.tool_id,
            "name": self.name,
            "category": self.category,
            "purpose": self.purpose,
            "transport": self.transport,
            "execution_mode": self.execution_mode,
            "implemented": self.implemented,
            "requires_approval": self.requires_approval,
            "mutates_target": self.mutates_target,
            "uploads_data": self.uploads_data,
            "supported_inputs": list(self.supported_inputs),
            "limitations": list(self.limitations),
        }
        if self.binary_names:
            result["binary_names"] = list(self.binary_names)
        if availability is not None:
            result["availability"] = availability
        return result


_TOOLS: tuple[LiveTool, ...] = (
    LiveTool(
        "tcp-connect", "TCP Connect Discovery", "network-exposure",
        "Bounded reachability observation for explicitly approved IP/port pairs.",
        "socket", "operator-workflow", ("python",), True, True, False, False,
        ("ip", "cidr", "port"),
        ("No banners, payloads, service identification or vulnerability confirmation.",),
    ),
    LiveTool(
        "local-endpoint-facts", "Local Endpoint Facts", "endpoint",
        "Collect fixed local facts from the MCP host without a shell or network probe.",
        "local-api", "direct-read", ("python",), True, False, False, False,
        ("local-host",),
        ("Facts are limited to the reviewed endpoint adapter contract.",),
    ),
    LiveTool(
        "file-hash-intelligence", "File Hash Intelligence", "malware-triage",
        "Hash an operator-selected file and optionally query a registered reputation source.",
        "http-api-or-browser", "scope-and-authorization", (), True, True, False, True,
        ("file", "sha256", "md5"),
        ("The sample is never executed; uploads are not supported by this adapter.",),
    ),
    LiveTool(
        "virustotal-hash", "VirusTotal Hash Lookup", "malware-triage",
        "Read one existing file hash from the official VirusTotal v3 API after operator approval.",
        "https-api", "scope-and-authorization", (), True, True, False, False,
        ("sha256", "md5", "sha1"),
        ("Requires HTTPS connectivity and a runtime API key; exact signed approval is required; no file upload.",),
    ),
    LiveTool(
        "nmap-safe-profile", "Nmap Safe Discovery Profile", "network-exposure",
        "Optional bounded service discovery using a reviewed, non-exploitative profile.",
        "local-process", "reviewed-adapter", ("nmap",), True, True, False, False,
        ("ip", "cidr", "port"),
        ("Not enabled by the current runtime; must remain behind policy, scope, approval and timeout.",),
    ),
    LiveTool(
        "clamav-file-scan", "ClamAV File Scan", "malware-triage",
        "Scan an operator-selected local file or directory with an installed antivirus engine.",
        "local-process", "reviewed-adapter", ("clamscan",), True, True, False, False,
        ("file", "directory"),
        ("Execution, quarantine, deletion and remediation are disabled by this contract.",),
    ),
    LiveTool(
        "semgrep-sast", "Semgrep Static Analysis", "code-security",
        "Analyze a bounded source tree with a configured, read-only ruleset.",
        "local-process", "reviewed-adapter", ("semgrep",), True, True, False, False,
        ("workspace-path",),
        ("Rulesets and output limits must be pinned before execution; no auto-fix is enabled.",),
    ),
    LiveTool(
        "trivy-image-fs", "Trivy Filesystem/Image Scan", "vulnerability-intelligence",
        "Scan a bounded filesystem, SBOM or image reference for known vulnerabilities.",
        "local-process", "reviewed-adapter", ("trivy",), True, True, False, False,
        ("workspace-path", "sbom", "image-reference"),
        ("Registry credentials, image pulls and writes are outside this adapter contract.",),
    ),
    LiveTool(
        "hosted-intelligence", "Hosted Security Intelligence", "threat-intelligence",
        "Query an operator-configured hosted source for a hash, URL, CVE or indicator.",
        "api-or-browser", "planned-adapter", (), False, True, False, True,
        ("hash", "url", "cve", "ip", "domain"),
        ("Each provider needs a connector, terms/rate-limit profile and data-sharing approval.",),
    ),
)


def _availability(tool: LiveTool) -> dict[str, Any]:
    if not tool.binary_names:
        return {"status": "connector_required", "available": False}
    paths = {name: shutil.which(name) for name in tool.binary_names}
    found = {name: path for name, path in paths.items() if path}
    return {
        "status": "installed" if found else "not_installed",
        "available": bool(found),
        "detected_binaries": found,
        "checked_without_execution": True,
    }


def list_live_tool_catalog(query: str = "", limit: int = 100) -> dict[str, Any]:
    """Return bounded live-tool metadata and local binary availability."""
    if not isinstance(query, str) or len(query.encode("utf-8")) > 200:
        raise ValueError("query must be text of at most 200 UTF-8 bytes")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer from 1 to 100")
    needle = query.casefold().strip()
    selected = [
        tool for tool in _TOOLS
        if not needle
        or needle in " ".join((tool.tool_id, tool.name, tool.category, tool.purpose, *tool.supported_inputs)).casefold()
    ]
    selected.sort(key=lambda tool: tool.tool_id)
    return {
        "schema": "cds.live-tool-catalog/1",
        "authority": "descriptive_only_not_an_authorization",
        "count": min(limit, len(selected)),
        "matched_count": len(selected),
        "truncated": len(selected) > limit,
        "tools": [tool.as_dict(availability=_availability(tool)) for tool in selected[:limit]],
        "execution": "not_performed",
    }


def plan_live_operation(tool_id: str, *, scope: dict[str, Any], target: dict[str, Any]) -> dict[str, Any]:
    """Create a deterministic approval payload; never execute the operation."""
    if not isinstance(tool_id, str) or not tool_id.strip():
        raise ValueError("tool_id must be non-empty text")
    tool = next((candidate for candidate in _TOOLS if candidate.tool_id == tool_id), None)
    if tool is None:
        raise ValueError(f"unknown live tool: {tool_id}")
    if not isinstance(scope, dict) or not scope:
        raise ValueError("scope must be a non-empty structured object")
    if not isinstance(target, dict) or not target:
        raise ValueError("target must be a non-empty structured object")
    if not tool.implemented:
        return {
            "schema": "cds.live-operation-plan/1",
            "status": "blocked",
            "tool": tool.as_dict(availability=_availability(tool)),
            "reason": "tool_adapter_not_implemented",
            "execution": "not_performed",
        }
    canonical = repr((tool_id, scope, target)).encode("utf-8")
    authorization_payload = {
        "policy_digest": hashlib.sha256(repr(scope).encode("utf-8")).hexdigest(),
        "scope_digest": hashlib.sha256(repr(scope).encode("utf-8")).hexdigest(),
        "adapter": tool_id,
        "operation": "execute_reviewed_adapter",
        "target": target,
    }
    return {
        "schema": "cds.live-operation-plan/1",
        "status": "approval_required",
        "tool_id": tool_id,
        "operation_digest": hashlib.sha256(canonical).hexdigest(),
        "scope_digest": hashlib.sha256(repr(scope).encode("utf-8")).hexdigest(),
        "target": {key: target[key] for key in sorted(target) if key in {"host", "port", "ports", "path", "hash", "url", "config", "timeout_seconds"}},
        "authorization_payload": authorization_payload,
        "requires_approval": tool.requires_approval,
        "mutates_target": tool.mutates_target,
        "uploads_data": tool.uploads_data,
        "execution": "not_performed",
        "next_step": "submit this exact operation to the operator approval workflow",
    }


def get_live_tool(tool_id: str) -> LiveTool:
    """Resolve one catalog entry for reviewed adapter code."""
    for tool in _TOOLS:
        if tool.tool_id == tool_id:
            return tool
    raise ValueError(f"unknown live tool: {tool_id}")
