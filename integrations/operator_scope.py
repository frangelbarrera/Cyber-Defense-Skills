"""Operator scope contracts for the MCP operator tools.

Every operator tool added in this change receives an explicit scope object
as a STRUCTURED ARGUMENT of the tool call. The scope is declared by the
calling client (the operator's MCP client injects it), never by a sentence
of the model: natural-language text cannot create, widen or re-target a
scope, and no tool infers one. The server validates the scope's structure
and enforces every operation against it; verifying WHO produced the scope
(provenance) is the client's responsibility, which this layer documents
honestly rather than claims to enforce.

A scope declares:

- ``targets``: hosts or CIDR networks that live reads may touch;
- ``allowed_ports``: the only transport ports live reads may use;
- ``mode``: ``offline`` < ``passive`` < ``read-only`` (a monotonic ladder:
  offline runs no live operation at all, passive adds confined file reads,
  read-only adds in-scope HTTP GET and read-only SQL);
- ``max_seconds`` / ``max_concurrency``: time and concurrency ceilings;
- ``allowed_paths``: additional filesystem roots (beyond the workspace) a
  file read may touch;
- ``asset_domains``: declared environment domains. When any OT/ICS, PLC,
  SCADA, medical or vehicle-like domain is declared, live operations
  additionally require an explicit ``active_check: true`` with the exact
  ``active_check_targets`` list — the operator asks for each active check
  separately. There is no recursive discovery beyond that list anywhere.

Failures are typed: :class:`ScopeError` carries a stable machine code and
the tool layer converts it into a structured error envelope instead of a
bare exception text. Scope objects never contain secrets; the audit log
records the scope id and a SHA-256 digest, never the raw payload.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from pathlib import Path
from typing import Any

from engine.redaction import redact_structure, redact_text

SCOPE_SCHEMA = "cds.operator-scope/1"
SCOPED_MODES = ("offline", "passive", "read-only")
_MODE_RANK = {"offline": 0, "passive": 1, "read-only": 2}
_OT_DOMAINS = frozenset({
    "ot", "ics", "plc", "scada", "medical", "healthcare", "vehicle",
    "automotive", "industrial", "safety-critical",
})
_MAX_TARGETS = 64
_MAX_PORTS = 64
_MAX_PATHS = 16
_MAX_DOMAINS = 16
_MAX_SECONDS = 300
_MAX_CONCURRENCY = 64
_HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$")
_DOMAIN_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


class ScopeError(ValueError):
    """Typed scope rejection with a stable machine code."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def error_envelope(
    code: str, message: str, details: dict[str, Any] | None = None
) -> dict[str, Any]:
    """The structured error every operator tool returns instead of raising.

    The message and details pass the secret redactor, so a driver error or
    an out-of-scope path cannot smuggle credential material back to the
    model inside an error payload.
    """
    return {
        "status": "error",
        "error": {
            "code": str(code)[:64],
            "message": redact_text(str(message)[:500]),
            "details": redact_structure(details or {}),
        },
    }


class ScopeContract:
    """A validated, immutable operator scope for one tool call."""

    def __init__(
        self,
        *,
        scope_id: str,
        mode: str,
        targets: list[str],
        allowed_ports: list[int],
        allowed_paths: list[str],
        asset_domains: list[str],
        active_check: bool,
        active_check_targets: list[str],
        max_seconds: int,
        max_concurrency: int,
        digest: str,
        active_check_required: bool | None = None,
    ) -> None:
        self.scope_id = scope_id
        self.mode = mode
        self.targets = tuple(targets)
        self.allowed_ports = tuple(allowed_ports)
        self.allowed_paths = tuple(allowed_paths)
        self.asset_domains = tuple(asset_domains)
        self.active_check = active_check
        self.active_check_targets = tuple(active_check_targets)
        self.max_seconds = max_seconds
        self.max_concurrency = max_concurrency
        self.digest = digest
        # True when the active-check gate applies: the scope declares a
        # safety-sensitive domain, OR the local operator policy marks the
        # environment as such (then the requirement holds even when the
        # client omits any domain declaration).
        self.active_check_required = (
            active_check_required
            if active_check_required is not None
            else any(domain in _OT_DOMAINS for domain in self.asset_domains)
        )

    @classmethod
    def from_payload(cls, payload: Any, policy: dict[str, Any] | None = None) -> "ScopeContract":  # noqa: C901 - each scope field has an independent fail-closed validation gate
        if not isinstance(payload, dict) or not payload:
            raise ScopeError(
                "SCOPE_REQUIRED",
                "a structured operator scope object is required; ask the "
                "operator's client to supply one (this server never accepts "
                "a scope described in model text)",
            )
        try:
            digest = hashlib.sha256(
                json.dumps(payload, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False, default=str).encode("utf-8")
            ).hexdigest()
        except (TypeError, ValueError) as exc:
            raise ScopeError("SCOPE_INVALID", f"scope is not canonicalizable: {exc}") from exc

        scope_id = payload.get("scope_id")
        if not isinstance(scope_id, str) or not scope_id.strip() or len(scope_id) > 128:
            raise ScopeError("SCOPE_INVALID", "scope_id must be non-empty text of at most 128 characters")
        mode = payload.get("mode")
        if mode not in SCOPED_MODES:
            raise ScopeError(
                "SCOPE_INVALID",
                f"mode must be one of: {', '.join(SCOPED_MODES)}",
            )
        targets = _validate_hosts(payload.get("targets"), "targets")
        ports = _validate_ports(payload.get("allowed_ports"))
        paths = _validate_paths(payload.get("allowed_paths"))
        domains = _validate_domains(payload.get("asset_domains"))
        active_check = payload.get("active_check", False)
        if not isinstance(active_check, bool):
            raise ScopeError("SCOPE_INVALID", "active_check must be a boolean")
        active_targets = _validate_hosts(
            payload.get("active_check_targets", []), "active_check_targets"
        )
        max_seconds = payload.get("max_seconds", 60)
        if isinstance(max_seconds, bool) or not isinstance(max_seconds, int) or not 1 <= max_seconds <= _MAX_SECONDS:
            raise ScopeError(
                "SCOPE_INVALID",
                f"max_seconds must be an integer from 1 to {_MAX_SECONDS}",
            )
        max_concurrency = payload.get("max_concurrency", 1)
        if (
            isinstance(max_concurrency, bool)
            or not isinstance(max_concurrency, int)
            or not 1 <= max_concurrency <= _MAX_CONCURRENCY
        ):
            raise ScopeError(
                "SCOPE_INVALID",
                f"max_concurrency must be an integer from 1 to {_MAX_CONCURRENCY}",
            )
        if mode == "read-only" and not ports:
            raise ScopeError(
                "SCOPE_INVALID",
                "mode 'read-only' requires a non-empty allowed_ports list",
            )
        if mode == "read-only" and not targets:
            raise ScopeError(
                "SCOPE_INVALID",
                "mode 'read-only' requires a non-empty targets list",
            )
        contract = cls(
            scope_id=scope_id.strip(),
            mode=mode,
            targets=targets,
            allowed_ports=ports,
            allowed_paths=paths,
            asset_domains=domains,
            active_check=active_check,
            active_check_targets=active_targets,
            max_seconds=max_seconds,
            max_concurrency=max_concurrency,
            digest=digest,
        )
        if policy is not None:
            # The client-supplied scope may only NARROW the operator policy:
            # no target, port or path the policy does not already contain.
            from integrations.operator_policy import enforce_policy_narrowing

            enforce_policy_narrowing(contract, policy)
            contract.active_check_required = contract.ot_sensitive() or any(
                domain in _OT_DOMAINS for domain in policy.get("asset_domains", [])
            )
        return contract

    def allows_mode(self, required: str) -> bool:
        return _MODE_RANK[self.mode] >= _MODE_RANK[required]

    def ot_sensitive(self) -> bool:
        return any(domain in _OT_DOMAINS for domain in self.asset_domains)

    def host_in_scope(self, host: str) -> bool:
        if not isinstance(host, str) or not host:
            return False
        lowered = host.strip().casefold()
        try:
            address = ipaddress.ip_address(lowered)
        except ValueError:
            return lowered in self.targets
        for target in self.targets:
            try:
                network = ipaddress.ip_network(target, strict=False)
            except ValueError:
                continue
            if address.version == network.version and address in network:
                return True
        return False

    def port_allowed(self, port: int) -> bool:
        return port in self.allowed_ports

    def active_check_allows(self, host: str) -> bool:
        if not self.active_check:
            return False
        if not isinstance(host, str) or not host:
            return False
        lowered = host.strip().casefold()
        try:
            address = ipaddress.ip_address(lowered)
        except ValueError:
            return lowered in self.active_check_targets
        for target in self.active_check_targets:
            try:
                network = ipaddress.ip_network(target, strict=False)
            except ValueError:
                continue
            if address.version == network.version and address in network:
                return True
        return False

    def path_allowed(self, resolved: Path, workspace_root: Path) -> bool:
        if resolved.is_relative_to(workspace_root):
            return True
        for allowed in self.allowed_paths:
            try:
                allowed_root = Path(allowed).expanduser().resolve(strict=True)
            except OSError:
                continue
            if resolved.is_relative_to(allowed_root):
                return True
        return False

    def audit_view(self) -> dict[str, Any]:
        """The scope summary the audit log may carry (no raw payloads)."""
        return {
            "scope_id": self.scope_id,
            "scope_digest": self.digest,
            "mode": self.mode,
            "targets_declared": len(self.targets),
            "allowed_ports_declared": len(self.allowed_ports),
            "asset_domains": list(self.asset_domains),
            "active_check": self.active_check,
            "active_check_required": self.active_check_required,
        }


def ensure_mode(scope: ScopeContract, required: str, tool: str) -> None:
    if not scope.allows_mode(required):
        raise ScopeError(
            "SCOPE_MODE_FORBIDDEN",
            f"{tool} requires scope mode '{required}' or higher; the call "
            f"declared '{scope.mode}'. No work was performed.",
        )


def ensure_active_discovery_approval(scope: ScopeContract, host: str, tool: str) -> None:
    """Require explicit per-target approval for any active discovery.

    Discovery transmits TCP traffic even when it sends no application payload.
    It therefore always requires ``active_check`` plus an exact target entry;
    the safety-sensitive gate below remains an additional control for live
    reads in OT/ICS-like domains.
    """
    if scope.active_check and scope.active_check_allows(host):
        return
    raise ScopeError(
        "SCOPE_ACTIVE_DISCOVERY_APPROVAL_REQUIRED",
        f"{tool} against host '{host}' requires explicit operator approval in "
        "active_check_targets; no connection was made",
        {"host": host},
    )


def ensure_active_check(scope: ScopeContract, host: str, tool: str) -> None:
    """Safety-sensitive scopes require an explicit per-target active check.

    The gate applies when the SCOPE declares a safety-sensitive domain or
    when the LOCAL OPERATOR POLICY marks the environment as one (ot, ics,
    plc, medical, vehicle, ...); a client cannot opt out by omitting the
    domain declaration.
    """
    if not scope.active_check_required:
        return
    if scope.active_check_allows(host):
        return
    raise ScopeError(
        "SCOPE_ACTIVE_CHECK_REQUIRED",
        f"{tool} against host '{host}' is an active operation and this scope "
        "declares a safety-sensitive domain. Ask the operator for an explicit "
        "active_check scope listing this exact target; no connection was made.",
        {"host": host},
    )


def _validate_hosts(value: Any, label: str) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_TARGETS:
        raise ScopeError("SCOPE_INVALID", f"{label} must be a list of at most {_MAX_TARGETS} hosts or CIDRs")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise ScopeError("SCOPE_INVALID", f"{label} entries must be non-empty text")
        candidate = item.strip().casefold().rstrip(".")
        try:
            ipaddress.ip_network(candidate, strict=False)
        except ValueError:
            if not _HOST_RE.match(candidate):
                raise ScopeError(
                    "SCOPE_INVALID",
                    f"{label} entry is not a host name, IP address or CIDR: {candidate[:128]}",
                ) from None
        if candidate not in result:
            result.append(candidate)
    return result


def _validate_ports(value: Any) -> list[int]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_PORTS:
        raise ScopeError("SCOPE_INVALID", f"allowed_ports must be a list of at most {_MAX_PORTS} integers")
    result: list[int] = []
    for item in value:
        if isinstance(item, bool) or not isinstance(item, int) or not 1 <= item <= 65535:
            raise ScopeError("SCOPE_INVALID", "allowed_ports entries must be integers from 1 to 65535")
        if item not in result:
            result.append(item)
    return result


def _validate_paths(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_PATHS:
        raise ScopeError("SCOPE_INVALID", f"allowed_paths must be a list of at most {_MAX_PATHS} roots")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not item.strip() or len(item) > 1024:
            raise ScopeError("SCOPE_INVALID", "allowed_paths entries must be non-empty text of at most 1024 characters")
        if item not in result:
            result.append(item)
    return result


def _validate_domains(value: Any) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > _MAX_DOMAINS:
        raise ScopeError("SCOPE_INVALID", f"asset_domains must be a list of at most {_MAX_DOMAINS} tokens")
    result: list[str] = []
    for item in value:
        if not isinstance(item, str) or not _DOMAIN_RE.match(item):
            raise ScopeError("SCOPE_INVALID", "asset_domains entries must be lowercase tokens (letters, digits, - and _)")
        if item not in result:
            result.append(item)
    return result
