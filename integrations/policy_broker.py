"""Versioned, offline policy evaluation for the logical gateway.

This module evaluates bounded operation metadata only. It has no adapter,
network, MCP-client, command-execution, or approval-consumption path. An
``allow`` result means only that a request matches the selected policy and
any required approval attestation verifies; it is not execution authority.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterator

POLICY_SCHEMA = "cds.policy-broker/1"
ACTIVE_SCHEMA = "cds.policy-broker-active/1"
APPROVAL_SCHEMA = "cds.external-approval/1"
POLICY_ROOT = Path("var/policy-broker")
MAX_POLICY_BYTES = 128 * 1024
MAX_REQUEST_BYTES = 16 * 1024
MAX_RULES = 512
MAX_AUTHORITIES = 32
MAX_APPROVAL_LIFETIME = 900
_DECISIONS = frozenset({"allow", "deny", "approval_required", "unknown"})
_RULE_DECISIONS = frozenset({"allow", "deny", "approval_required"})
_EFFECTS = frozenset({"read", "discover", "write", "change", "execute"})
_RISKS = frozenset({"low", "moderate", "high", "safety_critical"})
_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")
_POLICY_ID = re.compile(r"^[a-z][a-z0-9-]{0,63}$")
_VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


class PolicyBrokerError(ValueError):
    """Stable, non-sensitive error raised by policy parsing and storage."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _canonical(value: Any) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError) as exc:
        raise PolicyBrokerError("POLICY_DATA_INVALID", "data is not canonical JSON") from exc


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _read_json(path: Path, max_bytes: int) -> Any:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as exc:
        raise PolicyBrokerError("POLICY_STORAGE_UNAVAILABLE", "a policy file cannot be opened") from exc
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size > max_bytes:
            raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "a policy file is not a bounded regular file")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 8192))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > max_bytes:
            raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "a policy file exceeds its size limit")
    finally:
        os.close(descriptor)
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys)
    except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "a policy file is not valid JSON") from exc


def _identifier(value: Any, field: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", f"{field} is not a valid bounded identifier")
    return value


def _safe_reference(value: Any) -> str:
    """Validate an external ticket/reference identifier; never a bearer token."""
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise PolicyBrokerError("REQUEST_INVALID", "approval_reference is invalid")
    if len(value) > 128 or any(part in value.casefold() for part in ("password", "secret", "token", "api_key")):
        raise PolicyBrokerError("REQUEST_INVALID", "approval_reference must be a non-secret identifier")
    return value


def _b64url_decode(value: str) -> bytes:
    if not isinstance(value, str) or len(value) > 256:
        raise ValueError("invalid encoded value")
    padded = value + "=" * ((4 - len(value) % 4) % 4)
    return base64.b64decode(padded, altchars=b"-_", validate=True)


def _b64url_encode(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode("ascii")


def _validate_policy_header(document: Any) -> tuple[str, str]:
    required = {
        "schema", "policy_id", "version", "default_decision", "rules", "approval_authorities"
    }
    if not isinstance(document, dict) or set(document) != required:
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "policy fields do not match the versioned schema")
    if document.get("schema") != POLICY_SCHEMA:
        raise PolicyBrokerError("POLICY_SCHEMA_UNSUPPORTED", "policy schema is unsupported")
    policy_id = document.get("policy_id")
    version = document.get("version")
    if not isinstance(policy_id, str) or not _POLICY_ID.fullmatch(policy_id):
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "policy_id is invalid")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "version must be semantic major.minor.patch")
    if document.get("default_decision") != "deny":
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "default_decision must be deny")
    return policy_id, version


def _normalize_authorities(raw_authorities: Any) -> dict[str, str]:
    if not isinstance(raw_authorities, list) or len(raw_authorities) > MAX_AUTHORITIES:
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "approval_authorities must be a bounded list")
    authorities: dict[str, str] = {}
    for item in raw_authorities:
        if not isinstance(item, dict) or set(item) != {"authority_id", "public_key"}:
            raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "an approval authority is malformed")
        authority_id = _identifier(item.get("authority_id"), "authority_id")
        encoded_key = item.get("public_key")
        if not isinstance(encoded_key, str):
            raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "an approval public key is invalid")
        try:
            key = _b64url_decode(encoded_key)
        except (TypeError, ValueError) as exc:
            raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "an approval public key is invalid") from exc
        if len(key) != 32 or authority_id in authorities:
            raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "approval authority key or identifier is invalid")
        authorities[authority_id] = _b64url_encode(key)
    return authorities


def _validate_rule_classification(item: dict[str, Any]) -> tuple[str, str, str]:
    effect, risk, decision = item.get("effect"), item.get("risk"), item.get("decision")
    if (
        not isinstance(effect, str)
        or not isinstance(risk, str)
        or not isinstance(decision, str)
        or effect not in _EFFECTS
        or risk not in _RISKS
        or decision not in _RULE_DECISIONS
    ):
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "a policy rule has an unsupported classification")
    return effect, risk, decision


def _validate_rule_data_classes(value: Any) -> list[str]:
    if not isinstance(value, list) or not value or len(value) > 32:
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "data_classes must be a unique non-empty identifier list")
    if any(not isinstance(item, str) or not _IDENTIFIER.fullmatch(item) for item in value):
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "data_classes must be a unique non-empty identifier list")
    if len(set(value)) != len(value):
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "data_classes must be a unique non-empty identifier list")
    return value


def _validate_rule_approval(
    decision: str, approval_authority: Any, authorities: dict[str, str]
) -> None:
    if decision == "approval_required":
        if not isinstance(approval_authority, str) or approval_authority not in authorities:
            raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "approval_required rules need a configured authority")
    elif approval_authority is not None:
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "approval_authority is only valid on approval_required rules")


def _normalize_rule(item: Any, authorities: dict[str, str]) -> dict[str, Any]:
    rule_fields = {
        "id", "connector", "operation", "target", "effect", "risk", "data_classes",
        "decision", "approval_authority",
    }
    if not isinstance(item, dict) or set(item) not in (rule_fields, rule_fields - {"approval_authority"}):
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "a policy rule has unexpected or missing fields")
    rule_id = _identifier(item.get("id"), "rule id")
    connector = _identifier(item.get("connector"), "connector")
    operation = _identifier(item.get("operation"), "operation")
    target = _identifier(item.get("target"), "target")
    effect, risk, decision = _validate_rule_classification(item)
    classes = _validate_rule_data_classes(item.get("data_classes"))
    approval_authority = item.get("approval_authority")
    _validate_rule_approval(decision, approval_authority, authorities)
    if decision == "allow" and (effect != "read" or risk in {"high", "safety_critical"}):
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "writes and high-risk operations cannot be directly allowed")
    normalized = {
        "id": rule_id,
        "connector": connector,
        "operation": operation,
        "target": target,
        "effect": effect,
        "risk": risk,
        "data_classes": sorted(classes),
        "decision": decision,
    }
    if approval_authority is not None:
        normalized["approval_authority"] = approval_authority
    return normalized


def _normalize_rules(raw_rules: Any, authorities: dict[str, str]) -> list[dict[str, Any]]:
    if not isinstance(raw_rules, list) or len(raw_rules) > MAX_RULES:
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "rules must be a bounded list")
    rules = [_normalize_rule(item, authorities) for item in raw_rules]
    rule_ids = [rule["id"] for rule in rules]
    if len(set(rule_ids)) != len(rule_ids):
        raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "policy rule identifiers must be unique")
    return sorted(rules, key=lambda rule: rule["id"])


def validate_policy(document: Any) -> dict[str, Any]:
    """Validate and normalize one immutable policy version."""
    policy_id, version = _validate_policy_header(document)
    authorities = _normalize_authorities(document["approval_authorities"])
    rules = _normalize_rules(document["rules"], authorities)
    return {
        "schema": POLICY_SCHEMA,
        "policy_id": policy_id,
        "version": version,
        "default_decision": "deny",
        "rules": rules,
        "approval_authorities": [
            {"authority_id": authority_id, "public_key": authorities[authority_id]}
            for authority_id in sorted(authorities)
        ],
    }


def policy_digest(document: Any) -> str:
    """Return the SHA-256 digest of the normalized policy version."""
    return hashlib.sha256(_canonical(validate_policy(document))).hexdigest()


def normalize_request(payload: Any) -> dict[str, Any]:
    """Accept only operation metadata; parameter values and arbitrary payloads are forbidden."""
    try:
        if len(_canonical(payload)) > MAX_REQUEST_BYTES:
            raise PolicyBrokerError("REQUEST_INVALID", "request metadata exceeds its size limit")
    except PolicyBrokerError as exc:
        if exc.code == "REQUEST_INVALID":
            raise
        raise PolicyBrokerError("REQUEST_INVALID", "request metadata is not bounded JSON") from exc
    required = {"request_id", "connector", "operation", "target", "effect", "data_classes"}
    optional = {"approval_reference"}
    if not isinstance(payload, dict) or not required <= set(payload) or set(payload) - required - optional:
        raise PolicyBrokerError("REQUEST_INVALID", "request fields do not match the metadata-only contract")
    result: dict[str, Any] = {}
    for field in ("request_id", "connector", "operation", "target"):
        result[field] = _identifier(payload.get(field), field)
    effect = payload.get("effect")
    if not isinstance(effect, str) or effect not in _EFFECTS:
        raise PolicyBrokerError("REQUEST_INVALID", "effect is unsupported")
    classes = payload.get("data_classes")
    if (
        not isinstance(classes, list)
        or not classes
        or len(classes) > 32
        or any(not isinstance(value, str) or not _IDENTIFIER.fullmatch(value) for value in classes)
        or len(set(classes)) != len(classes)
    ):
        raise PolicyBrokerError("REQUEST_INVALID", "data_classes must be a unique non-empty identifier list")
    result["effect"] = effect
    result["data_classes"] = sorted(classes)
    reference = payload.get("approval_reference")
    if reference is not None:
        result["approval_reference"] = _safe_reference(reference)
    return result


def request_digest(request: dict[str, Any]) -> str:
    """Digest only normalized, bounded request metadata."""
    normalized = normalize_request(request)
    return hashlib.sha256(_canonical(normalized)).hexdigest()


def _approval_authorities(policy: dict[str, Any]) -> dict[str, str]:
    return {item["authority_id"]: item["public_key"] for item in policy["approval_authorities"]}


def _approval_claim_error(
    policy: dict[str, Any], request: dict[str, Any], attestation: dict[str, Any],
    authority_id: str, now: int,
) -> tuple[str | None, str | None]:
    fields = {
        "schema", "approval_id", "authority_id", "reference", "decision", "issued_at",
        "expires_at", "request_digest", "policy_digest", "signature",
    }
    if set(attestation) != fields:
        return "EXTERNAL_APPROVAL_INVALID", None
    if attestation.get("schema") != APPROVAL_SCHEMA or attestation.get("authority_id") != authority_id:
        return "EXTERNAL_APPROVAL_INVALID", None
    try:
        approval_id = _safe_reference(attestation.get("approval_id"))
        reference = _safe_reference(attestation.get("reference"))
    except PolicyBrokerError:
        return "EXTERNAL_APPROVAL_INVALID", None
    issued_at, expires_at = attestation.get("issued_at"), attestation.get("expires_at")
    if (
        isinstance(issued_at, bool) or not isinstance(issued_at, int)
        or isinstance(expires_at, bool) or not isinstance(expires_at, int)
        or issued_at > now + 30 or expires_at <= now or expires_at <= issued_at
        or expires_at - issued_at > MAX_APPROVAL_LIFETIME
    ):
        return "EXTERNAL_APPROVAL_EXPIRED_OR_INVALID", None
    if attestation.get("decision") != "approved":
        return "EXTERNAL_APPROVAL_NOT_APPROVED", None
    if request.get("approval_reference") != reference:
        return "EXTERNAL_APPROVAL_REFERENCE_MISMATCH", None
    if (
        attestation.get("request_digest") != request_digest(request)
        or attestation.get("policy_digest") != policy_digest(policy)
    ):
        return "EXTERNAL_APPROVAL_BINDING_MISMATCH", None
    return None, approval_id


def _verify_external_approval(
    policy: dict[str, Any],
    request: dict[str, Any],
    attestation: Any,
    authority_id: str,
    now: int,
) -> tuple[bool, str]:
    try:
        if len(_canonical(attestation)) > MAX_REQUEST_BYTES:
            return False, "EXTERNAL_APPROVAL_INVALID"
    except PolicyBrokerError:
        return False, "EXTERNAL_APPROVAL_INVALID"
    if not isinstance(attestation, dict):
        return False, "EXTERNAL_APPROVAL_INVALID"
    error, approval_id = _approval_claim_error(policy, request, attestation, authority_id, now)
    if error is not None:
        return False, error
    try:
        body = {key: value for key, value in attestation.items() if key != "signature"}
        encoded_signature = attestation.get("signature")
        if not isinstance(encoded_signature, str):
            return False, "EXTERNAL_APPROVAL_INVALID"
        signature = _b64url_decode(encoded_signature)
        public_bytes = _b64url_decode(_approval_authorities(policy)[authority_id])
    except (KeyError, TypeError, ValueError):
        return False, "EXTERNAL_APPROVAL_INVALID"
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        Ed25519PublicKey.from_public_bytes(public_bytes).verify(signature, _canonical(body))
    except ImportError:
        return False, "EXTERNAL_APPROVAL_CRYPTO_UNAVAILABLE"
    except (InvalidSignature, ValueError):
        return False, "EXTERNAL_APPROVAL_SIGNATURE_INVALID"
    return True, approval_id or ""


def _decision(
    result: str,
    reason: str,
    *,
    request_hash: str | None = None,
    policy: dict[str, Any] | None = None,
    digest: str | None = None,
    matched_rules: list[str] | None = None,
    approval_status: str = "not_required",
    approval_reference: str | None = None,
    approval_authority: str | None = None,
    approval_id: str | None = None,
) -> dict[str, Any]:
    from engine.redaction import redact_structure

    policy_view = None
    if policy is not None:
        policy_view = {
            "policy_id": policy["policy_id"],
            "version": policy["version"],
            "digest": digest,
        }
    reference_digest = (
        hashlib.sha256(approval_reference.encode("utf-8")).hexdigest()
        if approval_reference else None
    )
    approval_id_digest = (
        hashlib.sha256(approval_id.encode("utf-8")).hexdigest()
        if approval_id else None
    )
    return redact_structure({
        "schema": "cds.logical-gateway-decision/1",
        "decision": result,
        "policy_permits": result == "allow",
        "execution_authority": False,
        "execution_status": "not_performed",
        "reason_code": reason,
        "request_digest": request_hash,
        "policy": policy_view,
        "matched_rule_ids": sorted(matched_rules or []),
        "approval_status": approval_status,
        "approval_reference_digest": reference_digest,
        "approval_authority": approval_authority,
        "approval_id_digest": approval_id_digest,
    })


def _matching_rules(policy: dict[str, Any], request: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        rule for rule in policy["rules"]
        if rule["connector"] == request["connector"]
        and rule["operation"] == request["operation"]
        and rule["target"] == request["target"]
        and rule["effect"] == request["effect"]
        and set(request["data_classes"]) <= set(rule["data_classes"])
    ]


def _evaluate_approval(
    policy: dict[str, Any], request: dict[str, Any], digest: str, request_hash: str,
    matching: list[dict[str, Any]], matched_rule_ids: list[str],
    approval_attestation: Any, now: int | None,
) -> dict[str, Any]:
    rule_ids = matched_rule_ids
    authorities = {rule["approval_authority"] for rule in matching}
    if len(authorities) != 1:
        return _decision(
            "unknown", "AMBIGUOUS_APPROVAL_AUTHORITIES", request_hash=request_hash,
            policy=policy, digest=digest, matched_rules=rule_ids,
        )
    authority_id = next(iter(authorities))
    if request.get("approval_reference") is None:
        return _decision(
            "approval_required", "APPROVAL_REFERENCE_REQUIRED", request_hash=request_hash,
            policy=policy, digest=digest, matched_rules=rule_ids,
            approval_status="missing", approval_authority=authority_id,
        )
    if approval_attestation is None:
        return _decision(
            "approval_required", "EXTERNAL_APPROVAL_REQUIRED", request_hash=request_hash,
            policy=policy, digest=digest, matched_rules=rule_ids,
            approval_status="pending", approval_reference=request["approval_reference"],
            approval_authority=authority_id,
        )
    if now is not None and (isinstance(now, bool) or not isinstance(now, int)):
        return _decision(
            "unknown", "EVALUATION_TIME_INVALID", request_hash=request_hash,
            policy=policy, digest=digest, matched_rules=rule_ids,
            approval_status="unverified", approval_authority=authority_id,
        )
    verified, status = _verify_external_approval(
        policy, request, approval_attestation, authority_id,
        now if now is not None else int(time.time()),
    )
    if not verified:
        return _decision(
            "unknown", status, request_hash=request_hash, policy=policy,
            digest=digest, matched_rules=rule_ids, approval_status="unverified",
            approval_reference=request["approval_reference"], approval_authority=authority_id,
        )
    return _decision(
        "allow", "POLICY_AND_EXTERNAL_APPROVAL_VERIFIED", request_hash=request_hash,
        policy=policy, digest=digest, matched_rules=rule_ids,
        approval_status="verified", approval_reference=request["approval_reference"],
        approval_authority=authority_id, approval_id=status,
    )


def evaluate_policy(
    policy_document: Any,
    request_payload: Any,
    *,
    approval_attestation: Any = None,
    kill_switch: str = "off",
    now: int | None = None,
) -> dict[str, Any]:
    """Evaluate metadata deterministically; never invoke or forward an operation."""
    try:
        policy = validate_policy(policy_document)
        digest = policy_digest(policy)
    except PolicyBrokerError as exc:
        return _decision("unknown", exc.code)
    try:
        request = normalize_request(request_payload)
        req_digest = request_digest(request)
    except PolicyBrokerError as exc:
        return _decision("unknown", exc.code, policy=policy, digest=digest)
    if kill_switch == "on":
        return _decision("deny", "KILL_SWITCH_ACTIVE", request_hash=req_digest, policy=policy, digest=digest)
    if kill_switch != "off":
        return _decision("unknown", "KILL_SWITCH_STATE_UNKNOWN", request_hash=req_digest, policy=policy, digest=digest)

    matching = _matching_rules(policy, request)
    if not matching:
        return _decision("deny", "NO_MATCHING_RULE", request_hash=req_digest, policy=policy, digest=digest)
    rule_ids = [rule["id"] for rule in matching]
    if any(rule["decision"] == "deny" for rule in matching):
        return _decision("deny", "EXPLICIT_DENY_RULE", request_hash=req_digest, policy=policy, digest=digest, matched_rules=rule_ids)

    approvals = [rule for rule in matching if rule["decision"] == "approval_required"]
    if approvals:
        return _evaluate_approval(
            policy, request, digest, req_digest, approvals, rule_ids,
            approval_attestation, now,
        )

    if all(rule["decision"] == "allow" for rule in matching):
        return _decision("allow", "EXPLICIT_ALLOW_RULE", request_hash=req_digest, policy=policy, digest=digest, matched_rules=rule_ids)
    return _decision("deny", "POLICY_DEFAULT_DENY", request_hash=req_digest, policy=policy, digest=digest, matched_rules=rule_ids)


def _validate_policy_state_lock(path: Path, descriptor: int) -> int:
    opened = os.fstat(descriptor)
    current = path.lstat()
    if (
        not stat.S_ISREG(opened.st_mode)
        or stat.S_ISLNK(current.st_mode)
        or not stat.S_ISREG(current.st_mode)
        or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
        or opened.st_nlink != 1
        or current.st_nlink != 1
    ):
        raise PolicyBrokerError("POLICY_STORAGE_UNAVAILABLE", "policy state lock is unsafe")
    if os.name != "nt":
        os.fchmod(descriptor, 0o600)
    return opened.st_size


def _lock_policy_state_descriptor(descriptor: int, size: int) -> None:
    if os.name == "nt":
        import msvcrt

        msvcrt_api: Any = msvcrt
        if size == 0:
            os.write(descriptor, b"\0")
        os.lseek(descriptor, 0, os.SEEK_SET)
        msvcrt_api.locking(descriptor, msvcrt_api.LK_LOCK, 1)
        return
    import fcntl

    fcntl.flock(descriptor, fcntl.LOCK_EX)


def _unlock_policy_state_descriptor(descriptor: int) -> None:
    try:
        if os.name == "nt":
            import msvcrt

            msvcrt_api: Any = msvcrt
            os.lseek(descriptor, 0, os.SEEK_SET)
            msvcrt_api.locking(descriptor, msvcrt_api.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_UN)
    except OSError:
        pass


class PolicyStore:
    """Local immutable policy versions and an operator-controlled kill switch."""

    def __init__(self, workspace: str | Path) -> None:
        self.workspace = Path(workspace).resolve()
        self.root = self.workspace / POLICY_ROOT

    @contextmanager
    def enforcement_lock(self) -> Iterator[None]:
        """Serialize final policy checks with activation and kill-switch changes."""
        self._ensure_directory(self.root, create=True)
        lock_path = self.root / "state.lock"
        flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        descriptor: int | None = None
        locked = False
        try:
            descriptor = os.open(lock_path, flags, 0o600)
            size = _validate_policy_state_lock(lock_path, descriptor)
            _lock_policy_state_descriptor(descriptor, size)
            locked = True
            yield
        except PolicyBrokerError:
            raise
        except OSError as exc:
            raise PolicyBrokerError(
                "POLICY_STORAGE_UNAVAILABLE", "policy state lock is unavailable"
            ) from exc
        finally:
            if descriptor is not None:
                if locked:
                    _unlock_policy_state_descriptor(descriptor)
                os.close(descriptor)

    def _ensure_directory(self, path: Path, *, create: bool) -> None:
        relative = path.relative_to(self.workspace)
        current = self.workspace
        for part in relative.parts:
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                if not create:
                    raise PolicyBrokerError("POLICY_STORAGE_UNAVAILABLE", "policy storage is unavailable") from None
                try:
                    current.mkdir(mode=0o700)
                except FileExistsError:
                    pass
                info = current.lstat()
            except OSError as exc:
                raise PolicyBrokerError("POLICY_STORAGE_UNAVAILABLE", "policy storage is unavailable") from exc
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                raise PolicyBrokerError("POLICY_STORAGE_UNAVAILABLE", "policy storage path is not a safe directory")
            if current != self.workspace / "var":
                try:
                    os.chmod(current, 0o700)
                except OSError as exc:
                    raise PolicyBrokerError("POLICY_STORAGE_UNAVAILABLE", "policy storage permissions are unavailable") from exc

    def _version_path(self, policy_id: str, version: str) -> Path:
        if (
            not isinstance(policy_id, str)
            or not isinstance(version, str)
            or not _POLICY_ID.fullmatch(policy_id)
            or not _VERSION.fullmatch(version)
        ):
            raise PolicyBrokerError("POLICY_DOCUMENT_INVALID", "policy version path is invalid")
        return self.root / "versions" / policy_id / f"{version}.json"

    @staticmethod
    def _write_exclusive(path: Path, content: bytes) -> None:
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags, 0o600)
        except FileExistsError:
            raise
        except OSError as exc:
            raise PolicyBrokerError("POLICY_STORAGE_UNAVAILABLE", "policy version cannot be written") from exc
        try:
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        except OSError as exc:
            try:
                path.unlink()
            except OSError:
                pass
            raise PolicyBrokerError("POLICY_STORAGE_UNAVAILABLE", "policy version cannot be written") from exc

    def _atomic_write(self, path: Path, content: bytes) -> None:
        descriptor, temporary = tempfile.mkstemp(prefix=".policy-broker-", dir=path.parent)
        try:
            os.fchmod(descriptor, 0o600)
            with os.fdopen(descriptor, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            os.chmod(path, 0o600)
        except OSError as exc:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise PolicyBrokerError("POLICY_STORAGE_UNAVAILABLE", "active policy pointer cannot be updated") from exc

    def install(self, document: Any, *, activate: bool = False) -> dict[str, str]:
        policy = validate_policy(document)
        self._ensure_directory(self.root / "versions" / policy["policy_id"], create=True)
        path = self._version_path(policy["policy_id"], policy["version"])
        encoded = _canonical(policy) + b"\n"
        digest = hashlib.sha256(_canonical(policy)).hexdigest()
        try:
            self._write_exclusive(path, encoded)
        except FileExistsError:
            existing = validate_policy(_read_json(path, MAX_POLICY_BYTES))
            if policy_digest(existing) != digest:
                raise PolicyBrokerError("POLICY_VERSION_IMMUTABLE", "an installed policy version cannot be replaced") from None
        if activate:
            self.activate(policy["policy_id"], policy["version"])
        return {"policy_id": policy["policy_id"], "version": policy["version"], "digest": digest}

    def activate(self, policy_id: str, version: str) -> dict[str, str]:
        with self.enforcement_lock():
            path = self._version_path(policy_id, version)
            self._ensure_directory(path.parent, create=False)
            policy = validate_policy(_read_json(path, MAX_POLICY_BYTES))
            digest = policy_digest(policy)
            pointer = {
                "schema": ACTIVE_SCHEMA,
                "policy_id": policy["policy_id"],
                "version": policy["version"],
                "digest": digest,
            }
            self._atomic_write(self.root / "active.json", _canonical(pointer) + b"\n")
            return {"policy_id": policy["policy_id"], "version": policy["version"], "digest": digest}

    def load_active(self) -> tuple[dict[str, Any], str]:
        self._ensure_directory(self.root, create=False)
        pointer = _read_json(self.root / "active.json", 4096)
        if (
            not isinstance(pointer, dict)
            or set(pointer) != {"schema", "policy_id", "version", "digest"}
            or pointer.get("schema") != ACTIVE_SCHEMA
        ):
            raise PolicyBrokerError("ACTIVE_POLICY_INVALID", "active policy pointer is invalid")
        policy_id, version = pointer.get("policy_id"), pointer.get("version")
        if not isinstance(policy_id, str) or not isinstance(version, str):
            raise PolicyBrokerError("ACTIVE_POLICY_INVALID", "active policy pointer is invalid")
        path = self._version_path(policy_id, version)
        self._ensure_directory(path.parent, create=False)
        policy = validate_policy(_read_json(path, MAX_POLICY_BYTES))
        digest = policy_digest(policy)
        if digest != pointer.get("digest"):
            raise PolicyBrokerError("ACTIVE_POLICY_DIGEST_MISMATCH", "active policy digest does not match its immutable version")
        return policy, digest

    def kill_switch_state(self) -> str:
        """Return on/off/unknown; any present entry (even a symlink) means on."""
        current = self.workspace
        for part in ("var", "policy-broker"):
            current = current / part
            try:
                info = current.lstat()
            except FileNotFoundError:
                return "off"
            except OSError:
                return "unknown"
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
                return "unknown"
        try:
            (self.root / "KILL_SWITCH").lstat()
        except FileNotFoundError:
            return "off"
        except OSError:
            return "unknown"
        return "on"

    def set_kill_switch(self, enabled: bool) -> str:
        if not isinstance(enabled, bool):
            raise PolicyBrokerError("KILL_SWITCH_INVALID", "kill switch state must be boolean")
        with self.enforcement_lock():
            path = self.root / "KILL_SWITCH"
            if enabled:
                try:
                    self._write_exclusive(path, b"ACTIVE\n")
                except FileExistsError:
                    pass
                return "on"
            try:
                info = path.lstat()
            except FileNotFoundError:
                return "off"
            except OSError as exc:
                raise PolicyBrokerError("KILL_SWITCH_UNAVAILABLE", "kill switch state cannot be updated") from exc
            if not stat.S_ISREG(info.st_mode):
                raise PolicyBrokerError("KILL_SWITCH_UNAVAILABLE", "non-regular kill switch entry cannot be removed")
            try:
                path.unlink()
            except OSError as exc:
                raise PolicyBrokerError("KILL_SWITCH_UNAVAILABLE", "kill switch state cannot be updated") from exc
            return "off"

    def evaluate(
        self, request: Any, *, approval_attestation: Any = None, now: int | None = None
    ) -> dict[str, Any]:
        switch = self.kill_switch_state()
        try:
            policy, _digest = self.load_active()
        except PolicyBrokerError as exc:
            if switch == "on":
                return _decision("deny", "KILL_SWITCH_ACTIVE")
            reason = "KILL_SWITCH_STATE_UNKNOWN" if switch == "unknown" else exc.code
            return _decision("unknown", reason)
        return evaluate_policy(
            policy,
            request,
            approval_attestation=approval_attestation,
            kill_switch=switch,
            now=now,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Manage and evaluate offline, versioned operation policies")
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    commands = parser.add_subparsers(dest="command", required=True)
    install = commands.add_parser("install", help="install an immutable policy version")
    install.add_argument("policy_file", type=Path)
    install.add_argument("--activate", action="store_true")
    activate = commands.add_parser("activate", help="select an already-installed version")
    activate.add_argument("policy_id")
    activate.add_argument("version")
    switch = commands.add_parser("kill-switch", help="inspect or change the local deny-all switch")
    switch.add_argument("state", choices=("on", "off", "status"))
    evaluate = commands.add_parser("evaluate", help="evaluate request metadata without executing it")
    evaluate.add_argument("request_file", type=Path)
    evaluate.add_argument("--approval-file", type=Path)
    args = parser.parse_args(argv)
    try:
        store = PolicyStore(args.workspace)
        if args.command == "install":
            result: Any = store.install(_read_json(args.policy_file, MAX_POLICY_BYTES), activate=args.activate)
        elif args.command == "activate":
            result = store.activate(args.policy_id, args.version)
        elif args.command == "kill-switch":
            result = store.kill_switch_state() if args.state == "status" else store.set_kill_switch(args.state == "on")
        else:
            request = _read_json(args.request_file, MAX_REQUEST_BYTES)
            approval = _read_json(args.approval_file, MAX_REQUEST_BYTES) if args.approval_file else None
            result = store.evaluate(request, approval_attestation=approval)
        print(json.dumps(result, sort_keys=True, ensure_ascii=False, allow_nan=False))
        return 0
    except (PolicyBrokerError, OSError) as exc:
        code = getattr(exc, "code", "POLICY_BROKER_FAILED")
        print(f"{code}: operation failed", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
