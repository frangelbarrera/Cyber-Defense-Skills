"""Interactive operator-approval workflow for bounded MCP actions.

Planning is metadata-only. Execution is allowlisted, scope-bound and single-use.
The workflow store contains no request bodies, credentials or raw scope payloads.
"""
from __future__ import annotations

import hashlib
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any

_APPROVAL_TTL_SECONDS = 300


class WorkflowError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


def _safe_id(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 80:
        raise WorkflowError("WORKFLOW_INVALID", "workflow_id must be 1-80 characters")
    if any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_" for ch in value):
        raise WorkflowError("WORKFLOW_INVALID", "workflow_id contains unsupported characters")
    return value


def _fsync_directory(path: Path) -> None:
    """Persist directory entries or fail closed when durable sync is unavailable."""
    directory_flag = getattr(os, "O_DIRECTORY", 0)
    if not directory_flag:
        raise WorkflowError(
            "WORKFLOW_DURABILITY_UNAVAILABLE",
            "filesystem does not support durable directory synchronization",
        )
    try:
        fd = os.open(path, os.O_RDONLY | directory_flag)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise WorkflowError(
            "WORKFLOW_DURABILITY_UNAVAILABLE",
            "workflow state could not be durably synchronized",
        ) from exc


class OperatorWorkflow:
    """Small JSON state store; each objective is approved and consumed once."""

    def __init__(self, workspace: str | Path) -> None:
        self.root = Path(workspace).resolve()
        self.directory = self.root / "var" / "operator-workflows"

    def _path(self, workflow_id: str) -> Path:
        return self.directory / f"{_safe_id(workflow_id)}.json"

    def _load(self, workflow_id: str) -> dict[str, Any]:
        path = self._path(workflow_id)
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise WorkflowError("WORKFLOW_NOT_FOUND", "workflow does not exist") from exc
        except (OSError, json.JSONDecodeError) as exc:
            raise WorkflowError("WORKFLOW_INVALID", "workflow state cannot be read") from exc
        if not isinstance(data, dict):
            raise WorkflowError("WORKFLOW_INVALID", "workflow state is invalid")
        return data

    def _save(self, workflow_id: str, data: dict[str, Any]) -> None:
        self.directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        _fsync_directory(self.root)
        _fsync_directory(self.directory.parent)
        _fsync_directory(self.directory)
        path = self._path(workflow_id)
        temporary = path.with_suffix(f".tmp-{secrets.token_hex(6)}")
        payload = json.dumps(data, sort_keys=True, ensure_ascii=False, indent=2) + "\n"
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
            os.chmod(path, 0o600)
            _fsync_directory(self.directory)
        finally:
            try:
                temporary.unlink()
            except FileNotFoundError:
                pass

    @staticmethod
    def _scope_view(scope: dict[str, Any]) -> dict[str, Any]:
        allowed = ("scope_id", "mode", "targets", "allowed_ports", "max_seconds", "max_concurrency", "asset_domains")
        return {key: scope.get(key) for key in allowed if key in scope}

    @staticmethod
    def _validated_candidate(
        workflow_id: str, data: dict[str, Any], candidate_id: str
    ) -> dict[str, Any]:
        """Reject altered workflow state before any authorization or target access."""
        scope_view = data.get("scope_view")
        scope_digest = data.get("scope_digest")
        candidates = data.get("candidates")
        if (
            not isinstance(scope_view, dict)
            or not isinstance(scope_digest, str)
            or digest(scope_view) != scope_digest
            or not isinstance(candidates, list)
            or not isinstance(scope_view.get("targets"), list)
            or not isinstance(scope_view.get("allowed_ports"), list)
            or not isinstance(candidate_id, str)
        ):
            raise WorkflowError("WORKFLOW_INVALID", "workflow scope or candidates are inconsistent")
        matches = [
            item for item in candidates
            if isinstance(item, dict) and item.get("candidate_id") == candidate_id
        ]
        if len(matches) != 1:
            raise WorkflowError("WORKFLOW_INVALID", "workflow candidate is missing or ambiguous")
        candidate = matches[0]
        target = candidate.get("target")
        port = candidate.get("port")
        if (
            candidate.get("action") != "discover_endpoints"
            or candidate.get("scope_digest") != scope_digest
            or not isinstance(target, str)
            or isinstance(port, bool)
            or not isinstance(port, int)
            or target not in scope_view.get("targets", [])
            or port not in scope_view.get("allowed_ports", [])
        ):
            raise WorkflowError("WORKFLOW_INVALID", "workflow candidate is outside its declared scope")
        request = {"action": "discover_endpoints", "target": target, "port": port}
        expected_id = digest({
            "workflow_id": _safe_id(workflow_id),
            "request": request,
            "scope": scope_digest,
        })[:32]
        if candidate_id != expected_id:
            raise WorkflowError("WORKFLOW_INVALID", "workflow candidate identifier does not match its request")
        return candidate

    def plan(self, workflow_id: str, scope: dict[str, Any]) -> dict[str, Any]:
        workflow_id = _safe_id(workflow_id)
        if not isinstance(scope, dict):
            raise WorkflowError("SCOPE_INVALID", "scope must be an object")
        view = self._scope_view(scope)
        targets = view.get("targets", [])
        ports = view.get("allowed_ports", [])
        if not isinstance(targets, list) or not isinstance(ports, list) or not targets or not ports:
            raise WorkflowError("SCOPE_INVALID", "planning requires declared targets and ports")
        if len(targets) * len(ports) > 256:
            raise WorkflowError("SCOPE_TOO_LARGE", "workflow candidate count exceeds 256")
        scope_digest = digest(view)
        candidates = []
        questions = []
        for target in targets:
            for port in ports:
                request = {"action": "discover_endpoints", "target": target, "port": port}
                candidate_id = digest({"workflow_id": workflow_id, "request": request, "scope": scope_digest})[:32]
                question_id = f"q-{candidate_id}"
                candidates.append({
                    "candidate_id": candidate_id, "action": "discover_endpoints",
                    "target": target, "port": port, "accessed": False,
                    "scope_digest": scope_digest,
                    "evidence_class": "declared_scope_candidate",
                })
                questions.append({
                    "question_id": question_id, "candidate_id": candidate_id,
                    "status": "pending",
                    "question": f"¿Autorizas comprobar TCP {target}:{port} sin enviar payloads?",
                })
        data = {
            "schema": "htm.operator-workflow/1", "workflow_id": workflow_id,
            "created_at": int(time.time()), "scope_digest": scope_digest,
            "scope_view": view, "candidates": candidates, "questions": questions,
            "decisions": {}, "consumed": [],
        }
        self._save(workflow_id, data)
        return self.view(data)

    def decide(self, workflow_id: str, candidate_id: str, decision: str, reason: str = "") -> dict[str, Any]:
        data = self._load(workflow_id)
        if decision not in {"approve", "reject"}:
            raise WorkflowError("DECISION_INVALID", "decision must be approve or reject")
        candidate = next((item for item in data["candidates"] if item["candidate_id"] == candidate_id), None)
        if candidate is None:
            raise WorkflowError("CANDIDATE_NOT_FOUND", "candidate does not exist")
        if candidate_id in data["decisions"]:
            raise WorkflowError("DECISION_ALREADY_SET", "candidate already has a decision")
        decided_at = int(time.time())
        data["decisions"][candidate_id] = {
            "decision": decision,
            "reason": str(reason)[:240],
            "at": decided_at,
            "expires_at": decided_at + _APPROVAL_TTL_SECONDS,
        }
        for question in data["questions"]:
            if question["candidate_id"] == candidate_id:
                question["status"] = "approved" if decision == "approve" else "rejected"
        self._save(workflow_id, data)
        return self.view(data)

    def execute(self, workflow_id: str, candidate_id: str, scope: dict[str, Any]) -> dict[str, Any]:
        workflow_id = _safe_id(workflow_id)
        data = self._load(workflow_id)
        candidate = self._validated_candidate(workflow_id, data, candidate_id)
        decision = data["decisions"].get(candidate_id)
        if decision is None:
            raise WorkflowError("APPROVAL_REQUIRED", "operator approval is required")
        if decision["decision"] != "approve":
            raise WorkflowError("APPROVAL_REJECTED", "operator rejected this objective")
        self._check_decision_expiry(decision)
        if candidate_id in data["consumed"]:
            raise WorkflowError("APPROVAL_ALREADY_CONSUMED", "approval was already consumed")
        if digest(self._scope_view(scope)) != data["scope_digest"]:
            raise WorkflowError("APPROVAL_SCOPE_MISMATCH", "scope changed after approval")
        return candidate

    def complete(self, workflow_id: str, candidate_id: str) -> None:
        data = self._load(workflow_id)
        if candidate_id in data["consumed"]:
            raise WorkflowError("APPROVAL_ALREADY_CONSUMED", "approval was already consumed")
        data["consumed"].append(candidate_id)
        self._save(workflow_id, data)

    @staticmethod
    def _check_decision_expiry(decision: dict[str, Any]) -> None:
        expires_at = decision.get("expires_at")
        if (
            isinstance(expires_at, bool)
            or not isinstance(expires_at, int)
            or expires_at <= int(time.time())
        ):
            raise WorkflowError("APPROVAL_EXPIRED", "operator approval is missing or expired")

    def claim(self, workflow_id: str, candidate_id: str) -> None:
        """Atomically claim one approved candidate before any target access."""
        workflow_id = _safe_id(workflow_id)
        data = self._load(workflow_id)
        self._validated_candidate(workflow_id, data, candidate_id)
        decision = data["decisions"].get(candidate_id)
        if decision is None:
            raise WorkflowError("APPROVAL_REQUIRED", "operator approval is required")
        if decision.get("decision") != "approve":
            raise WorkflowError("APPROVAL_REJECTED", "operator rejected this objective")
        self._check_decision_expiry(decision)
        if candidate_id not in {item.get("candidate_id") for item in data.get("candidates", [])}:
            raise WorkflowError("CANDIDATE_NOT_FOUND", "candidate does not exist")
        if candidate_id in data.get("consumed", []):
            raise WorkflowError("APPROVAL_ALREADY_CONSUMED", "approval was already consumed")
        claims = self.directory / "claims"
        claims.mkdir(parents=True, mode=0o700, exist_ok=True)
        _fsync_directory(self.directory)
        marker = claims / f"{_safe_id(workflow_id)}-{digest(candidate_id)}.claim"
        try:
            fd = os.open(marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError as exc:
            raise WorkflowError("APPROVAL_ALREADY_CONSUMED", "approval was already claimed") from exc
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            stream.write("claimed\n")
            stream.flush()
            os.fsync(stream.fileno())
        _fsync_directory(claims)

    def view(self, data: dict[str, Any]) -> dict[str, Any]:
        return {
            "schema": data["schema"], "workflow_id": data["workflow_id"],
            "scope_digest": data["scope_digest"], "candidates": data["candidates"],
            "questions": data["questions"], "decisions": data["decisions"],
            "consumed": data["consumed"],
        }

    def get(self, workflow_id: str) -> dict[str, Any]:
        return self.view(self._load(workflow_id))
