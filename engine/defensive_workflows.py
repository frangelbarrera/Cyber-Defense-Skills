"""Declarative, bounded defensive workflow engine.

The engine deliberately has no command execution primitive. A workflow can only
invoke adapters registered by the integrating application; client input is
opaque data and cannot select a shell, argv, executable, or callable.
"""

from __future__ import annotations

import copy
import json
import threading
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Protocol

SCHEMA_VERSION = "1.0"
MAX_NODES = 256
MAX_INPUT_BYTES = 16_384
MAX_OUTPUT_BYTES = 16_384
MAX_AUDIT_EVENTS = 512
_FORBIDDEN_KEYS = frozenset({"shell", "argv", "command", "executable", "exec", "subprocess"})


class WorkflowError(ValueError):
    """Base error for invalid or unsafe workflow operations."""


class WorkflowValidationError(WorkflowError):
    """The declarative workflow does not conform to the contract."""


class WorkflowStateError(WorkflowError):
    """An operation is invalid for the current workflow state."""


class WorkflowStatus(str, Enum):
    PLANNED = "planned"
    RUNNING = "running"
    PAUSED = "paused"
    CANCELLED = "cancelled"
    COMPLETED = "completed"
    FAILED = "failed"


class Adapter(Protocol):
    def __call__(self, context: "AdapterContext", parameters: Mapping[str, Any]) -> Any: ...


@dataclass(frozen=True)
class WorkflowBudget:
    """Shared workflow-wide limits. Every node consumes the same counters."""

    max_steps: int = 64
    max_input_bytes: int = MAX_INPUT_BYTES
    max_output_bytes: int = MAX_OUTPUT_BYTES

    def __post_init__(self) -> None:
        if any(not isinstance(value, int) or isinstance(value, bool) or value < 1 for value in (self.max_steps, self.max_input_bytes, self.max_output_bytes)):
            raise WorkflowValidationError("budget limits must be positive integers")


@dataclass(frozen=True)
class WorkflowNode:
    node_id: str
    adapter: str
    depends_on: tuple[str, ...] = ()
    parameters: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class WorkflowDefinition:
    workflow_id: str
    nodes: tuple[WorkflowNode, ...]
    budget: WorkflowBudget = field(default_factory=WorkflowBudget)
    schema_version: str = SCHEMA_VERSION

    @classmethod
    def from_mapping(cls, document: Mapping[str, Any]) -> "WorkflowDefinition":
        if not isinstance(document, Mapping):
            raise WorkflowValidationError("workflow must be an object")
        _reject_forbidden(document)
        if document.get("schema_version") != SCHEMA_VERSION:
            raise WorkflowValidationError(f"unsupported schema_version: {document.get('schema_version')!r}")
        workflow_id = document.get("workflow_id")
        if not isinstance(workflow_id, str) or not workflow_id or len(workflow_id) > 128:
            raise WorkflowValidationError("workflow_id must be a non-empty string of at most 128 characters")
        budget = _parse_workflow_budget(document.get("budget", {}))
        nodes = _parse_workflow_nodes(document.get("nodes"), budget)
        return cls(workflow_id, tuple(nodes), budget)

    def to_mapping(self) -> dict[str, Any]:
        return {"schema_version": self.schema_version, "workflow_id": self.workflow_id, "budget": vars(self.budget), "nodes": [{"id": n.node_id, "adapter": n.adapter, "depends_on": list(n.depends_on), "parameters": copy.deepcopy(dict(n.parameters))} for n in self.nodes]}



def _parse_workflow_budget(data: Any) -> WorkflowBudget:
    if not isinstance(data, Mapping):
        raise WorkflowValidationError("budget must be an object")
    values = {
        key: data[key]
        for key in ("max_steps", "max_input_bytes", "max_output_bytes")
        if key in data
    }
    return WorkflowBudget(**values)


def _parse_workflow_node(
    raw: Any, seen: set[str], max_input_bytes: int
) -> WorkflowNode:
    if not isinstance(raw, Mapping):
        raise WorkflowValidationError("each node must be an object")
    _reject_forbidden(raw)
    node_id, adapter = raw.get("id"), raw.get("adapter")
    deps = raw.get("depends_on", [])
    parameters = raw.get("parameters", {})
    if not isinstance(node_id, str) or not node_id or len(node_id) > 128 or node_id in seen:
        raise WorkflowValidationError("node ids must be unique non-empty strings")
    if not isinstance(adapter, str) or not adapter or len(adapter) > 128:
        raise WorkflowValidationError(f"invalid adapter for node {node_id!r}")
    if not isinstance(deps, list) or any(not isinstance(dep, str) for dep in deps):
        raise WorkflowValidationError(f"depends_on for {node_id!r} must be a list of strings")
    if not isinstance(parameters, Mapping):
        raise WorkflowValidationError(f"parameters for {node_id!r} must be an object")
    _reject_forbidden(parameters)
    _bounded_json(parameters, max_input_bytes)
    seen.add(node_id)
    return WorkflowNode(node_id, adapter, tuple(deps), copy.deepcopy(dict(parameters)))


def _parse_workflow_nodes(raw_nodes: Any, budget: WorkflowBudget) -> list[WorkflowNode]:
    if not isinstance(raw_nodes, list) or not raw_nodes or len(raw_nodes) > MAX_NODES:
        raise WorkflowValidationError(f"nodes must contain 1..{MAX_NODES} items")
    seen: set[str] = set()
    nodes = [
        _parse_workflow_node(raw, seen, budget.max_input_bytes)
        for raw in raw_nodes
    ]
    unknown = {dep for node in nodes for dep in node.depends_on} - seen
    if unknown:
        raise WorkflowValidationError(f"unknown dependencies: {sorted(unknown)}")
    _assert_acyclic(nodes)
    return nodes


@dataclass
class WorkflowRecord:
    workflow_id: str
    status: WorkflowStatus
    completed_nodes: list[str] = field(default_factory=list)
    outputs: dict[str, Any] = field(default_factory=dict)
    steps_used: int = 0
    error: str | None = None
    audit: list[dict[str, Any]] = field(default_factory=list)
    updated_at: float = field(default_factory=time.time)

    def snapshot(self) -> dict[str, Any]:
        return {"workflow_id": self.workflow_id, "status": self.status.value, "completed_nodes": list(self.completed_nodes), "outputs": copy.deepcopy(self.outputs), "steps_used": self.steps_used, "error": self.error, "audit": copy.deepcopy(self.audit), "updated_at": self.updated_at}


class StateStore(Protocol):
    def save(self, record: WorkflowRecord) -> None: ...
    def load(self, workflow_id: str) -> WorkflowRecord | None: ...


class MemoryStateStore:
    """Bounded in-memory store suitable for tests or an embedding service."""

    def __init__(self) -> None:
        self._records: dict[str, dict[str, Any]] = {}

    def save(self, record: WorkflowRecord) -> None:
        self._records[record.workflow_id] = record.snapshot()

    def load(self, workflow_id: str) -> WorkflowRecord | None:
        raw = self._records.get(workflow_id)
        if raw is None:
            return None
        return WorkflowRecord(workflow_id=raw["workflow_id"], status=WorkflowStatus(raw["status"]), completed_nodes=list(raw["completed_nodes"]), outputs=copy.deepcopy(raw["outputs"]), steps_used=raw["steps_used"], error=raw["error"], audit=copy.deepcopy(raw["audit"]), updated_at=raw["updated_at"])


class JsonStateStore(MemoryStateStore):
    """Optional durable store containing only bounded workflow state and audit."""

    def __init__(self, path: str | Path) -> None:
        super().__init__()
        self.path = Path(path)
        if self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise WorkflowValidationError("state store must contain an object")
            for item in data.values():
                record = WorkflowRecord(workflow_id=item["workflow_id"], status=WorkflowStatus(item["status"]), completed_nodes=list(item["completed_nodes"]), outputs=item["outputs"], steps_used=item["steps_used"], error=item["error"], audit=item["audit"], updated_at=item["updated_at"])
                self._records[record.workflow_id] = record.snapshot()

    def save(self, record: WorkflowRecord) -> None:
        super().save(record)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self._records, sort_keys=True, separators=(",", ":")), encoding="utf-8")


class AdapterContext:
    """Capabilities exposed to an allowlisted adapter; no process APIs are exposed."""

    def __init__(self, controller: "CancellationController", workflow_id: str, node_id: str) -> None:
        self._controller, self.workflow_id, self.node_id = controller, workflow_id, node_id

    def checkpoint(self) -> None:
        self._controller.checkpoint()

    @property
    def cancelled(self) -> bool:
        return self._controller.cancelled


class CancellationController:
    def __init__(self) -> None:
        self._cancel = threading.Event()
        self._pause = threading.Event()

    def cancel(self) -> None:
        self._cancel.set()

    def pause(self) -> None:
        self._pause.set()

    @property
    def cancelled(self) -> bool:
        return self._cancel.is_set()

    def checkpoint(self) -> None:
        if self._cancel.is_set():
            raise _Cancelled()
        if self._pause.is_set():
            raise _Paused()


class _Cancelled(Exception):
    pass


class _Paused(Exception):
    pass


class WorkflowEngine:
    """Validate and execute declarative DAGs exclusively through adapter allowlists."""

    def __init__(self, adapters: Mapping[str, Adapter], store: StateStore | None = None) -> None:
        if not adapters or any(not isinstance(name, str) or not name for name in adapters):
            raise WorkflowValidationError("at least one named adapter is required")
        self._adapters = dict(adapters)
        self._store = store or MemoryStateStore()
        self._controllers: dict[str, CancellationController] = {}
        self._lock = threading.RLock()

    def plan(self, document: Mapping[str, Any]) -> WorkflowDefinition:
        definition = WorkflowDefinition.from_mapping(document)
        missing = {node.adapter for node in definition.nodes} - self._adapters.keys()
        if missing:
            raise WorkflowValidationError(f"adapters not allowlisted: {sorted(missing)}")
        return definition

    def run(self, document: Mapping[str, Any], *, resume: bool = True) -> WorkflowRecord:
        definition = self.plan(document)
        with self._lock:
            record = self._store.load(definition.workflow_id) if resume else None
            if record and record.status == WorkflowStatus.COMPLETED:
                return record
            if record and record.status == WorkflowStatus.CANCELLED:
                raise WorkflowStateError("cancelled workflows cannot be resumed")
            record = record or WorkflowRecord(definition.workflow_id, WorkflowStatus.PLANNED)
            controller = self._controllers.setdefault(definition.workflow_id, CancellationController())
            if record.status == WorkflowStatus.PAUSED and resume:
                controller._pause.clear()
            record.status = WorkflowStatus.RUNNING
            self._audit(record, "running")
            self._store.save(record)
        try:
            for node in _topological(definition.nodes):
                with self._lock:
                    if node.node_id in record.completed_nodes:
                        continue
                    controller.checkpoint()
                    if record.steps_used >= definition.budget.max_steps:
                        raise WorkflowError("shared step budget exhausted")
                    record.steps_used += 1
                    self._audit(record, "node_started", node.node_id)
                    self._store.save(record)
                result = self._adapters[node.adapter](AdapterContext(controller, definition.workflow_id, node.node_id), node.parameters)
                encoded = _bounded_json(result, definition.budget.max_output_bytes)
                with self._lock:
                    record.outputs[node.node_id] = encoded
                    record.completed_nodes.append(node.node_id)
                    self._audit(record, "node_completed", node.node_id)
                    self._store.save(record)
            with self._lock:
                record.status = WorkflowStatus.COMPLETED
                self._audit(record, "completed")
                self._store.save(record)
                return record
        except _Paused:
            with self._lock:
                record.status = WorkflowStatus.PAUSED
                self._audit(record, "paused")
                self._store.save(record)
                return record
        except _Cancelled:
            with self._lock:
                record.status = WorkflowStatus.CANCELLED
                self._audit(record, "cancelled")
                self._store.save(record)
                return record
        except Exception as exc:
            with self._lock:
                record.status = WorkflowStatus.FAILED
                record.error = type(exc).__name__ + ": " + str(exc)[:256]
                self._audit(record, "failed")
                self._store.save(record)
            raise

    def cancel(self, workflow_id: str) -> None:
        self._controller(workflow_id).cancel()

    def pause(self, workflow_id: str) -> None:
        self._controller(workflow_id).pause()

    def checkpoint(self, workflow_id: str) -> WorkflowRecord | None:
        return self._store.load(workflow_id)

    def _controller(self, workflow_id: str) -> CancellationController:
        with self._lock:
            return self._controllers.setdefault(workflow_id, CancellationController())

    @staticmethod
    def _audit(record: WorkflowRecord, event: str, node_id: str | None = None) -> None:
        item: dict[str, Any] = {"event": event, "at": time.time()}
        if node_id is not None:
            item["node_id"] = node_id
        record.audit.append(item)
        del record.audit[:-MAX_AUDIT_EVENTS]
        record.updated_at = item["at"]


def _reject_forbidden(value: Any) -> None:
    if isinstance(value, Mapping):
        forbidden = _FORBIDDEN_KEYS.intersection(value.keys())
        if forbidden:
            raise WorkflowValidationError(f"forbidden execution keys: {sorted(forbidden)}")
        for child in value.values():
            _reject_forbidden(child)
    elif isinstance(value, list):
        for child in value:
            _reject_forbidden(child)


def _bounded_json(value: Any, limit: int) -> Any:
    try:
        encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        result = json.loads(encoded)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise WorkflowValidationError("values must be JSON-serializable") from exc
    if len(encoded.encode("utf-8")) > limit:
        raise WorkflowValidationError(f"JSON value exceeds bounded limit of {limit} bytes")
    return result


def _assert_acyclic(nodes: list[WorkflowNode] | tuple[WorkflowNode, ...]) -> None:
    graph = {node.node_id: set(node.depends_on) for node in nodes}
    visiting: set[str] = set()
    visited: set[str] = set()

    def visit(node_id: str) -> None:
        if node_id in visiting:
            raise WorkflowValidationError("workflow graph must be acyclic")
        if node_id in visited:
            return
        visiting.add(node_id)
        for dep in graph[node_id]:
            visit(dep)
        visiting.remove(node_id)
        visited.add(node_id)

    for node_id in graph:
        visit(node_id)


def _topological(nodes: tuple[WorkflowNode, ...]) -> list[WorkflowNode]:
    remaining = {node.node_id: node for node in nodes}
    ordered: list[WorkflowNode] = []
    while remaining:
        ready = [node for node in remaining.values() if all(dep not in remaining for dep in node.depends_on)]
        if not ready:
            raise WorkflowValidationError("workflow graph must be acyclic")
        for node in sorted(ready, key=lambda item: item.node_id):
            ordered.append(node)
            del remaining[node.node_id]
    return ordered


__all__ = ["AdapterContext", "CancellationController", "JsonStateStore", "MemoryStateStore", "SCHEMA_VERSION", "WorkflowBudget", "WorkflowDefinition", "WorkflowEngine", "WorkflowError", "WorkflowNode", "WorkflowRecord", "WorkflowStatus", "WorkflowStateError", "WorkflowValidationError"]
