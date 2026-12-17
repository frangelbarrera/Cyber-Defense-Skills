"""Runtime simulation state of the digital twin.

This is what makes technique simulation *real* inside the model: every
technique application mutates typed state (controller mode, setpoints, I/O
values, logic version, HMI view coupling, safety inhibition, availability,
attacker sessions) and records a before/after delta. The whole state is a
deterministic function of the twin: it is initialized from the declared
postures, mutated only by allowlisted simulation actions, and **fully
reverted** at the end of a run - both facts recorded in the audit log.

No network I/O, no persistence outside the run, no exploit semantics: this
is bookkeeping of a *model*, with the same honesty the rest of the engine
applies. A changed setpoint in the report means "in this model, the setpoint
moved from X to Y during the simulated technique", never "a device changed".
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any

from twin.models import Asset, DigitalTwin

# The closed vocabulary of state operations a technique may request.
STATE_OPS = (
    "establish_session",   # attacker foothold/session on the asset
    "write_value",         # direct I/O register/coil write
    "modify_parameter",    # setpoint/limit/alarm threshold change
    "change_mode",         # controller operating mode transition (RUN/PROGRAM/STOP)
    "alter_logic",         # control program replaced/injected (logic version bump)
    "modify_tasking",      # controller task schedule/enablement change
    "decouple_view",       # operator display decoupled from process values
    "collect_data",        # operational data read/collected from the asset
    "corrupt_data",        # stored/computed data integrity destroyed (no control change)
    "inhibit_safety",      # safety function inhibited/bypassed
    "disable_control",     # controller stops enforcing control intent
    "halt_device",         # device unresponsive (DoS)
    "restart_device",      # device restarted/shutdown
    "overstress_process",  # process driven beyond engineered envelope
)

# Which asset types can physically carry each operation in the model.
OP_APPLICABILITY: dict[str, tuple[str, ...]] = {
    "establish_session": ("PLC", "RTU", "SIS", "HMI", "HISTORIAN", "GATEWAY",
                          "ENGINEERING_STATION", "SERVER", "WORKSTATION", "DOMAIN_CONTROLLER"),
    "write_value": ("PLC", "RTU", "SIS"),
    "modify_parameter": ("PLC", "RTU", "SIS"),
    "change_mode": ("PLC", "RTU"),
    "alter_logic": ("PLC", "RTU"),
    "modify_tasking": ("PLC", "RTU"),
    "decouple_view": ("HMI",),
    "collect_data": ("HMI", "HISTORIAN", "PLC", "RTU"),
    "corrupt_data": ("HISTORIAN", "SERVER", "PLC", "RTU"),
    "inhibit_safety": ("SIS",),
    "disable_control": ("PLC", "RTU", "SIS"),
    "halt_device": ("PLC", "RTU", "HMI", "GATEWAY", "HISTORIAN", "SERVER"),
    "restart_device": ("PLC", "RTU", "GATEWAY"),
    "overstress_process": ("PLC", "RTU"),
}

NOMINAL_PROCESS_VALUE = 50.0  # deterministic simulated nominal setpoint/process value
_ALLOWED_MODES = frozenset({"RUN", "PROGRAM", "STOP", "LOST"})
_REGISTER_NAME = re.compile(r"^register_[0-9]{5}$")


def _finite_number(value: Any, label: str, minimum: float, maximum: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise StateOperationError(f"{label} must be a finite number")
    number = float(value)
    if not math.isfinite(number) or not minimum <= number <= maximum:
        raise StateOperationError(f"{label} must be finite and within {minimum}..{maximum}")
    return number


class StateOperationError(ValueError):
    """Raised when a technique requests a state operation the model cannot carry."""


def validate_state_effect(op: str, params: dict[str, Any] | None) -> str | None:
    """Return why ``(op, params)`` can never apply cleanly, or ``None``.

    Mirrors exactly the parameter validation ``TwinState.apply`` enforces at
    runtime, so the declarative technique data is checked against the same
    clamps the state engine enforces. State-dependent checks (the
    parameter/task existing on a concrete asset) are the runtime's job and
    are not attempted here. Used by ``scripts.review_knowledge`` as a
    deterministic gate and by tests.
    """
    if op not in STATE_OPS:
        return f"unknown state op {op!r} (allowed: {', '.join(STATE_OPS)})"
    if params is None:
        params = {}
    if not isinstance(params, dict):
        return "operation params must be a mapping"
    if op == "write_value":
        register = params.get("register", "register_40001")
        if not isinstance(register, str) or not _REGISTER_NAME.fullmatch(register):
            return "register must match register_NNNNN"
        raw_value = params.get("value", 1)
        if type(raw_value) is not int or not 0 <= raw_value <= 65535:
            return "register value must be an integer in 0..65535"
        return None
    if op == "modify_parameter":
        name = params.get("parameter", "setpoint")
        if not isinstance(name, str) or not name:
            return "parameter must be a non-empty string"
        try:
            _finite_number(params.get("value", 0.0), f"parameter {name}", 0.0, 100.0)
        except StateOperationError as exc:
            return str(exc)
        return None
    if op == "change_mode":
        mode = params.get("mode", "PROGRAM")
        if not isinstance(mode, str) or mode not in _ALLOWED_MODES:
            return f"mode must be one of {sorted(_ALLOWED_MODES)}"
        return None
    if op == "alter_logic":
        version = params.get("version", "modified")
        if not isinstance(version, str) or not version.strip() or len(version) > 128:
            return "logic version must be a non-empty string of at most 128 characters"
        return None
    if op == "modify_tasking":
        task = params.get("task", "MainTask")
        if not isinstance(task, str) or not task:
            return "task must be a non-empty string"
        new_state = params.get("state", "disabled")
        if not isinstance(new_state, str) or new_state not in {"enabled", "disabled"}:
            return "task state must be enabled or disabled"
        return None
    if op == "collect_data":
        what = params.get("data", "process_history")
        if not isinstance(what, str) or not what.strip() or len(what) > 128:
            return "collected data label must be a non-empty string of at most 128 characters"
        return None
    if op == "overstress_process":
        try:
            _finite_number(params.get("value", 120.0), "overstress process value", 0.0, 200.0)
        except StateOperationError as exc:
            return str(exc)
        return None
    # establish_session, decouple_view, corrupt_data, inhibit_safety,
    # disable_control, halt_device, restart_device carry no validated params.
    return None


@dataclass(frozen=True)
class StateDelta:
    """A single before -> after state transition on one asset."""

    asset_id: str
    op: str
    field: str
    before: Any
    after: Any
    technique_id: str
    reverted: bool = False

    def render(self) -> str:
        if self.before == self.after:
            return (
                f"{self.asset_id}.{self.field}: unchanged (already {self.after!r}) "
                f"[{self.op}]"
            )
        arrow = "->" if not self.reverted else "->(reverted)"
        return f"{self.asset_id}.{self.field}: {self.before!r} {arrow} {self.after!r} [{self.op}]"


@dataclass
class AssetState:
    """Mutable simulation state of one asset."""

    mode: str = "RUN"                       # RUN | PROGRAM | STOP | LOST
    process_value: float = NOMINAL_PROCESS_VALUE
    parameters: dict[str, float] = field(default_factory=dict)
    io_values: dict[str, int] = field(default_factory=dict)
    logic_version: str = "baseline"
    logic_modified: bool = False
    tasks: dict[str, str] = field(default_factory=dict)   # task name -> enabled/disabled
    view_coupled: bool = True
    collected: list[str] = field(default_factory=list)
    safety_inhibited: bool = False
    control_enabled: bool = True
    available: bool = True
    data_integrity: bool = True
    attacker_sessions: int = 0

    def snapshot(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "process_value": self.process_value,
            "parameters": dict(self.parameters),
            "io_values": dict(self.io_values),
            "logic_version": self.logic_version,
            "logic_modified": self.logic_modified,
            "tasks": dict(self.tasks),
            "view_coupled": self.view_coupled,
            "collected": list(self.collected),
            "safety_inhibited": self.safety_inhibited,
            "control_enabled": self.control_enabled,
            "available": self.available,
            "data_integrity": self.data_integrity,
            "attacker_sessions": self.attacker_sessions,
        }


@dataclass
class TwinState:
    """Session-scoped mutable state over a frozen DigitalTwin.

    Lifecycle: created by the orchestrator before the technique phase, mutated
    by technique effects, and reverted via :meth:`revert_all` before the report
    is written. Reversion is verified: a run may not claim success if any
    field did not return to its baseline.
    """

    twin: DigitalTwin
    assets: dict[str, AssetState] = field(default_factory=dict)
    deltas: list[StateDelta] = field(default_factory=list)

    def __post_init__(self) -> None:
        # Snapshot of each asset's initial state, taken once here. This is the
        # single source of truth for reversion: revert_all() restores from it
        # instead of re-deriving the baseline from a second hand-maintained
        # copy of the literals below.
        self._baseline: dict[str, dict[str, Any]] = {}
        for asset in self.twin.assets.values():
            state = AssetState()
            # Deterministic baseline derived from the declared posture:
            if asset.type in ("PLC", "RTU", "SIS"):
                state.parameters = {"setpoint": NOMINAL_PROCESS_VALUE, "alarm_high": 80.0,
                                    "alarm_low": 20.0}
                state.io_values = {"register_40001": 0}
                state.tasks = {"MainTask": "enabled"}
            if asset.type == "HMI":
                state.parameters = {"display_setpoint": NOMINAL_PROCESS_VALUE}
            self.assets[asset.id] = state
            self._baseline[asset.id] = state.snapshot()

    # ------------------------------------------------------------- helpers
    def asset_state(self, asset_id: str) -> AssetState:
        return self.assets[asset_id]

    def is_applicable(self, op: str, asset: Asset) -> bool:
        if op not in STATE_OPS:
            raise StateOperationError(f"unknown state op '{op}' (allowed: {', '.join(STATE_OPS)})")
        return asset.type in OP_APPLICABILITY.get(op, ())

    # ---------------------------------------------------------------- apply
    def apply(self, technique_id: str, op: str, asset_id: str, params: dict[str, Any] | None = None
              ) -> StateDelta | None:
        """Apply one operation to one asset; return the recorded delta.

        Returns None (and applies nothing) when the operation is not
        applicable to the asset type - the caller surfaces this as an
        explicit note instead of pretending an effect happened.
        """
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise StateOperationError("operation params must be a mapping")
        asset = self.twin.assets[asset_id]
        if not self.is_applicable(op, asset):
            return None
        state = self.assets[asset_id]
        delta: StateDelta | None = None
        before: Any = None

        if op == "establish_session":
            state.attacker_sessions += 1
            delta = StateDelta(asset_id, op, "attacker_sessions", state.attacker_sessions - 1,
                               state.attacker_sessions, technique_id)
        elif op == "write_value":
            register = params.get("register", "register_40001")
            if not isinstance(register, str) or not _REGISTER_NAME.fullmatch(register):
                raise StateOperationError("register must match register_NNNNN")
            raw_value = params.get("value", 1)
            if type(raw_value) is not int or not 0 <= raw_value <= 65535:
                raise StateOperationError("register value must be an integer in 0..65535")
            value = raw_value
            before = state.io_values.get(register)
            state.io_values[register] = value
            delta = StateDelta(asset_id, op, f"io.{register}", before, value, technique_id)
        elif op == "modify_parameter":
            name = params.get("parameter", "setpoint")
            if not isinstance(name, str) or name not in state.parameters:
                raise StateOperationError("parameter must name an existing modeled parameter")
            after = _finite_number(params.get("value", state.parameters[name]),
                                   f"parameter {name}", 0.0, 100.0)
            before = state.parameters.get(name)
            state.parameters[name] = after
            delta = StateDelta(asset_id, op, f"param.{name}", before, after, technique_id)
        elif op == "change_mode":
            mode = params.get("mode", "PROGRAM")
            if not isinstance(mode, str) or mode not in _ALLOWED_MODES:
                raise StateOperationError(f"mode must be one of {sorted(_ALLOWED_MODES)}")
            before = state.mode
            state.mode = mode
            delta = StateDelta(asset_id, op, "mode", before, mode, technique_id)
        elif op == "alter_logic":
            version = params.get("version", f"modified-{technique_id}")
            if not isinstance(version, str) or not version.strip() or len(version) > 128:
                raise StateOperationError("logic version must be a non-empty string of at most 128 characters")
            before = state.logic_version
            state.logic_version = version
            state.logic_modified = True
            delta = StateDelta(asset_id, op, "logic_version", before, version, technique_id)
        elif op == "modify_tasking":
            task = params.get("task", "MainTask")
            new_state = params.get("state", "disabled")
            if not isinstance(task, str) or task not in state.tasks:
                raise StateOperationError("task must name an existing modeled task")
            if not isinstance(new_state, str) or new_state not in {"enabled", "disabled"}:
                raise StateOperationError("task state must be enabled or disabled")
            before = state.tasks.get(task, "enabled")
            state.tasks[task] = new_state
            delta = StateDelta(asset_id, op, f"task.{task}", before, new_state, technique_id)
        elif op == "decouple_view":
            before = state.view_coupled
            state.view_coupled = False
            delta = StateDelta(asset_id, op, "view_coupled", before, False, technique_id)
        elif op == "collect_data":
            what = params.get("data", "process_history")
            if not isinstance(what, str) or not what.strip() or len(what) > 128:
                raise StateOperationError("collected data label must be a non-empty string of at most 128 characters")
            state.collected.append(what)
            delta = StateDelta(asset_id, op, "collected", len(state.collected) - 1,
                               len(state.collected), technique_id)
        elif op == "corrupt_data":
            before = state.data_integrity
            state.data_integrity = False
            delta = StateDelta(asset_id, op, "data_integrity", before, False, technique_id)
        elif op == "inhibit_safety":
            before = state.safety_inhibited
            state.safety_inhibited = True
            delta = StateDelta(asset_id, op, "safety_inhibited", before, True, technique_id)
        elif op == "disable_control":
            before = state.control_enabled
            state.control_enabled = False
            delta = StateDelta(asset_id, op, "control_enabled", before, False, technique_id)
        elif op == "halt_device":
            before = state.available
            state.available = False
            delta = StateDelta(asset_id, op, "available", before, False, technique_id)
        elif op == "restart_device":
            before = state.mode
            state.mode = "STOP"
            delta = StateDelta(asset_id, op, "mode", before, "STOP", technique_id)
        elif op == "overstress_process":
            target = _finite_number(params.get("value", 120.0),
                                     "overstress process value", 0.0, 200.0)
            before = state.process_value
            state.process_value = target
            delta = StateDelta(asset_id, op, "process_value", before, target, technique_id)

        if delta is not None:
            self.deltas.append(delta)
        return delta

    # --------------------------------------------------------------- revert
    def revert_all(self) -> list[StateDelta]:
        """Restore every mutated field to its baseline; record revert deltas.

        The baseline comes from the snapshots taken in ``__post_init__`` —
        the same literals that initialized the state, never a second copy.
        """
        revert_deltas: list[StateDelta] = []
        for asset_id, current in self.assets.items():
            base = self._baseline[asset_id]
            for field_name in (
                "mode", "process_value", "logic_version", "logic_modified", "view_coupled",
                "safety_inhibited", "control_enabled", "available", "data_integrity",
                "attacker_sessions",
            ):
                before = getattr(current, field_name)
                after = base[field_name]
                if before != after:
                    revert_deltas.append(StateDelta(asset_id, "revert", field_name, before,
                                                    after, "revert-to-baseline", reverted=True))
                    setattr(current, field_name, after)
            for container in ("parameters", "io_values", "tasks"):
                before = getattr(current, container)
                after = base[container]
                if before != after:
                    revert_deltas.append(StateDelta(asset_id, "revert", container, dict(before),
                                                    dict(after), "revert-to-baseline",
                                                    reverted=True))
                    setattr(current, container, dict(after))
            if current.collected:
                revert_deltas.append(StateDelta(asset_id, "revert", "collected",
                                                len(current.collected), 0, "revert-to-baseline",
                                                reverted=True))
                current.collected = []
        self.deltas.extend(revert_deltas)
        return revert_deltas

    def reverted_cleanly(self) -> bool:
        """True when the current state equals the deterministic baseline."""
        if set(self.assets) != set(self._baseline):
            return False
        return all(
            self.assets[asset_id].snapshot() == base
            for asset_id, base in self._baseline.items()
        )

    def summary(self) -> dict[str, Any]:
        applied = [d for d in self.deltas if not d.reverted]
        reverted = [d for d in self.deltas if d.reverted]
        return {
            "operations_applied": len(applied),
            "revert_operations": len(reverted),
            "reverted_cleanly": self.reverted_cleanly(),
            "touched_assets": sorted({d.asset_id for d in applied}),
        }
