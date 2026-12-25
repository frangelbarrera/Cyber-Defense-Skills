"""SafetyGate: allowlist, twin binding, rate limiting, kill-switch.

Every action the orchestrator performs must:

1. Be of a type in ``ALLOWED_ACTIONS`` (the allowlist is closed - no dynamic
   extension at runtime).
2. Target the *bound simulation twin* (twin binding - an action can never be
   retargeted at anything else).
3. Pass the kill-switch check (env ``CDS_KILL`` or a ``KILL_SWITCH`` file
   in the working directory aborts immediately, mid-run too).
4. Respect rate limits (per-second and per-run caps).

Any violation raises ``SafetyViolation`` and aborts the assessment.
"""

from __future__ import annotations

import os
import time
from collections import deque
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable

from twin.models import DigitalTwin

KILL_ENV_VARS = ("CDS_KILL",)
KILL_FILE_NAMES = ("KILL_SWITCH", ".killswitch")


class ActionType(str, Enum):
    """The closed menu of actions the engine is allowed to perform."""

    READ_TWIN_STATE = "read_twin_state"
    RUN_PROBE = "run_probe"
    RUN_PATH_ANALYSIS = "run_path_analysis"
    SIMULATE_TECHNIQUE = "simulate_technique"
    MATCH_MALWARE_PROFILE = "match_malware_profile"
    REVERT_STATE = "revert_state"
    WRITE_REPORT = "write_report"
    WRITE_AUDIT = "write_audit"


ALLOWED_ACTIONS = frozenset(ActionType)


class SafetyViolation(RuntimeError):
    """Raised when an action violates the safety contract."""


class KillSwitchTriggered(SafetyViolation):
    """Raised when the kill switch is engaged."""


@dataclass(frozen=True)
class Action:
    type: ActionType
    description: str
    detail: dict


class SafetyGate:
    """Validates and executes actions against the bound simulation twin."""

    def __init__(
        self,
        twin: DigitalTwin,
        audit=None,
        max_actions_per_second: int = 250,
        max_actions_total: int = 50_000,
        workdir: Path | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if not twin.meta.simulation:
            raise SafetyViolation(
                "refusing to operate: twin is not declared as a simulation"
            )
        self.twin = twin
        self.audit = audit
        self.max_actions_per_second = max_actions_per_second
        self.max_actions_total = max_actions_total
        self.workdir = Path(workdir) if workdir else Path.cwd()
        # Injectable clock: tests drive the rate limiter deterministically
        # instead of depending on wall-clock speed.
        self._clock = clock or time.monotonic
        self.total_actions = 0
        self.aborted = False
        self._recent: deque[float] = deque()

    # ---------------------------------------------------------------- checks
    def check_kill_switch(self) -> None:
        for env_var in KILL_ENV_VARS:
            if os.environ.get(env_var, "").strip().lower() in ("1", "true", "yes", "on"):
                self.aborted = True
                raise KillSwitchTriggered(f"kill switch engaged via environment {env_var}")
        for name in KILL_FILE_NAMES:
            if (self.workdir / name).exists():
                self.aborted = True
                raise KillSwitchTriggered(f"kill switch engaged via file {name}")

    def validate(self, action: Action, target_twin_id: str) -> None:
        self.check_kill_switch()
        if action.type not in ALLOWED_ACTIONS:
            raise SafetyViolation(
                f"action type '{action.type}' is not in the allowlist "
                f"({len(ALLOWED_ACTIONS)} allowed types)"
            )
        if not target_twin_id:
            # A missing identity means the caller has not declared WHICH twin
            # it believes it is addressing; the gate must fail closed instead
            # of assuming its own binding is what the caller meant (Phase 1).
            raise SafetyViolation(
                "missing target twin identity: every action must explicitly "
                f"name its target twin (expected '{self.twin.meta.id}')"
            )
        if target_twin_id != self.twin.meta.id:
            raise SafetyViolation(
                "twin binding violated: action targets "
                f"'{target_twin_id}' but gate is bound to '{self.twin.meta.id}'"
            )
        now = self._clock()
        while self._recent and now - self._recent[0] > 1.0:
            self._recent.popleft()
        if len(self._recent) >= self.max_actions_per_second:
            raise SafetyViolation("per-second action rate limit exceeded")
        if self.total_actions >= self.max_actions_total:
            raise SafetyViolation("total action budget exhausted for this run")
        self._recent.append(now)
        self.total_actions += 1

    # --------------------------------------------------------------- execute
    def execute(self, action: Action, fn, target_twin_id: str):
        """Validate, audit and run ``fn``. Returns fn()'s result."""
        self.validate(action, target_twin_id)
        if self.audit is not None:
            self.audit.append(
                "action",
                {"type": action.type.value, "description": action.description, "detail": action.detail},
            )
        return fn()
