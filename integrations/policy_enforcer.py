"""Simulation-only policy enforcement with a durable replay guard.

This module re-evaluates requests against the active local policy and atomically
records verified approval IDs. It never invokes handlers, connects to targets,
or grants execution authority. It is a testable control-point prototype, not a
production enforcement proxy.
"""
from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import stat
import time
from pathlib import Path
from typing import Any

from engine.redaction import redact_structure
from integrations.logical_gateway import LogicalGateway
from integrations.operator_audit import OperatorAuditLog
from integrations.policy_broker import PolicyBrokerError, PolicyStore

LEDGER_SCHEMA = "cds.replay-ledger/1"
SIMULATION_SCHEMA = "cds.policy-enforcement-simulation/1"
_LEDGER_RELATIVE = Path("var/policy-enforcer/replay.sqlite3")
_LEDGER_APPLICATION_ID = 0x48544D45
_LEDGER_USER_VERSION = 1
_MAX_LEDGER_ENTRIES = 10_000
_MAX_LEDGER_BYTES = 8 * 1024 * 1024
_SHA256 = re.compile(r"^[0-9a-f]{64}$")
_AUTHORITY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")


class ReplayLedgerError(ValueError):
    """Stable, non-sensitive failure raised by replay-ledger operations."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class ReplayApprovalLedger:
    """Owner-only SQLite ledger with a unique key per authority and approval ID."""

    def __init__(self, workspace: str | Path, *, max_entries: int = _MAX_LEDGER_ENTRIES) -> None:
        if isinstance(max_entries, bool) or not isinstance(max_entries, int) or max_entries < 1:
            raise ValueError("max_entries must be a positive integer")
        self.workspace = Path(workspace).resolve()
        self.path = self.workspace / _LEDGER_RELATIVE
        self.max_entries = min(max_entries, _MAX_LEDGER_ENTRIES)

    @staticmethod
    def _ensure_directory_component(path: Path, *, owner_only: bool = False) -> None:
        try:
            info = path.lstat()
        except FileNotFoundError:
            try:
                path.mkdir(mode=0o700)
            except FileExistsError:
                pass
            except OSError as exc:
                raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE") from exc
            try:
                info = path.lstat()
            except OSError as exc:
                raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE") from exc
        except OSError as exc:
            raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE") from exc
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE")
        if owner_only:
            try:
                os.chmod(path, 0o700)
            except OSError as exc:
                raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE") from exc

    def _ensure_directory(self) -> None:
        try:
            workspace_info = self.workspace.lstat()
        except OSError as exc:
            raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE") from exc
        if stat.S_ISLNK(workspace_info.st_mode) or not stat.S_ISDIR(workspace_info.st_mode):
            raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE")
        variable_directory = self.workspace / "var"
        self._ensure_directory_component(variable_directory)
        self._ensure_directory_component(variable_directory / "policy-enforcer", owner_only=True)

    def _prepare_database_file(self) -> bool:
        """Open/create the ledger file without following aliases; return if new."""
        flags = os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        created = False
        try:
            descriptor = os.open(self.path, flags | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
        except FileExistsError:
            try:
                descriptor = os.open(self.path, flags)
            except OSError as exc:
                raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE") from exc
        except OSError as exc:
            raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE") from exc

        try:
            opened = os.fstat(descriptor)
            current = self.path.lstat()
            if (
                not stat.S_ISREG(opened.st_mode)
                or stat.S_ISLNK(current.st_mode)
                or not stat.S_ISREG(current.st_mode)
                or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
                or opened.st_nlink != 1
                or current.st_nlink != 1
            ):
                raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE")
            if not created and opened.st_size == 0:
                # An empty pre-existing file may represent a torn/removed ledger.
                # Never silently initialize it and lose replay history.
                raise ReplayLedgerError("REPLAY_LEDGER_INVALID")
            if opened.st_size > _MAX_LEDGER_BYTES:
                raise ReplayLedgerError("REPLAY_LEDGER_CAPACITY")
            if os.name != "nt":
                os.fchmod(descriptor, 0o600)
        except OSError as exc:
            raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE") from exc
        finally:
            os.close(descriptor)
        return created

    @staticmethod
    def _rollback(connection: sqlite3.Connection) -> None:
        try:
            connection.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def _initialize(self, connection: sqlite3.Connection) -> None:
        try:
            connection.execute("BEGIN EXCLUSIVE")
            existing = connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
            if existing:
                raise ReplayLedgerError("REPLAY_LEDGER_INVALID")
            connection.execute(
                "CREATE TABLE replay_meta (schema_id TEXT NOT NULL PRIMARY KEY) WITHOUT ROWID"
            )
            connection.execute(
                "INSERT INTO replay_meta(schema_id) VALUES (?)", (LEDGER_SCHEMA,)
            )
            connection.execute(
                "CREATE TABLE consumed_approvals ("
                "authority_digest TEXT NOT NULL, "
                "approval_id_digest TEXT NOT NULL, "
                "request_digest TEXT NOT NULL, "
                "policy_digest TEXT NOT NULL, "
                "consumed_at INTEGER NOT NULL, "
                "PRIMARY KEY(authority_digest, approval_id_digest)"
                ") WITHOUT ROWID"
            )
            connection.execute(f"PRAGMA application_id = {_LEDGER_APPLICATION_ID}")
            connection.execute(f"PRAGMA user_version = {_LEDGER_USER_VERSION}")
            connection.execute("COMMIT")
        except ReplayLedgerError:
            self._rollback(connection)
            raise
        except sqlite3.Error as exc:
            self._rollback(connection)
            raise ReplayLedgerError("REPLAY_LEDGER_INVALID") from exc

    def _verify(self, connection: sqlite3.Connection) -> None:
        try:
            connection.execute("BEGIN IMMEDIATE")
            application_id = connection.execute("PRAGMA application_id").fetchone()[0]
            user_version = connection.execute("PRAGMA user_version").fetchone()[0]
            tables = {
                row[0]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            schema_rows = connection.execute("SELECT schema_id FROM replay_meta").fetchall()
            integrity = connection.execute("PRAGMA quick_check(1)").fetchone()
            if (
                application_id != _LEDGER_APPLICATION_ID
                or user_version != _LEDGER_USER_VERSION
                or tables != {"replay_meta", "consumed_approvals"}
                or schema_rows != [(LEDGER_SCHEMA,)]
                or integrity != ("ok",)
                or not self._columns_match(connection, "replay_meta", ("schema_id",))
                or not self._columns_match(
                    connection,
                    "consumed_approvals",
                    (
                        "authority_digest",
                        "approval_id_digest",
                        "request_digest",
                        "policy_digest",
                        "consumed_at",
                    ),
                )
            ):
                raise ReplayLedgerError("REPLAY_LEDGER_INVALID")
            unexpected_objects = connection.execute(
                "SELECT name FROM sqlite_master "
                "WHERE name NOT LIKE 'sqlite_%' AND type NOT IN ('table')"
            ).fetchall()
            if unexpected_objects:
                raise ReplayLedgerError("REPLAY_LEDGER_INVALID")
            connection.execute("COMMIT")
        except ReplayLedgerError:
            self._rollback(connection)
            raise
        except sqlite3.Error as exc:
            self._rollback(connection)
            raise ReplayLedgerError("REPLAY_LEDGER_INVALID") from exc

    @staticmethod
    def _columns_match(
        connection: sqlite3.Connection, table: str, names: tuple[str, ...]
    ) -> bool:
        rows = connection.execute(f"PRAGMA table_info({table})").fetchall()
        if tuple(row[1] for row in rows) != names:
            return False
        expected: tuple[tuple[str, str, int, int], ...]
        if table == "replay_meta":
            expected = (("schema_id", "TEXT", 1, 1),)
        elif table == "consumed_approvals":
            expected = (
                ("authority_digest", "TEXT", 1, 1),
                ("approval_id_digest", "TEXT", 1, 2),
                ("request_digest", "TEXT", 1, 0),
                ("policy_digest", "TEXT", 1, 0),
                ("consumed_at", "INTEGER", 1, 0),
            )
        else:
            return False
        return tuple((row[1], row[2].upper(), row[3], row[5]) for row in rows) == expected

    def _connect(self) -> sqlite3.Connection:
        self._ensure_directory()
        created = self._prepare_database_file()
        try:
            connection = sqlite3.connect(
                self.path.as_uri() + "?mode=rw",
                uri=True,
                timeout=5.0,
                isolation_level=None,
            )
            connection.execute("PRAGMA trusted_schema=OFF")
            connection.execute("PRAGMA synchronous=FULL")
            journal_mode = connection.execute("PRAGMA journal_mode").fetchone()
            if journal_mode != ("delete",):
                raise ReplayLedgerError("REPLAY_LEDGER_INVALID")
            if created:
                self._initialize(connection)
            else:
                self._verify(connection)
            return connection
        except ReplayLedgerError:
            try:
                connection.close()
            except (UnboundLocalError, sqlite3.Error):
                pass
            raise
        except (OSError, sqlite3.Error, ValueError) as exc:
            try:
                connection.close()
            except (UnboundLocalError, sqlite3.Error):
                pass
            raise ReplayLedgerError("REPLAY_LEDGER_INVALID") from exc

    def prepare(self) -> str:
        """Create a new ledger or validate an existing one without consuming an ID."""
        connection = self._connect()
        connection.close()
        return LEDGER_SCHEMA

    @staticmethod
    def _valid_digest(value: str) -> bool:
        return isinstance(value, str) and bool(_SHA256.fullmatch(value))

    def consume(
        self,
        *,
        authority_id: str,
        approval_id_digest: str,
        request_digest: str,
        policy_digest: str,
        consumed_at: int,
    ) -> bool:
        """Atomically consume one approval; return False for a prior use."""
        if (
            not isinstance(authority_id, str)
            or not _AUTHORITY_ID.fullmatch(authority_id)
            or not self._valid_digest(approval_id_digest)
            or not self._valid_digest(request_digest)
            or not self._valid_digest(policy_digest)
            or isinstance(consumed_at, bool)
            or not isinstance(consumed_at, int)
            or consumed_at < 0
        ):
            raise ReplayLedgerError("REPLAY_LEDGER_INPUT_INVALID")

        authority_digest = hashlib.sha256(authority_id.encode("utf-8")).hexdigest()
        connection = self._connect()
        try:
            connection.execute("BEGIN IMMEDIATE")
            existing = connection.execute(
                "SELECT 1 FROM consumed_approvals "
                "WHERE authority_digest=? AND approval_id_digest=?",
                (authority_digest, approval_id_digest),
            ).fetchone()
            if existing is not None:
                connection.execute("COMMIT")
                return False
            count = connection.execute("SELECT COUNT(*) FROM consumed_approvals").fetchone()[0]
            if count >= self.max_entries:
                connection.execute("ROLLBACK")
                raise ReplayLedgerError("REPLAY_LEDGER_CAPACITY")
            cursor = connection.execute(
                "INSERT OR IGNORE INTO consumed_approvals "
                "(authority_digest, approval_id_digest, request_digest, policy_digest, consumed_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (authority_digest, approval_id_digest, request_digest, policy_digest, consumed_at),
            )
            consumed = cursor.rowcount == 1
            connection.execute("COMMIT")
            return consumed
        except ReplayLedgerError:
            self._rollback(connection)
            raise
        except sqlite3.Error as exc:
            self._rollback(connection)
            raise ReplayLedgerError("REPLAY_LEDGER_UNAVAILABLE") from exc
        finally:
            connection.close()


class PolicyEnforcementSimulator:
    """Re-evaluate policy and model atomic one-time approval consumption only."""

    def __init__(
        self,
        workspace: str | Path,
        *,
        audit: OperatorAuditLog | None = None,
        ledger: ReplayApprovalLedger | None = None,
    ) -> None:
        self.workspace = Path(workspace).resolve()
        self.store = PolicyStore(self.workspace)
        self.gateway = LogicalGateway(self.workspace)
        self.audit = audit
        self.ledger = ledger or ReplayApprovalLedger(self.workspace)

    def simulate(
        self,
        request: Any,
        *,
        approval_attestation: Any = None,
        now: int | None = None,
    ) -> dict[str, Any]:
        """Return a bounded would-authorize/deny result; never perform an action."""
        try:
            result = self.gateway.evaluate(
                request,
                approval_attestation=approval_attestation,
                now=now,
            )
            decision = result.get("decision", "unknown")
            if decision != "allow":
                return self._finish(
                    result,
                    simulation_status=("indeterminate" if decision == "unknown" else "blocked"),
                    replay_status="not_attempted",
                )

            if result.get("approval_status") != "verified":
                return self._finish(
                    result,
                    simulation_status="policy_allow_only",
                    replay_status="not_applicable",
                )
            return self._simulate_approved(result, request, approval_attestation, now)
        except Exception:
            return self._finish(
                {},
                decision="unknown",
                reason_code="SIMULATION_FAILED",
                simulation_status="fail_closed",
                replay_status="unavailable",
            )

    def _simulate_approved(
        self,
        result: dict[str, Any],
        request: Any,
        approval_attestation: Any,
        now: int | None,
    ) -> dict[str, Any]:
        try:
            with self.store.enforcement_lock():
                return self._simulate_approved_locked(
                    result, request, approval_attestation, now
                )
        except PolicyBrokerError as exc:
            return self._finish(
                result,
                decision="unknown",
                reason_code=exc.code,
                simulation_status="fail_closed",
                replay_status="not_attempted",
            )

    def _simulate_approved_locked(
        self,
        result: dict[str, Any],
        request: Any,
        approval_attestation: Any,
        now: int | None,
    ) -> dict[str, Any]:
        switch = self.store.kill_switch_state()
        if switch == "on":
            return self._finish(
                result,
                decision="deny",
                reason_code="KILL_SWITCH_ACTIVE",
                simulation_status="blocked",
                replay_status="not_attempted",
            )
        if switch != "off":
            return self._finish(
                result,
                decision="unknown",
                reason_code="KILL_SWITCH_STATE_UNKNOWN",
                simulation_status="fail_closed",
                replay_status="not_attempted",
            )

        try:
            _policy, active_digest = self.store.load_active()
        except Exception:
            return self._finish(
                result,
                decision="unknown",
                reason_code="ACTIVE_POLICY_UNAVAILABLE",
                simulation_status="fail_closed",
                replay_status="not_attempted",
            )
        policy_view = result.get("policy")
        if not isinstance(policy_view, dict) or active_digest != policy_view.get("digest"):
            return self._finish(
                result,
                decision="unknown",
                reason_code="POLICY_CHANGED_DURING_SIMULATION",
                simulation_status="fail_closed",
                replay_status="not_attempted",
            )

        result = self._refresh_verified_approval(
            result, request, approval_attestation, now
        )
        if result.get("decision") != "allow" or result.get("approval_status") != "verified":
            decision = result.get("decision", "unknown")
            return self._finish(
                result,
                simulation_status="blocked" if decision == "deny" else "fail_closed",
                replay_status="not_attempted",
            )

        request_hash = result.get("request_digest")
        approval_hash = result.get("approval_id_digest")
        authority_id = result.get("approval_authority")
        if (
            not isinstance(request_hash, str)
            or not isinstance(approval_hash, str)
            or not isinstance(authority_id, str)
        ):
            return self._finish(
                result,
                decision="unknown",
                reason_code="VERIFIED_APPROVAL_METADATA_MISSING",
                simulation_status="fail_closed",
                replay_status="not_attempted",
            )
        try:
            first_use = self.ledger.consume(
                authority_id=authority_id,
                approval_id_digest=approval_hash,
                request_digest=request_hash,
                policy_digest=active_digest,
                consumed_at=now if now is not None else int(time.time()),
            )
        except ReplayLedgerError as exc:
            return self._finish(
                result,
                decision="unknown",
                reason_code=exc.code,
                simulation_status="fail_closed",
                replay_status="unavailable",
            )
        if not first_use:
            return self._finish(
                result,
                decision="deny",
                reason_code="APPROVAL_REPLAY_DETECTED",
                approval_status="replay_rejected",
                simulation_status="blocked",
                replay_status="rejected",
            )
        return self._finish(
            result,
            reason_code="SIMULATED_APPROVAL_CONSUMED_ONCE",
            approval_status="consumed_in_simulation",
            simulation_status="permitted_once_in_simulation",
            replay_status="consumed",
        )

    def _refresh_verified_approval(
        self,
        original: dict[str, Any],
        request: Any,
        approval_attestation: Any,
        now: int | None,
    ) -> dict[str, Any]:
        latest = self.gateway.evaluate(
            request,
            approval_attestation=approval_attestation,
            now=now,
        )
        if latest.get("decision") != "allow" or latest.get("approval_status") != "verified":
            return latest
        original_policy = original.get("policy") or {}
        latest_policy = latest.get("policy") or {}
        for key in ("request_digest", "approval_id_digest", "approval_authority"):
            if original.get(key) != latest.get(key):
                return {
                    **latest,
                    "decision": "unknown",
                    "reason_code": "SIMULATION_STATE_CHANGED",
                }
        if original_policy.get("digest") != latest_policy.get("digest"):
            return {
                **latest,
                "decision": "unknown",
                "reason_code": "SIMULATION_STATE_CHANGED",
            }
        return latest

    def _finish(
        self,
        source: dict[str, Any],
        *,
        decision: str | None = None,
        reason_code: str | None = None,
        approval_status: str | None = None,
        simulation_status: str,
        replay_status: str,
    ) -> dict[str, Any]:
        final_decision = decision or source.get("decision", "unknown")
        final_reason = reason_code or source.get("reason_code", "SIMULATION_FAILED")
        result = redact_structure({
            "schema": SIMULATION_SCHEMA,
            "decision": final_decision,
            "policy_permits": final_decision == "allow",
            "execution_authority": False,
            "execution_status": "not_performed",
            "would_execute": False,
            "simulation_status": simulation_status,
            "reason_code": final_reason,
            "request_digest": source.get("request_digest"),
            "policy": source.get("policy"),
            "matched_rule_ids": source.get("matched_rule_ids", []),
            "approval_status": approval_status or source.get("approval_status", "unverified"),
            "approval_authority": source.get("approval_authority"),
            "approval_reference_digest": source.get("approval_reference_digest"),
            "approval_id_digest": source.get("approval_id_digest"),
            "replay_status": replay_status,
        })
        if self.audit is not None:
            policy_view = result.get("policy") or {}
            self.audit.record(
                tool="policy_enforcement.simulate",
                outcome="error" if final_decision == "unknown" else "ok",
                error_code=final_reason,
                counters={
                    "decision": final_decision,
                    "simulation_status": simulation_status,
                    "replay_status": replay_status,
                    "policy_id": policy_view.get("policy_id", "unavailable"),
                    "policy_version": policy_view.get("version", "unavailable"),
                    "policy_digest": policy_view.get("digest", "unavailable"),
                    "request_digest": result.get("request_digest", "unavailable"),
                    "execution_performed": False,
                },
            )
        return result


def simulate_policy_enforcement(
    workspace: str | Path,
    request: Any,
    *,
    approval_attestation: Any = None,
    now: int | None = None,
    audit: OperatorAuditLog | None = None,
) -> dict[str, Any]:
    """Convenience entry point for isolated local enforcement simulation."""
    return PolicyEnforcementSimulator(workspace, audit=audit).simulate(
        request,
        approval_attestation=approval_attestation,
        now=now,
    )
