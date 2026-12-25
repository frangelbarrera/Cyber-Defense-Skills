"""Read-only evidence index and cap-checked snapshot for MAS specialists.

The engine's ``EvidenceStore`` is a WRITER (its constructor mkdirs and opens
the file for append); instantiating it inside MAS would violate the read-only
invariant. This module provides a strictly read-only chain reader plus an
immutable ``EnvironmentSnapshot`` whose accessors enforce granted capabilities
and hand out frozen copies (specialists never receive engine objects by
reference).
"""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Sequence

from engine.execution.safety import SafetyViolation
from engine.mas.contracts import CAPABILITIES, EvidenceRef
from engine.mas.scheduler import ExecutionContext

_MAX_STORE_BYTES = 64 * 1024 * 1024
_RECORD_FIELDS = {
    "ts",
    "seq",
    "run_id",
    "scenario_id",
    "node_id",
    "action",
    "status",
    "payload",
    "prev_hash",
    "hash",
}


def freeze(value: Any) -> Any:
    """Deep-freeze a structure into MappingProxyType/tuples (hand-out safety)."""
    if isinstance(value, Mapping):
        return MappingProxyType({key: freeze(item) for key, item in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(freeze(item) for item in value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    raise TypeError(f"snapshot: unsupported value type {type(value).__name__}")


_HASH_CHARS = frozenset("0123456789abcdef")

_FINDING_KEYS = frozenset(
    {"finding_id", "title", "severity", "category", "assets", "description", "sha256"}
)
_POSTURE_KEYS = frozenset(
    {"protocol_id", "protocol", "name", "assets", "matched_warnings", "sha256"}
)
_WARNING_KEYS = frozenset({"id", "assets", "enables", "note"})


def _verify_engine_record_digests(
    records: tuple[Any, ...], *, kind: str
) -> None:
    """Fail-closed digest verification for engine-derived records (closure).

    For every finding/posture record the snapshot receives, the canonical
    SHA-256 defined by ``engine.mas.integration`` is RECOMPUTED and compared
    with the declared digest. Tampered payloads, invalid digests, empty or
    duplicate ids and malformed records are REJECTED. Records are never
    modified or silently normalized: verification is read-only over the
    frozen copies that will be handed out.
    """
    from engine.assessment_manifest import _canonical_json
    from engine.mas.integration import (
        canonical_finding_payload,
        canonical_posture_payload,
    )

    if kind == "finding":
        expected_keys: frozenset[str] = _FINDING_KEYS
        id_field = "finding_id"
    else:
        expected_keys = _POSTURE_KEYS
        id_field = "protocol_id"
    seen: set[str] = set()
    for index, record in enumerate(records):
        label = f"{kind} #{index}"
        if not isinstance(record, Mapping):
            raise ValueError(f"snapshot: {label} is not a mapping")
        if set(record) != expected_keys:
            raise ValueError(f"snapshot: {label} has unexpected or missing fields")
        declared = record["sha256"]
        if (
            not isinstance(declared, str)
            or len(declared) != 64
            or not set(declared) <= _HASH_CHARS
        ):
            raise ValueError(f"snapshot: {label} has an invalid sha256 digest")
        assets = record["assets"]
        if not isinstance(assets, (list, tuple)) or any(
            not isinstance(asset, str) for asset in assets
        ):
            raise ValueError(f"snapshot: {label} assets must be a sequence of strings")
        text_fields: tuple[str, ...]
        if kind == "finding":
            text_fields = ("finding_id", "title", "severity", "category", "description")
            if any(not isinstance(record[field], str) for field in text_fields):
                raise ValueError(f"snapshot: {label} text fields must be strings")
        else:
            text_fields = ("protocol_id", "protocol", "name")
            if any(not isinstance(record[field], str) for field in text_fields):
                raise ValueError(f"snapshot: {label} text fields must be strings")
            warnings = record["matched_warnings"]
            if not isinstance(warnings, (list, tuple)):
                raise ValueError(
                    f"snapshot: {label} matched_warnings must be a sequence"
                )
            for warning_index, warning in enumerate(warnings):
                if not isinstance(warning, Mapping) or set(warning) != _WARNING_KEYS:
                    raise ValueError(
                        f"snapshot: {label} warning #{warning_index} has "
                        "unexpected or missing fields"
                    )
                for list_field in ("assets", "enables"):
                    values = warning[list_field]
                    if not isinstance(values, (list, tuple)) or any(
                        not isinstance(value, str) for value in values
                    ):
                        raise ValueError(
                            f"snapshot: {label} warning #{warning_index} "
                            f"{list_field} must be a sequence of strings"
                        )
                if any(not isinstance(warning[field], str) for field in ("id", "note")):
                    raise ValueError(
                        f"snapshot: {label} warning #{warning_index} text fields "
                        "must be strings"
                    )
        try:
            canonical = (
                canonical_finding_payload(record)
                if kind == "finding"
                else canonical_posture_payload(record)
            )
        except (AttributeError, TypeError, ValueError) as exc:
            raise ValueError(f"snapshot: {label} is malformed: {exc}") from exc
        recomputed = hashlib.sha256(_canonical_json(canonical)).hexdigest()
        if recomputed != declared:
            raise ValueError(
                f"snapshot: {label} digest mismatch (payload does not match "
                "its declared sha256)"
            )
        record_id = canonical[id_field]
        if not record_id:
            raise ValueError(f"snapshot: {label} has an empty {id_field}")
        if record_id in seen:
            raise ValueError(f"snapshot: duplicate {kind} id {record_id!r}")
        seen.add(record_id)


class EvidenceChainReader:
    """Validate an evidence JSONL chain WITHOUT opening it for append."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def read(self) -> list[dict[str, Any]]:
        raw = self.path.read_bytes()
        if len(raw) > _MAX_STORE_BYTES:
            raise ValueError("evidence store exceeds the 64 MiB limit")
        records: list[dict[str, Any]] = []
        previous = ""
        for line_no, raw_line in enumerate(io.BytesIO(raw), start=1):
            line = raw_line.rstrip(b"\r\n")
            if not line.strip():
                continue
            try:
                record = json.loads(line.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise ValueError(f"evidence line {line_no}: invalid JSON") from exc
            if not isinstance(record, dict) or set(record) != _RECORD_FIELDS:
                raise ValueError(f"evidence line {line_no}: invalid record schema")
            if record["seq"] != len(records):
                raise ValueError(f"evidence line {line_no}: sequence mismatch")
            if record["prev_hash"] != previous:
                raise ValueError(f"evidence line {line_no}: chain broken")
            unsigned = {k: v for k, v in record.items() if k != "hash"}
            digest = hashlib.sha256(
                json.dumps(
                    unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                    allow_nan=False,
                ).encode("utf-8")
            ).hexdigest()
            if digest != record["hash"]:
                raise ValueError(f"evidence line {line_no}: hash mismatch")
            previous = record["hash"]
            records.append(record)
        return records


class IntelLocalIndex:
    """Pinned-path, freshness-checked local intel index access (never remote).

    The process environment is NEVER mutated: freshness is re-verified PER
    OPERATION (``intel_sync_status`` does not sync), so a stale lookup returns
    the typed ``INDEX_STALE`` result without ever reaching the auto-sync
    trigger inside ``intel.nvd_index.search``. Existing interfaces that rely
    on ``CDS_INTEL_AUTO_SYNC`` keep their behavior untouched.
    """

    def __init__(self, index_path: str | Path | None) -> None:
        self.index_path = Path(index_path) if index_path is not None else None
        self.stale = False
        self.missing = False
        if self.index_path is not None and self.index_path.is_file():
            self.stale = self._check_stale()
        else:
            self.missing = True

    def _check_stale(self) -> bool:
        from intel.nvd_index.search import intel_sync_status

        status = intel_sync_status(self.index_path)
        age = status.get("age_hours")
        return age is None or age > 36

    def lookup(self, cve_id: str) -> dict[str, Any]:
        from intel.nvd_index.search import _lookup_cve_local

        if self.missing:
            return {"error": "INDEX_MISSING"}
        if self.stale or self._check_stale():
            # Per-operation freshness gate (no latching): the query never
            # reaches _stale_result(), so the auto-sync daemon cannot spawn.
            return {"error": "INDEX_STALE"}
        result = _lookup_cve_local(cve_id, self.index_path, allow_auto_sync=False)
        if result.get("error") in {"INDEX_STALE", "INDEX_MISSING"}:
            # The snapshot already knows the truth; keep the typed result.
            return dict(result)
        return result

    # NOTE: every MAS query is strictly read-only. The staleness race between
    # the outer check and the inner re-check inside _lookup_cve_local is
    # closed by allow_auto_sync=False (phase 3, A2) — never by mutating
    # os.environ or any global configuration.


def _require(ctx: ExecutionContext, capability: str) -> None:
    if capability not in CAPABILITIES:
        raise ValueError(f"snapshot: unknown capability {capability!r}")
    if capability not in ctx.granted_capabilities:
        raise SafetyViolation(
            f"snapshot: capability {capability!r} was not granted to this task"
        )


class EnvironmentSnapshot:
    """Immutable, cap-checked view over the coordinator's evidence index."""

    def __init__(
        self,
        *,
        twin_assets: Mapping[str, Any],
        kb_domains: Mapping[str, Any],
        evidence_records: Mapping[int, Mapping[str, Any]],
        intel: IntelLocalIndex | None,
        motor_artifacts: Mapping[str, Any],
        available_asset_ids: Sequence[str],
        detection_rules: list[dict[str, Any]] | None = None,
        twin_object: Any = None,
        cve_assessments_provided: bool = False,
        detection_rules_provided: bool = False,
        findings: Sequence[Mapping[str, Any]] | None = None,
        protocol_posture: Sequence[Mapping[str, Any]] | None = None,
    ) -> None:
        self._twin_assets = freeze(dict(twin_assets))
        self._kb_domains = freeze(dict(kb_domains))
        self._evidence_records = freeze(dict(evidence_records))
        self._intel = intel
        self._motor_artifacts = freeze(dict(motor_artifacts))
        # Deep-frozen: specialists share an immutable view (2.2 of phase 2).
        self._detection_rules = (
            freeze(list(detection_rules)) if detection_rules is not None else None
        )
        self._twin_object = twin_object  # raw, correlate-only, never handed out
        self._cve_assessments_provided = bool(cve_assessments_provided)
        self._detection_rules_provided = bool(detection_rules_provided)
        # Engine findings / protocol posture (phase 3): frozen immutable
        # copies of REAL, already-computed Orchestrator artifacts. Every
        # record's declared sha256 is re-verified against the canonical
        # representation BEFORE the snapshot accepts it (fail-closed closure):
        # tampered payloads, invalid digests, empty or duplicate ids are
        # rejected and the snapshot is never constructed.
        self._findings = freeze(list(findings)) if findings is not None else ()
        self._protocol_posture = (
            freeze(list(protocol_posture)) if protocol_posture is not None else ()
        )
        if self._findings:
            _verify_engine_record_digests(self._findings, kind="finding")
        if self._protocol_posture:
            _verify_engine_record_digests(self._protocol_posture, kind="posture")
        self._findings_provided = findings is not None
        self._protocol_posture_provided = protocol_posture is not None
        self._available = tuple(sorted(set(available_asset_ids)))

    @property
    def available_asset_ids(self) -> tuple[str, ...]:
        return self._available

    @property
    def intel_stale(self) -> bool:
        return bool(self._intel and self._intel.stale)

    @property
    def intel_missing(self) -> bool:
        return self._intel is None or self._intel.missing

    @property
    def has_detection_rules(self) -> bool:
        return bool(self._detection_rules)

    @property
    def detection_rules_provided(self) -> bool:
        """False when NO rules were provided at all (vs an explicit empty set)."""
        return self._detection_rules_provided

    @property
    def cve_assessments_provided(self) -> bool:
        """False when the engine artifacts were absent (vs an explicit empty set)."""
        return self._cve_assessments_provided

    @property
    def findings_provided(self) -> bool:
        """False when NO findings were provided at all (vs an explicit empty set)."""
        return self._findings_provided

    @property
    def protocol_posture_provided(self) -> bool:
        return self._protocol_posture_provided

    def findings_snapshot(self, ctx: ExecutionContext) -> tuple[Any, ...]:
        """Frozen engine findings; claims must reference them, not mutate them."""
        _require(ctx, "read_findings")
        return self._findings

    def protocol_posture_snapshot(self, ctx: ExecutionContext) -> tuple[Any, ...]:
        """Frozen protocol posture records (real engine analysis results)."""
        _require(ctx, "read_protocol_posture")
        return self._protocol_posture

    def assets(self, ctx: ExecutionContext, asset_ids: Iterable[str]) -> Mapping[str, Any]:
        """Frozen twin-asset slice for the requested scope (cap-checked)."""
        _require(ctx, "read_twin_state")
        selected = {asset_id: self._twin_assets[asset_id] for asset_id in asset_ids
                    if asset_id in self._twin_assets}
        return MappingProxyType(selected)

    def kb_domains(self, ctx: ExecutionContext) -> Mapping[str, Any]:
        _require(ctx, "read_kb")
        return self._kb_domains

    def evidence_records(
        self, ctx: ExecutionContext, refs: Iterable[EvidenceRef]
    ) -> Mapping[int, Mapping[str, Any]]:
        _require(ctx, "read_evidence")
        selected: dict[int, Any] = {}
        for ref in refs:
            if ref.ref_type != "cds.evidence":
                raise ValueError(f"snapshot: ref {ref.id!r} is not an cds.evidence ref")
            if ref.seq is None or ref.seq not in self._evidence_records:
                raise ValueError(f"snapshot: unresolvable evidence ref {ref.id!r}#{ref.seq}")
            selected[ref.seq] = self._evidence_records[ref.seq]
        return MappingProxyType(selected)

    def intel_lookup(self, ctx: ExecutionContext, cve_id: str) -> dict[str, Any]:
        _require(ctx, "read_intel")
        if self._intel is None:
            return {"error": "INDEX_MISSING"}
        return dict(self._intel.lookup(cve_id))

    def motor_artifacts(self, ctx: ExecutionContext, key: str) -> Any:
        _require(ctx, "read_twin_state")
        if key not in self._motor_artifacts:
            raise KeyError(f"snapshot: unknown motor artifact {key!r}")
        return self._motor_artifacts[key]

    def correlate(
        self,
        ctx: ExecutionContext,
        events: Iterable[tuple[int, Mapping[str, Any]]],
        *,
        telemetry_loaded: bool,
    ) -> dict[str, Any]:
        """Delegate to the engine's deterministic correlator (read-only).

        The engine twin object and detection rules are held PRIVATELY by the
        coordinator; specialists never receive them (only correlation output).
        """
        _require(ctx, "correlate_local")
        from engine.agent.detection import correlate_alerts

        return correlate_alerts(
            self._twin_object,
            events,
            self._detection_rules,
            telemetry_loaded=telemetry_loaded,
        )
