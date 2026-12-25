"""Wire the MAS subsystem into the Orchestrator's deterministic artifacts.

MAS phase 2. MAS runs AFTER the deterministic plan/recovery and
BEFORE report writing, so its section is part of the report JSON before the
fingerprint/attestation. Inputs come ONLY from real, already-computed engine
artifacts: twin assets, twin summary digest, loaded KB protocols, precomputed
CveAssessments, the local intel index when present. Nothing is fabricated.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Mapping

from engine.mas.coordinator import MASCoordinator, MASInputs, twin_to_assets


def _norm_protocol(value: str) -> str:
    return str(value).lower().replace("/", "-").replace("_", "-")


def twin_summary_digest(twin: Any) -> str:
    """Content digest of the twin summary (canonical JSON, sha256)."""
    from engine.assessment_manifest import _canonical_json

    return hashlib.sha256(_canonical_json(dict(twin.summary()))).hexdigest()


def kb_domains_from_kb(kb: Any) -> dict[str, dict[str, Any]]:
    """Domain profiles derived ONLY from protocols really loaded in the KB."""
    domains: dict[str, dict[str, Any]] = {}
    for protocol_id, entry in getattr(kb, "protocols", {}).items():
        protocol = _norm_protocol(getattr(entry, "protocol", "") or protocol_id)
        domains[str(protocol_id).lower()] = {
            "asset_key": protocol,
            "values": [protocol],
            "protocols": [protocol],
        }
    return domains


def cve_assessment_dicts(ctx: Any) -> tuple[dict[str, Any], ...] | None:
    """Map the engine's CveAssessment artifacts into MAS claim inputs.

    Returns ``None`` only when the context carries no assessment list at all
    (distinguishing "evaluated, zero candidates" from "input missing").
    """
    items = getattr(ctx, "cve_assessments", None)
    if items is None:
        return None
    mapped: list[dict[str, Any]] = []
    for assessment in items:
        data = assessment.to_dict()
        mapped.append(
            {
                "asset_id": str(data.get("asset_id", "")),
                "cve_id": str(data.get("cve_id", "")),
                "applicability": str(data.get("status", "UNKNOWN")),
                "review_status": str(data.get("review_status", "unknown")),
                "confidence": str(data.get("review_confidence", "unknown")),
                "severity": None,
            }
        )
    return tuple(mapped)


def canonical_finding_payload(data: Mapping[str, Any]) -> dict[str, Any]:
    """Canonical finding representation whose sha256 MAS can re-verify.

    This is THE representation referenced by ``cds.finding`` digests: the
    snapshot recomputes exactly this form (same fields, same coercion, same
    truncation) when it validates incoming records.
    """
    return {
        "finding_id": str(data.get("finding_id", "")),
        "title": str(data.get("title", "")),
        "severity": str(data.get("severity", "")),
        "category": str(data.get("category", "")),
        "assets": sorted(str(a) for a in (data.get("assets") or ())),
        "description": str(data.get("description", ""))[:300],
    }


def canonical_posture_payload(record: Mapping[str, Any]) -> dict[str, Any]:
    """Canonical protocol-posture representation whose sha256 MAS re-verifies."""
    return {
        "protocol_id": str(record.get("protocol_id", "")),
        "protocol": str(record.get("protocol", "")),
        "name": str(record.get("name", "")),
        "assets": sorted(str(a) for a in (record.get("assets") or ())),
        "matched_warnings": [
            {
                "id": str(w.get("id", "")),
                "assets": sorted(str(a) for a in (w.get("assets") or ())),
                "enables": sorted(str(e) for e in (w.get("enables") or ())),
                "note": str(w.get("note", "")),
            }
            for w in (record.get("matched_warnings") or [])
        ],
    }


def _canonical_digest(payload: dict[str, Any]) -> str:
    from engine.assessment_manifest import _canonical_json

    return hashlib.sha256(_canonical_json(payload)).hexdigest()


def findings_dicts(ctx: Any) -> tuple[dict[str, Any], ...] | None:
    """Map real ctx.findings into canonical payloads with a verifiable sha256.

    None (absent) is preserved so MAS can tell "not provided" apart from an
    explicit empty result; nothing is fabricated.
    """
    from dataclasses import asdict, is_dataclass

    items = getattr(ctx, "findings", None)
    if items is None:
        return None
    mapped: list[dict[str, Any]] = []
    for finding in items:
        data = asdict(finding) if is_dataclass(finding) else dict(finding)  # type: ignore[arg-type]
        payload = {
            "finding_id": str(data.get("id", "")),
            "title": str(data.get("title", "")),
            "severity": str(data.get("severity", "")),
            "category": str(data.get("category", "")),
            "assets": sorted(str(a) for a in (data.get("assets") or ())),
            "description": str(data.get("description", ""))[:300],
        }
        payload["sha256"] = _canonical_digest(payload)
        mapped.append(payload)
    return tuple(mapped)


def protocol_posture_dicts(ctx: Any) -> tuple[dict[str, Any], ...] | None:
    """Map real ctx.protocol_posture records with per-record verifiable sha256."""
    items = getattr(ctx, "protocol_posture", None)
    if items is None:
        return None
    mapped: list[dict[str, Any]] = []
    for record in items:
        payload = canonical_posture_payload(record)
        payload["sha256"] = _canonical_digest(payload)
        mapped.append(payload)
    return tuple(mapped)


def intel_index_path_for() -> Path | None:
    """The local intel index path when the file actually exists; else None."""
    try:
        from intel.nvd_index.db import db_path

        candidate = Path(db_path())
        return candidate if candidate.is_file() else None
    except Exception:
        return None


def mas_inputs_from_context(ctx: Any, *, intel_index_path: Path | None = None) -> MASInputs:
    """Build MASInputs strictly from real Orchestrator artifacts.

    The assess flow ingests no offline telemetry and carries no alert rules;
    those inputs stay honestly absent (the evidence dimension reports
    ``not_applicable``) instead of being fabricated.
    """
    return MASInputs(
        twin_assets=twin_to_assets(ctx.twin),
        twin_sha256=twin_summary_digest(ctx.twin),
        twin_object=ctx.twin,
        kb_domains=kb_domains_from_kb(ctx.kb),
        evidence_records={},
        detection_rules=None,
        cve_assessments=cve_assessment_dicts(ctx),
        findings=findings_dicts(ctx),
        protocol_posture=protocol_posture_dicts(ctx),
        identity_conflicts=(),
        intel_index_path=(
            intel_index_path if intel_index_path is not None else intel_index_path_for()
        ),
        run_id=f"mas-{ctx.twin.meta.id}",
    )


def run_mas_for_context(
    ctx: Any,
    *,
    audit: Any,
    intel_index_path: Path | None = None,
    max_workers: int = 1,
) -> dict[str, Any]:
    """Run MAS over the context artifacts with the run's own AuditLog.

    Single-writer discipline: the Orchestrator thread owns the audit log; the
    coordinator appends its phase events there; specialists never receive it.
    """
    coordinator = MASCoordinator(
        mas_inputs_from_context(ctx, intel_index_path=intel_index_path),
        audit_log=audit,
        max_workers=max_workers,
    )
    return coordinator.run().to_dict()


def failed_mas_section(error: Exception) -> dict[str, Any]:
    """Honest degraded section when MAS itself fails (never a fake complete)."""
    return {
        "schema_version": 1,
        "status": "failed",
        "complete": False,
        "run_id": "",
        "not_covered": [],
        "results": [],
        "objections": [],
        "specialist_coverage": {},
        "limitations": ["multi-agent evaluation failed; see error"],
        "disclosure": {
            "mode": "deterministic",
            "llm_objections": "off",
            "audit_status": "recorded",
        },
        "counters": {},
        "observability": {},
        "error": f"{type(error).__name__}: {error}",
    }
