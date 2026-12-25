"""Build the structured assessment document (JSON-serializable dict).

Schema: ``cyber-defense-skills.v0.3`` - superset of what the Markdown report
shows, including per-sensor detection outcomes, state deltas, attack chains,
vuln merges and the AI (LLM) disclosure block.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from engine.probes.base import SEVERITY_ORDER

if TYPE_CHECKING:  # pragma: no cover
    from engine.orchestrator.agent import AssessmentContext

IMPACT_ORDER = (
    "Loss of Safety",
    "Loss of Control",
    "Loss of View",
    "Loss of Productivity and Revenue",
    "Damage to Property and Environment",
)

LIMITATIONS = (
    "CYBER-DEFENSE-SKILLS operates exclusively on the declared simulation twin. Results are "
    "statements about the MODEL, not about any physical system. Severity reflects the "
    "simulation posture only. Techniques are simulated at the model level: state effects "
    "are applied to the twin's runtime state and fully reverted (and verified) at run end. "
    "No packets are generated, no exploits are executed, no state persists after the run."
)


def build_assessment(ctx: AssessmentContext, tool_version: str) -> dict[str, Any]:
    severity_counts = _severity_counts(ctx.findings)
    impact_focus = _impact_focus(ctx)
    recommendations = _recommendations(ctx)
    purple = _purple_team(ctx)

    assessment: dict[str, Any] = {
        "report_schema": "cyber-defense-skills.v0.3",
        "tool": {"name": "cyber-defense-skills", "version": tool_version},
        "generated_at": ctx.finished_at,
        "started_at": ctx.started_at,
        "planner": ctx.planner_name,
        "ai_disclosure": _ai_disclosure(ctx),
        "aborted": bool(ctx.aborted_reason),
        "aborted_reason": ctx.aborted_reason,
        "scope": {
            "twin": ctx.twin.summary(),
            "simulation_only": True,
            "limitations": LIMITATIONS,
        },
        "executive_summary": {
            "findings_by_severity": severity_counts,
            "total_findings": len(ctx.findings),
            "attack_paths_it_to_ot_direct": len(ctx.paths.get("it_to_ot_direct", [])),
            "attack_paths_it_to_ot_via_dmz": len(ctx.paths.get("it_to_ot_via_dmz", [])),
            "attack_paths_to_safety": len(ctx.paths.get("to_safety", [])),
            "attack_chains": len(ctx.chains),
            "techniques_simulated": len(ctx.technique_results),
            "state_effects_applied": sum(
                len(t.state_deltas) for t in ctx.technique_results
            ),
            "state_reverted_cleanly": ctx.reverted_cleanly,
            "detection_gaps": sum(t.detection_gaps for t in ctx.technique_results),
            "malware_susceptible": sum(
                1 for m in ctx.malware_results if m.susceptibility in ("full", "partial")
            ),
            "vulns_merged": len(ctx.merged_vulns),
            "impact_focus": impact_focus,
        },
        "findings": [_finding_dict(f) for f in ctx.findings],
        "cve_intelligence": _cve_intelligence(ctx),
        "merged_vulns": list(ctx.merged_vulns),
        "protocol_posture": list(ctx.protocol_posture),
        "attack_paths": {
            "it_to_ot_direct": [_path_dict(p) for p in ctx.paths.get("it_to_ot_direct", [])],
            "it_to_ot_via_dmz": [_path_dict(p) for p in ctx.paths.get("it_to_ot_via_dmz", [])],
            "to_safety": [_path_dict(p) for p in ctx.paths.get("to_safety", [])],
        },
        "attack_chains": [_chain_dict(c) for c in ctx.chains],
        "simulated_techniques": [_technique_dict(t) for t in ctx.technique_results],
        "malware_pathology": [_malware_dict(m) for m in ctx.malware_results],
        "purple_team": purple,
        "recommendations": recommendations,
        "audit": {
            "log_file": "audit-log.jsonl",
            "head_hash": ctx.audit_head_hash,
            "chain_verified": ctx.audit_verified,
            "plan_phases": ctx.plan.phase_counts,
            "plan_steps": len(ctx.plan.steps),
            "state_reverted_cleanly": ctx.reverted_cleanly,
        },
    }
    if ctx.mas_evaluation is not None:
        # Versioned multi-agent section; ABSENT when MAS is off (byte-compat).
        assessment["multiagent"] = ctx.mas_evaluation
    return assessment


# ----------------------------------------------------------------- helpers
def _ai_disclosure(ctx: AssessmentContext) -> dict[str, Any]:
    """Honest statement of what the AI layer did (or did not) do."""
    status = ctx.llm_status
    if status.mode == "heuristic":
        return {
            "mode": "deterministic",
            "status": "not_requested",
            "statement": (
                "This assessment used the deterministic planner only. No LLM was requested "
                "(run with --planner llm to enable optional prioritization)."
            ),
            "model": "",
            "notes": {},
        }
    statements = {
        "used": (
            f"The LLM ({status.model}) reordered the allowlisted candidate techniques and "
            "provided per-technique risk rationales. It could not add, remove or modify "
            "actions; its order affected report emphasis only."
        ),
        "skipped_no_candidates": (
            "An LLM planner was requested, but no technique candidates matched this "
            "twin, so no external request was made and the deterministic plan was "
            "used unchanged. Nothing was sent to any provider."
        ),
        "not_configured": (
            "An LLM planner was REQUESTED but not configured (missing CDS_LLM_* "
            "environment variables). The deterministic plan was used. This is disclosed "
            "rather than silently ignored."
        ),
        "error": (
            f"The LLM planner failed ({status.detail}). The deterministic plan was used "
            "unchanged. This is disclosed rather than silently ignored."
        ),
    }
    return {
        "mode": "llm",
        "status": status.status,
        "statement": statements.get(status.status, status.detail),
        "model": status.model,
        "notes": dict(status.notes),
    }



def _cve_intelligence(ctx: AssessmentContext) -> dict[str, Any]:
    assessments = [item.to_dict() for item in ctx.cve_assessments]
    status_counts: dict[str, int] = {}
    for item in ctx.cve_assessments:
        status_counts[item.status] = status_counts.get(item.status, 0) + 1
    return {
        "records_loaded": len(ctx.kb.cve_intelligence),
        "assessment_count": len(assessments),
        "status_counts": dict(sorted(status_counts.items())),
        "promoted_finding_count": sum(
            finding.id.startswith("CVE:") for finding in ctx.findings
        ),
        "promotion_policy": (
            "AFFECTED is promoted only when the source explicitly opts in with "
            "automatic_applicability=true, review confidence is high, exact vendor/product "
            "and model/catalog identity are present, and an explicit machine-readable "
            "version scope plus version_field are supplied. POTENTIALLY_AFFECTED and "
            "UNKNOWN remain uncertainty records. CSAF product_status is not a verdict."
        ),
        "assessments": assessments,
    }


def _severity_counts(findings) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITY_ORDER}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def _impact_focus(ctx: AssessmentContext) -> list[str]:
    scores: dict[str, int] = {}
    for tech in ctx.technique_results:
        for impact in tech.impact_categories:
            scores[impact] = scores.get(impact, 0) + len(tech.matched_assets)
    for malware in ctx.malware_results:
        if malware.susceptibility == "none":
            continue
        for impact in malware.impact_categories:
            scores[impact] = scores.get(impact, 0) + 2
    impact_rank = {name: index for index, name in enumerate(IMPACT_ORDER)}
    ordered = sorted(
        scores.items(),
        key=lambda item: (
            -item[1],
            impact_rank.get(item[0], len(IMPACT_ORDER)),
            item[0].casefold(),
        ),
    )
    return [name for name, _score in ordered]


def _finding_dict(finding) -> dict[str, Any]:
    return {
        "id": finding.id,
        "title": finding.title,
        "severity": finding.severity,
        "category": finding.category,
        "description": finding.description,
        "assets": list(finding.assets),
        "evidence": list(finding.evidence),
        "techniques": list(finding.techniques),
        "iec62443": list(finding.iec62443),
        "recommendation": finding.recommendation,
        "detection_note": finding.detection_note,
        "extra": dict(finding.extra),
    }


def _path_dict(path) -> dict[str, Any]:
    return {
        "assets": list(path.assets),
        "zone_kinds": list(path.zone_kinds),
        "from_kind": path.from_kind,
        "to_kind": path.to_kind,
        "classification": path.classification,
        "protocols": list(path.protocols),
    }


def _chain_dict(chain) -> dict[str, Any]:
    return {
        "name": chain.name,
        "entry_technique": chain.entry_technique,
        "entry_assets": list(chain.entry_assets),
        "impact_technique": chain.impact_technique,
        "impact_assets": list(chain.impact_assets),
        "path_assets": list(chain.path_assets),
        "movement_techniques": list(chain.movement_techniques),
        "impact_categories": list(chain.impact_categories),
        "evidence": list(chain.evidence),
    }


def _technique_dict(tech) -> dict[str, Any]:
    return {
        "technique_id": tech.technique_id,
        "name": tech.name,
        "tactic": tech.tactic,
        "matched_assets": list(tech.matched_assets),
        "simulated_steps": list(tech.steps),
        "simulated_effects": list(tech.effects),
        "state_deltas": list(tech.state_deltas),
        "skipped_effects": list(tech.skipped_effects),
        "impact_categories": list(tech.impact_categories),
        "detection": [
            {
                "asset": d.asset_id,
                "zone": d.zone_id,
                "detected": d.detected,
                "sensors_needed": list(d.sensors_needed),
                "sensors_available": list(d.sensors_available),
                "detected_by": list(d.detected_by),
                "missing_sensors": list(d.missing_sensors),
            }
            for d in tech.detection
        ],
        "detection_gaps": tech.detection_gaps,
        "mitigations": list(tech.mitigations),
        "references": list(tech.references),
    }


def _malware_dict(profile) -> dict[str, Any]:
    return {
        "id": profile.profile_id,
        "name": profile.name,
        "aliases": list(profile.aliases),
        "first_seen_year": profile.first_seen_year,
        "target": profile.target,
        "summary": profile.summary,
        "susceptibility": profile.susceptibility,
        "behaviors_satisfied": profile.satisfied_count,
        "behaviors_total": len(profile.outcomes),
        "impact_categories": list(profile.impact_categories),
        "techniques": list(profile.technique_ids),
        "behaviors": [
            {
                "id": o.behavior_id,
                "description": o.description,
                "satisfied": o.satisfied,
                "matched_assets": list(o.matched_assets),
                "conjunction_assets": list(o.conjunction_assets),
                "techniques": list(o.techniques),
                "impact": list(o.impact),
            }
            for o in profile.outcomes
        ],
        "detection_ideas": list(profile.detection_ideas),
        "references": list(profile.references),
    }


def _purple_team(ctx: AssessmentContext) -> dict[str, Any]:
    gaps = sum(t.detection_gaps for t in ctx.technique_results)
    detected = sum(t.detected_count for t in ctx.technique_results)
    zone_coverage = {}
    for zone in ctx.twin.zones.values():
        zone_coverage[zone.id] = {
            "kind": zone.kind,
            "sensors": list(zone.monitoring.enabled_sensors()),
        }
    return {
        "simulated_actions_total": gaps + detected,
        "would_be_detected": detected,
        "detection_gaps": gaps,
        "zone_coverage": zone_coverage,
        "note": (
            "Detection coverage is evaluated per technique/asset pair and requires every "
            "sensor class declared by the technique to be enabled in the asset's zone. "
            "The report lists each missing class; each technique/asset pair without complete "
            "coverage (including a technique with no declared sensor requirements) counts as "
            "one detection gap. A generic network IDS does NOT detect a PLC logic change; "
            "absence of the required sensor class is a modeled coverage gap, not an observed "
            "alert or proof that an attack was missed."
        ),
    }


def _recommendations(ctx: AssessmentContext) -> list[dict[str, Any]]:
    recs: list[dict[str, Any]] = []
    seen: set[str] = set()

    def add(text: str, severity: str, source: str, standards: list[str]) -> None:
        key = text.strip().lower()
        if key in seen or not text.strip():
            return
        seen.add(key)
        recs.append(
            {"severity": severity, "recommendation": text.strip(), "source": source, "standards": standards}
        )

    for finding in sorted(ctx.findings, key=lambda f: -f.severity_rank):
        add(
            finding.recommendation or finding.title,
            finding.severity,
            f"finding {finding.id}",
            list(finding.iec62443),
        )
    for malware in ctx.malware_results:
        if malware.susceptibility == "none":
            continue
        for idea in malware.detection_ideas:
            add(idea, "medium", f"malware profile {malware.profile_id}", [])
    for tech in ctx.technique_results:
        for mitigation in tech.mitigations:
            add(
                mitigation,
                "medium",
                f"technique {tech.technique_id}",
                [mitigation] if mitigation.startswith("IEC 62443") else [],
            )

    def severity_rank(rec: dict[str, Any]) -> int:
        return -SEVERITY_ORDER.get(rec["severity"], 0)

    return sorted(recs, key=severity_rank)[:20]
