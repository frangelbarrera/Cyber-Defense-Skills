"""Markdown renderer for CYBER-DEFENSE-SKILLS assessment reports."""

from __future__ import annotations

from typing import Any

from engine.reporting.escaping import escape_markdown_text, markdown_code, markdown_link

BANNER = (
    "> **SIMULATION-ONLY ASSESSMENT.** This report describes an evaluation of a declared\n"
    "> digital twin / isolated lab model. It contains no exploit content. It must never be\n"
    "> interpreted as a description of, or applied to, a live production OT network."
)

def escape_markdown(text: str) -> str:
    """Backward-compatible alias for the shared untrusted-text formatter."""
    return escape_markdown_text(text)



def render_markdown(assessment: dict[str, Any]) -> str:
    lines: list[str] = []
    scope = assessment["scope"]
    twin = scope["twin"]
    summary = assessment["executive_summary"]
    title = f"# Cyber Defense Skills - OT Attack Simulation Assessment: {escape_markdown_text(twin['name'])}"
    lines += [title, "", BANNER, ""]

    # ---------------------------------------------------- executive summary
    lines += ["## 1. Executive summary", ""]
    if assessment.get("aborted"):
        lines += [
            f"**The run was ABORTED by the safety layer:** {escape_markdown_text(assessment.get('aborted_reason'))}",
            "",
        ]
    sev = summary["findings_by_severity"]
    lines += [
        f"- **Twin**: {markdown_code(twin['id'])} ({escape_markdown_text(twin['assets'])} assets, {escape_markdown_text(twin['zones'])} zones, "
        f"{escape_markdown_text(twin['connections'])} connections, {escape_markdown_text(twin.get('services', 'n/a'))} declared services) "
        f"- simulation flag: {str(twin['simulation']).lower()}",
        f"- **Planner**: {escape_markdown_text(assessment['planner'])} | **Generated**: {escape_markdown_text(assessment['generated_at'])}",
        f"- **Findings**: {summary['total_findings']} "
        f"(critical: {sev.get('critical', 0)}, high: {sev.get('high', 0)}, "
        f"medium: {sev.get('medium', 0)}, low: {sev.get('low', 0)}, info: {sev.get('info', 0)})",
        f"- **Attack paths**: {summary['attack_paths_it_to_ot_direct']} IT-to-OT direct, "
        f"{summary['attack_paths_it_to_ot_via_dmz']} IT-to-OT via DMZ, "
        f"{summary['attack_paths_to_safety']} into SAFETY zone",
        f"- **Attack chains (entry->impact)**: {summary['attack_chains']}",
        f"- **Techniques simulated**: {summary['techniques_simulated']} "
        f"({summary['state_effects_applied']} state effects applied, "
        f"reverted cleanly: {'yes' if summary['state_reverted_cleanly'] else 'NO'})",
        f"- **Detection gaps**: {summary['detection_gaps']}",
        f"- **Malware profiles with partial/full susceptibility**: "
        f"{summary['malware_susceptible']}",
    ]
    if summary["impact_focus"]:
        lines += ["- **Dominant impact categories**: " + ", ".join(escape_markdown_text(value) for value in summary["impact_focus"])]
    lines += [""]

    # ------------------------------------------------------- scope & method
    lines += ["## 2. Scope, safety and method", ""]
    lines += [escape_markdown_text(scope["limitations"]), ""]
    lines += [
        "The assessment followed the planned phases below. Every action was executed "
        "through the Safe Execution Layer (allowlisted actions, twin binding, kill-switch, "
        "rate limits) and recorded in a hash-chained audit log. Technique effects mutate "
        "the twin's runtime state during simulation and are reverted (and verified) in a "
        "dedicated phase before this report was written.",
        "",
    ]
    phases = assessment["audit"]["plan_phases"]
    phase_rows = " | ".join(f"{escape_markdown_text(phase)} ({escape_markdown_text(count)})" for phase, count in phases.items())
    lines += [f"Phases executed: {phase_rows}.", ""]

    # ------------------------------------------------------- AI disclosure
    ai = assessment.get("ai_disclosure", {})
    lines += ["## 3. AI disclosure (honest)", ""]
    lines += [f"**Mode**: {escape_markdown_text(ai.get('mode', 'deterministic'))} | **Status**: {escape_markdown_text(ai.get('status', 'not_requested'))}", ""]
    lines += [escape_markdown_text(ai.get("statement", "n/a")), ""]
    if ai.get("notes"):
        lines += ["Per-technique LLM rationales (report emphasis only):", ""]
        for tech_id, note in ai["notes"].items():
            if note:
                lines.append(f"- {markdown_code(tech_id)}: [llm] {escape_markdown(note)}")
        lines += [""]

    # ------------------------------------------------------------- findings
    lines += ["## 4. Findings", ""]
    findings = assessment["findings"]
    if not findings:
        lines += ["No findings. The twin postures did not match any probe or catalog entry.", ""]
    else:
        lines += ["| ID | Severity | Title | Assets |", "|---|---|---|---|"]
        for f in findings:
            assets = ", ".join([escape_markdown_text(asset) for asset in f["assets"][:4]]) + ("..." if len(f["assets"]) > 4 else "")
            lines.append(f"| {escape_markdown_text(f['id'])} | {escape_markdown_text(f['severity']).upper()} | {escape_markdown_text(f['title'])} | {assets} |")
        lines += [""]
        for f in findings:
            lines += [f"### {escape_markdown_text(f['id'])} - {escape_markdown_text(f['title'])}", "", f"**Severity**: {escape_markdown_text(f['severity']).upper()}  ", ""]
            lines += [escape_markdown_text(f["description"]), ""]
            if f["evidence"]:
                lines += ["**Evidence (model state):**", ""]
                lines += [f"- {markdown_code(item)}" for item in f["evidence"]]
                lines += [""]
            if f["techniques"]:
                lines += [
                    "**ATT&CK for ICS mapping**: "
                    + ", ".join(markdown_link(f"https://attack.mitre.org/techniques/{t}/", label=t) or escape_markdown_text(t) for t in f["techniques"]),
                    "",
                ]
            if f["iec62443"]:
                lines += ["**Standards**: " + "; ".join(escape_markdown_text(value) for value in f["iec62443"]), ""]
            if f["recommendation"]:
                lines += [f"**Recommendation**: {escape_markdown_text(f['recommendation'])}", ""]
            if f["detection_note"]:
                lines += [f"**Detection**: {escape_markdown_text(f['detection_note'])}", ""]
    merged = assessment.get("merged_vulns", [])
    if merged:
        lines += ["### Deduplicated vulnerabilities", ""]
        lines += [
            "The following catalog vulnerabilities matched the same symptom as a probe "
            "finding and were MERGED into it instead of being reported twice:", ""
        ]
        for m in merged:
            lines.append(
                f"- {markdown_code(m['vuln'])} merged into {', '.join(escape_markdown_text(value) for value in m['merged_into'])} "
                f"(assets: {', '.join(escape_markdown_text(value) for value in m['assets'])}) - {escape_markdown_text(m['reason'])}"
            )
        lines += [""]

    # ------------------------------------------------------ protocol posture
    protocols = assessment.get("protocol_posture", [])
    lines += ["## 5. Protocol posture (catalog)", ""]
    if not protocols:
        lines += ["No protocol catalog entry applied to this twin's declared services.", ""]
    for proto in protocols:
        warnings = proto.get("matched_warnings", [])
        lines += [
            f"### {escape_markdown_text(proto['name'])} ({escape_markdown_text(proto['protocol'])}) - assets: "
            f"{', '.join(escape_markdown_text(value) for value in proto['assets']) or 'none'}",
            "",
        ]
        if not warnings:
            lines += ["No misconfiguration from the protocol catalog matched.", ""]
        for w in warnings:
            lines += [
                f"- **{escape_markdown_text(w['id'])}** on {', '.join(escape_markdown_text(value) for value in w['assets'])}: enables "
                f"{', '.join(escape_markdown_text(value) for value in w['enables'])}"
                + (f" - {escape_markdown_text(w['note'])}" if w.get("note") else ""),
            ]
        if warnings:
            lines += [""]

    # --------------------------------------------------------- attack paths
    lines += ["## 6. Attack paths (modeled)", ""]
    ap = assessment["attack_paths"]
    if not ap["it_to_ot_direct"] and not ap["it_to_ot_via_dmz"] and not ap["to_safety"]:
        lines += ["No cross-zone attack paths were found in the twin model.", ""]
    if ap["it_to_ot_direct"]:
        lines += ["### IT to OT - DIRECT (no DMZ transit)", ""]
        for path in ap["it_to_ot_direct"]:
            lines.append(f"- {escape_markdown_text(path['from_kind'])} -> {escape_markdown_text(path['to_kind'])}: " + " -> ".join(escape_markdown_text(value) for value in path["assets"]))
            if path.get("protocols"):
                lines.append(f"  - protocols in play: {', '.join(escape_markdown_text(value) for value in path['protocols'])}")
        lines += [""]
    if ap["it_to_ot_via_dmz"]:
        lines += ["### IT to OT - via DMZ broker (verify allowlists, not a missing-DMZ finding)", ""]
        for path in ap["it_to_ot_via_dmz"]:
            lines.append(f"- {escape_markdown_text(path['from_kind'])} -> {escape_markdown_text(path['to_kind'])}: " + " -> ".join(escape_markdown_text(value) for value in path["assets"]))
        lines += [""]
    if ap["to_safety"]:
        lines += ["### Into SAFETY zone (critical)", ""]
        for path in ap["to_safety"]:
            lines.append(f"- {escape_markdown_text(path['from_kind'])} -> {escape_markdown_text(path['to_kind'])}: " + " -> ".join(escape_markdown_text(value) for value in path["assets"]))
        lines += [""]

    # ------------------------------------------------------- attack chains
    chains = assessment.get("attack_chains", [])
    lines += ["## 7. Attack chains (entry -> movement -> impact)", ""]
    if not chains:
        lines += [
            "No complete entry-to-impact chain emerged from the simulated techniques "
            "combined with the twin's allowed connections.", ""
        ]
    for chain in chains:
        lines += [f"### {escape_markdown_text(chain['name'])}", ""]
        lines += [f"- **Entry**: {escape_markdown_text(chain['entry_technique'])} on {', '.join(escape_markdown_text(value) for value in chain['entry_assets'])}"]
        if chain["movement_techniques"]:
            lines.append(
                f"- **Movement en route**: {', '.join(escape_markdown_text(value) for value in chain['movement_techniques'])}"
            )
        lines += [
            f"- **Impact**: {escape_markdown_text(chain['impact_technique'])} on {', '.join(escape_markdown_text(value) for value in chain['impact_assets'])} "
            f"({', '.join(escape_markdown_text(value) for value in chain['impact_categories']) or 'n/a'})",
            "- **Evidence (modeled)**:",
        ]
        lines += [f"  - {escape_markdown_text(e)}" for e in chain["evidence"]]
        lines += [""]

    # -------------------------------------------------- simulated techniques
    lines += ["## 8. Simulated techniques (state effects on the twin model)", ""]
    if not assessment["simulated_techniques"]:
        lines += ["No technique preconditions were met by this twin.", ""]
    for tech in assessment["simulated_techniques"]:
        lines += [
            f"### {escape_markdown_text(tech['technique_id'])} - {escape_markdown_text(tech['name'])} ({escape_markdown_text(tech['tactic'])})",
            "",
            f"- **Matched assets**: {', '.join(escape_markdown_text(value) for value in tech['matched_assets'])}",
            f"- **Impact categories**: {', '.join(escape_markdown_text(value) for value in tech['impact_categories']) or 'n/a'}",
            f"- **Detection**: {tech['detection_gaps']} gap(s) / "
            f"{len(tech['detection']) - tech['detection_gaps']} covered",
            "",
        ]
        if tech["state_deltas"]:
            lines += ["**State changes applied to the twin (reverted at run end):**", ""]
            lines += [f"- {markdown_code(delta)}" for delta in tech["state_deltas"]]
            lines += [""]
        if tech["skipped_effects"]:
            lines += ["**Effects not applicable (disclosed, not hidden):**", ""]
            lines += [f"- {escape_markdown_text(s)}" for s in tech["skipped_effects"]]
            lines += [""]
        lines += ["**Simulated procedure (grounded in the twin's service catalog):**", ""]
        lines += [f"1. {escape_markdown_text(step)}" for step in tech["simulated_steps"]]
        lines += [""]
        det_rows = [
            "| Asset | Zone | Detected | Sensors needed | Present | Missing |",
            "|---|---|---|---|---|---|",
        ]
        for d in tech["detection"]:
            det_rows.append(
                f"| {escape_markdown_text(d['asset'])} | {escape_markdown_text(d['zone'])} | {'YES' if d['detected'] else 'NO (gap)'} "
                f"| {', '.join(escape_markdown_text(value) for value in d['sensors_needed'])} "
                f"| {', '.join(escape_markdown_text(value) for value in d['sensors_available']) or 'none'} "
                f"| {', '.join(escape_markdown_text(value) for value in d['missing_sensors']) or '-'} |"
            )
        lines += det_rows
        lines += [""]
        if tech["mitigations"]:
            lines += ["**Mitigations:**", ""]
            lines += [f"- {escape_markdown_text(m)}" for m in tech["mitigations"]]
            lines += [""]
        refs = ", ".join(markdown_link(r) or escape_markdown_text(r) for r in tech["references"])
        lines += [f"**References**: {refs}", ""]

    # ------------------------------------------------------ malware pathology
    lines += ["## 9. Malware pathology comparison", ""]
    lines += [
        "Susceptibility expresses whether the TWIN POSTURES match the tactical "
        "behaviors of each family (full = all behaviors would find purchase, "
        "partial = some). Conditions inside a behavior are evaluated as a "
        "conjunction **on the same asset** where declared (`all_asset`), so "
        "susceptibility is not inflated by spreading conditions across assets. "
        "This is not an indicator of infection.",
        "",
    ]
    if assessment["malware_pathology"]:
        rows = [
            "| Profile | Year | Susceptibility | Behaviors satisfied | Impact categories |",
            "|---|---|---|---|---|",
        ]
        for m in assessment["malware_pathology"]:
            rows.append(
                f"| {escape_markdown_text(m['name'])} ({escape_markdown_text(m['id'])}) | {escape_markdown_text(m['first_seen_year'])} | **{escape_markdown_text(m['susceptibility'])}** "
                f"| {m['behaviors_satisfied']}/{m['behaviors_total']} "
                f"| {', '.join(escape_markdown_text(value) for value in m['impact_categories']) or 'n/a'} |"
            )
        lines += rows
        lines += [""]
        for m in assessment["malware_pathology"]:
            if m["susceptibility"] == "none":
                continue
            lines += [
                f"### {escape_markdown_text(m['name'])} ({escape_markdown_text(m['id'])}) - {escape_markdown_text(m['susceptibility'])} susceptibility",
                "",
                f"**Target**: {escape_markdown_text(m['target'])}",
                "",
                escape_markdown_text(m["summary"]),
                "",
            ]
            for behavior in m["behaviors"]:
                if not behavior["satisfied"]:
                    continue
                assets = ", ".join(escape_markdown_text(value) for value in behavior["matched_assets"]) or "n/a"
                conj = ", ".join(escape_markdown_text(value) for value in behavior.get("conjunction_assets", []))
                lines.append(
                    f"- **{escape_markdown_text(behavior['id'])}** (satisfied via {assets}"
                    + (f"; same-asset conjunction: {conj}" if conj else "")
                    + "): techniques "
                    + ", ".join(escape_markdown_text(value) for value in behavior["techniques"])
                    + " -> impact: "
                    + (", ".join(escape_markdown_text(value) for value in behavior["impact"]) or "n/a")
                )
            lines += [""]
            if m["detection_ideas"]:
                lines += ["**Validate your detection with:**", ""]
                lines += [f"- {escape_markdown_text(idea)}" for idea in m["detection_ideas"]]
                lines += [""]

    # ----------------------------------------------------------- purple team
    purple = assessment["purple_team"]
    lines += ["## 10. Purple-team summary (per sensor class)", ""]
    lines += [
        f"- Simulated action/asset pairs: **{escape_markdown_text(purple['simulated_actions_total'])}**",
        f"- Would be detected by declared sensors: **{escape_markdown_text(purple['would_be_detected'])}**",
        f"- Detection gaps: **{escape_markdown_text(purple['detection_gaps'])}**",
        "",
        escape_markdown_text(purple["note"]),
        "",
        "| Zone | Kind | Sensors declared |",
        "|---|---|---|",
    ]
    for zone_id, z in purple["zone_coverage"].items():
        sensors = ", ".join(escape_markdown_text(value) for value in z["sensors"]) if z["sensors"] else "**none**"
        lines.append(f"| {escape_markdown_text(zone_id)} | {escape_markdown_text(z['kind'])} | {sensors} |")
    lines += [""]

    # ------------------------------------------------------- recommendations
    lines += ["## 11. Prioritized recommendations", ""]
    if not assessment["recommendations"]:
        lines += ["No recommendations were generated for this twin.", ""]
    for i, rec in enumerate(assessment["recommendations"], start=1):
        standards = f" [{'; '.join(escape_markdown_text(value) for value in rec['standards'])}]" if rec["standards"] else ""
        lines.append(f"{i}. **({escape_markdown_text(rec['severity']).upper()})** {escape_markdown_text(rec['recommendation'])}{standards}")
    lines += [""]

    # ------------------------------------------------------- CVE intelligence
    cve = assessment.get("cve_intelligence", {})
    cve_items = cve.get("assessments", [])
    lines += ["## 12. CVE intelligence applicability", ""]
    lines += [
        f"- Curated CVE records loaded: **{escape_markdown_text(cve.get('records_loaded', 0))}**",
        f"- Asset/CVE assessments retained: **{escape_markdown_text(cve.get('assessment_count', 0))}**",
        f"- Formal CVE findings promoted: **{escape_markdown_text(cve.get('promoted_finding_count', 0))}**",
        "",
        escape_markdown_text(cve.get("promotion_policy", "")),
        "",
    ]
    if not cve_items:
        lines += ["No CVE intelligence rows matched the twin inventory with an actionable or uncertain result.", ""]
    else:
        counts = cve.get("status_counts", {})
        lines.append(
            "Applicability outcomes: "
            + ", ".join(f"{escape_markdown_text(status)}: {escape_markdown_text(count)}" for status, count in counts.items())
            + "."
        )
        lines += [
            "",
            "| CVE | Asset | Applicability | Product row(s) | Installed version | Promoted |",
            "|---|---|---|---:|---|---|",
        ]
        for item in cve_items:
            lines.append(
                f"| {escape_markdown_text(item['cve_id'])} | {escape_markdown_text(item['asset_id'])} | {escape_markdown_text(item['status'])} "
                f"| {', '.join(escape_markdown_text(row) for row in item['product_rows']) or '-'} "
                f"| {escape_markdown_text(item['version_field'])}={escape_markdown_text(item['installed_version'])} "
                f"| {'YES' if item['promotion_eligible'] else 'NO'} |"
            )
        lines += [""]
        for item in cve_items:
            lines += [
                f"### {escape_markdown_text(item['cve_id'])} on {escape_markdown_text(item['asset_id'])}",
                "",
                f"**Applicability**: {escape_markdown_text(item['status'])} — {escape_markdown_text(item['reason'])}",
                "",
                f"- Source: {markdown_code(item['source_path'])} ({escape_markdown_text(item['record_type'] or 'record type not supplied')})",
                f"- Source SHA-256: {markdown_code(item['source_sha256'])}",
                f"- Asset identity SHA-256: {markdown_code(item['identity_sha256'])}",
                (
                    "- Inventory identity: "
                    f"vendor={escape_markdown_text(item['asset_identity']['vendor'])}; "
                    f"product={escape_markdown_text(item['asset_identity']['product'])}; "
                    f"model={escape_markdown_text(item['asset_identity']['model'])}; "
                    f"hardware_revision={escape_markdown_text(item['asset_identity']['hardware_revision'])}; "
                    f"catalog_number={escape_markdown_text(item['asset_identity']['catalog_number'])}"
                ),
                f"- Installed version: {escape_markdown_text(item['version_field'])}={escape_markdown_text(item['installed_version'])}",
                (
                    "- Record review: "
                    f"status={escape_markdown_text(item['review_status'])}; "
                    f"confidence={escape_markdown_text(item['review_confidence'])}; "
                    f"automatic_applicability={escape_markdown_text(item['automatic_applicability'])}"
                ),
                f"- Product row(s): {', '.join(escape_markdown_text(row) for row in item['product_rows']) or 'n/a'}",
                f"- Source IDs: {', '.join(escape_markdown_text(value) for value in item['source_ids']) or 'n/a'}",
                "",
            ]
            if item["promotion_blockers"]:
                lines += ["**Promotion blockers:**", ""]
                lines += [f"- {escape_markdown_text(reason)}" for reason in item["promotion_blockers"]]
                lines += [""]
    lines += [
        "These are inventory-to-advisory comparisons against the declared digital twin only. "
        "POTENTIALLY_AFFECTED and UNKNOWN remain uncertainty; they are never promoted. "
        "The CSAF import/store remains a separate evidence source and its product_status "
        "values are not treated as asset-level verdicts.",
        "",
    ]

    # --------------------------------------------------------------- appendix
    audit = assessment["audit"]
    lines += ["## Appendix: audit and reproducibility", ""]
    lines += [
        f"- Audit log: {markdown_code(audit['log_file'])} - hash chain verified: "
        f"**{'yes' if audit['chain_verified'] else 'NO'}**",
        f"- Audit head hash: {markdown_code(audit['head_hash'])}",
        f"- Plan steps executed: {escape_markdown_text(audit['plan_steps'])}",
        f"- Twin state reverted cleanly: "
        f"**{'yes' if audit.get('state_reverted_cleanly') else 'NO'}**",
        f"- Tool: {escape_markdown_text(assessment['tool']['name'])} v{escape_markdown_text(assessment['tool']['version'])}, "
        f"report schema {markdown_code(assessment['report_schema'])}",
        "",
        "Re-run with: `cyber-defense-skills assess <twin.yaml> --report-dir <dir>` "
        "(short alias: `htm`).",
        "Diff against a previous run: `cyber-defense-skills diff <old-report.json> <new-report.json>`.",
        "",
    ]
    # ------------------------------------------------------- multiagent (MAS)
    mas = assessment.get("multiagent")
    if mas:
        lines += ["## Multi-agent evaluation (deterministic)", ""]
        status = mas.get("status", "unknown")
        complete = mas.get("complete", False)
        lines += [
            f"- **Status**: {escape_markdown_text(str(status))} | "
            f"**Complete**: {'yes' if complete else 'NO'}",
            "",
            "| Specialist | Disposition | Reason |",
            "|---|---|---|",
        ]
        for specialist_id, entry in sorted((mas.get("specialist_coverage") or {}).items()):
            lines.append(
                f"| {escape_markdown_text(str(specialist_id))} "
                f"| {escape_markdown_text(str(entry.get('disposition', 'unknown')))} "
                f"| {escape_markdown_text(str(entry.get('reason', '')))} |"
            )
        lines += ["", "**Claims by epistemic class**: "
                  f"observed={mas.get('counters', {}).get('claims_observed', 0)}, "
                  f"matched={mas.get('counters', {}).get('claims_matched', 0)}, "
                  f"inferred={mas.get('counters', {}).get('claims_inferred', 0)}, "
                  f"unknown={mas.get('counters', {}).get('claims_unknown', 0)} "
                  f"(total {mas.get('counters', {}).get('claims_total', 0)}, "
                  f"with evidence refs {mas.get('counters', {}).get('claims_with_refs', 0)})", ""]
        objections = mas.get("objections") or []
        if objections:
            lines += ["**Adversarial objections**:", ""]
            for objection in objections:
                lines.append(
                    f"- [{escape_markdown_text(str(objection.get('severity', '?')))}] "
                    f"{escape_markdown_text(str(objection.get('objection_type', '?')))} "
                    f"on {escape_markdown_text(str(objection.get('challenged_claim_id', '?')))}: "
                    f"{escape_markdown_text(str(objection.get('reason', '')))}"
                )
        else:
            lines += ["**Adversarial objections**: none.", ""]
        not_covered = mas.get("not_covered") or []
        if not_covered:
            lines += ["**Not covered**: " + ", ".join(escape_markdown_text(str(item)) for item in not_covered), ""]
        limitations = mas.get("limitations") or []
        if limitations:
            lines += ["**Limitations**:", ""]
            for item in limitations:
                lines.append(f"- {escape_markdown_text(str(item))}")
            lines += [""]
        lines += ["**Disclosure**: mode="
                  f"{escape_markdown_text(str((mas.get('disclosure') or {}).get('mode', '?')))}, "
                  f"intel={escape_markdown_text(str((mas.get('disclosure') or {}).get('intel_index', '?')))}, "
                  f"audit={escape_markdown_text(str((mas.get('disclosure') or {}).get('audit_status', '?')))}", ""]

    return "\n".join(lines)
