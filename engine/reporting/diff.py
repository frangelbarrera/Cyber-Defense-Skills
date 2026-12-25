"""Diff two assessment reports (same twin, different runs).

An auditor's real question is "what changed since the last run?": new or
resolved findings, severity drift, new/removed simulated techniques,
malware susceptibility shifts, path and chain count changes. The diff is
pure JSON-to-JSON comparison - no twin reload required.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from engine.reporting.escaping import escape_markdown_text, markdown_code

_MAX_REPORT_BYTES = 50 * 1024 * 1024


@dataclass
class AssessmentDiff:
    old_generated_at: str = ""
    new_generated_at: str = ""
    twin_old: str = ""
    twin_new: str = ""
    findings_added: list[dict[str, Any]] = field(default_factory=list)
    findings_removed: list[dict[str, Any]] = field(default_factory=list)
    findings_severity_changed: list[dict[str, Any]] = field(default_factory=list)
    techniques_added: list[str] = field(default_factory=list)
    techniques_removed: list[str] = field(default_factory=list)
    malware_changed: list[dict[str, Any]] = field(default_factory=list)
    counters: list[dict[str, Any]] = field(default_factory=list)

    @property
    def has_changes(self) -> bool:
        return bool(
            self.findings_added
            or self.findings_removed
            or self.findings_severity_changed
            or self.techniques_added
            or self.techniques_removed
            or self.malware_changed
            or any(c["delta"] != 0 for c in self.counters)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "old_generated_at": self.old_generated_at,
            "new_generated_at": self.new_generated_at,
            "twin_old": self.twin_old,
            "twin_new": self.twin_new,
            "findings_added": self.findings_added,
            "findings_removed": self.findings_removed,
            "findings_severity_changed": self.findings_severity_changed,
            "techniques_added": self.techniques_added,
            "techniques_removed": self.techniques_removed,
            "malware_changed": self.malware_changed,
            "counters": self.counters,
            "has_changes": self.has_changes,
        }


def load_assessment(path: str | Path) -> dict[str, Any]:
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(f"assessment report not found: {path}")
    if path.stat().st_size > _MAX_REPORT_BYTES:
        raise ValueError(f"{path}: assessment report exceeds the {_MAX_REPORT_BYTES}-byte limit")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"{path}: invalid assessment report JSON: {exc}") from exc
    if "report_schema" not in data or "executive_summary" not in data:
        raise ValueError(f"{path}: not a Cyber Defense Skills assessment report")
    return data


def diff_assessments(old: dict[str, Any], new: dict[str, Any]) -> AssessmentDiff:
    d = AssessmentDiff(
        old_generated_at=old.get("generated_at", ""),
        new_generated_at=new.get("generated_at", ""),
        twin_old=old.get("scope", {}).get("twin", {}).get("id", ""),
        twin_new=new.get("scope", {}).get("twin", {}).get("id", ""),
    )
    if d.twin_old and d.twin_new and d.twin_old != d.twin_new:
        raise ValueError(
            f"cannot diff assessments of different twins: '{d.twin_old}' vs '{d.twin_new}'"
        )
    old_findings = {f["id"]: f for f in old.get("findings", [])}
    new_findings = {f["id"]: f for f in new.get("findings", [])}
    for fid, f in new_findings.items():
        if fid not in old_findings:
            d.findings_added.append({"id": fid, "title": f["title"], "severity": f["severity"]})
        elif old_findings[fid]["severity"] != f["severity"]:
            d.findings_severity_changed.append(
                {"id": fid, "old": old_findings[fid]["severity"], "new": f["severity"]}
            )
    for fid, f in old_findings.items():
        if fid not in new_findings:
            d.findings_removed.append({"id": fid, "title": f["title"], "severity": f["severity"]})

    old_techs = {t["technique_id"] for t in old.get("simulated_techniques", [])}
    new_techs = {t["technique_id"] for t in new.get("simulated_techniques", [])}
    d.techniques_added = sorted(new_techs - old_techs)
    d.techniques_removed = sorted(old_techs - new_techs)

    old_malware = {m["id"]: m["susceptibility"] for m in old.get("malware_pathology", [])}
    new_malware = {m["id"]: m["susceptibility"] for m in new.get("malware_pathology", [])}
    for mid in sorted(set(old_malware) & set(new_malware)):
        if old_malware[mid] != new_malware[mid]:
            d.malware_changed.append(
                {"profile": mid, "old": old_malware[mid], "new": new_malware[mid]}
            )

    old_sum = old.get("executive_summary", {})
    new_sum = new.get("executive_summary", {})
    counter_keys = (
        "total_findings",
        "attack_paths_it_to_ot_direct",
        "attack_paths_it_to_ot_via_dmz",
        "attack_paths_to_safety",
        "attack_chains",
        "techniques_simulated",
        "state_effects_applied",
        "detection_gaps",
        "malware_susceptible",
    )
    for key in counter_keys:
        before = old_sum.get(key, 0)
        after = new_sum.get(key, 0)
        d.counters.append({"metric": key, "old": before, "new": after, "delta": after - before})
    return d


def render_diff_markdown(diff: AssessmentDiff) -> str:
    lines = [
        "# Cyber Defense Skills - Assessment diff",
        "",
        f"- Old run: {escape_markdown_text(diff.old_generated_at or 'n/a')} (twin {markdown_code(diff.twin_old)})",
        f"- New run: {escape_markdown_text(diff.new_generated_at or 'n/a')} (twin {markdown_code(diff.twin_new)})",
        "",
    ]
    if not diff.has_changes:
        lines += ["**No changes detected between the two runs.**", ""]
        return "\n".join(lines)

    lines += ["## Counter changes", "", "| Metric | Old | New | Delta |", "|---|---|---|---|"]
    for c in diff.counters:
        lines.append(f"| {escape_markdown_text(c['metric'])} | {escape_markdown_text(c['old'])} | {escape_markdown_text(c['new'])} | {escape_markdown_text(c['delta'])} |")
    lines += [""]
    for key, title in (
        ("findings_added", "Findings added"),
        ("findings_removed", "Findings resolved (removed)"),
        ("findings_severity_changed", "Severity changed"),
    ):
        items = getattr(diff, key)
        if items:
            lines += [f"## {title}", ""]
            for item in items:
                if key == "findings_severity_changed":
                    lines.append(f"- {markdown_code(item['id'])}: {escape_markdown_text(item['old'])} -> {escape_markdown_text(item['new'])}")
                else:
                    lines.append(f"- {markdown_code(item['id'])} ({escape_markdown_text(item['severity']).upper()}): {escape_markdown_text(item['title'])}")
            lines += [""]
    if diff.techniques_added:
        lines += ["## Techniques simulated for the first time", ""]
        lines += [f"- {escape_markdown_text(t)}" for t in diff.techniques_added] + [""]
    if diff.techniques_removed:
        lines += ["## Techniques no longer applicable", ""]
        lines += [f"- {escape_markdown_text(t)}" for t in diff.techniques_removed] + [""]
    if diff.malware_changed:
        lines += ["## Malware susceptibility changed", ""]
        for item in diff.malware_changed:
            lines.append(f"- {markdown_code(item['profile'])}: {escape_markdown_text(item['old'])} -> {escape_markdown_text(item['new'])}")
        lines += [""]
    return "\n".join(lines)


def render_diff_console(diff: AssessmentDiff) -> str:
    out = []
    out.append(f"old: {diff.old_generated_at or 'n/a'} ({diff.twin_old})")
    out.append(f"new: {diff.new_generated_at or 'n/a'} ({diff.twin_new})")
    if not diff.has_changes:
        out.append("no changes detected")
        return "\n".join(out)
    for c in diff.counters:
        if c["delta"]:
            out.append(f"{c['metric']}: {c['old']} -> {c['new']} ({c['delta']:+d})")
    if diff.findings_added:
        out.append(f"findings added: {len(diff.findings_added)}")
        for item in diff.findings_added:
            out.append(f"  + {item['id']} ({item['severity']}): {item['title']}")
    if diff.findings_removed:
        out.append(f"findings resolved: {len(diff.findings_removed)}")
        for item in diff.findings_removed:
            out.append(f"  - {item['id']}: {item['title']}")
    if diff.findings_severity_changed:
        out.append("severity changed:")
        for item in diff.findings_severity_changed:
            out.append(f"  ~ {item['id']}: {item['old']} -> {item['new']}")
    if diff.techniques_added:
        out.append(f"techniques added: {', '.join(diff.techniques_added)}")
    if diff.techniques_removed:
        out.append(f"techniques removed: {', '.join(diff.techniques_removed)}")
    if diff.malware_changed:
        for item in diff.malware_changed:
            out.append(f"malware {item['profile']}: {item['old']} -> {item['new']}")
    return "\n".join(out)
