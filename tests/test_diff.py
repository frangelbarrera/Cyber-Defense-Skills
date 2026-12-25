"""Assessment diff tests."""

from __future__ import annotations

import json

import pytest

from engine.orchestrator.agent import Orchestrator
from engine.reporting.diff import (
    diff_assessments,
    load_assessment,
    render_diff_console,
    render_diff_markdown,
)


def _run(twin, kb, tmp_path, name):
    orchestrator = Orchestrator(twin=twin, kb=kb, report_dir=tmp_path / name)
    return orchestrator.run()


def test_diff_identical_runs_reports_no_changes(water_twin, knowledge, tmp_path):
    _run(water_twin, knowledge, tmp_path, "run1")
    # second run into a different dir (identical twin/kb)
    _run(water_twin, knowledge, tmp_path, "run2")
    old = load_assessment(tmp_path / "run1" / "report.json")
    new = load_assessment(tmp_path / "run2" / "report.json")
    diff = diff_assessments(old, new)
    assert diff.has_changes is False
    assert "no changes detected" in render_diff_console(diff)


def test_diff_detects_added_and_removed_findings(water_twin, knowledge, tmp_path):
    _run(water_twin, knowledge, tmp_path, "run1")
    old = load_assessment(tmp_path / "run1" / "report.json")
    # simulate a remediation: remove a finding from the "new" report
    new = json.loads(json.dumps(old))
    new["findings"] = [f for f in new["findings"] if not f["id"].startswith("P-CONF-001")]
    new["executive_summary"]["total_findings"] = len(new["findings"])
    diff = diff_assessments(old, new)
    assert any(f["id"].startswith("P-CONF-001") for f in diff.findings_removed)
    assert not diff.findings_added
    md = render_diff_markdown(diff)
    assert "Findings resolved" in md


def test_diff_detects_severity_change(water_twin, knowledge, tmp_path):
    old = {"report_schema": "cyber-defense-skills.v0.2",
           "generated_at": "t1", "findings": [
               {"id": "P-NET-002", "title": "x", "severity": "critical"}],
           "executive_summary": {}}
    new = json.loads(json.dumps(old))
    new["generated_at"] = "t2"
    new["findings"][0]["severity"] = "medium"
    diff = diff_assessments(old, new)
    assert diff.findings_severity_changed == [
        {"id": "P-NET-002", "old": "critical", "new": "medium"}
    ]
    assert diff.has_changes


def test_diff_rejects_different_twins(water_twin, knowledge, tmp_path):
    old = {"report_schema": "x", "scope": {"twin": {"id": "a"}}, "findings": [],
           "executive_summary": {}}
    new = {"report_schema": "x", "scope": {"twin": {"id": "b"}}, "findings": [],
           "executive_summary": {}}
    with pytest.raises(ValueError, match="different twins"):
        diff_assessments(old, new)


def test_load_assessment_rejects_non_assessment_json(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({"hello": "world"}))
    with pytest.raises(ValueError, match="not a Cyber Defense Skills assessment"):
        load_assessment(bad)
