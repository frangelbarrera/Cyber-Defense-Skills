from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WATER = ROOT / "twin" / "labs" / "water_treatment_lab.yaml"
MINIMAL = ROOT / "twin" / "labs" / "minimal_lab.yaml"
SCENARIO = ROOT / "knowledge" / "scenarios" / "modbus-observation.yaml"
SAMPLE_REPORT = ROOT / "examples" / "sample-report" / "report.json"


def cli(*args):
    # Hermetic subprocess environment: the assessment manifest records the
    # runner identity from the ambient GITHUB_SHA when present (an engine
    # provenance feature, engine/assessment_manifest.py), but the packaged
    # sample was generated without it. On a GitHub Actions runner GITHUB_SHA
    # is always set, so without this strip the freshness guard would compare
    # a manifest with git_commit=<sha> against the committed null (plus the
    # report_size_bytes the larger file propagates into the audit log) and
    # report a false drift on every CI leg. Runner identity is not engine
    # output; the guard contract stays: timestamps and audit hashes are the
    # volatile parts, every other byte must match.
    env = {k: v for k, v in os.environ.items() if k != "GITHUB_SHA"}
    return subprocess.run(  # noqa: S603  controlled subprocess.run([sys.executable, ...]) invoking the project's own CLI/pip/pytest in tests; no shell, argv is fixed
        [sys.executable, "-m", "ui.cli", *map(str, args)], cwd=ROOT,
        check=False, capture_output=True, text=True, timeout=120, env=env)


def test_labs_knowledge_and_twin():
    assert cli("labs", "list").returncode == 0
    assert cli("knowledge").returncode == 0
    assert cli("twin", "validate", WATER).returncode == 0


def test_safety_check():
    result = cli("safety-check")
    assert result.returncode == 0, result.stderr


def test_labs_show_outputs_twin_summary():
    result = cli("labs", "show", WATER, "--full")
    assert result.returncode == 0, result.stderr
    summary = json.loads(result.stdout)
    assert summary["simulation"] is True
    plain = cli("labs", "show", WATER)
    assert plain.returncode == 0
    assert "simulation=True" in plain.stdout


def test_twin_show_outputs_json_summary():
    result = cli("twin", "show", MINIMAL)
    assert result.returncode == 0, result.stderr
    summary = json.loads(result.stdout)
    assert summary["assets"] >= 1


def test_diff_reports_no_changes_for_identical_reports():
    result = cli("diff", SAMPLE_REPORT, SAMPLE_REPORT)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "no changes detected" in result.stdout.lower()


def test_cli_error_exit_codes(tmp_path):
    # A twin without simulation:true is rejected with exit code 4.
    hostile = tmp_path / "not-a-twin.yaml"
    hostile.write_text("meta: {name: prod, simulation: false}\nzones: []\nassets: []\n",
                       encoding="utf-8")
    assert cli("twin", "validate", hostile).returncode == 4
    # Missing input files also exit 4 (handled domain errors, not tracebacks).
    assert cli("labs", "list", "--labs-dir", tmp_path / "nope").returncode == 4
    assert cli("lab-check", tmp_path / "missing.jsonl", "--twin", WATER).returncode == 4


def test_scenario_validate_run_persists_chains(tmp_path):
    valid = cli("scenario", "validate", SCENARIO)
    assert valid.returncode == 0, valid.stderr
    out = tmp_path / "scenario"
    result = cli("scenario", "run", SCENARIO, "--twin", WATER, "--report-dir", out)
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads((out / "scenario-report.json").read_text())
    assert report["terminal_reached"] and report["recovery_succeeded"]
    assert report["audit"]["verified"] and report["evidence_store"]["verified"]
    assert report["close_failures"] == []
    assert len(report["evidence"]) == 2


def test_assessment_smoke(tmp_path):
    result = cli("assess", WATER, "--report-dir", tmp_path / "assess")
    assert result.returncode == 0, result.stdout + result.stderr
    assert (tmp_path / "assess" / "audit-log.jsonl").exists()


def test_assessment_fail_on_gate_returns_exit_code_two(tmp_path):
    # --fail-on high must exit 2 when the run produces high-severity findings
    # (the water lab does); this pins the documented exit-code contract.
    result = cli("assess", WATER, "--report-dir", tmp_path / "assess-gate",
                 "--fail-on", "high")
    assert result.returncode == 2, result.stdout + result.stderr
    assert "Assessment complete" in result.stdout


_SAMPLE_FILES = ("report.md", "report.json", "audit-log.jsonl")
_VOLATILE_JSON_KEYS = {"started_at", "finished_at", "generated_at", "created_at", "timestamp", "python_version", "report_size_bytes"}


def _strip_volatile_json(value):
    if isinstance(value, dict):
        return {k: _strip_volatile_json(v) for k, v in value.items()
                if k not in _VOLATILE_JSON_KEYS}
    if isinstance(value, list):
        return [_strip_volatile_json(item) for item in value]
    if isinstance(value, str):
        # audit-chain hashes and report digests are content-derived and
        # volatile once timestamps change; absolute paths embed the report dir
        value = re.sub(r"[0-9a-f]{64}", "<hash>", value)
        if value.startswith("/") and len(value) > 1:
            value = "<path>"
        return value
    return value


def _normalize_report_text(name: str, text: str) -> str:
    """Normalize the deterministic content of a generated report.

    Timestamps and audit-chain hashes are volatile by design; every other
    byte - rule text, scopes, sections, escaping - must match the current
    engine output. (#98 freshness guard)
    """
    if name in ("report.json", "audit-log.jsonl"):
        import json as _json
        if name == "audit-log.jsonl":
            records = [_strip_volatile_json(_json.loads(line))
                       for line in text.splitlines() if line.strip()]
            records = [{k: v for k, v in record.items()
                        if k not in {"ts", "hash", "prev_hash"}}
                       for record in records]
        else:
            records = _strip_volatile_json(_json.loads(text))
        return _json.dumps(records, sort_keys=True)
    # report.md: mask hex64 audit hashes and (backslash-escaped) ISO-8601
    # timestamps. The escaped-timestamp pattern is assembled without literal
    # bracket+letter adjacencies (tool-pipeline display mangling).
    bs = chr(92)
    hash_masked = re.sub(r"[0-9a-f]{64}", "<hash>", text)
    ts_pattern = (
        "[0-9" + bs + "]{4}[-" + bs + "]{1,2}[0-9" + bs + "]{2}"
        "[-" + bs + "]{1,2}[0-9" + bs + "]{2}T"
        "[0-9" + bs + "]{2}:[0-9" + bs + "]{2}:[0-9" + bs + "]{2}"
        "[.0-9" + bs + "+:Z]*"
    )
    return re.sub(ts_pattern, "<ts>", hash_masked)


def test_sample_report_matches_current_engine_output(tmp_path):
    """#98: the packaged sample report must be exactly what the current
    engine produces for the same twin - regenerated and content-compared,
    never hand-edited or left to drift."""
    result = cli("assess", "twin/labs/water_treatment_lab.yaml",
                 "--report-dir", str(tmp_path))
    assert result.returncode == 0, result.stdout + result.stderr
    sample = ROOT / "examples" / "sample-report"
    for name in _SAMPLE_FILES:
        fresh = _normalize_report_text(name, (tmp_path / name).read_text(encoding="utf-8"))
        committed = _normalize_report_text(name, (sample / name).read_text(encoding="utf-8"))
        assert fresh == committed, (
            f"examples/sample-report/{name} drifted from current engine output; "
            "regenerate it (cyber-defense-skills assess twin/labs/water_treatment_lab.yaml --report-dir)"
        )
