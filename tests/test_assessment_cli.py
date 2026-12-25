import json

import pytest

from engine.assessment_manifest import (
    AssessmentManifestError,
    verify_manifest_digest,
    verify_report_integrity,
)
from scripts import run_read_only_assessment


def test_read_only_assessment_cli_outputs_evidence(monkeypatch, capsys, water_twin, tmp_path):
    twin_path = tmp_path / "fixture.yaml"
    twin_path.write_text("fixture: supplied to monkeypatched loader\n", encoding="utf-8")
    monkeypatch.setattr(run_read_only_assessment, "load_twin", lambda _path: water_twin)
    code = run_read_only_assessment.main(["--twin", str(twin_path)])
    output = json.loads(capsys.readouterr().out)
    assert code == 0
    assert output["status"] in {"completed", "inconclusive"}
    assert output["terminal_reached"] is True
    manifest = output["assessment_manifest"]
    assert manifest["schema"] == "cyber-defense-skills.assessment-manifest"
    assert manifest["execution"]["mode"] == "offline_read_only_simulation"
    assert manifest["inputs"][0]["role"] == "simulation_twin"
    assert manifest["inputs"][0]["sha256"]
    assert verify_manifest_digest(manifest) is True
    assert verify_report_integrity(output) is True


def test_assessment_cli_writes_separate_manifest_file(monkeypatch, water_twin, tmp_path):
    twin_path = tmp_path / "lab.yaml"
    twin_path.write_text("simulation: true\n", encoding="utf-8")
    report_path = tmp_path / "report.json"
    manifest_path = tmp_path / "manifest.json"
    monkeypatch.setattr(run_read_only_assessment, "load_twin", lambda _path: water_twin)

    code = run_read_only_assessment.main([
        "--twin", str(twin_path),
        "--output", str(report_path),
        "--manifest-output", str(manifest_path),
    ])

    report = json.loads(report_path.read_text(encoding="utf-8"))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert code == 0
    assert manifest == report["assessment_manifest"]
    assert verify_manifest_digest(manifest) is True
    assert verify_report_integrity(report) is True


def test_assessment_cli_fails_when_input_changes_during_execution(monkeypatch, water_twin, tmp_path):
    twin_path = tmp_path / "lab.yaml"
    twin_path.write_text("simulation: true\n", encoding="utf-8")

    def load_and_change(_path):
        twin_path.write_text("simulation: false\n", encoding="utf-8")
        return water_twin

    monkeypatch.setattr(run_read_only_assessment, "load_twin", load_and_change)
    with pytest.raises(AssessmentManifestError, match="inputs changed during execution"):
        run_read_only_assessment.main(["--twin", str(twin_path)])


def test_assessment_cli_refuses_to_overwrite_input(monkeypatch, water_twin, tmp_path):
    twin_path = tmp_path / "lab.yaml"
    twin_path.write_text("simulation: true\n", encoding="utf-8")
    monkeypatch.setattr(run_read_only_assessment, "load_twin", lambda _path: water_twin)

    with pytest.raises(AssessmentManifestError, match="must not overwrite"):
        run_read_only_assessment.main([
            "--twin", str(twin_path), "--output", str(twin_path)
        ])



def test_assessment_manifest_fingerprints_telemetry_and_detection_rules(monkeypatch, water_twin, tmp_path):
    twin_path = tmp_path / "lab.yaml"
    twin_path.write_text("simulation: true\n", encoding="utf-8")
    telemetry_path = tmp_path / "events.jsonl"
    telemetry_path.write_text(
        json.dumps({"event": "request", "protocol": "modbus-tcp", "function_code": 3}) + "\n",
        encoding="utf-8",
    )
    rules_path = tmp_path / "rules.json"
    rules_path.write_text(json.dumps({
        "version": 1,
        "rules": [{"id": "alert-rule", "signature": "test alert", "technique_id": "T0836"}],
    }), encoding="utf-8")
    output_path = tmp_path / "report.json"
    monkeypatch.setattr(run_read_only_assessment, "load_twin", lambda _path: water_twin)

    code = run_read_only_assessment.main([
        "--twin", str(twin_path),
        "--telemetry-jsonl", str(telemetry_path),
        "--detection-rules", str(rules_path),
        "--output", str(output_path),
    ])

    report = json.loads(output_path.read_text(encoding="utf-8"))
    manifest = report["assessment_manifest"]
    assert code == 0
    assert [item["role"] for item in manifest["inputs"]] == [
        "simulation_twin", "offline_telemetry", "detection_rules"
    ]
    assert manifest["execution"]["telemetry_supplied"] is True
    assert verify_manifest_digest(manifest) is True
