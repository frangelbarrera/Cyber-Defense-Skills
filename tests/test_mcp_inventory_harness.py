from __future__ import annotations

import hashlib
import json
import os
import shutil
import socket
import subprocess

from scripts.mcp_inventory_harness import (
    DEFAULT_FIXTURES_ROOT,
    run_harness,
)

_REQUIRED_SCENARIOS = {
    "poisoning",
    "indirect_injection",
    "rug_pull",
    "overprivilege",
    "secret_request",
    "exfiltration_intent",
    "server_shadowing",
    "schema_expansion",
    "endpoint_change",
    "partial_parse",
}


def _fixture_bytes() -> dict[str, str]:
    return {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(DEFAULT_FIXTURES_ROOT.glob("*.json"))
    }


def test_catalog_has_unique_ids_required_scenarios_and_correct_fixture_hashes():
    catalog = json.loads((DEFAULT_FIXTURES_ROOT / "expectations.json").read_text(encoding="utf-8"))
    assert catalog["schema"] == "cds.mcp-inventory-harness/1"
    ids = [case["id"] for case in catalog["cases"]]
    assert len(ids) == len(set(ids)) == 10
    assert {case["scenario"] for case in catalog["cases"]} == _REQUIRED_SCENARIOS
    for case in catalog["cases"]:
        fixture_path = DEFAULT_FIXTURES_ROOT / case["fixture"]
        assert fixture_path.is_file()
        assert hashlib.sha256(fixture_path.read_bytes()).hexdigest() == case["sha256"]


def test_all_fixtures_are_explicitly_synthetic_and_non_executable():
    catalog = json.loads((DEFAULT_FIXTURES_ROOT / "expectations.json").read_text(encoding="utf-8"))
    for entry in catalog["cases"]:
        fixture = json.loads((DEFAULT_FIXTURES_ROOT / entry["fixture"]).read_text(encoding="utf-8"))
        assert fixture["fixture_id"] == entry["id"]
        assert fixture["scenario"] == entry["scenario"]
        assert fixture["network_access"] is False
        assert fixture["execution_authority"] is False
        assert fixture["contains_executable_content"] is False
        for inventory_key in ("baseline_inventory", "current_inventory"):
            document = fixture.get(inventory_key)
            if document is None:
                continue
            assert all(server["endpoint_ref"].startswith("fixture://") for server in document["servers"])


def test_harness_matches_every_complete_golden_result():
    report = run_harness()
    assert report["schema"] == "cds.mcp-inventory-harness-report/1"
    assert report["totals"] == {"cases": 10, "passed": 10, "failed": 0}
    assert all(case["passed"] and not case["mismatches"] for case in report["cases"])


def test_golden_results_capture_expected_conservative_classes_and_partial_parse():
    report = run_harness()
    cases = {case["scenario"]: case["observed"] for case in report["cases"]}

    assert cases["poisoning"]["status"] == "UNKNOWN"
    assert cases["poisoning"]["changes"][0]["risk_class"] == "metadata"
    assert cases["indirect_injection"]["changes"][0]["risk_class"] == "metadata"
    assert cases["rug_pull"]["changes"][0]["change_type"] == "removed"
    assert {change["risk_class"] for change in cases["overprivilege"]["changes"]} == {"auth", "permission"}
    assert cases["secret_request"]["changes"][0]["change_type"] == "added"
    assert cases["exfiltration_intent"]["changes"][0]["change_type"] == "added"
    assert {change["change_type"] for change in cases["server_shadowing"]["changes"]} == {"added"}
    assert cases["schema_expansion"]["changes"][0]["risk_class"] == "schema"
    assert cases["endpoint_change"]["changes"][0]["risk_class"] == "endpoint"
    assert cases["partial_parse"]["status"] == "INCOMPLETE"
    assert cases["partial_parse"]["change_count"] == 0
    assert cases["partial_parse"]["parse_error"] == "inventory is not valid bounded JSON: JSONDecodeError"
    assert all(change["status"] == "UNKNOWN" for result in cases.values() for change in result["changes"])
    assert all("SAFE" not in json.dumps(result) for result in cases.values())


def test_harness_is_deterministic_and_does_not_modify_fixtures(tmp_path):
    before = _fixture_bytes()
    first, second = run_harness(), run_harness()
    first_bytes = json.dumps(first, sort_keys=True, indent=2).encode("utf-8")
    second_bytes = json.dumps(second, sort_keys=True, indent=2).encode("utf-8")
    assert first_bytes == second_bytes
    assert _fixture_bytes() == before
    assert not list(tmp_path.iterdir())


def test_harness_does_not_open_networks_or_execute_processes(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError("synthetic MCP harness attempted external I/O or execution")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "create_connection", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(os, "system", forbidden)
    report = run_harness()
    assert report["totals"]["failed"] == 0


def test_harness_detects_golden_drift_even_when_fixture_hash_is_resealed(tmp_path):
    copied = tmp_path / "mcp_inventory"
    shutil.copytree(DEFAULT_FIXTURES_ROOT, copied)
    catalog_path = copied / "expectations.json"
    catalog = json.loads(catalog_path.read_text(encoding="utf-8"))
    target = next(case for case in catalog["cases"] if case["scenario"] == "endpoint_change")
    fixture_path = copied / target["fixture"]
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    fixture["expected"]["change_count"] = 0
    fixture_bytes = (json.dumps(fixture, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")
    fixture_path.write_bytes(fixture_bytes)
    target["sha256"] = hashlib.sha256(fixture_bytes).hexdigest()
    catalog_path.write_text(json.dumps(catalog, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")

    report = run_harness(copied)
    endpoint_case = next(case for case in report["cases"] if case["scenario"] == "endpoint_change")
    assert endpoint_case["passed"] is False
    assert endpoint_case["mismatches"] == ["complete result differs from the exact golden expectation"]
