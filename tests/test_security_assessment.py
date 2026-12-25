from __future__ import annotations

import pytest

from engine.security_assessment import (
    AssessmentInputError,
    SecurityAssessmentEngine,
    assess_tcp_discovery,
    list_assessment_capabilities,
)


def _scan(results=None, *, truncated=False):
    return {
        "status": "ok",
        "results": results or [],
        "counts": {"open": 0, "closed": 0, "timeout": 0},
        "truncated": truncated,
        "addresses_considered": 1,
        "ports_considered": 1,
    }


def test_open_tcp_endpoint_becomes_observation_not_vulnerability():
    report = assess_tcp_discovery(_scan([
        {"host": "192.0.2.10", "port": 443, "state": "open"},
    ]))

    assert report["schema"] == "cds.security-assessment/1"
    assert report["status"] == "observations_available"
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    assert finding["rule_id"] == "network.tcp-exposure"
    assert finding["severity"] == "info"
    assert finding["status"] == "observed"
    assert finding["asset"] == {
        "identity": "192.0.2.10", "port": 443, "protocol": "tcp"
    }
    assert "not proof of a vulnerability" in finding["limitations"][0]
    assert report["coverage"]["vulnerability_applicability"] == "not_assessed"


def test_closed_or_timeout_only_results_are_inconclusive_not_clean():
    report = assess_tcp_discovery(_scan([
        {"host": "192.0.2.10", "port": 22, "state": "closed"},
        {"host": "192.0.2.10", "port": 23, "state": "timeout"},
    ]))

    assert report["status"] == "inconclusive"
    assert report["findings"] == []
    assert report["coverage"]["closed"] == 1
    assert report["coverage"]["timeout"] == 1
    assert report["unknowns"]
    assert not any("clean" in item.casefold() for item in report["unknowns"])


def test_truncated_collection_is_never_reported_complete():
    report = assess_tcp_discovery(_scan([
        {"host": "192.0.2.10", "port": 443, "state": "open"},
    ], truncated=True))

    assert report["status"] == "partial"
    assert report["coverage"]["truncated"] is True


@pytest.mark.parametrize("bad_result", [
    {"host": "", "port": 80, "state": "open"},
    {"host": "host", "port": True, "state": "open"},
    {"host": "host", "port": 70000, "state": "open"},
    {"host": "host", "port": 80, "state": "unknown"},
    {"host": "host", "port": 80, "state": ["open"]},
    ["not", "an", "object"],
])
def test_malformed_endpoint_evidence_is_rejected(bad_result):
    with pytest.raises(AssessmentInputError):
        assess_tcp_discovery(_scan([bad_result]))


def test_invalid_scan_envelope_and_oversized_result_are_rejected():
    with pytest.raises(AssessmentInputError):
        assess_tcp_discovery({"status": "error", "results": []})
    with pytest.raises(AssessmentInputError):
        assess_tcp_discovery(_scan([{"host": "h", "port": 80, "state": "closed"}] * 16_385))
    malformed_truncation = _scan()
    malformed_truncation["truncated"] = "false"
    with pytest.raises(AssessmentInputError):
        assess_tcp_discovery(malformed_truncation)


def test_assessment_plugin_ids_must_be_unique():
    class DuplicatePlugin:
        plugin_id = "network.tcp-exposure"
        evidence_kind = "other"

        def evaluate(self, evidence):
            return []

    with pytest.raises(ValueError, match="unique"):
        SecurityAssessmentEngine(plugins=(DuplicatePlugin(), DuplicatePlugin()))


def test_capability_registry_separates_live_support_from_missing_engines():
    result = list_assessment_capabilities()

    assert result["schema"] == "cds.assessment-capabilities/1"
    assert [item["plugin_id"] for item in result["implemented"]] == ["network.tcp-exposure"]
    assert "general-host-vulnerability-scanning" in result["not_implemented"]
    assert "malware-detection-engine" in result["not_implemented"]
    assert result["safety"]["assessment_engine_performs_network_io"] is False
