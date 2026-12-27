from engine.operations.indicators import analyze_hash, analyze_url
from integrations.live_tool_catalog import list_live_tool_catalog, plan_live_operation


def test_live_catalog_is_descriptive_and_bounded() -> None:
    result = list_live_tool_catalog(query="malware")
    assert result["schema"] == "cds.live-tool-catalog/1"
    assert result["execution"] == "not_performed"
    assert any(item["id"] == "virustotal-hash" for item in result["tools"])
    assert all(item["implemented"] is True for item in result["tools"] if item["id"] == "virustotal-hash")


def test_reviewed_tool_creates_exact_approval_plan() -> None:
    result = plan_live_operation(
        "nmap-safe-profile",
        scope={"scope_id": "test", "mode": "read-only"},
        target={"host": "192.0.2.10", "ports": [443]},
    )
    assert result["status"] == "approval_required"
    assert result["authorization_payload"]["adapter"] == "nmap-safe-profile"
    assert result["execution"] == "not_performed"


def test_unimplemented_provider_cannot_be_planned_for_execution() -> None:
    result = plan_live_operation(
        "hosted-intelligence",
        scope={"scope_id": "test", "mode": "read-only"},
        target={"hash": "a" * 64},
    )
    assert result["status"] == "blocked"
    assert result["execution"] == "not_performed"



def test_virustotal_hash_requires_approval_and_remains_read_only() -> None:
    result = plan_live_operation(
        "virustotal-hash",
        scope={"scope_id": "test", "mode": "read-only"},
        target={"hash": "a" * 64},
    )
    assert result["status"] == "approval_required"
    assert result["authorization_payload"]["adapter"] == "virustotal-hash"
    assert result["uploads_data"] is False
    assert result["mutates_target"] is False
    assert result["execution"] == "not_performed"

def test_hash_analysis_never_claims_benign_without_source() -> None:
    result = analyze_hash("a" * 64)
    assert result["algorithm"] == "sha256"
    assert result["verdict"] == "unknown"
    assert result["network_access"] is False
    assert result["sample_executed"] is False


def test_url_analysis_is_parse_only() -> None:
    result = analyze_url("https://example.test/path?q=1")
    assert result["verdict"] == "unknown"
    assert result["network_access"] is False
    assert result["dns_resolved"] is False
    assert result["redirects_followed"] is False


def test_url_analysis_marks_userinfo_and_http() -> None:
    result = analyze_url("http://user:secret@192.0.2.1:8080/login")
    assert "userinfo_present" in result["flags"]
    assert "cleartext_http" in result["flags"]
    assert "ip_literal" in result["flags"]
    assert result["verdict"] == "suspicious"
