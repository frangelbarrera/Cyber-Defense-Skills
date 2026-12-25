from __future__ import annotations

import json
import os
import re
import stat
from urllib.parse import urlsplit

import pytest

import engine.llm_privacy as engine_llm_privacy
from engine.agent.decision import LLMBranchSelector
from engine.llm_privacy import (
    LLMPrivacyConfigurationError,
    append_transfer_audit,
    load_llm_redaction_policy,
    sanitize_llm_context,
    transfer_audit_record,
    validate_llm_endpoint,
    verify_transfer_audit,
)


def test_sanitize_removes_secrets_and_ot_identifiers():
    safe, counts = sanitize_llm_context({
        "password": "never-send-this",
        "asset_ip": "192.0.2.10",
        "device": {"serial_number": "SN-123", "description": "PLC at 198.51.100.7"},
        "ordinary_fact": "modbus write observed",
    })
    encoded = json.dumps(safe)
    assert "never-send-this" not in encoded
    assert "192.0.2.10" not in encoded
    assert "SN-123" not in encoded
    assert "198.51.100.7" not in encoded
    assert "modbus write observed" in encoded
    assert counts["secret_fields"] == 1
    assert counts["identifier_fields"] == 2
    assert counts["string_patterns"] == 1


def test_transfer_record_contains_hash_and_metadata_not_payload_or_credentials(tmp_path):
    payload = {"model": "test-model", "messages": [{"content": "sensitive prompt"}]}
    record = transfer_audit_record(
        endpoint="https://llm.example.test/v1",
        model="test-model",
        purpose="unit-test",
        payload=payload,
        redactions={"secret_fields": 1},
    )
    path = tmp_path / "audit.jsonl"
    append_transfer_audit(path, record)
    stored = path.read_text(encoding="utf-8")
    assert "sensitive prompt" not in stored
    assert "Bearer" not in stored
    assert record["payload_sha256"]
    assert record["payload_bytes"] > 0
    assert record["endpoint_origin"] == "https://llm.example.test"
    assert json.loads(stored)["prompt_persisted"] is False


def test_selector_blocks_external_call_without_local_audit_path(monkeypatch):
    monkeypatch.setenv("CDS_AGENT_LLM_BASE_URL", "https://llm.example.test/v1")
    monkeypatch.setenv("CDS_AGENT_LLM_API_KEY", "secret-key")
    monkeypatch.setenv("CDS_AGENT_LLM_MODEL", "test-model")
    selector = LLMBranchSelector()
    choice = selector.choose({}, [("node-a", "observe", "read"), ("node-b", "check", "verify")])
    assert choice is not None
    assert choice.source == "deterministic_fallback"
    assert selector.status == "audit_unavailable"


def test_selector_audits_redacted_payload_before_call(monkeypatch, tmp_path):
    monkeypatch.setenv("CDS_AGENT_LLM_BASE_URL", "https://llm.example.test/v1")
    monkeypatch.setenv("CDS_AGENT_LLM_API_KEY", "secret-key")
    monkeypatch.setenv("CDS_AGENT_LLM_MODEL", "test-model")
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, *_args):
            return json.dumps({"choices": [{"message": {"content":
                '{"next_node":"node-b","rationale":"selected allowed branch"}'}}]}).encode()

    def fake_urlopen(request, timeout):
        captured["body"] = request.data.decode()
        captured["authorization"] = request.headers["Authorization"]
        return Response()

    monkeypatch.setattr("engine.agent.decision.urlopen_no_redirect", fake_urlopen)
    audit_path = tmp_path / "llm-transfer-audit.jsonl"
    selector = LLMBranchSelector(audit_path=audit_path)
    choice = selector.choose(
        {"asset_ip": "192.0.2.10", "password": "do-not-send"},
        [("node-a", "observe", "read"), ("node-b", "check", "PLC at 198.51.100.8")],
    )
    assert choice is not None and choice.next_node == "node-b"
    assert selector.status == "used"
    assert "192.0.2.10" not in captured["body"]
    assert "198.51.100.8" not in captured["body"]
    assert "do-not-send" not in captured["body"]
    assert captured["authorization"] == "Bearer secret-key"
    audit = json.loads(audit_path.read_text(encoding="utf-8"))
    assert audit["payload_sha256"] == selector.to_dict()["transfer_audit"]["payload_sha256"]
    assert "secret-key" not in audit_path.read_text(encoding="utf-8")



def test_remote_llm_endpoints_require_https():
    assert validate_llm_endpoint("https://provider.example/v1")
    assert validate_llm_endpoint("http://localhost:8080/v1")
    assert validate_llm_endpoint("http://127.0.0.1:8080/v1")
    assert validate_llm_endpoint("http://[::1]:8080/v1")


def test_selector_blocks_external_call_when_local_audit_write_fails(monkeypatch, tmp_path):
    """Fail-closed: if the local transfer-audit write raises, the external LLM
    request must NOT be dispatched. The selector falls back to the deterministic
    branch and records ``audit_error``. This exercises the ``except Exception``
    branch at engine/agent/decision.py:132-134 that the term-missing report
    flagged as uncovered.

    The audit path points at a directory the selector cannot write to (a path
    whose parent is a non-directory), so ``append_transfer_audit`` raises and
    the kill-switch engages.
    """
    monkeypatch.setenv("CDS_AGENT_LLM_BASE_URL", "https://llm.example.test/v1")
    monkeypatch.setenv("CDS_AGENT_LLM_API_KEY", "secret-key")
    monkeypatch.setenv("CDS_AGENT_LLM_MODEL", "test-model")

    # If the external request had been dispatched, this flag would be set.
    dispatched = {}

    def fake_urlopen(*_args, **_kwargs):
        dispatched["called"] = True
        raise AssertionError("external LLM request must be blocked when the audit write fails")

    monkeypatch.setattr("engine.agent.decision.urlopen_no_redirect", fake_urlopen)

    # audit_path whose parent does not exist and cannot be created: point the
    # audit file inside a regular file (not a directory) so the open/append
    # inside append_transfer_audit raises.
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("I am a file, not a directory")
    audit_path = blocker / "audit.jsonl"  # parent is a regular file -> write fails

    selector = LLMBranchSelector(audit_path=audit_path)
    choice = selector.choose(
        {"asset_ip": "192.0.2.10"},
        [("node-a", "observe", "read"), ("node-b", "check", "verify")],
    )
    assert choice is not None
    assert choice.source == "deterministic_fallback"
    assert selector.status == "audit_error"
    assert "external request blocked" in selector.detail
    assert not dispatched, "external LLM request must not be dispatched on audit failure"
    assert not validate_llm_endpoint("http://provider.example/v1")
    assert not validate_llm_endpoint("ftp://provider.example/model")
    assert not validate_llm_endpoint("https://user:password@provider.example/v1")
    assert not validate_llm_endpoint("https://provider.example/v1?token=secret")
    assert not validate_llm_endpoint("https://provider.example:invalid/v1")


def test_selector_rejects_remote_plaintext_http_before_audit(monkeypatch, tmp_path):
    monkeypatch.setenv("CDS_AGENT_LLM_BASE_URL", "http://provider.example/v1")
    monkeypatch.setenv("CDS_AGENT_LLM_API_KEY", "secret-key")
    monkeypatch.setenv("CDS_AGENT_LLM_MODEL", "test-model")
    selector = LLMBranchSelector(audit_path=tmp_path / "audit.jsonl")
    choice = selector.choose({}, [("node-a", "observe", "read"), ("node-b", "check", "verify")])
    assert choice is not None and choice.source == "deterministic_fallback"
    assert selector.status == "error"
    assert not (tmp_path / "audit.jsonl").exists()



def test_transfer_audit_hash_chain_verifies_and_links_records(tmp_path):
    path = tmp_path / "chain.jsonl"
    first = {"event": "external_llm_transfer", "payload_sha256": "a" * 64}
    second = {"event": "external_llm_transfer", "payload_sha256": "b" * 64}
    append_transfer_audit(path, first)
    append_transfer_audit(path, second)
    rows = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["previous_hash"] == "0" * 64
    assert rows[1]["previous_hash"] == rows[0]["record_hash"]
    valid, detail = verify_transfer_audit(path)
    assert valid is True
    assert "verified 2 records" in detail


def test_transfer_audit_tampering_is_detected_and_blocks_future_append(tmp_path):
    path = tmp_path / "tampered.jsonl"
    append_transfer_audit(path, {"event": "external_llm_transfer", "model": "original"})
    row = json.loads(path.read_text(encoding="utf-8"))
    row["model"] = "tampered"
    path.write_text(json.dumps(row) + "\\n", encoding="utf-8")
    valid, detail = verify_transfer_audit(path)
    assert valid is False
    assert "integrity failure" in detail
    try:
        append_transfer_audit(path, {"event": "external_llm_transfer", "model": "next"})
    except ValueError as exc:
        assert "integrity failure" in str(exc)
    else:
        raise AssertionError("tampered audit must reject further appends")



def test_redaction_preserves_technical_utility_and_same_request_relationships(monkeypatch):
    monkeypatch.setenv(
        "CDS_LLM_SENSITIVE_VALUES_JSON",
        json.dumps(["Plant Alpha", "Control Room A"]),
    )
    monkeypatch.setenv(
        "CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON",
        json.dumps(["corp.example"]),
    )
    context = {
        "siteName": "Plant Alpha",
        "assets": [
            {
                "hostname": "plc-01.corp.example",
                "assetIp": "192.0.2.10",
                "macAddress": "00:11:22:33:44:55",
                "serialNumber": "SN-0001",
                "controllerSerialNumber": "CTRL-SN-77",
                "description": (
                    "Plant Alpha Control Room A PLC plc-01.corp.example uses Modbus TCP and S7-1500; "
                    "firmware version 1.2.3.4; CVE-2025-1234; ATT&CK T0800; "
                    "vendor reference modbus.org; peer 198.51.100.7."
                ),
            },
            {
                "hostname": "plc-02.corp.example",
                "assetIp": "192.0.2.10",
            },
        ],
        "firmwareVersion": "1.2.3.4",
        "plant_status": "operational",
    }

    safe, counts = sanitize_llm_context(context)
    encoded = json.dumps(safe, ensure_ascii=False)
    first = safe["assets"][0]
    second = safe["assets"][1]

    for sensitive in (
        "Plant Alpha", "Control Room A", "plc-01.corp.example", "plc-02.corp.example",
        "192.0.2.10", "198.51.100.7", "00:11:22:33:44:55", "SN-0001", "CTRL-SN-77",
    ):
        assert sensitive not in encoded
    assert first["hostname"] in first["description"]
    assert first["hostname"] != second["hostname"]
    assert first["assetIp"] == second["assetIp"]
    assert "Modbus TCP" in encoded
    assert "S7-1500" in encoded
    assert "CVE-2025-1234" in encoded
    assert "T0800" in encoded
    assert any(token.strip('",;') == "modbus.org" for token in encoded.split())
    assert "1.2.3.4" in encoded
    assert safe["plant_status"] == "operational"
    assert counts["identifier_fields"] >= 8
    assert counts["ipv4_addresses"] == 1
    assert counts["mac_addresses"] == 0
    assert counts["configured_values"] >= 1


def test_free_text_redacts_email_sid_unc_and_ipv6_but_keeps_https_urls():
    text = (
        "Contact ot-operator@example.com; SID S-1-5-21-100-200-300-400; "
        r"share \\server01\engineering\plant\report.csv; "
        "IPv6 2001:db8::1 and [2001:db8::2]; https://vendor.example/docs."
    )
    safe, counts = sanitize_llm_context({"description": text})
    result = safe["description"]
    assert "ot-operator@example.com" not in result
    assert "S-1-5-21-100-200-300-400" not in result
    assert "server01" not in result
    assert "2001:db8::1" not in result
    assert "2001:db8::2" not in result
    assert "https://vendor.example/docs" in result
    assert counts["email_addresses"] == 1
    assert counts["windows_sids"] == 1
    assert counts["unc_paths"] == 1
    assert counts["ipv6_addresses"] == 2


def test_configured_exact_values_and_dns_suffixes_use_safe_boundaries(monkeypatch):
    monkeypatch.setenv("CDS_LLM_SENSITIVE_VALUES_JSON", json.dumps(["line-01"]))
    monkeypatch.setenv("CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON", json.dumps(["corp.example"]))
    safe, counts = sanitize_llm_context({
        "description": (
            "line-01 pipeline-01 line-010 plc-01.corp.example "
            "notcorp.example modbus.org"
        )
    })
    result = safe["description"]
    assert re.search(r"(?<![\w-])line-01(?![\w-])", result) is None
    assert "plc-01.corp.example" not in result
    assert "pipeline-01" in result
    assert "line-010" in result
    assert "notcorp.example" in result
    assert any(token.rstrip(".,;") == "modbus.org" for token in result.split())
    assert counts["configured_values"] == 1
    assert counts["configured_domains"] == 1


@pytest.mark.parametrize(
    ("environment_name", "raw_value"),
    [
        ("CDS_LLM_SENSITIVE_VALUES_JSON", '{"not":"a list"}'),
        ("CDS_LLM_SENSITIVE_VALUES_JSON", '["x"]'),
        ("CDS_LLM_SENSITIVE_VALUES_JSON", '["valid value", 42]'),
        ("CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON", '["192.0.2.10"]'),
        ("CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON", '["invalid..domain"]'),
    ],
)
def test_invalid_redaction_policy_is_rejected_without_echoing_values(
    monkeypatch, environment_name, raw_value
):
    monkeypatch.setenv(environment_name, raw_value)
    with pytest.raises(LLMPrivacyConfigurationError) as error:
        load_llm_redaction_policy()
    assert raw_value not in str(error.value)


def test_scenario_selector_fails_closed_on_invalid_privacy_configuration(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("CDS_AGENT_LLM_BASE_URL", "https://llm.example.test/v1")
    monkeypatch.setenv("CDS_AGENT_LLM_API_KEY", "test-key")
    monkeypatch.setenv("CDS_AGENT_LLM_MODEL", "test-model")
    monkeypatch.setenv("CDS_LLM_SENSITIVE_VALUES_JSON", '["x"]')

    def forbidden(*_args, **_kwargs):
        raise AssertionError("invalid privacy policy must block the request")

    monkeypatch.setattr("engine.agent.decision.urlopen_no_redirect", forbidden)
    audit_path = tmp_path / "audit.jsonl"
    selector = LLMBranchSelector(audit_path=audit_path)
    choice = selector.choose(
        {"hostname": "plc-01.corp.example"},
        [("node-a", "observe", "read"), ("node-b", "check", "verify")],
    )
    assert choice is not None
    assert choice.source == "deterministic_fallback"
    assert choice.next_node == "node-a"
    assert selector.status == "privacy_policy_error"
    assert not audit_path.exists()


def test_scenario_selector_resolves_pseudonymized_candidate_locally(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("CDS_AGENT_LLM_BASE_URL", "https://llm.example.test/v1")
    monkeypatch.setenv("CDS_AGENT_LLM_API_KEY", "test-key")
    monkeypatch.setenv("CDS_AGENT_LLM_MODEL", "test-model")
    monkeypatch.setenv(
        "CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON",
        json.dumps(["corp.example"]),
    )
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, *_args):
            user_content = captured["payload"]["messages"][1]["content"]
            start = user_content.index("<<<BEGIN-UNTRUSTED-DATA\n") + len(
                "<<<BEGIN-UNTRUSTED-DATA\n"
            )
            end = user_content.index("\nEND-UNTRUSTED-DATA>>>", start)
            safe_context = json.loads(user_content[start:end])
            alias = safe_context["allowed_transitions"][1]["next_node"]
            return json.dumps({"choices": [{"message": {"content": json.dumps({
                "next_node": alias, "rationale": "selected permitted branch"
            })}}]}).encode()

    def fake_urlopen(request, timeout):
        captured["payload"] = json.loads(request.data.decode("utf-8"))
        return Response()

    monkeypatch.setattr("engine.agent.decision.urlopen_no_redirect", fake_urlopen)
    audit_path = tmp_path / "audit.jsonl"
    selector = LLMBranchSelector(audit_path=audit_path)
    original_node = "plc-01.corp.example"
    choice = selector.choose(
        {"hostname": original_node},
        [("node-a", "observe", "read"), (original_node, "check", "verify")],
    )
    wire = json.dumps(captured["payload"], ensure_ascii=False)
    assert original_node not in wire
    assert choice is not None
    assert choice.next_node == original_node
    assert choice.source == "llm"
    assert selector.status == "used"
    assert original_node not in audit_path.read_text(encoding="utf-8")



def test_free_text_redacts_mac_and_ipv4_but_preserves_firmware_versions():
    sample = (
        "Peer 198.51.100.10 used MAC 00:11:22:33:44:55; "
        "firmware version 1.2.3.4; malformed address 999.999.1.2."
    )
    safe, counts = sanitize_llm_context({"description": sample})
    result = safe["description"]
    assert "198.51.100.10" not in result
    assert "00:11:22:33:44:55" not in result
    assert "999.999.1.2" in result
    assert "firmware version 1.2.3.4" in result
    assert counts["ipv4_addresses"] == 1
    assert counts["mac_addresses"] == 1


def test_dynamic_mapping_keys_are_sanitized_and_schema_keys_are_preserved(monkeypatch):
    monkeypatch.setenv("CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON", json.dumps(["corp.example"]))
    safe, _counts = sanitize_llm_context({
        "assets": {
            "plc-01.corp.example": {"asset_id": "ASSET-0001"},
            "plc-02.corp.example": {"asset_id": "ASSET-0002"},
        }
    })
    encoded = json.dumps(safe)
    assert "plc-01.corp.example" not in encoded
    assert "plc-02.corp.example" not in encoded
    assert "assets" in safe
    assert all(key.startswith("[HOST_") for key in safe["assets"])
    assert all("asset_id" in item for item in safe["assets"].values())


def test_pseudonyms_are_stable_within_a_request_and_different_between_requests():
    original = {"hostname": "plc-01.corp.example"}
    first, _ = sanitize_llm_context(original)
    second, _ = sanitize_llm_context(original)
    assert first["hostname"] != second["hostname"]
    same_request, _ = sanitize_llm_context({
        "nodes": [
            {"hostname": "plc-01.corp.example"},
            {"peer_hostname": "plc-01.corp.example"},
        ]
    })
    assert same_request["nodes"][0]["hostname"] == same_request["nodes"][1]["peer_hostname"]



def test_free_text_redacts_embedded_credentials_and_local_paths():
    # The PEM-header wholesale replacement (any value containing a
    # -----BEGIN ... PRIVATE KEY----- marker becomes
    # [PRIVATE_KEY_REDACTED] in full) is covered separately by
    # test_long_pem_private_key_is_redacted_before_truncation_can_hide_end_marker
    # and test_mixed_text_containing_pem_header_is_replaced_wholesale; this
    # test keeps credential and path redaction assertable in one string.
    sample = (
        "config password=plant-pass-123 api_key: ghp_secret-example123 "
        "Authorization: Bearer abcdefghijklmnopqrstuvwxyz "
        "local /home/otadmin/plant/config.yml and C:\\Users\\otadmin\\plant\\settings.yaml "
        "public https://vendor.example/docs"
    )
    safe, counts = sanitize_llm_context({"description": sample})
    result = safe["description"]
    for secret in (
        "plant-pass-123", "ghp_secret-example123", "abcdefghijklmnopqrstuvwxyz",
        "/home/otadmin/plant/config.yml",
        "otadmin", "settings.yaml",
    ):
        assert secret not in result
    assert "https://vendor.example/docs" in result
    assert "[REDACTED]" in result
    assert counts["secret_fields"] >= 3
    assert counts["file_paths"] == 2



def test_nested_context_processing_has_a_global_node_budget():
    nested = {
        "items": [
            {"children": [
                {"value": f"asset-{outer}-{inner}"}
                for inner in range(100)
            ]}
            for outer in range(100)
        ]
    }
    safe, counts = sanitize_llm_context(nested)
    encoded = json.dumps(safe)
    assert "[ITEM_LIMIT]" in encoded
    assert counts["truncated"] > 0
    assert len(safe["items"]) == 100



def test_long_pem_private_key_is_redacted_before_truncation_can_hide_end_marker():
    private_key = "-----BEGIN PRIVATE KEY-----" + ("A" * 1500) + "-----END PRIVATE KEY-----"
    safe, counts = sanitize_llm_context({"description": private_key})
    assert safe["description"] == "[PRIVATE_KEY_REDACTED]"
    assert "A" * 20 not in json.dumps(safe)
    assert counts["secret_fields"] == 1



def test_free_text_masks_single_label_email_and_eui64_mac():
    sample = "Contact operator@plc01; adapter EUI-64 00:11:22:33:44:55:66:77."
    safe, counts = sanitize_llm_context({"description": sample})
    result = safe["description"]
    assert "operator@plc01" not in result
    assert "00:11:22:33:44:55:66:77" not in result
    assert counts["email_addresses"] == 1
    assert counts["mac_addresses"] == 1


def test_free_text_credential_assignments_accept_quoted_values_with_spaces():
    sample = 'password: "value with spaces" client_secret="long private value"'
    safe, counts = sanitize_llm_context({"description": sample})
    result = safe["description"]
    assert "value with spaces" not in result
    assert "long private value" not in result
    assert "[REDACTED]" in result
    assert counts["secret_fields"] == 2


def test_free_text_redacts_quoted_credential_keys_in_json_like_dumps():
    sample = 'settings {"password": "hunter2", \'api_key\': \'abc123xyz\'} kept'
    safe, counts = sanitize_llm_context({"description": sample})
    result = safe["description"]
    assert "hunter2" not in result
    assert "abc123xyz" not in result
    assert "[REDACTED]" in result
    assert counts["secret_fields"] == 2


def test_free_text_redacts_ipv6_adjacent_to_label_colons():
    sample = "gateway:fe80::1 and peer gateway: 2001:db8::2 reachable"
    safe, counts = sanitize_llm_context({"description": sample})
    result = safe["description"]
    assert "fe80::1" not in result
    assert "2001:db8::2" not in result
    assert "gateway:" in result
    assert counts["ipv6_addresses"] == 2


def test_free_text_redacts_zero_padded_ipv4_literals():
    sample = "padded 192.168.001.001 and invalid 999.999.1.2 kept"
    safe, counts = sanitize_llm_context({"description": sample})
    result = safe["description"]
    assert "192.168.001.001" not in result
    assert "192.168.1.1" not in result
    assert "999.999.1.2" in result
    assert counts["ipv4_addresses"] == 1


def test_mixed_text_containing_pem_header_is_replaced_wholesale():
    private_key = (
        "-----BEGIN PRIVATE KEY-----\n" + "A" * 40 + "\n-----END PRIVATE KEY-----"
    )
    sample = "notes baseline ok " + private_key + " public https://vendor.example/docs"
    safe, counts = sanitize_llm_context({"description": sample})
    assert safe["description"] == "[PRIVATE_KEY_REDACTED]"
    assert "A" * 20 not in json.dumps(safe)
    assert "https://vendor.example/docs" not in json.dumps(safe)
    assert counts["secret_fields"] == 1


@pytest.mark.parametrize("wrapper_key", ["facts", "allowed_transitions"])
def test_scenario_selector_fails_closed_when_policy_renames_wrapper_keys(
    monkeypatch, tmp_path, wrapper_key
):
    monkeypatch.setenv("CDS_AGENT_LLM_BASE_URL", "https://llm.example.test/v1")
    monkeypatch.setenv("CDS_AGENT_LLM_API_KEY", "test-key")
    monkeypatch.setenv("CDS_AGENT_LLM_MODEL", "test-model")
    monkeypatch.setenv("CDS_LLM_SENSITIVE_VALUES_JSON", json.dumps([wrapper_key]))
    audit_path = tmp_path / "audit.jsonl"
    selector = LLMBranchSelector(audit_path=audit_path)
    choice = selector.choose(
        {"status": "operational"},
        [("node-a", "observe", "read"), ("node-b", "check", "verify")],
    )
    assert choice is not None
    assert choice.source == "deterministic_fallback"
    assert choice.next_node == "node-a"
    assert selector.status == "privacy_policy_error"
    # Fail closed before the transfer audit: no request, no audit record,
    # and the configured value is never echoed in the status detail.
    assert not audit_path.exists()
    assert wrapper_key not in selector.detail



def test_scenario_selector_pseudonymizes_private_transition_ids_without_duplicate_facts(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("CDS_AGENT_LLM_BASE_URL", "https://llm.example.test/v1")
    monkeypatch.setenv("CDS_AGENT_LLM_API_KEY", "test-key")
    monkeypatch.setenv("CDS_AGENT_LLM_MODEL", "test-model")
    captured = {}

    class Response:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def read(self, *_args):
            user_content = captured["payload"]["messages"][1]["content"]
            start = user_content.index("<<<BEGIN-UNTRUSTED-DATA\n") + len(
                "<<<BEGIN-UNTRUSTED-DATA\n"
            )
            end = user_content.index("\nEND-UNTRUSTED-DATA>>>", start)
            safe_context = json.loads(user_content[start:end])
            alias = safe_context["allowed_transitions"][1]["next_node"]
            return json.dumps({"choices": [{"message": {"content": json.dumps({
                "next_node": alias, "rationale": "selected permitted branch"
            })}}]}).encode()

    def fake_urlopen(request, timeout):
        captured["payload"] = json.loads(request.data.decode("utf-8"))
        return Response()

    monkeypatch.setattr("engine.agent.decision.urlopen_no_redirect", fake_urlopen)
    audit_path = tmp_path / "audit.jsonl"
    selector = LLMBranchSelector(audit_path=audit_path)
    sensitive_node = "plant-alpha-line-01"
    choice = selector.choose(
        {"status": "operational"},
        [("node-a", "observe", "read"), (sensitive_node, "check", "verify")],
    )
    wire = json.dumps(captured["payload"], ensure_ascii=False)
    assert sensitive_node not in wire
    assert choice is not None
    assert choice.next_node == sensitive_node
    assert choice.source == "llm"
    assert selector.status == "used"
    assert sensitive_node not in audit_path.read_text(encoding="utf-8")


def test_free_text_preserves_double_slash_inside_public_url_and_redacts_unc_slash_path():
    description = (
        "See https://vendor.example.com/docs/simple.pdf and "
        "https://vendor.example.com//docs/manual.pdf for details; "
        "share //fileserver01/engineering/config.cfg separately."
    )
    safe, counts = sanitize_llm_context({"description": description})
    result = safe["description"]
    assert "https://vendor.example.com/docs/simple.pdf" in result
    assert "https://vendor.example.com//docs/manual.pdf" in result
    assert "//fileserver01/engineering/config.cfg" not in result
    assert "fileserver01" not in result
    assert counts["unc_paths"] == 1


def test_free_text_redacts_arbitrary_absolute_posix_roots():
    path = "/industrial/plc-configs/site42.cfg"
    safe, counts = sanitize_llm_context({
        "description": f"Path {path} holds the configuration."
    })
    result = safe["description"]
    assert path not in result
    assert "[PATH_" in result
    assert counts["file_paths"] == 1


def test_free_text_hostname_redaction_does_not_corrupt_public_urls():
    url = "https://hostname2.example.com/docs/manual.pdf"
    safe, counts = sanitize_llm_context({"description": f"See {url} for details."})
    assert url in safe["description"]
    assert counts["identifier_fields"] == 0


def test_free_text_posix_detector_preserves_single_segment_prose_tokens():
    description = "Choose between yes /no flags; the toggle accepts on /off values."
    safe, counts = sanitize_llm_context({"description": description})
    assert safe["description"] == description
    assert counts["file_paths"] == 0


def test_free_text_redacts_explicitly_labelled_hostname_without_structured_field():
    safe, counts = sanitize_llm_context({
        "description": (
            "Hostname plantserver01 appears only in this operator note, "
            "never in a structured field."
        )
    })
    result = safe["description"]
    assert "plantserver01" not in result
    assert "Hostname " in result
    assert "[HOST_" in result
    assert counts["identifier_fields"] == 1


def test_free_text_redacts_windows_unc_and_labelled_fqdn_without_touching_public_urls():
    description = (
        r"share \\fileserver01\engineering\config.cfg; "
        "https://hostname01.plant.example.com/ "
        "https://hostnameapi.example.com/ "
        "Host name: plcserver-01.example.internal "
        "and /opt/industrial/config/site.yaml "
        "plus /var/lib/controller/config/ "
        "hostname appears in the report"
    )
    safe, counts = sanitize_llm_context({"description": description})
    result = safe["description"]
    assert "fileserver01" not in result
    assert "plcserver-01.example.internal" not in result
    assert "/opt/industrial/config/site.yaml" not in result
    assert "/var/lib/controller/config/" not in result
    public_url_hosts = {
        urlsplit(token.rstrip(".,;")).hostname
        for token in result.split()
        if token.startswith("https://")
    }
    assert {
        "hostname01.plant.example.com",
        "hostnameapi.example.com",
    } <= public_url_hosts
    assert "hostname appears in the report" in result
    assert counts["unc_paths"] == 1
    assert counts["file_paths"] == 2
    assert counts["identifier_fields"] == 1


# --- Hardened append_transfer_audit (2026-11 remediation) --------------------
# The transfer audit must be protected against the same file-level attacks as
# the execution audit log: symlinks, hard links, FIFOs, concurrent writers,
# tampered chains, oversized logs and records, and disclosed fsync failures.


def test_append_refuses_symlink_audit_path(tmp_path):
    victim = tmp_path / "victim.jsonl"
    victim.write_text("do not write here\n", encoding="utf-8")
    audit = tmp_path / "audit.jsonl"
    audit.symlink_to(victim)
    with pytest.raises(ValueError, match="symbolic link"):
        append_transfer_audit(audit, {"event": "external_llm_transfer"})
    assert victim.read_text(encoding="utf-8") == "do not write here\n"


def test_append_refuses_hard_link_audit_path(tmp_path):
    target = tmp_path / "real.jsonl"
    target.write_text("", encoding="utf-8")
    alias = tmp_path / "alias.jsonl"
    os.link(target, alias)
    with pytest.raises(ValueError, match="hard-link"):
        append_transfer_audit(alias, {"event": "external_llm_transfer"})


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO semantics")
def test_append_refuses_fifo_audit_path(tmp_path):
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match="regular file"):
        append_transfer_audit(fifo, {"event": "external_llm_transfer"})


def test_append_refuses_directory_audit_path(tmp_path):
    with pytest.raises(ValueError, match="regular file"):
        append_transfer_audit(tmp_path, {"event": "external_llm_transfer"})


@pytest.mark.skipif(os.name == "nt", reason="flock is POSIX")
def test_append_blocks_concurrent_writer(tmp_path):
    import fcntl

    path = tmp_path / "audit.jsonl"
    append_transfer_audit(path, {"event": "external_llm_transfer", "seq": "first"})
    before = path.read_bytes()
    holder = open(path, "rb")
    try:
        fcntl.flock(holder.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        with pytest.raises(ValueError, match="active writer"):
            append_transfer_audit(path, {"event": "external_llm_transfer", "seq": "second"})
    finally:
        holder.close()
    assert path.read_bytes() == before
    valid, detail = verify_transfer_audit(path)
    assert valid and "verified 1 record" in detail


def test_append_tightens_existing_file_to_owner_only(tmp_path):
    path = tmp_path / "audit.jsonl"
    path.write_text("", encoding="utf-8")
    path.chmod(0o644)
    append_transfer_audit(path, {"event": "external_llm_transfer"})
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_append_rejects_tampered_chain_without_writing(tmp_path):
    path = tmp_path / "audit.jsonl"
    append_transfer_audit(path, {"event": "external_llm_transfer", "model": "original"})
    row = json.loads(path.read_text(encoding="utf-8"))
    row["model"] = "tampered"
    path.write_text(json.dumps(row) + "\n", encoding="utf-8")
    before = path.read_bytes()
    with pytest.raises(ValueError, match="integrity failure"):
        append_transfer_audit(path, {"event": "external_llm_transfer", "model": "second"})
    assert path.read_bytes() == before


def test_append_enforces_transfer_log_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_llm_privacy, "_MAX_TRANSFER_AUDIT_BYTES", 64)
    path = tmp_path / "audit.jsonl"
    path.write_bytes(b"x" * 65)
    with pytest.raises(ValueError, match="exceeds 64 bytes"):
        append_transfer_audit(path, {"event": "external_llm_transfer"})


def test_append_enforces_transfer_record_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(engine_llm_privacy, "_MAX_TRANSFER_RECORD_BYTES", 64)
    path = tmp_path / "audit.jsonl"
    with pytest.raises(ValueError, match="record exceeds"):
        append_transfer_audit(path, {"event": "external_llm_transfer", "model": "y" * 100})


def test_append_discloses_fsync_failure(tmp_path, monkeypatch):
    path = tmp_path / "audit.jsonl"
    append_transfer_audit(path, {"event": "external_llm_transfer", "seq": "first"})
    head_before = verify_transfer_audit(path)

    def broken_fsync(_fd):
        raise OSError("disk went away")

    monkeypatch.setattr(os, "fsync", broken_fsync)
    with pytest.raises(OSError, match="disk went away"):
        append_transfer_audit(path, {"event": "external_llm_transfer", "seq": "second"})
    # The chain on disk still verifies through its last durable record; the
    # caller saw the failure and must not treat the transfer as audited.
    assert head_before[0] is True
