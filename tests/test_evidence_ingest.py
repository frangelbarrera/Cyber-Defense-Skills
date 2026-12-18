"""Phase 3/4B evidence-ingestion tests: claim typing, provenance, limits, safety.

The end-to-end fixtures cover one full vertical flow: an operator-supplied
asset inventory and a Suricata EVE flow export are ingested offline against
the real curated knowledge catalog and produce a reviewable claim-typed
result. The matched-claim assertions use the repository's canonical
applicability matcher behavior; no knowledge is edited for these tests.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest

from engine.ingest import (
    INVENTORY_SCHEMA_TAG,
    INVENTORY_SCHEMA_TAG_V2,
    PARSER_ID,
    PARSER_VERSION,
    SUPPORTED_FORMATS,
    EvidenceIngestionError,
    evidence,
    ingest_evidence_file,
    ingest_flow_file,
    ingest_inventory_file,
)
from engine.ingest.text_evidence import TextEvidenceError, parse_windows_evtx_json
from engine.kb import KnowledgeBase

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_FIXTURE = ROOT / "tests" / "fixtures" / "evidence" / "asset_inventory_lab.json"
EVE_FIXTURE = ROOT / "tests" / "fixtures" / "evidence" / "modbus_flows_eve.jsonl"

VALID_INVENTORY = {
    "schema": INVENTORY_SCHEMA_TAG,
    "assets": [
        {"asset_id": "A-1", "vendor": "Siemens", "product": "SIMATIC WinCC V8.0",
         "software_version": "V8.0 Update 3"},
    ],
}


@pytest.fixture(scope="module")
def repo_kb() -> KnowledgeBase:
    return KnowledgeBase.load(ROOT / "knowledge")


def _write(tmp_path: Path, name: str, payload) -> Path:
    path = tmp_path / name
    if isinstance(payload, (dict, list)):
        path.write_text(json.dumps(payload), encoding="utf-8")
    else:
        path.write_text(payload, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# end-to-end fixture: asset inventory against the real curated catalog
# ---------------------------------------------------------------------------

def test_inventory_fixture_end_to_end_produces_reviewable_result(repo_kb):
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    assert result["status"] == "ingested"
    assert result["format"] == "asset-inventory-json"
    assert result["parser"] == {"id": PARSER_ID, "version": PARSER_VERSION}
    counts = result["counts"]
    assert counts["observed"] == 35
    assert counts["matched"] == 7
    assert counts["inferred"] == 4
    assert counts["unknown"] == 15
    assert counts["emitted"] == sum(counts[key] for key in ("observed", "matched", "inferred", "unknown"))
    assert result["truncated"] is False


def test_inventory_fixture_provenance_binds_digest_and_size(repo_kb):
    raw = INVENTORY_FIXTURE.read_bytes()
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    provenance = result["provenance"]
    assert provenance["sha256"] == hashlib.sha256(raw).hexdigest()
    assert provenance["size_bytes"] == len(raw)
    assert provenance["parser"] == {"id": PARSER_ID, "version": PARSER_VERSION}
    declared = provenance["declared"]
    # Declared provenance is preserved verbatim, including the timezone offset.
    assert declared["generated_at"]["declared"] == "2026-11-04T09:30:00-05:00"
    assert declared["generated_at"]["has_timezone"] is True
    assert declared["collection.method"]["declared"] == "cmdb-export"
    assert declared["collection.source_system"]["declared"] == "plant-cell-cmdb"
    assert declared["collection.collected_at"]["declared"] == "2026-11-04T08:15:00-05:00"


def test_inventory_fixture_observed_claims_are_copied_from_the_file(repo_kb):
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    observed = result["claims"]["observed"]
    eng_vendor = next(c for c in observed if c["claim_id"] == "observed:0:vendor")
    assert eng_vendor["asset_id"] == "ENG-WS-01"
    assert eng_vendor["value"] == "Siemens"
    eng_confidence = next(c for c in observed if c["claim_id"] == "observed:0:confidence")
    assert eng_confidence["value"] == "high"
    # A protocol label is preserved as declared and normalized separately.
    modbus_claim = next(c for c in observed if c["claim_id"] == "observed:3:protocols:0")
    assert modbus_claim["declared_value"] == "modbus"
    assert modbus_claim["normalized_protocol"] == "modbus-tcp"
    # Extra fields outside the contract are preserved, not dropped.
    extra = next(c for c in observed if c["claim_id"] == "observed:4:extra_fields")
    assert extra["value"] == {
        "last_seen": "2026-11-03T21:12:04-05:00",
        "mac": "02:1a:2b:3c:4d:5e",
    }


def test_inventory_fixture_matched_claims_carry_citations_and_confidence(repo_kb):
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    matched = result["claims"]["matched"]
    cve_matches = [m for m in matched if m["catalog"] == "cve_intelligence"]
    assert len(cve_matches) == 5

    affected = next(m for m in cve_matches if m["claim_id"] == "matched:0:CVE-2026-59241")
    assert affected["asset_id"] == "ENG-WS-01"
    assert affected["verdict"] == "AFFECTED"
    assert affected["confidence"] == "high"
    assert affected["references"], "matched claim must carry the record's source references"
    assert all(ref.startswith("https://") for ref in affected["references"])

    # Ambiguous identity: two curated records match the same asset; both are
    # reported, never merged or resolved by guessing.
    ied_records = sorted(m["knowledge_record"] for m in cve_matches if m["asset_id"] == "IED-01")
    assert ied_records == ["CVE-2026-44414", "CVE-2026-44415"]
    assert all(m["verdict"] == "AFFECTED" for m in cve_matches if m["asset_id"] == "IED-01")
    # Identity matches but version missing: conservative verdict, explicit reason.
    fws = [m for m in cve_matches if m["asset_id"] == "FWS-01"]
    assert len(fws) == 2
    assert all(m["verdict"] == "POTENTIALLY_AFFECTED" for m in fws)
    assert all("missing or unsupported" in m["reason"] for m in fws)
    # A consumer asset with no curated record match produces no invented finding.
    assert not [m for m in cve_matches if m["asset_id"] == "CAM-01"]


def test_inventory_fixture_protocol_posture_is_knowledge_not_observation(repo_kb):
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    matched = result["claims"]["matched"]
    proto = next(m for m in matched if m["claim_id"] == "matched:asset:PLC-01:protocol:modbus-tcp")
    assert proto["knowledge_record"] == "PROTO-MODBUS-TCP"
    assert proto["evidence_class"] == "curated_knowledge_not_observed_environment"
    assert proto["declared_posture"]["authentication"].startswith("None by design")
    assert proto["references"]
    assert proto["derived_from"] == ["observed:3:protocols:0"]
    assert "not an observation" in proto["note"]


def test_inventory_fixture_every_matched_claim_is_labeled_curated_knowledge(repo_kb):
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    for claim_class, claims in result["claims"].items():
        for claim in claims:
            if claim_class == "matched":
                assert claim["evidence_class"] == "curated_knowledge_not_observed_environment"
                assert claim["knowledge_record"]
                referenced = set(claim.get("derived_from", []))
                observed_ids = {c["claim_id"] for c in result["claims"]["observed"]}
                assert referenced <= observed_ids, "matched claims must derive from emitted observed claims"
            else:
                assert "evidence_class" not in claim, (
                    "only knowledge-backed claims carry the curated evidence class"
                )
    assert "not observations of an environment" in result["evidence_semantics"]


def test_inventory_fixture_inferred_claims_name_their_rule(repo_kb):
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    inferred = result["claims"]["inferred"]
    by_rule = {}
    for claim in inferred:
        assert claim["rule"].startswith("dq.")
        assert claim["statement"]
        by_rule.setdefault(claim["rule"], []).append(claim["subject"])
    assert by_rule["dq.incomplete_version"] == ["FWS-01", "CAM-01"]
    assert by_rule["dq.no_matchable_identity"] == ["PLC-01"]
    assert by_rule["dq.unrecognized_asset_fields"] == ["CAM-01"]


def test_inventory_fixture_unknown_claims_record_missing_data(repo_kb):
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    unknown = result["claims"]["unknown"]
    plc_vendor = next(c for c in unknown if c["claim_id"] == "unknown:3:vendor")
    assert plc_vendor["reason"] == "absent_or_placeholder_in_evidence"
    fws_version = next(c for c in unknown if c["claim_id"] == "unknown:2:version")
    assert fws_version["reason"] == "absent_or_placeholder_in_evidence"
    # Nothing was invented for absent provenance fields in this fixture.
    file_unknowns = [c for c in unknown if c.get("subject") == "file"]
    assert file_unknowns == []


# ---------------------------------------------------------------------------
# end-to-end fixture: flow export reusing the existing telemetry parsers
# ---------------------------------------------------------------------------

def test_flow_fixture_end_to_end_reuses_telemetry_parsers(repo_kb):
    result = ingest_flow_file(EVE_FIXTURE, repo_kb, "suricata-eve")
    assert result["status"] == "ingested"
    assert result["format"] == "suricata-eve"
    observed = result["claims"]["observed"]
    assert len(observed) == 4
    write_request = observed[0]
    assert write_request["claim_id"] == "observed:event:1"
    assert write_request["fields"]["protocol"] == "modbus-tcp"
    assert write_request["fields"]["function_code"] == 6
    assert write_request["fields"]["is_write"] is True
    assert write_request["fields"]["ts"] == "2026-11-04T10:00:00.123456Z"


def test_flow_fixture_does_not_infer_protocol_from_destination_port(repo_kb):
    result = ingest_flow_file(EVE_FIXTURE, repo_kb, "suricata-eve")
    port_only = next(
        c for c in result["claims"]["observed"] if c["claim_id"] == "observed:event:3"
    )
    assert port_only["fields"]["destination_port"] == 502
    assert "protocol" not in port_only["fields"]


def test_flow_fixture_unknown_protocol_is_reported_not_dropped(repo_kb):
    result = ingest_flow_file(EVE_FIXTURE, repo_kb, "suricata-eve")
    unknown = result["claims"]["unknown"]
    assert len(unknown) == 1
    assert unknown[0]["value"] == "some-private-proto"
    assert unknown[0]["reason"] == "protocol_not_in_curated_knowledge"
    proto_match = next(
        m for m in result["claims"]["matched"]
        if m["knowledge_record"] == "PROTO-MODBUS-TCP"
    )
    assert proto_match["subject"] == "flow:modbus-tcp"
    assert "observed:event:1" in proto_match["derived_from"]


def test_flow_fixture_provenance_carries_record_count(repo_kb):
    result = ingest_flow_file(EVE_FIXTURE, repo_kb, "suricata-eve")
    raw = EVE_FIXTURE.read_bytes()
    assert result["provenance"]["sha256"] == hashlib.sha256(raw).hexdigest()
    assert result["provenance"]["declared"]["record_count"] == 4


# ---------------------------------------------------------------------------
# provenance preservation and unknown-data handling
# ---------------------------------------------------------------------------

def test_missing_declared_provenance_is_reported_unknown_not_invented(repo_kb, tmp_path):
    path = _write(tmp_path, "minimal.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}]})
    result = ingest_inventory_file(path, repo_kb)
    declared = result["provenance"]["declared"]
    assert declared["generated_at"]["declared"] is None
    assert declared["collection.method"]["declared"] is None
    assert declared["collection.source_system"]["declared"] is None
    assert declared["collection.collected_at"]["declared"] is None
    unknown_fields = {c["field"] for c in result["claims"]["unknown"] if c.get("subject") == "file"}
    assert unknown_fields == {
        "generated_at", "collection.method", "collection.source_system",
        "collection.collected_at",
    }


def test_declared_timestamp_without_timezone_is_flagged_not_rewritten(repo_kb, tmp_path):
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "generated_at": "2026-11-04T09:30:00",
        "assets": [{"asset_id": "A-1"}],
    }
    result = ingest_inventory_file(_write(tmp_path, "naive.json", inventory), repo_kb)
    declared = result["provenance"]["declared"]["generated_at"]
    assert declared["declared"] == "2026-11-04T09:30:00"
    assert declared["has_timezone"] is False
    finding = next(
        c for c in result["claims"]["inferred"]
        if c["rule"] == "dq.timestamp_without_timezone"
    )
    assert finding["subject"] == "generated_at"


def test_unparseable_declared_timestamp_is_preserved_with_marker(repo_kb, tmp_path):
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "generated_at": "fourth of november",
        "assets": [{"asset_id": "A-1"}],
    }
    result = ingest_inventory_file(_write(tmp_path, "weird.json", inventory), repo_kb)
    declared = result["provenance"]["declared"]["generated_at"]
    assert declared["declared"] == "fourth of november"
    assert declared["parseable"] is False
    assert any(
        c["rule"] == "dq.unparseable_declared_timestamp" for c in result["claims"]["inferred"]
    )


def test_placeholder_identity_values_become_unknown_claims(repo_kb, tmp_path):
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{"asset_id": "A-1", "vendor": "N/A", "product": "unknown", "model": ""}],
    }
    result = ingest_inventory_file(_write(tmp_path, "placeholders.json", inventory), repo_kb)
    unknown_fields = {
        (c["field"], c["reason"]) for c in result["claims"]["unknown"] if c.get("asset_id") == "A-1"
    }
    assert ("vendor", "absent_or_placeholder_in_evidence") in unknown_fields
    assert ("product", "absent_or_placeholder_in_evidence") in unknown_fields
    assert ("model", "absent_or_placeholder_in_evidence") in unknown_fields
    # A vendor name alone never matches knowledge: no CVE claims at all.
    assert result["claims"]["matched"] == []
    assert any(c["rule"] == "dq.no_matchable_identity" for c in result["claims"]["inferred"])


def test_firmware_fallback_is_used_only_without_software_version(repo_kb, tmp_path):
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{
            "asset_id": "IED-FW",
            "vendor": "Siemens",
            "product": "Industrial Edge Device Kit - arm64 V1.26",
            "firmware": "V1.26.0",
        }],
    }
    result = ingest_inventory_file(_write(tmp_path, "firmware.json", inventory), repo_kb)
    verdicts = {
        m["knowledge_record"]: m["verdict"] for m in result["claims"]["matched"]
        if m["catalog"] == "cve_intelligence"
    }
    assert verdicts == {"CVE-2026-44414": "AFFECTED", "CVE-2026-44415": "AFFECTED"}


def test_duplicate_asset_ids_are_ambiguous_not_merged(repo_kb, tmp_path):
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [
            {"asset_id": "PLC-9", "vendor": "Siemens", "product": "SIMATIC WinCC V8.0",
             "software_version": "V8.0 Update 3"},
            {"asset_id": "PLC-9", "vendor": "Rockwell Automation", "product": "other"},
        ],
    }
    result = ingest_inventory_file(_write(tmp_path, "dup.json", inventory), repo_kb)
    duplicate = next(
        c for c in result["claims"]["inferred"] if c["rule"] == "dq.duplicate_asset_id"
    )
    assert duplicate["subject"] == "PLC-9"
    assert "already declared at index 0" in duplicate["statement"]
    # Both records are still evaluated independently.
    cve_matches = [m for m in result["claims"]["matched"] if m["catalog"] == "cve_intelligence"]
    assert [m["verdict"] for m in cve_matches] == ["AFFECTED"]


def test_wrong_product_identity_does_not_match_any_record(repo_kb, tmp_path):
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{
            "asset_id": "SIM-1", "vendor": "Siemens", "product": "S7-1509F CPU",
            "software_version": "V8.0 Update 3",
        }],
    }
    result = ingest_inventory_file(_write(tmp_path, "nomatch.json", inventory), repo_kb)
    assert result["claims"]["matched"] == []


# ---------------------------------------------------------------------------
# malformed inputs (fail closed, no partial result)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "payload, message",
    [
        ("{ not json", "not valid JSON"),
        ([{"asset_id": "A-1"}], "must be a single JSON object"),
        ({"schema": "htm.asset-inventory/2", "assets": [{"asset_id": "A-1"}]}, "schema must be"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": []}, "non-empty assets list"),
        ({"schema": INVENTORY_SCHEMA_TAG}, "non-empty assets list"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}], "extra": True},
         "unrecognized top-level fields"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": ["PLC"]}, "must be an object"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": [{"hostname": "h"}]}, "asset_id must be"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": ""}]}, "asset_id must be"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1", "confidence": "sure"}]},
         "confidence must be one of"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1", "protocols": "modbus"}]},
         "protocols must be a list"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1", "vendor": 7}]},
         "must be a string"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}],
          "collection": {"source": "x"}}, "collection declares unrecognized fields"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}],
          "collection": "cmdb"}, "collection must be an object"),
        ({"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}],
          "generated_at": 17}, "timestamps must be"),
    ],
)
def test_malformed_inventories_fail_closed(repo_kb, tmp_path, payload, message):
    path = _write(tmp_path, "bad.json", payload)
    with pytest.raises(ValueError, match=message):
        ingest_inventory_file(path, repo_kb)


def test_deeply_nested_inventory_is_rejected(repo_kb, tmp_path):
    nested = {"asset_id": "A-1"}
    for _ in range(120):
        nested = {"nested": nested}
    path = _write(tmp_path, "deep.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": [nested]})
    with pytest.raises(ValueError, match="nested too deeply"):
        ingest_inventory_file(path, repo_kb)


def test_oversize_inventory_is_rejected_at_the_byte_cap(repo_kb, tmp_path, monkeypatch):
    from engine.agent import telemetry
    monkeypatch.setattr(telemetry, "_MAX_BYTES", 512)
    big_asset = {"asset_id": "A-1", "description": "x" * 1000}
    path = _write(tmp_path, "big.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": [big_asset]})
    with pytest.raises(ValueError, match="exceeds"):
        ingest_inventory_file(path, repo_kb)


def test_asset_count_limit_is_enforced(repo_kb, tmp_path):
    assets = [{"asset_id": f"A-{i}"} for i in range(10_001)]
    path = _write(tmp_path, "huge.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": assets})
    with pytest.raises(ValueError, match="exceeds 10000 assets"):
        ingest_inventory_file(path, repo_kb)


def test_non_utf8_inventory_is_rejected(repo_kb, tmp_path):
    path = tmp_path / "latin.json"
    path.write_bytes(b'{"schema": "htm.asset-inventory/1", "assets": []} \xff')
    with pytest.raises(ValueError, match="UTF-8"):
        ingest_inventory_file(path, repo_kb)


def test_unrecognized_asset_fields_are_preserved_and_reported(repo_kb, tmp_path):
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{"asset_id": "A-1", "operator_note": "panel B", "custom_flag": True}],
    }
    result = ingest_inventory_file(_write(tmp_path, "extra.json", inventory), repo_kb)
    extra = next(c for c in result["claims"]["observed"] if c["field"] == "extra_fields")
    assert extra["value"] == {"custom_flag": True, "operator_note": "panel B"}
    finding = next(
        c for c in result["claims"]["inferred"] if c["rule"] == "dq.unrecognized_asset_fields"
    )
    assert finding["fields"] == ["custom_flag", "operator_note"]


def test_unnormalized_protocol_labels_are_preserved_not_interpreted(repo_kb, tmp_path):
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{"asset_id": "A-1", "protocols": ["Modbus/TCP", "modbus"]}],
    }
    result = ingest_inventory_file(_write(tmp_path, "protos.json", inventory), repo_kb)
    finding = next(
        c for c in result["claims"]["inferred"] if c["rule"] == "dq.unnormalized_protocol_label"
    )
    assert finding["declared_value"] == "Modbus/TCP"
    normalized = next(
        c for c in result["claims"]["observed"]
        if c["field"] == "protocols" and c.get("normalized_protocol") == "modbus-tcp"
    )
    assert normalized["declared_value"] == "modbus"
    # The raw operator-supplied value is observed evidence in its own
    # right (round-4 review): it is emitted verbatim as an observed claim
    # with its source record, and the DQ explanation derives from that
    # claim instead of replacing it.
    raw = next(
        c for c in result["claims"]["observed"]
        if c["field"] == "protocols" and "normalized_protocol" not in c
    )
    assert raw["claim_id"] == "observed:0:protocols:0"
    assert raw["record_index"] == 0
    assert raw["asset_id"] == "A-1"
    assert raw["declared_value"] == "Modbus/TCP"
    assert finding["derived_from"] == [raw["claim_id"]]
    # Knowledge context derives only from the normalizable declaration,
    # never from the raw label it cannot interpret.
    posture = next(
        m for m in result["claims"]["matched"]
        if m["knowledge_record"] == "PROTO-MODBUS-TCP"
    )
    assert set(posture["derived_from"]) == {normalized["claim_id"]}


# ---------------------------------------------------------------------------
# result limits and dispatcher
# ---------------------------------------------------------------------------

def test_max_claims_truncates_deterministically_and_reports_totals(repo_kb, tmp_path):
    assets = [
        {"asset_id": f"A-{i:03d}", "vendor": "v", "product": "p", "ip": "10.0.0.1",
         "description": "d" * 40}
        for i in range(30)
    ]
    path = _write(tmp_path, "many.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": assets})
    result = ingest_inventory_file(path, repo_kb, max_claims=40)
    assert result["truncated"] is True
    assert result["counts"]["emitted"] == 40
    assert result["counts"]["observed"] > 40
    # Emission no longer starves later classes: matched is genuinely empty
    # for this synthetic identity, but the unknown gaps (model, catalog
    # number, version...) and the inferred data-quality findings keep
    # representative claims even though observed claims alone outnumber
    # the whole budget.
    assert result["claims"]["matched"] == []
    assert result["claims"]["unknown"], "unknown gaps must stay retrievable"
    assert result["claims"]["inferred"], "data-quality findings must stay visible"
    assert len(result["claims"]["unknown"]) < result["counts"]["unknown"]
    emitted_per_class = result["emission"]["emitted_per_class"]
    assert emitted_per_class["unknown"] == len(result["claims"]["unknown"])
    assert emitted_per_class["matched"] == 0
    assert result["emission"]["representatives_per_class"] > 0
    emitted_ids = [c["claim_id"] for cls in result["claims"].values() for c in cls]
    assert emitted_ids == sorted(emitted_ids, key=lambda cid: (
        ("observed", "matched", "inferred", "unknown").index(cid.split(":", 1)[0])
    ))


@pytest.mark.parametrize("bad_limit", [0, -5, True, "50", 1.5])
def test_invalid_max_claims_is_rejected(repo_kb, tmp_path, bad_limit):
    path = _write(tmp_path, "ok.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}]})
    with pytest.raises(ValueError, match="max_claims"):
        ingest_inventory_file(path, repo_kb, max_claims=bad_limit)


def test_unsupported_format_raises_the_public_exception_type(repo_kb, tmp_path):
    path = _write(tmp_path, "bad.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": []})
    with pytest.raises(EvidenceIngestionError):
        ingest_evidence_file(path, "nessus-export", repo_kb)


def test_evtx_non_object_records_consume_record_limit_and_report_truncation():
    result = parse_windows_evtx_json(json.dumps([None, 7, {"EventID": 4624}]), max_records=1)
    assert result["declared"]["record_count"] == 1
    assert result["declared"]["records_beyond_limit_not_parsed"] is True
    malformed = [claim for claim in result["unknown"] if claim.get("reason") == "evtx_record_not_an_object"]
    assert [claim["claim_id"] for claim in malformed] == ["unknown:evtx:1"]
    assert result["observed"] == []


def test_evtx_non_object_jsonl_records_count_toward_the_limit():
    result = parse_windows_evtx_json('"not-an-object"\n{"EventID": 4624}\n', max_records=1)
    assert result["declared"]["record_count"] == 1
    assert result["declared"]["records_beyond_limit_not_parsed"] is True
    assert result["observed"] == []
    malformed = [claim for claim in result["unknown"] if claim.get("reason") == "evtx_record_not_an_object"]
    assert [claim["claim_id"] for claim in malformed] == ["unknown:evtx:1"]


def test_evtx_exact_record_limit_is_not_reported_as_truncated():
    result = parse_windows_evtx_json(json.dumps([None]), max_records=1)
    assert result["declared"]["record_count"] == 1
    assert result["declared"]["records_beyond_limit_not_parsed"] is False
    assert len([claim for claim in result["unknown"] if claim.get("reason") == "evtx_record_not_an_object"]) == 1


@pytest.mark.parametrize("payload", ["[null, garbage]", "null\nnot json\n"])
def test_evtx_does_not_decode_records_after_limit(payload):
    result = parse_windows_evtx_json(payload, max_records=1)
    assert result["declared"]["record_count"] == 1
    assert result["declared"]["records_beyond_limit_not_parsed"] is True


@pytest.mark.parametrize("payload", ['[{"EventID":1}, {"EventID":2}', '[{"EventID":1}, garbage'])
def test_evtx_rejects_unclosed_array_even_after_record_limit(payload):
    with pytest.raises(TextEvidenceError, match="not a closed array"):
        parse_windows_evtx_json(payload, max_records=1)


@pytest.mark.parametrize("bad_limit", [0, -1, True, 1.5, "1"])
def test_evtx_rejects_invalid_record_limit(bad_limit):
    with pytest.raises(ValueError, match="max_records"):
        parse_windows_evtx_json("null", max_records=bad_limit)


def test_dispatcher_rejects_unsupported_formats(repo_kb, tmp_path):
    path = _write(tmp_path, "ok.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}]})
    with pytest.raises(ValueError, match="evidence_format must be one of"):
        ingest_evidence_file(path, "nessus-export", repo_kb)
    assert SUPPORTED_FORMATS == (
        "asset-inventory-json", "suricata-eve", "zeek-json",
        "syslog-text", "windows-evtx-json", "database-dump-sql",
        "database-select-export", "nmap-xml", "osv", "sbom", "wazuh",
    )


def test_nmap_xml_dispatcher_keeps_observations_separate_from_vulnerability_assessment(
    repo_kb, tmp_path
):
    path = tmp_path / "scan.xml"
    path.write_text(
        '<nmaprun scanner="nmap" version="7.95"><host><status state="up"/>'
        '<address addr="192.0.2.10" addrtype="ipv4"/><ports>'
        '<port protocol="tcp" portid="443"><state state="open"/>'
        '<service name="https" product="Example" version="1"/>'
        '</port></ports></host></nmaprun>',
        encoding="utf-8",
    )
    result = ingest_evidence_file(path, "nmap-xml", repo_kb, max_claims=20)
    assert result["format"] == "nmap-xml"
    assert len(result["claims"]["observed"]) == 2
    assert result["claims"]["matched"] == []
    assert result["claims"]["unknown"][0]["status"] == "not_assessed"
    assert result["provenance"]["declared"]["scanner_version"] == "7.95"


def test_flow_dispatcher_rejects_inventory_format(repo_kb, tmp_path):
    with pytest.raises(ValueError, match="evidence_format must be one of"):
        ingest_flow_file(tmp_path / "missing.jsonl", repo_kb, "asset-inventory-json")


def test_malformed_flow_export_is_rejected_fail_closed(repo_kb, tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text('{"event_type": "flow"}\nnot json\n', encoding="utf-8")
    with pytest.raises(ValueError, match="line 2"):
        ingest_flow_file(path, repo_kb, "suricata-eve")


def test_zeek_flow_export_is_ingested(repo_kb, tmp_path):
    path = tmp_path / "zeek.jsonl"
    records = [
        {"_path": "conn", "service": "modbus", "id.orig_h": "10.0.0.5",
         "id.resp_h": "10.0.0.10", "id.resp_p": 502, "ts": 1730714400.0},
        {"_path": "modbus", "function_code": 16, "ts": 1730714401.0},
    ]
    path.write_text("\n".join(json.dumps(r) for r in records) + "\n", encoding="utf-8")
    result = ingest_flow_file(path, repo_kb, "zeek-json")
    assert result["counts"]["observed"] == 2
    assert any(
        m["knowledge_record"] == "PROTO-MODBUS-TCP" for m in result["claims"]["matched"]
    )


def test_symlinked_evidence_file_is_rejected_for_integrity(repo_kb, tmp_path):
    real = _write(tmp_path, "real.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}]})
    link = tmp_path / "link.json"
    try:
        link.symlink_to(real)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")
    with pytest.raises(ValueError, match="symbolic link"):
        ingest_inventory_file(link, repo_kb)


def test_acquisition_opens_nonblocking_and_close_on_exec(repo_kb, tmp_path, monkeypatch):
    path = _write(tmp_path, "safe.json", VALID_INVENTORY)
    real_open = os.open
    seen_flags = []

    def recording_open(open_path, flags, *args, **kwargs):
        if Path(open_path) == path:
            seen_flags.append(flags)
        return real_open(open_path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", recording_open)
    ingest_inventory_file(path, repo_kb)
    assert len(seen_flags) == 1
    for flag_name in ("O_NONBLOCK", "O_CLOEXEC", "O_NOFOLLOW"):
        flag = getattr(os, flag_name, 0)
        if flag:
            assert seen_flags[0] & flag


def test_acquisition_fails_closed_without_no_follow_support(repo_kb, tmp_path, monkeypatch):
    from engine.ingest.evidence import _acquire_input
    path = _write(tmp_path, "safe.json", VALID_INVENTORY)
    monkeypatch.delattr(os, "O_NOFOLLOW", raising=False)
    with pytest.raises(ValueError, match="cannot safely open evidence"):
        _acquire_input(path)


def test_symlink_swap_between_checks_and_open_is_rejected(repo_kb, tmp_path, monkeypatch):
    """Deterministic swap-race regression (round-4 review): the pre-open
    ``is_symlink``/``stat`` checks and the final open are separate steps, so
    a path replaced with a symlink in between must still be rejected. The
    race window is simulated by making ``is_symlink`` lie (report the
    original regular file), which leaves only the no-follow descriptor
    open (``O_NOFOLLOW`` -> ``ELOOP``) to refuse the swapped symlink."""
    from engine.ingest.evidence import _acquire_input
    outside = _write(
        tmp_path / "..", "outside.json",
        {"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "EVIL"}]},
    )
    victim = _write(tmp_path, "victim.json",
                    {"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}]})
    original_identity = (victim.stat().st_dev, victim.stat().st_ino)
    victim.unlink()
    victim.symlink_to(outside)
    monkeypatch.setattr(Path, "is_symlink", lambda self: False)
    with pytest.raises(ValueError, match="symbolic link"):
        _acquire_input(victim, expected_file_identity=original_identity)


def test_acquisition_binds_the_open_to_the_workspace_resolved_identity(
    repo_kb, tmp_path
):
    """A regular-file swap (different inode, no symlink) between workspace
    resolution and acquisition must be refused when the caller supplies the
    resolved file's identity; without an expected identity the standalone
    library call still succeeds (digest describes what was read)."""
    from engine.ingest.evidence import _acquire_input
    path = _write(tmp_path, "swap.json",
                  {"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}]})
    resolved_identity = (path.stat().st_dev, path.stat().st_ino)
    # Same path, different regular file: the replacement is created while
    # the original still exists (guaranteeing a distinct inode) and then
    # renamed over the path, exactly like an adversarial swap.
    replacement = tmp_path / "replacement.json"
    replacement.write_text(json.dumps(
        {"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-2"}]}
    ), encoding="utf-8")
    assert (replacement.stat().st_dev, replacement.stat().st_ino) != resolved_identity
    os.replace(replacement, path)
    with pytest.raises(ValueError, match="no longer matches the file resolved"):
        _acquire_input(path, expected_file_identity=resolved_identity)
    digest, size, _text = _acquire_input(path)
    assert digest == hashlib.sha256(path.read_bytes()).hexdigest()
    assert size == path.stat().st_size


def test_expected_file_identity_must_be_a_dev_ino_pair(repo_kb, tmp_path):
    from engine.ingest.evidence import _acquire_input
    path = _write(tmp_path, "ok.json",
                  {"schema": INVENTORY_SCHEMA_TAG, "assets": [{"asset_id": "A-1"}]})
    with pytest.raises(ValueError, match="expected_file_identity"):
        _acquire_input(path, expected_file_identity=(1, 2, 3))
    with pytest.raises(ValueError, match="expected_file_identity"):
        _acquire_input(path, expected_file_identity=("dev", "ino"))


# ---------------------------------------------------------------------------
# provenance integrity: digest and parsed bytes are the same acquisition
# ---------------------------------------------------------------------------

def test_inventory_digest_always_describes_the_parsed_content(repo_kb, tmp_path):
    first = {"schema": INVENTORY_SCHEMA_TAG,
             "assets": [{"asset_id": "A-1", "vendor": "Siemens", "product": "P-1"}]}
    second = {"schema": INVENTORY_SCHEMA_TAG,
              "assets": [{"asset_id": "A-1", "vendor": "Siemens", "product": "P-2"}]}
    path = _write(tmp_path, "pair.json", first)
    result_a = ingest_inventory_file(path, repo_kb)
    digest_a = result_a["provenance"]["sha256"]
    observed_a = next(c for c in result_a["claims"]["observed"] if c["field"] == "product")
    # Change one byte of content: the digest and the parsed claim must move
    # together, because both describe the same acquired bytes.
    path.write_text(json.dumps(second), encoding="utf-8")
    result_b = ingest_inventory_file(path, repo_kb)
    digest_b = result_b["provenance"]["sha256"]
    observed_b = next(c for c in result_b["claims"]["observed"] if c["field"] == "product")
    assert digest_a == hashlib.sha256(json.dumps(first).encode()).hexdigest()
    assert digest_b == hashlib.sha256(json.dumps(second).encode()).hexdigest()
    assert digest_a != digest_b
    assert observed_a["value"] == "P-1" and observed_b["value"] == "P-2"


def test_flow_digest_always_describes_the_parsed_content(repo_kb, tmp_path):
    line_a = json.dumps({"timestamp": "2026-11-04T10:00:00Z", "event_type": "modbus",
                         "app_proto": "modbus", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2"})
    line_b = json.dumps({"timestamp": "2026-11-04T10:00:00Z", "event_type": "modbus",
                         "app_proto": "modbus", "src_ip": "10.0.0.9", "dest_ip": "10.0.0.2"})
    path = tmp_path / "flows.jsonl"
    path.write_text(line_a + "\n", encoding="utf-8")
    result_a = ingest_flow_file(path, repo_kb, "suricata-eve")
    digest_a = result_a["provenance"]["sha256"]
    path.write_text(line_b + "\n", encoding="utf-8")
    result_b = ingest_flow_file(path, repo_kb, "suricata-eve")
    digest_b = result_b["provenance"]["sha256"]
    assert digest_a == hashlib.sha256((line_a + "\n").encode()).hexdigest()
    assert digest_b == hashlib.sha256((line_b + "\n").encode()).hexdigest()
    assert digest_a != digest_b
    # The observed claim content tracks the acquired bytes: only the source
    # endpoint changed, so only that field moves between the two results.
    assert result_a["claims"]["observed"][0]["fields"]["source"] == "10.0.0.1"
    assert result_b["claims"]["observed"][0]["fields"]["source"] == "10.0.0.9"


def test_ingest_acquires_the_evidence_file_exactly_once(repo_kb, monkeypatch):
    """Digest and parsing must share ONE read; a second open would mean the
    digest could describe bytes other than the ones the claims came from."""
    opened: list[str] = []
    real_open = os.open

    def counting_open(path, flags, *args, **kwargs):
        if Path(path).name == INVENTORY_FIXTURE.name:
            opened.append(str(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", counting_open)
    ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    assert len(opened) == 1
    opened.clear()
    flow_opened: list[str] = []

    def flow_counting_open(path, flags, *args, **kwargs):
        if Path(path).name == EVE_FIXTURE.name:
            flow_opened.append(str(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", flow_counting_open)
    ingest_flow_file(EVE_FIXTURE, repo_kb, "suricata-eve")
    assert len(flow_opened) == 1


class _TamperedStream:
    """Wrapper that simulates a file changing while it is being read.

    ``read`` returns fewer bytes than the (unchanged, real) file descriptor
    reports, exactly like a concurrent truncation that still leaves the
    inode identity intact for the after-read fstat; the acquisition guard
    must detect the size/identity mismatch instead of parsing the payload.
    """

    def __init__(self, real_stream, fraction: float | None = None, extend_by: int = 0):
        self._real = real_stream
        self._fraction = fraction
        self._extend_by = extend_by

    def fileno(self):
        return self._real.fileno()

    def read(self, size):
        payload = self._real.read(size)
        if self._fraction is not None:
            return payload[: int(len(payload) * self._fraction)]
        return payload + b"x" * self._extend_by

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, *exc_info):
        return self._real.__exit__(*exc_info)


def test_file_shrunk_during_acquisition_is_rejected(repo_kb, tmp_path, monkeypatch):
    path = _write(tmp_path, "shrink.json", {"schema": INVENTORY_SCHEMA_TAG,
                                            "assets": [{"asset_id": "A-1"}]})
    real_fdopen = os.fdopen

    def tampered_fdopen(fd, *args, **kwargs):
        return _TamperedStream(real_fdopen(fd, *args, **kwargs), fraction=0.5)

    monkeypatch.setattr(os, "fdopen", tampered_fdopen)
    with pytest.raises(ValueError, match="changed during acquisition"):
        ingest_inventory_file(path, repo_kb)


def test_file_growing_during_acquisition_is_rejected_at_the_byte_cap(
    repo_kb, tmp_path, monkeypatch
):
    from engine.agent import telemetry
    monkeypatch.setattr(telemetry, "_MAX_BYTES", 512)
    path = _write(tmp_path, "grow.json", {"schema": INVENTORY_SCHEMA_TAG,
                                          "assets": [{"asset_id": "A-1"}]})
    real_fdopen = os.fdopen

    def tampered_fdopen(fd, *args, **kwargs):
        return _TamperedStream(real_fdopen(fd, *args, **kwargs), extend_by=600)

    monkeypatch.setattr(os, "fdopen", tampered_fdopen)
    with pytest.raises(ValueError, match="exceeds"):
        ingest_inventory_file(path, repo_kb)


def test_same_size_overwrite_with_restored_mtime_is_rejected(repo_kb, tmp_path, monkeypatch):
    path = _write(tmp_path, "same-size.json", VALID_INVENTORY)
    original_mtime = path.stat().st_mtime_ns
    real_fdopen = os.fdopen

    class _RewriteBeforeRead:
        def __init__(self, stream):
            self.stream = stream

        def fileno(self):
            return self.stream.fileno()

        def read(self, size):
            before = path.stat()
            with path.open("r+b") as writer:
                current = writer.read()
                changed = current.replace(b"A-1", b"A-9")
                assert len(changed) == len(current)
                writer.seek(0)
                writer.write(changed)
                writer.flush()
                os.fsync(writer.fileno())
            os.utime(path, ns=(before.st_atime_ns, original_mtime))
            assert path.stat().st_mtime_ns == original_mtime
            return self.stream.read(size)

        def __enter__(self):
            self.stream.__enter__()
            return self

        def __exit__(self, *args):
            return self.stream.__exit__(*args)

    monkeypatch.setattr(os, "fdopen", lambda fd, *a, **kw: _RewriteBeforeRead(real_fdopen(fd, *a, **kw)))
    with pytest.raises(ValueError, match="changed during acquisition"):
        ingest_inventory_file(path, repo_kb)


# ---------------------------------------------------------------------------
# analysis budget: matching work and intermediate memory are bounded
# ---------------------------------------------------------------------------

def _budget_by_rule(result):
    return next(
        c for c in result["claims"]["inferred"]
        if c["rule"] == "dq.analysis_budget_exceeded"
    )


def test_budget_block_reports_honest_counters_for_a_complete_run(repo_kb):
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    assert result["analysis_complete"] is True
    budget = result["analysis_budget"]
    assert budget["records_declared"] == 5
    assert budget["records_fully_claimed"] == 5
    assert budget["observed_complete"] is True
    assert budget["matching_complete"] is True
    assert budget["claims_complete"] is True
    assert budget["exceeded"] is False
    assert budget["claims_not_built"] == 0
    assert budget["matching_evaluations_skipped"] == 0
    # 4 matchable assets x 10 curated CVE records + 2 protocol posture
    # lookups (s7comm, modbus-tcp): every candidate evaluation is counted.
    assert budget["matching_evaluations_used"] == 42
    assert budget["matching_evaluations_used"] + budget["matching_evaluations_skipped"] == 42


def test_matching_budget_stops_work_and_is_visible(repo_kb, tmp_path, monkeypatch):
    from engine.ingest import evidence
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [
            {"asset_id": "A-0", "vendor": "Siemens", "product": "SIMATIC WinCC V8.0",
             "software_version": "V8.0 Update 3"},
            {"asset_id": "A-1", "vendor": "Siemens",
             "product": "Industrial Edge Device Kit - arm64 V1.26",
             "software_version": "V1.26.0"},
            {"asset_id": "A-2", "vendor": "Siemens",
             "product": "Industrial Edge Device Kit - x86-64 V1.26",
             "software_version": "V1.26.0"},
        ],
    }
    path = _write(tmp_path, "three.json", inventory)
    total_candidates = 3 * 10  # 3 matchable assets x 10 curated CVE records
    monkeypatch.setattr(evidence, "_MAX_MATCHING_EVALUATIONS", 12)
    real_evaluate = evidence.evaluate_cve_applicability
    invocations = []

    def counting_evaluate(asset, record):
        invocations.append(record)
        return real_evaluate(asset, record)

    monkeypatch.setattr(evidence, "evaluate_cve_applicability", counting_evaluate)
    result = ingest_inventory_file(path, repo_kb)
    budget = result["analysis_budget"]
    # The work limit is actually applied: the real matcher ran exactly
    # budget-many times, not merely a small JSON.
    assert len(invocations) == 12
    assert budget["matching_evaluations_used"] == 12
    assert budget["matching_evaluations_skipped"] == total_candidates - 12
    assert budget["matching_evaluations_used"] + budget["matching_evaluations_skipped"] == total_candidates
    assert result["analysis_complete"] is False
    assert budget["exceeded"] is True
    assert budget["matching_complete"] is False
    assert budget["observed_complete"] is True
    # Partial results are still deterministic: asset A-0 was fully evaluated
    # (its match, CVE-2026-59241, sorts last and was reached); A-1 was cut
    # after two records and produced nothing; A-2 was never evaluated.
    cve_claims = [m for m in result["claims"]["matched"] if m["catalog"] == "cve_intelligence"]
    assert [m["claim_id"] for m in cve_claims] == ["matched:0:CVE-2026-59241"]
    assert _budget_by_rule(result)["matching_evaluations_skipped"] == 18


def test_intermediate_claim_budget_bounds_memory_and_is_visible(
    repo_kb, tmp_path, monkeypatch
):
    from engine.ingest import evidence
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [
            {"asset_id": f"A-{i}", "vendor": "Siemens", "product": "P",
             "software_version": "1.0"}
            for i in range(3)
        ],
    }
    path = _write(tmp_path, "memory.json", inventory)
    monkeypatch.setattr(evidence, "_MAX_INTERMEDIATE_CLAIMS", 9)
    result = ingest_inventory_file(path, repo_kb)
    budget = result["analysis_budget"]
    # 4 claims per asset fit twice (8); the third asset's batch is refused
    # whole, the memory marker is built on top, and nothing crashes.
    assert budget["intermediate_claims_built"] == 10
    assert budget["intermediate_claims_built"] <= budget["intermediate_claims_budget"] + 1
    assert budget["claims_not_built"] >= 1
    assert budget["records_declared"] == 3
    assert budget["records_fully_claimed"] == 2
    assert budget["observed_complete"] is False
    assert result["analysis_complete"] is False
    assert budget["exceeded"] is True
    assert _budget_by_rule(result)["claims_not_built"] >= 1
    # Every emitted claim class is consistent with what was actually built.
    assert result["counts"]["observed"] == 8
    # derived_from references stay inside the built observed set.
    observed_ids = {c["claim_id"] for c in result["claims"]["observed"]}
    for claim_class in ("matched", "inferred", "unknown"):
        for claim in result["claims"][claim_class]:
            assert set(claim.get("derived_from", [])) <= observed_ids


def test_intermediate_claim_budget_stops_before_single_asset_expansion(
    repo_kb, tmp_path
):
    """Adversarial under-file-cap regression (round-4 review): one asset
    whose ``protocols`` array alone exceeds the 250 000 intermediate-claim
    budget while the file stays far under the 20 MiB input cap. Claim
    slots are reserved BEFORE each claim is materialized, so expansion
    stops exactly at the budget instead of allocating the whole per-asset
    list first; the partially expanded asset is discarded whole."""
    from engine.ingest.evidence import _MAX_INTERMEDIATE_CLAIMS
    items = 400_000  # ~3.6 MB serialized: far under the 20 MiB byte cap
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{"asset_id": "A-1", "protocols": ["modbus"] * items}],
    }
    raw = json.dumps(inventory)
    assert len(raw.encode("utf-8")) < 20 * 1024 * 1024
    path = tmp_path / "huge.json"
    path.write_text(raw, encoding="utf-8")
    result = ingest_inventory_file(path, repo_kb)
    budget = result["analysis_budget"]
    assert result["analysis_complete"] is False
    assert budget["exceeded"] is True
    assert budget["observed_complete"] is False
    # Work stopped exactly at the budget: every materialized claim reserved
    # its slot first (the +1 is the deliberately over-budget visibility
    # marker, which is counted honestly).
    assert budget["intermediate_claims_built"] == _MAX_INTERMEDIATE_CLAIMS + 1
    assert budget["intermediate_claims_built"] <= budget["intermediate_claims_budget"] + 1
    assert budget["claims_not_built"] >= 1
    # All-or-nothing: the partially expanded asset left nothing behind.
    assert budget["records_declared"] == 1
    assert budget["records_fully_claimed"] == 0
    assert result["counts"]["observed"] == 0
    assert result["claims"]["observed"] == []
    assert result["claims"]["matched"] == []
    assert result["counts"]["inferred"] == 1  # only the budget marker
    assert _budget_by_rule(result)["claims_not_built"] >= 1


def test_rejected_asset_batch_discards_its_claims_and_findings(
    repo_kb, tmp_path
):
    """Budget exhaustion mid-asset must leave nothing of that asset behind:
    no partial observed claims and none of the data-quality findings its
    raw protocol labels produced. The unnormalizable labels also prove DQ
    findings are budgeted intermediate objects — the refusal here happens
    exactly at a finding's slot reservation."""
    from engine.ingest.evidence import _MAX_INTERMEDIATE_CLAIMS
    # Each invalid label costs one raw observed claim + one DQ finding, so
    # a 200 000-item array exhausts the 250 000 budget mid-asset.
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [
            {"asset_id": "A-0", "protocols": ["Modbus/TCP"] * 200_000},
            {"asset_id": "A-1", "vendor": "Siemens", "product": "SIMATIC S7-1500"},
        ],
    }
    path = _write(tmp_path, "labels.json", inventory)
    result = ingest_inventory_file(path, repo_kb)
    budget = result["analysis_budget"]
    assert result["analysis_complete"] is False
    assert budget["observed_complete"] is False
    assert budget["intermediate_claims_built"] == _MAX_INTERMEDIATE_CLAIMS + 1
    assert budget["intermediate_claims_built"] <= budget["intermediate_claims_budget"] + 1
    # The rejected batch left neither claims nor findings behind.
    assert result["claims"]["observed"] == []
    assert result["counts"]["observed"] == 0
    assert [
        c for c in result["claims"]["inferred"]
        if c["rule"] == "dq.unnormalized_protocol_label"
    ] == []
    assert budget["records_declared"] == 2
    assert budget["records_fully_claimed"] == 0
    assert _budget_by_rule(result)["claims_not_built"] >= 1


def test_matching_budget_applies_at_real_scale_with_many_candidates(repo_kb, tmp_path, monkeypatch):
    """10 000 matchable assets x 30 lightweight candidate records = 300 000
    candidate evaluations against the shipped 100 000 budget: the matcher
    must stop at exactly the budget and flag the result as incomplete."""
    from types import SimpleNamespace

    from engine.ingest import evidence
    synthetic = {
        f"CVE-0000-{i:04d}": SimpleNamespace(data={"affected_products": []})
        for i in range(30)
    }
    monkeypatch.setattr(repo_kb, "cve_intelligence", synthetic)
    real_evaluate = evidence.evaluate_cve_applicability
    invocations = []

    def counting_evaluate(asset, record):
        invocations.append(record)
        return real_evaluate(asset, record)

    monkeypatch.setattr(evidence, "evaluate_cve_applicability", counting_evaluate)
    assets = [
        {"asset_id": f"A-{i}", "vendor": "V", "product": "P", "software_version": "1.2.3"}
        for i in range(10_000)
    ]
    path = _write(tmp_path, "scale.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": assets})
    result = ingest_inventory_file(path, repo_kb, max_claims=501)
    budget = result["analysis_budget"]
    assert len(invocations) == 100_000
    assert budget["matching_evaluations_used"] == 100_000
    assert budget["matching_evaluations_skipped"] == 200_000
    assert budget["matching_evaluations_used"] + budget["matching_evaluations_skipped"] == 300_000
    assert result["analysis_complete"] is False
    assert budget["matching_complete"] is False
    assert budget["observed_complete"] is True
    assert budget["records_declared"] == 10_000
    assert budget["records_fully_claimed"] == 10_000
    # The budget finding was built AND stays visible in-stream: the
    # representative reservation guarantees every non-empty class keeps
    # emitted claims even though the observed class alone dwarfs the
    # 501-claim emission budget. The top-level analysis_complete flag and
    # analysis_budget block carry the same visibility contract.
    assert result["counts"]["inferred"] == 1
    assert _budget_by_rule(result)["matching_evaluations_skipped"] == 200_000
    assert result["claims"]["inferred"], "the truncation marker must be emitted"


def test_flow_ingestion_respects_the_intermediate_claim_budget(repo_kb, tmp_path, monkeypatch):
    from engine.ingest import evidence
    monkeypatch.setattr(evidence, "_MAX_INTERMEDIATE_CLAIMS", 2)
    result = ingest_flow_file(EVE_FIXTURE, repo_kb, "suricata-eve")
    budget = result["analysis_budget"]
    assert budget["records_declared"] == 4
    assert budget["records_fully_claimed"] == 2
    assert budget["observed_complete"] is False
    assert result["counts"]["observed"] == 2
    assert result["analysis_complete"] is False
    assert budget["exceeded"] is True
    assert _budget_by_rule(result)["records_fully_claimed"] == 2
    assert _budget_by_rule(result)["claims_not_built"] >= 1


def test_flow_matching_budget_skips_protocol_candidates_visibly(repo_kb, tmp_path, monkeypatch):
    from engine.ingest import evidence
    monkeypatch.setattr(evidence, "_MAX_MATCHING_EVALUATIONS", 0)
    result = ingest_flow_file(EVE_FIXTURE, repo_kb, "suricata-eve")
    budget = result["analysis_budget"]
    # All 4 events were observed; the two distinct protocol labels
    # (modbus-tcp, some-private-proto) were never evaluated.
    assert budget["observed_complete"] is True
    assert budget["matching_evaluations_used"] == 0
    assert budget["matching_evaluations_skipped"] == 2
    assert result["claims"]["matched"] == []
    assert result["claims"]["unknown"] == []
    assert result["analysis_complete"] is False
    assert budget["exceeded"] is True
    assert _budget_by_rule(result)["matching_evaluations_skipped"] == 2


def test_matching_budget_never_breaks_derived_from_integrity(repo_kb, tmp_path, monkeypatch):
    """A truncated run still only derives matched claims from emitted
    observed claims, preserving the evidence chain."""
    from engine.ingest import evidence
    monkeypatch.setattr(evidence, "_MAX_MATCHING_EVALUATIONS", 5)
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    observed_ids = {c["claim_id"] for c in result["claims"]["observed"]}
    for claim in result["claims"]["matched"]:
        assert set(claim["derived_from"]) <= observed_ids
    for claim in result["claims"]["matched"]:
        assert claim["evidence_class"] == "curated_knowledge_not_observed_environment"


# ---------------------------------------------------------------------------
# emission: per-class representatives, class paging, transport budget
# ---------------------------------------------------------------------------

def _pageable_inventory(count: int) -> dict:
    """Inventory whose observed claims vastly outnumber any small budget."""
    return {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [
            {"asset_id": f"A-{i:03d}", "vendor": "Siemens",
             "product": "SIMATIC S7-1500", "protocols": ["modbus"]}
            for i in range(count)
        ],
    }


def test_large_inventory_emission_keeps_representatives_for_every_class(repo_kb, tmp_path):
    path = _write(tmp_path, "wide.json", _pageable_inventory(40))
    result = ingest_inventory_file(path, repo_kb, max_claims=30)
    assert result["truncated"] is True
    counts = result["counts"]
    assert counts["observed"] == 160
    assert counts["matched"] == 40
    assert counts["unknown"] == 124  # 3 per asset + 4 file-level declarations
    assert counts["emitted"] == 30
    emitted = result["emission"]["emitted_per_class"]
    # No class is starved: observed fills most of the budget, but matched,
    # inferred and unknown keep their representative slices.
    assert emitted["observed"] == counts["emitted"] - 3 * result["emission"]["representatives_per_class"]
    assert 0 < emitted["matched"] < counts["matched"]
    assert 0 < emitted["inferred"] < counts["inferred"]
    assert 0 < emitted["unknown"] < counts["unknown"]
    assert result["emission"]["next_offset"] is None
    assert result["emission"]["claim_class"] == "all"
    assert result["transport"]["truncated"] is False
    assert result["transport"]["claims_dropped_for_transport"] == 0


def test_claim_class_filter_retrieves_every_matched_claim(repo_kb, tmp_path):
    path = _write(tmp_path, "wide.json", _pageable_inventory(40))
    result = ingest_inventory_file(path, repo_kb, max_claims=50, claim_class="matched")
    matched = result["claims"]["matched"]
    assert len(matched) == result["counts"]["matched"] == 40
    assert all(m["evidence_class"] == "curated_knowledge_not_observed_environment"
               for m in matched)
    assert result["emission"]["claim_class"] == "matched"
    assert result["emission"]["next_offset"] is None
    # The requested class is fully retrieved; the leftover budget only
    # exposes a slice of observed, so the result as a whole is truncated.
    assert result["truncated"] is True
    assert result["claims"]["observed"]
    assert result["emission"]["emitted_per_class"]["observed"] == 10


def test_claim_offset_pages_deterministically_through_a_class(repo_kb, tmp_path):
    path = _write(tmp_path, "wide.json", _pageable_inventory(40))
    full = ingest_inventory_file(path, repo_kb, max_claims=1000, claim_class="unknown")
    complete_ids = [c["claim_id"] for c in full["claims"]["unknown"]]
    assert len(complete_ids) == 124

    paged: list[str] = []
    offset = 0
    for _ in range(10):
        page = ingest_inventory_file(
            path, repo_kb, max_claims=30, claim_class="unknown", claim_offset=offset
        )
        ids = [c["claim_id"] for c in page["claims"]["unknown"]]
        assert len(ids) <= 30
        assert page["emission"]["claim_offset"] == offset
        paged.extend(ids)
        offset = page["emission"]["next_offset"]
        if offset is None:
            break
    assert paged == complete_ids, "paging must reconstruct the class in order"
    assert len(set(paged)) == len(paged), "pages must never overlap"


def test_invalid_emission_requests_fail_closed(repo_kb, tmp_path):
    path = _write(tmp_path, "ok.json", {"schema": INVENTORY_SCHEMA_TAG,
                                        "assets": [{"asset_id": "A-1"}]})
    with pytest.raises(ValueError, match="claim_class must be one of"):
        ingest_inventory_file(path, repo_kb, claim_class="everything")
    with pytest.raises(ValueError, match="claim_offset must be a non-negative integer"):
        ingest_inventory_file(path, repo_kb, claim_class="matched", claim_offset=-1)
    with pytest.raises(ValueError, match="claim_offset must be a non-negative integer"):
        ingest_inventory_file(path, repo_kb, claim_class="matched", claim_offset=True)
    with pytest.raises(ValueError, match="claim_offset applies only"):
        ingest_inventory_file(path, repo_kb, claim_class="all", claim_offset=10)
    with pytest.raises(ValueError, match="claim_class must be one of"):
        ingest_flow_file(path, repo_kb, "suricata-eve", claim_class="everything")


def test_transport_budget_drops_observed_first_and_keeps_knowledge_claims(repo_kb, tmp_path):
    assets = [
        {"asset_id": f"A-{i:03d}", "vendor": "Siemens",
         "product": "SIMATIC S7-1500", "protocols": ["modbus"],
         "description": "d" * 900}
        for i in range(150)
    ]
    path = _write(tmp_path, "heavy.json", {"schema": INVENTORY_SCHEMA_TAG, "assets": assets})
    uncapped = ingest_inventory_file(path, repo_kb, max_claims=500)
    assert uncapped["emission"]["emitted_per_class"]["matched"] == 8
    assert uncapped["emission"]["emitted_per_class"]["unknown"] == 8

    capped = ingest_inventory_file(path, repo_kb, max_claims=500, max_output_bytes=16_000)
    transport = capped["transport"]
    assert transport["max_output_bytes"] == 16_000
    assert transport["truncated"] is True
    assert transport["serialized_bytes"] <= 16_000
    assert transport["claims_dropped_for_transport"] > 0
    # The abundant observed class absorbs the transport pressure; the
    # knowledge matches and unknown gaps are preserved and remain
    # retrievable via claim_class paging.
    assert (capped["emission"]["emitted_per_class"]["observed"]
            < uncapped["emission"]["emitted_per_class"]["observed"])
    assert capped["emission"]["emitted_per_class"]["matched"] == 8
    assert capped["emission"]["emitted_per_class"]["unknown"] == 8
    assert len(json.dumps(capped, ensure_ascii=False).encode("utf-8")) <= 16_000


def test_transport_budget_below_fixed_overhead_fails_closed(repo_kb, tmp_path):
    path = _write(tmp_path, "ok.json", {"schema": INVENTORY_SCHEMA_TAG,
                                        "assets": [{"asset_id": "A-1"}]})
    with pytest.raises(ValueError, match="max_output_bytes is below the fixed result overhead"):
        ingest_inventory_file(path, repo_kb, max_output_bytes=64)


def _strict_result_size(result) -> int:
    return len(json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8"))


def test_transport_serialized_bytes_equals_final_encoded_length(repo_kb, tmp_path):
    """transport.serialized_bytes must describe the response exactly as the
    consumer receives it. Writing the final byte count in place of the 0
    placeholder changes the encoded length, so the value is settled to a
    fixed point before the fit decision (review round 4)."""
    path = _write(tmp_path, "mid.json", _pageable_inventory(40))
    for budget in (None, 16_000):
        result = ingest_inventory_file(
            path, repo_kb, max_claims=200, max_output_bytes=budget
        )
        assert _strict_result_size(result) == result["transport"]["serialized_bytes"]
        if budget is not None:
            assert result["transport"]["serialized_bytes"] <= budget


def test_transport_budget_tight_boundary_never_exceeds_budget(repo_kb, tmp_path):
    """Boundary regression: budgets within the decimal-width slack of the
    serialized-size field previously passed the fit loop with the 0
    placeholder and then overflowed when the real count was written,
    pushing the response over max_output_bytes. Sweeping budgets around
    the exact uncapped size proves both invariants at the tight boundary:
    the final encoded length equals transport.serialized_bytes and never
    exceeds max_output_bytes."""
    path = _write(tmp_path, "wide.json", _pageable_inventory(40))
    uncapped = ingest_inventory_file(path, repo_kb, max_claims=500)
    exact = uncapped["transport"]["serialized_bytes"]
    assert exact > 10_000, "multi-digit width keeps the placeholder shorter"
    for budget in range(exact - 8, exact + 1):
        result = ingest_inventory_file(
            path, repo_kb, max_claims=500, max_output_bytes=budget
        )
        encoded = _strict_result_size(result)
        assert encoded == result["transport"]["serialized_bytes"], (
            f"budget {budget}: serialized_bytes must be the exact length"
        )
        assert encoded <= budget, f"budget {budget}: encoded to {encoded} bytes"


# ---------------------------------------------------------------------------
# extra fields: serialized-size bounding against the response budget
# ---------------------------------------------------------------------------

def _strict_serialization(value):
    return json.dumps(value, ensure_ascii=False, allow_nan=False,
                      sort_keys=True, separators=(",", ":"))


def test_oversized_extra_field_is_bounded_with_hash_and_marker(repo_kb, tmp_path):
    from engine.ingest.evidence import (
        _MAX_EXTRA_FIELD_BYTES,
        _MAX_EXTRA_FIELD_PREVIEW_BYTES,
    )
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{"asset_id": "A-1", "notes": "A" * 5000,
                    "last_seen": "2026-11-03T21:12:04-05:00"}],
    }
    result = ingest_inventory_file(_write(tmp_path, "big.json", inventory), repo_kb)
    claim = next(c for c in result["claims"]["observed"] if c["field"] == "extra_fields")
    value = claim["value"]
    assert value["last_seen"] == "2026-11-03T21:12:04-05:00"
    marker = value["notes"]
    assert marker["value_truncated"] is True
    full = _strict_serialization("A" * 5000)
    assert marker["serialized_bytes"] == len(full.encode("utf-8"))
    assert marker["serialized_bytes"] > _MAX_EXTRA_FIELD_BYTES
    assert marker["sha256"] == hashlib.sha256(full.encode("utf-8")).hexdigest()
    assert 0 < len(marker["preview"].encode("utf-8")) <= _MAX_EXTRA_FIELD_PREVIEW_BYTES
    assert marker["preview"].startswith('"AAAA')
    assert claim["fields_bounded"] is True
    finding = next(c for c in result["claims"]["inferred"]
                   if c["rule"] == "dq.unrecognized_asset_fields")
    assert finding["fields"] == ["last_seen", "notes"]


def test_extra_field_budget_exhaustion_keeps_names_and_counts(repo_kb, tmp_path):
    from engine.ingest.evidence import _MAX_EXTRA_FIELD_ENTRIES
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{"asset_id": "A-1",
                    **{f"tag_{i:03d}": "B" * 1000 for i in range(100)}}],
    }
    result = ingest_inventory_file(_write(tmp_path, "tags.json", inventory), repo_kb)
    claim = next(c for c in result["claims"]["observed"] if c["field"] == "extra_fields")
    value = claim["value"]
    assert len(value) == _MAX_EXTRA_FIELD_ENTRIES
    assert claim["entries_omitted"] == 100 - _MAX_EXTRA_FIELD_ENTRIES
    assert claim["fields_bounded"] is True
    # Early entries fit the per-asset byte budget verbatim; the rest are
    # markers. Once the budget is exhausted the markers lose their preview
    # but never their name, size and hash.
    preserved = [k for k, v in value.items() if not isinstance(v, dict)]
    assert preserved, "small-enough entries must stay verbatim"
    marker = value["tag_063"]
    assert marker["value_truncated"] is True
    assert marker["serialized_bytes"] == len(_strict_serialization("B" * 1000).encode("utf-8"))
    assert marker["sha256"] == hashlib.sha256(
        _strict_serialization("B" * 1000).encode("utf-8")
    ).hexdigest()
    assert any("preview" not in v for v in value.values() if isinstance(v, dict))
    finding = next(c for c in result["claims"]["inferred"]
                   if c["rule"] == "dq.unrecognized_asset_fields")
    assert finding["fields_truncated"] is True
    assert finding["fields_declared"] == 100
    assert len(finding["fields"]) == _MAX_EXTRA_FIELD_ENTRIES


def test_oversized_extra_field_name_is_a_contract_violation(repo_kb, tmp_path):
    inventory = {
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{"asset_id": "A-1", "x" * 129: 1}],
    }
    with pytest.raises(ValueError, match="extra field name exceeds"):
        ingest_inventory_file(_write(tmp_path, "key.json", inventory), repo_kb)


def test_non_strict_json_extra_value_is_never_preserved_raw(repo_kb, tmp_path):
    """NaN parses in Python but cannot survive strict JSON serialization of
    the response; the bounded marker keeps the result serializable."""
    raw = json.dumps({
        "schema": INVENTORY_SCHEMA_TAG,
        "assets": [{"asset_id": "A-1", "gauge": float("nan")}],
    })
    path = tmp_path / "nan.json"
    path.write_text(raw, encoding="utf-8")
    result = ingest_inventory_file(path, repo_kb)
    claim = next(c for c in result["claims"]["observed"] if c["field"] == "extra_fields")
    marker = claim["value"]["gauge"]
    assert marker["value_truncated"] is True
    assert marker["serialization"] == "repr_fallback_non_strict_json"
    assert marker["preview"] == "nan"
    assert marker["sha256"] == hashlib.sha256(b"nan").hexdigest()
    # The whole result must remain strictly JSON-serializable.
    json.dumps(result, ensure_ascii=False, allow_nan=False)


# ---------------------------------------------------------------------------
# V2 typed inventory: provenance, process context and communication paths
# ---------------------------------------------------------------------------

V2_INVENTORY_FIXTURE = (
    ROOT / "tests" / "fixtures" / "evidence" /
    "asset_inventory_v2_design_example.json"
)


def _v2_document():
    return json.loads(V2_INVENTORY_FIXTURE.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    "payload",
    [
        '{"schema":"htm.asset-inventory/2","schema":"htm.asset-inventory/2","assets":[]}',
        '{"schema":"htm.asset-inventory/2","assets":[{"asset_id":"A-1","asset_id":"A-1","field_provenance":{"asset_id":{"basis":"operator_declared","source_ref":"fixture"}}}]}',
        '{"schema":"htm.asset-inventory/2","assets":[{"asset_id":"A-1","field_provenance":{"asset_id":{"basis":"operator_declared","basis":"source_documented","source_ref":"fixture"}}}]}',
        '{"schema":"htm.asset-inventory/2","assets":[{"asset_id":"A-1","field_provenance":{"asset_id":{"basis":"operator_declared","source_ref":"fixture"}}}],"communication_paths":[{"path_id":"P-1","path_id":"P-1","source_asset_id":"A-1","destination_asset_id":"A-1","direction":"bidirectional","field_provenance":{"path_id":{"basis":"operator_declared","source_ref":"path.id"},"source_asset_id":{"basis":"operator_declared","source_ref":"path.source"},"destination_asset_id":{"basis":"operator_declared","source_ref":"path.destination"},"direction":{"basis":"operator_declared","source_ref":"path.direction"}}}]}',
        '{"schema":"htm.asset-inventory/2","assets":[{"asset_id":"A-1","process_function":{"process_area":"x","process_area":"y","function":"f","description":"d","basis":"modeled"},"field_provenance":{"asset_id":{"basis":"operator_declared","source_ref":"fixture"},"process_function":{"basis":"operator_declared","source_ref":"fixture"}}}]}',
        '{"schema":"htm.asset-inventory/2","assets":[{"asset_id":"A-1","criticality":{"level":"high","level":"critical","basis":"modeled","rationale":"r","consequence_of_loss":"c"},"field_provenance":{"asset_id":{"basis":"operator_declared","source_ref":"fixture"},"criticality":{"basis":"operator_declared","source_ref":"fixture"}}}]}',
        '{"schema":"htm.asset-inventory/1","assets":[{"asset_id":"A-1","asset_id":"A-2"}]}',
    ],
)
def test_inventory_rejects_duplicate_json_object_keys(repo_kb, tmp_path, payload):
    path = _write(tmp_path, "duplicate-json-key.json", payload)
    with pytest.raises(EvidenceIngestionError, match="duplicate JSON object key"):
        ingest_inventory_file(path, repo_kb)


@pytest.mark.parametrize(
    ("target", "value"),
    [
        ("generated_at", "2026-11-09 10:00:00+00:00"),
        ("generated_at", None),
        ("collection", None),
        ("collection.method", ""),
        ("collection.method", "M" * 129),
        ("collection.source_system", None),
        ("collection.source_system", "S" * 257),
        ("collection.collected_at", "2026-11-09T10:00:00"),
        ("collection.collected_at", "2026-02-30T10:00:00Z"),
    ],
)
def test_v2_rejects_inventory_metadata_outside_schema_contract(
    repo_kb, tmp_path, target, value
):
    jsonschema = pytest.importorskip("jsonschema")
    document = _v2_document()
    if target == "generated_at":
        document[target] = value
    elif target == "collection":
        document[target] = value
    else:
        field = target.split(".", 1)[1]
        document.setdefault("collection", {})[field] = value

    schema_path = ROOT / "schemas" / "htm.asset-inventory-2.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    )
    assert list(validator.iter_errors(document)), "test value must violate the V2 schema"

    path = _write(tmp_path, "invalid-v2-metadata.json", document)
    with pytest.raises(EvidenceIngestionError):
        ingest_inventory_file(path, repo_kb)


@pytest.mark.parametrize(
    "timestamp",
    [
        "2026-11-09 10:00:00+00:00",
        "2026-11-09T10:00:00",
        "2026-02-30T10:00:00Z",
        "2026-11-09T10:00:00z",
    ],
)
def test_v2_field_provenance_timestamp_matches_schema_datetime_format(
    repo_kb, tmp_path, timestamp
):
    jsonschema = pytest.importorskip("jsonschema")
    document = _v2_document()
    document["assets"][0]["field_provenance"]["vendor"]["collected_at"] = timestamp

    schema_path = ROOT / "schemas" / "htm.asset-inventory-2.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    )
    assert list(validator.iter_errors(document)), "test timestamp must violate date-time format"

    path = _write(tmp_path, "invalid-v2-provenance-time.json", document)
    with pytest.raises(EvidenceIngestionError, match="RFC 3339"):
        ingest_inventory_file(path, repo_kb)


def test_v2_accepts_rfc3339_utc_z_and_offset_timestamps(repo_kb, tmp_path):
    document = _v2_document()
    document["generated_at"] = "2026-11-09T10:00:00Z"
    document["collection"]["collected_at"] = "2026-11-09T10:00:00-05:00"
    document["assets"][0]["field_provenance"]["vendor"]["collected_at"] = (
        "2026-11-09T10:00:00+00:00"
    )
    path = _write(tmp_path, "valid-rfc3339-metadata.json", document)
    result = ingest_inventory_file(path, repo_kb)
    assert result["status"] == "ingested"


def test_v2_fixture_ingests_typed_declarations_and_path_claims(repo_kb):
    result = ingest_inventory_file(V2_INVENTORY_FIXTURE, repo_kb)
    assert result["status"] == "ingested"
    assert result["parser"] == {"id": PARSER_ID, "version": PARSER_VERSION}
    assert result["limits"]["inventory_schema"] == INVENTORY_SCHEMA_TAG_V2
    assert result["analysis_complete"] is True

    observed = result["claims"]["observed"]
    process = next(c for c in observed if c.get("field") == "process_function")
    criticality = next(c for c in observed if c.get("field") == "criticality")
    dependency = next(c for c in observed if c.get("field") == "depends_on")
    path_claim = next(c for c in observed if c.get("field") == "communication_path")
    for claim in (process, criticality, dependency, path_claim):
        assert claim["evidence_origin"] == "operator_supplied_file"
        assert claim["evidence_class"] == "operator_supplied_declaration"
        assert claim["assertion_status"] == "declared_not_runtime_verified"
        assert claim["field_provenance"]
    assert process["value"]["function"] == "Control chemical dosing"
    assert criticality["value"]["level"] == "high"
    assert dependency["value"] == ["AIT-01"]
    assert path_claim["value"]["port"] == 502
    assert path_claim["value"]["protocol"] == "modbus-tcp"

    matched = [c for c in result["claims"]["matched"] if c.get("catalog") == "protocols"]
    assert any(c["knowledge_record"] == "PROTO-MODBUS-TCP" for c in matched)
    assert all(c["evidence_class"] == "curated_knowledge_not_observed_environment" for c in matched)


def test_v2_schema_validates_the_committed_design_fixture():
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = ROOT / "schemas" / "htm.asset-inventory-2.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    document = _v2_document()
    jsonschema.Draft202012Validator.check_schema(schema)
    errors = list(jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    ).iter_errors(document))
    assert errors == []


def test_v2_requires_exact_field_provenance_coverage(repo_kb, tmp_path):
    document = _v2_document()
    del document["assets"][0]["field_provenance"]["product"]
    path = _write(tmp_path, "missing-field-source.json", document)
    with pytest.raises(EvidenceIngestionError, match="field_provenance keys must exactly match"):
        ingest_inventory_file(path, repo_kb)


def test_v2_rejects_orphan_field_provenance(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][0]["field_provenance"]["firmware"] = {
        "basis": "operator_declared", "source_ref": "CMDB.Firmware"
    }
    path = _write(tmp_path, "orphan-field-source.json", document)
    with pytest.raises(EvidenceIngestionError, match="orphaned"):
        ingest_inventory_file(path, repo_kb)


def test_v2_rejects_field_provenance_timestamp_without_timezone(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][0]["field_provenance"]["vendor"]["collected_at"] = "2026-11-09T10:00:00"
    path = _write(tmp_path, "local-field-time.json", document)
    with pytest.raises(EvidenceIngestionError, match="explicit UTC offset"):
        ingest_inventory_file(path, repo_kb)


def test_v2_duplicate_asset_ids_fail_closed(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][1]["asset_id"] = document["assets"][0]["asset_id"]
    path = _write(tmp_path, "duplicate-v2-asset.json", document)
    with pytest.raises(EvidenceIngestionError, match="duplicate asset id"):
        ingest_inventory_file(path, repo_kb)


def test_v2_dangling_dependency_is_unknown_not_a_fabricated_asset(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][0]["depends_on"] = ["MISSING-ASSET"]
    path = _write(tmp_path, "dangling-dependency.json", document)
    result = ingest_inventory_file(path, repo_kb)
    dangling = next(
        c for c in result["claims"]["unknown"]
        if c.get("field") == "depends_on" and c.get("value") == "MISSING-ASSET"
    )
    assert dangling["reason"] == "relationship_endpoint_not_in_inventory"
    assert dangling["derived_from"] == ["observed:0:depends_on"]
    assert not any(c.get("asset_id") == "MISSING-ASSET" for c in result["claims"]["observed"])


def test_v2_role_type_mismatch_is_unknown_and_preserved(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][1]["role"] = "process_controller"
    path = _write(tmp_path, "role-type-mismatch.json", document)
    result = ingest_inventory_file(path, repo_kb)
    mismatch = next(c for c in result["claims"]["unknown"] if c.get("field") == "role/type")
    assert mismatch["value"] == {"role": "process_controller", "type": "SENSOR"}
    finding = next(c for c in result["claims"]["inferred"] if c.get("rule") == "dq.role_type_incompatible")
    assert finding["derived_from"] == ["observed:1:role", "observed:1:type"]


def test_v2_unsupported_type_and_role_are_preserved_as_unknown(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][1]["type"] = "UNLISTED_DEVICE"
    document["assets"][1]["role"] = "quantum_controller"
    path = _write(tmp_path, "unsupported-role-type.json", document)
    result = ingest_inventory_file(path, repo_kb)
    unknown = result["claims"]["unknown"]
    assert any(c.get("field") == "type" and c.get("value") == "UNLISTED_DEVICE" for c in unknown)
    assert any(c.get("field") == "role" and c.get("value") == "quantum_controller" for c in unknown)
    unknown_type = next(c for c in unknown if c.get("field") == "type")
    unknown_role = next(c for c in unknown if c.get("field") == "role")
    assert unknown_type["derived_from"] == ["observed:1:type"]
    assert unknown_role["derived_from"] == ["observed:1:role"]
    observed = result["claims"]["observed"]
    assert any(c.get("field") == "type" and c.get("value") == "UNLISTED_DEVICE" for c in observed)
    assert any(c.get("field") == "role" and c.get("value") == "quantum_controller" for c in observed)


def test_v2_feedback_dependency_must_be_a_declared_dependency(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][0]["feedback_dependencies"] = ["MISSING-ASSET"]
    path = _write(tmp_path, "feedback-not-subset.json", document)
    with pytest.raises(EvidenceIngestionError, match="must be a subset"):
        ingest_inventory_file(path, repo_kb)


def test_v2_unmarked_dependency_cycle_fails_closed(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][1]["depends_on"] = ["PLC-01"]
    document["assets"][1]["feedback_dependencies"] = []
    document["assets"][1]["field_provenance"]["depends_on"] = {
        "basis": "operator_declared", "source_ref": "EngineeringInventory.Dependencies"
    }
    document["assets"][1]["field_provenance"]["feedback_dependencies"] = {
        "basis": "operator_declared", "source_ref": "EngineeringInventory.FeedbackEdges"
    }
    path = _write(tmp_path, "dependency-cycle.json", document)
    with pytest.raises(EvidenceIngestionError, match="undeclared process dependency cycle"):
        ingest_inventory_file(path, repo_kb)


def test_v2_explicit_feedback_edge_may_close_a_dependency_cycle(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][1]["depends_on"] = ["PLC-01"]
    document["assets"][1]["feedback_dependencies"] = ["PLC-01"]
    document["assets"][1]["field_provenance"]["depends_on"] = {
        "basis": "operator_declared", "source_ref": "EngineeringInventory.Dependencies"
    }
    document["assets"][1]["field_provenance"]["feedback_dependencies"] = {
        "basis": "operator_declared", "source_ref": "EngineeringInventory.FeedbackEdges"
    }
    path = _write(tmp_path, "declared-feedback-cycle.json", document)
    result = ingest_inventory_file(path, repo_kb)
    assert result["analysis_complete"] is True
    assert any(
        c.get("field") == "feedback_dependencies" and c.get("value") == ["PLC-01"]
        for c in result["claims"]["observed"]
    )


def test_v2_dangling_communication_endpoint_is_unknown(repo_kb, tmp_path):
    document = _v2_document()
    document["communication_paths"][0]["destination_asset_id"] = "NOT-IN-INVENTORY"
    path = _write(tmp_path, "dangling-path-endpoint.json", document)
    result = ingest_inventory_file(path, repo_kb)
    unknown = next(c for c in result["claims"]["unknown"] if c.get("field") == "destination_asset_id")
    assert unknown["value"] == "NOT-IN-INVENTORY"
    assert unknown["reason"] == "relationship_endpoint_not_in_inventory"


def test_v2_missing_modbus_port_stays_unknown_and_is_not_defaulted(repo_kb, tmp_path):
    document = _v2_document()
    del document["communication_paths"][0]["port"]
    del document["communication_paths"][0]["field_provenance"]["port"]
    path = _write(tmp_path, "missing-modbus-port.json", document)
    result = ingest_inventory_file(path, repo_kb)
    path_claim = next(c for c in result["claims"]["observed"] if c.get("field") == "communication_path")
    assert "port" not in path_claim["value"]
    port_unknown = next(
        c for c in result["claims"]["unknown"]
        if c.get("field") == "port" and c.get("path_id") == "PATH-001"
    )
    assert port_unknown["reason"] == "not_declared_in_evidence"


def test_v2_omitted_communication_paths_is_not_equivalent_to_empty(repo_kb, tmp_path):
    document = _v2_document()
    del document["communication_paths"]
    path = _write(tmp_path, "paths-omitted.json", document)
    result = ingest_inventory_file(path, repo_kb)
    assert any(
        c.get("field") == "communication_paths" and c.get("reason") == "not_declared_in_evidence"
        for c in result["claims"]["unknown"]
    )
    empty_document = _v2_document()
    empty_document["communication_paths"] = []
    empty_path = _write(tmp_path, "paths-empty.json", empty_document)
    empty_result = ingest_inventory_file(empty_path, repo_kb)
    summary = next(c for c in empty_result["claims"]["observed"] if c.get("field") == "communication_paths")
    assert summary["value"] == {"declared": True, "count": 0}


def test_v2_unknown_path_protocol_is_preserved_and_not_matched(repo_kb, tmp_path):
    document = _v2_document()
    document["communication_paths"][0]["protocol"] = "private-fieldbus"
    path = _write(tmp_path, "unknown-path-protocol.json", document)
    result = ingest_inventory_file(path, repo_kb)
    unknown = next(
        c for c in result["claims"]["unknown"]
        if c.get("field") == "protocol" and c.get("path_id") == "PATH-001"
    )
    assert unknown["value"] == "private-fieldbus"
    assert not any(
        c.get("catalog") == "protocols" and c.get("subject") == "path:PATH-001"
        for c in result["claims"]["matched"]
    )


def test_v2_class_paging_retrieves_communication_path_claims(repo_kb, tmp_path):
    document = _v2_document()
    document["communication_paths"] = []
    for index in range(40):
        path_record = {
            "path_id": f"PATH-{index:03d}",
            "source_asset_id": "AIT-01",
            "destination_asset_id": "PLC-01",
            "protocol": "modbus-tcp",
            "direction": "source_to_destination",
        }
        path_record["field_provenance"] = {
            field: {"basis": "operator_declared", "source_ref": f"NetworkRegister.{field}"}
            for field in path_record
        }
        document["communication_paths"].append(path_record)
    path = _write(tmp_path, "many-v2-paths.json", document)
    first = ingest_inventory_file(path, repo_kb, max_claims=12)
    assert first["truncated"] is True
    page = ingest_inventory_file(
        path, repo_kb, max_claims=500, claim_class="observed", claim_offset=0
    )
    path_claims = [c for c in page["claims"]["observed"] if c.get("field") == "communication_path"]
    assert len(path_claims) == 40
    assert page["emission"]["next_offset"] is None


def test_v1_fixture_keeps_existing_claim_counts_after_v2_support(repo_kb):
    result = ingest_inventory_file(INVENTORY_FIXTURE, repo_kb)
    assert result["counts"]["observed"] == 35
    assert result["counts"]["matched"] == 7
    assert result["counts"]["inferred"] == 4
    assert result["counts"]["unknown"] == 15
    assert result["limits"].get("inventory_schema") is None



def test_v1_timestamp_metadata_legacy_semantics_remain_unchanged(repo_kb, tmp_path):
    """V2's stricter schema contract must not silently rewrite V1 metadata semantics."""
    document = {
        "schema": INVENTORY_SCHEMA_TAG,
        "generated_at": "not-a-date",
        "collection": {
            "method": "",
            "source_system": None,
            "collected_at": "also-not-a-date",
        },
        "assets": [{"asset_id": "A-1"}],
    }
    path = _write(tmp_path, "legacy-v1-metadata.json", document)
    result = ingest_inventory_file(path, repo_kb)

    declared = result["provenance"]["declared"]
    assert result["status"] == "ingested"
    assert declared["generated_at"]["parseable"] is False
    assert declared["collection.method"]["declared"] == ""
    assert declared["collection.source_system"]["declared"] is None
    assert declared["collection.collected_at"]["parseable"] is False


def test_v2_unknown_asset_protocol_label_is_preserved_as_unknown(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][0]["protocols"] = ["private-fieldbus"]
    document["assets"][0]["field_provenance"]["protocols"] = {
        "basis": "operator_declared", "source_ref": "EngineeringInventory.Protocols"
    }
    path = _write(tmp_path, "unknown-asset-protocol.json", document)
    result = ingest_inventory_file(path, repo_kb)
    observed = next(
        c for c in result["claims"]["observed"]
        if c.get("claim_id") == "observed:0:protocols:0"
    )
    unknown = next(
        c for c in result["claims"]["unknown"]
        if c.get("field") == "protocols" and c.get("value") == "private-fieldbus"
    )
    assert observed["declared_value"] == "private-fieldbus"
    assert "normalized_protocol" not in observed
    assert unknown["reason"] == "protocol_label_not_normalizable"
    assert unknown["derived_from"] == [observed["claim_id"]]


def test_v2_dependency_edge_budget_fails_closed(repo_kb, tmp_path, monkeypatch):
    from engine.ingest import evidence

    monkeypatch.setattr(evidence, "_MAX_DEPENDENCY_EDGES", 1)
    document = _v2_document()
    document["assets"][1]["depends_on"] = ["PLC-01"]
    document["assets"][1]["field_provenance"]["depends_on"] = {
        "basis": "operator_declared", "source_ref": "EngineeringInventory.Dependencies"
    }
    path = _write(tmp_path, "too-many-dependency-edges.json", document)
    with pytest.raises(EvidenceIngestionError, match="dependency edges exceed the 1-edge budget"):
        ingest_inventory_file(path, repo_kb)


def test_v2_unresolved_endpoint_findings_have_unique_claim_ids(repo_kb, tmp_path):
    document = _v2_document()
    document["communication_paths"][0]["source_asset_id"] = "MISSING-SOURCE"
    document["communication_paths"][0]["destination_asset_id"] = "MISSING-DESTINATION"
    path = _write(tmp_path, "two-unresolved-endpoints.json", document)
    result = ingest_inventory_file(path, repo_kb)
    finding_ids = [
        c["claim_id"] for c in result["claims"]["inferred"]
        if c.get("rule") == "dq.unresolved_communication_endpoint"
    ]
    assert len(finding_ids) == 2
    assert len(set(finding_ids)) == 2



def test_v2_process_function_array_bounds_are_enforced_by_parser(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][0]["process_function"]["inputs"] = [
        f"input-{index}" for index in range(129)
    ]
    path = _write(tmp_path, "too-many-process-inputs.json", document)
    with pytest.raises(EvidenceIngestionError, match="inputs.*exceeds 128 entries"):
        ingest_inventory_file(path, repo_kb)


def test_v2_criticality_text_bounds_are_enforced_by_parser(repo_kb, tmp_path):
    document = _v2_document()
    document["assets"][0]["criticality"]["rationale"] = "R" * 1025
    path = _write(tmp_path, "criticality-rationale-too-long.json", document)
    with pytest.raises(EvidenceIngestionError, match="rationale exceeds 1024 characters"):
        ingest_inventory_file(path, repo_kb)



def test_v2_duplicate_communication_path_ids_fail_closed(repo_kb, tmp_path):
    document = _v2_document()
    duplicate = json.loads(json.dumps(document["communication_paths"][0]))
    document["communication_paths"].append(duplicate)
    path = _write(tmp_path, "duplicate-path-ids.json", document)
    with pytest.raises(EvidenceIngestionError, match="duplicate communication path id"):
        ingest_inventory_file(path, repo_kb)


def test_v2_communication_path_cannot_declare_policy_fields(repo_kb, tmp_path):
    document = _v2_document()
    document["communication_paths"][0]["allowed"] = True
    path = _write(tmp_path, "path-with-policy-field.json", document)
    with pytest.raises(EvidenceIngestionError, match="unrecognized fields"):
        ingest_inventory_file(path, repo_kb)


# ---------------------------------------------------------------------------
# Final adversarial-review round (2026-11-23): claim-id uniqueness, RFC 3339
# fraction normalization and fail-closed telemetry JSON parsing.
# ---------------------------------------------------------------------------


def test_multiple_nonnormalizable_labels_get_unique_inferred_claim_ids(repo_kb, tmp_path):
    """One asset declaring several non-normalizable protocol labels must get
    one uniquely identified inferred claim per finding, never shared ids."""
    inventory = {
        "schema": "htm.asset-inventory/1",
        "assets": [
            {
                "asset_id": "A-1",
                "protocols": ["Modbus/TCP", "MODBUS/TCP", "not a protocol"],
            },
        ],
    }
    path = _write(tmp_path, "multi-nonnormalizable-labels.json", inventory)
    result = ingest_inventory_file(path, repo_kb)
    ids = [claim["claim_id"] for claim in result["claims"]["inferred"]]
    unnormalized = [
        claim_id for claim_id in ids
        if claim_id.startswith("inferred:dq.unnormalized_protocol_label:")
    ]
    assert len(unnormalized) >= 2
    assert len(unnormalized) == len(set(unnormalized))
    # The uniqueness contract holds across every inferred claim of the file.
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("fraction", [".5", ".123", ".123456", ".123456789"])
def test_v2_datetime_accepts_rfc3339_fractions_on_every_interpreter(fraction):
    """RFC 3339 fractions of any length validate identically on Python
    3.10-3.12 instead of depending on fromisoformat's per-version rules."""
    value = f"2026-11-09T10:00:00{fraction}+00:00"
    assert evidence._v2_validate_datetime(value, "generated_at") == value


def test_v2_datetime_still_rejects_impossible_calendar_dates():
    with pytest.raises(EvidenceIngestionError, match="valid RFC 3339 calendar date"):
        evidence._v2_validate_datetime("2026-02-30T10:00:00+00:00", "generated_at")


def test_telemetry_jsonl_rejects_duplicate_object_keys():
    """Duplicate JSON keys in a telemetry line are rejected fail-closed, the
    same way inventory parsing already rejects them, instead of silently
    keeping the last value."""
    line = '{"event_type":"flow","timestamp":"2026-01-01T00:00:00Z","event_type":"alert"}\n'
    with pytest.raises(EvidenceIngestionError, match="duplicate JSON object key"):
        evidence._read_jsonl_from_text(line, evidence.normalize_suricata)
