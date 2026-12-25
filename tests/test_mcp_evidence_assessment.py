"""Behavioral tests for the combined evidence assessment (VERTICAL-1).

One water/Modbus plant cell runs end to end from operator evidence files
through the existing ``engine.ingest`` pipeline into a single
``cds.mcp.claims/1`` claim report: distinct per-file provenance, exact
curated matches with record identity, ``unknown`` under missing version
evidence, bounded assessment-scope unknowns for the dimensions the
evidence cannot supply (OS identity and lifecycle/patch with per-asset
coverage accounting, endpoint authentication, write authorization,
zone-isolation policy), and the deterministic
cross-zone flow join with its negative cases. All fixtures are synthetic;
no network or device is contacted.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from integrations.mcp_server import Workspace

ROOT = Path(__file__).resolve().parent.parent
INVENTORY = "tests/fixtures/evidence/plant_cell_inventory.json"
FLOWS = "tests/fixtures/evidence/plant_cell_flows_eve.jsonl"
INVENTORY_WITH_OS = "tests/fixtures/evidence/plant_cell_inventory_with_os.json"
OS_VALUE = "Microsoft Windows 10 IoT Enterprise LTSC 2021"


@pytest.fixture()
def report() -> dict:
    return Workspace(ROOT).run_evidence_assessment(INVENTORY, FLOWS)


def claims_of(report: dict, claim_class: str) -> list[dict]:
    return [
        claim for claim in report["claim_report"]["claims"]
        if claim["claim_class"] == claim_class
    ]


def claim_report_sources(report: dict) -> dict:
    return report["claim_report"]["sources"]


def test_evidence_assessment_combines_both_sources_with_distinct_provenance(report):
    """Inventory and flow facts share one report and keep per-file provenance."""
    assert report["status"] == "assessed"
    claim_report = report["claim_report"]
    assert claim_report["schema"] == "cds.mcp.claims/1"

    inventory_source = claim_report["sources"]["inventory"]
    flow_source = claim_report["sources"]["flows"]
    assert inventory_source["source_path"] == INVENTORY
    assert flow_source["source_path"] == FLOWS
    assert inventory_source["sha256"] != flow_source["sha256"]
    assert inventory_source["parser"] == "asset-inventory-json"
    assert flow_source["parser"] == "suricata-eve"
    assert inventory_source["source_kind"] == "operator_supplied_offline_file"
    assert flow_source["source_kind"] == "operator_supplied_offline_file"

    observed = claims_of(report, "observed")
    inventory_paths = {
        claim["provenance"]["source_path"] for claim in observed
        if claim["provenance"]["source_path"] == INVENTORY
    }
    flow_paths = {
        claim["provenance"]["source_path"] for claim in observed
        if claim["provenance"]["source_path"] == FLOWS
    }
    assert inventory_paths == {INVENTORY}
    assert flow_paths == {FLOWS}

    # Observed values are literal copies of supplied input rows.
    version = next(
        claim for claim in observed if claim["claim_id"] == "observed:0:software_version"
    )
    assert version["value"]["value"] == "V7.5"
    assert version["claim_type"] == "asset_identity"
    assert version["provenance"]["asset_id"] == "EWS-01"
    flow_event = next(
        claim for claim in observed if claim["claim_id"] == "observed:event:1"
    )
    assert flow_event["claim_type"] == "flow_event"
    assert flow_event["value"]["fields"]["source"] == "10.40.1.10"
    assert flow_event["evidence_origin"] == "operator_supplied_file"

    scope = report["assessment_scope"]
    assert scope["mode"] == "offline_operator_evidence_join"
    assert scope["network_connections"] is False
    assert scope["device_writes"] is False
    assert scope["active_collection"] is False


def test_exact_curated_matches_stay_matched_and_identify_record_and_source(report):
    """The WinCC match is an exact curated join citing record and source URL."""
    matched = claims_of(report, "matched")
    assert matched, "exact curated matches must survive into the combined report"

    cve_match = next(
        claim for claim in matched
        if claim["claim_type"] == "cve_applicability"
        and claim["knowledge_record_id"] == "CVE-2026-59241"
        and claim["subject"]["asset_id"] == "EWS-01"
    )
    assert cve_match["value"]["verdict"] == "AFFECTED"
    assert cve_match["knowledge_catalog"] == "cve_intelligence"
    assert (
        "https://cert-portal.siemens.com/productcert/html/ssa-550198.html"
        in cve_match["source_urls"]
    )
    assert cve_match["evidence_class"] == "curated_knowledge_not_observed_environment"
    assert cve_match["derived_from"] == [
        "observed:0:asset_id", "observed:0:vendor",
        "observed:0:product", "observed:0:software_version",
    ]

    protocol_match = next(
        claim for claim in matched
        if claim["claim_type"] == "protocol_knowledge"
        and claim["knowledge_record_id"] == "PROTO-MODBUS-TCP"
        and claim["subject"] == {"asset_id": "PLC-01"}
    )
    assert protocol_match["value"]["note"] == (
        "posture text is curated knowledge about the protocol in general; "
        "it is not an observation of this asset or conversation"
    )

    flow_protocol_match = next(
        claim for claim in matched
        if claim["claim_type"] == "protocol_knowledge"
        and claim["subject"] == {"flow_protocol": "modbus-tcp"}
    )
    assert flow_protocol_match["derived_from"] == [
        "observed:event:1", "observed:event:2", "observed:event:3",
    ]


def test_missing_version_evidence_stays_unknown_and_never_invents_firmware(report):
    """HMI-01 declares no version: the report records unknown, not a clean result."""
    unknown = claims_of(report, "unknown")
    version_unknown = next(
        claim for claim in unknown
        if claim["claim_id"] == "unknown:1:version"
    )
    assert version_unknown["claim_type"] == "product_version_applicability"
    assert version_unknown["subject"] == {"asset_id": "HMI-01"}
    assert version_unknown["value"]["status"] == "unknown"
    assert version_unknown["value"]["reason"] == "absent_or_placeholder_in_evidence"

    data_quality = claims_of(report, "inferred")
    assert any(
        claim["claim_type"] == "data_quality"
        and claim["value"]["rule"] == "dq.incomplete_version"
        and claim["subject"]["subject"] == "HMI-01"
        for claim in data_quality
    )

    # No claim anywhere asserts an installed version or firmware for HMI-01:
    # the all-versions advisory row stays a curated match, the missing
    # version stays unknown, and no value is fabricated.
    for claim in report["claim_report"]["claims"]:
        if claim["subject"].get("asset_id") != "HMI-01":
            continue
        encoded = json.dumps(claim["value"], ensure_ascii=False)
        assert "installed_version" not in encoded
        assert "V7.5" not in encoded.replace("SIMATIC WinCC V7.5", "")


def test_cross_zone_flow_join_appears_once_and_traces_to_fixture_rows(report):
    """Exactly one cross-zone join; it derives from the flow and zone rows."""
    joins = [
        claim for claim in claims_of(report, "inferred")
        if claim["claim_type"] == "cross_zone_flow"
    ]
    assert len(joins) == 1
    join = joins[0]
    assert join["claim_id"] == "inferred:cross_zone_flow:1"
    assert join["value"]["source_asset_id"] == "EWS-01"
    assert join["value"]["source_zone"] == "Z-ENG"
    assert join["value"]["destination_asset_id"] == "PLC-01"
    assert join["value"]["destination_zone"] == "Z-OT"
    assert join["value"]["protocol"] == "modbus-tcp"
    assert join["evidence_origin"] == "operator_supplied_file"
    assert join["evidence_class"] == "deterministic_join_of_operator_evidence_rows"
    assert join["derived_from"] == [
        "observed:event:1",
        "observed:0:ip", "observed:0:zone",
        "observed:2:ip", "observed:2:zone",
    ]
    assert "not an isolation-policy violation" in join["reason"]

    # Negative controls: the same-zone flow (line 2) and the flow whose
    # source resolves to no inventory asset (line 3) produce no join.
    emitted_ids = {claim["claim_id"] for claim in report["claim_report"]["claims"]}
    assert "inferred:cross_zone_flow:2" not in emitted_ids
    assert "inferred:cross_zone_flow:3" not in emitted_ids


def test_protocol_posture_is_curated_knowledge_never_an_asset_authentication_verdict(report):
    """Authentication text appears only as curated protocol knowledge."""
    for claim in report["claim_report"]["claims"]:
        encoded = json.dumps(claim["value"], ensure_ascii=False)
        if "authentication" in encoded or "auth" in encoded:
            assert claim["claim_class"] == "matched"
            assert claim["claim_type"] == "protocol_knowledge"
            assert claim["evidence_class"] == "curated_knowledge_not_observed_environment"
        if claim["claim_class"] in ("observed", "inferred"):
            assert "auth" not in encoded
        assert claim["claim_type"] != "protocol_posture_verdict"

    # No claim asserts an isolation-policy violation: evidence supplies no
    # declared deny rule, so the twin-path finding type must not appear.
    emitted_types = {claim["claim_type"] for claim in report["claim_report"]["claims"]}
    assert "zone_isolation_violation" not in emitted_types
    assert "declared_service" not in emitted_types


def test_flow_not_supplied_is_unknown_not_a_clean_result():
    report = Workspace(ROOT).run_evidence_assessment(INVENTORY)
    unknown = claims_of(report, "unknown")
    flow_unknown = next(
        claim for claim in unknown if claim["claim_type"] == "flow_evidence"
    )
    assert flow_unknown["claim_id"] == "unknown:evidence:flow_evidence"
    assert flow_unknown["value"]["status"] == "not_supplied"
    assert "not evidence that no flow occurred" in flow_unknown["reason"]
    assert claim_report_sources(report)["flows"] is None
    assert not [
        claim for claim in claims_of(report, "inferred")
        if claim["claim_type"] == "cross_zone_flow"
    ]
    # The inventory side is still assessed normally.
    assert any(
        claim["claim_type"] == "cve_applicability"
        for claim in claims_of(report, "matched")
    )


def test_evidence_assessment_is_workspace_confined_and_fail_closed():
    workspace = Workspace(ROOT)
    with pytest.raises(ValueError):
        workspace.run_evidence_assessment("../../etc/hostname")
    with pytest.raises(ValueError):
        workspace.run_evidence_assessment("/etc/hostname")
    with pytest.raises(ValueError):
        workspace.run_evidence_assessment("tests/fixtures/evidence/missing.json")
    with pytest.raises(ValueError, match="flow_format"):
        workspace.run_evidence_assessment(INVENTORY, FLOWS, flow_format="netflow")


def test_absent_evidence_dimensions_are_explicit_scope_unknowns(report):
    """OS, auth, write-auth and zone-policy gaps stay explicit bounded unknowns.

    The #77 source review keeps these dimensions unknown; the acceptance
    review requires them to be stated in the report instead of silently
    disappearing, and never inferred from WinCC, a Modbus port/function
    code, catalog knowledge or a hostname. The two OS dimensions account
    for every inventoried asset explicitly: no asset declares either one
    in this fixture.
    """
    unknown = claims_of(report, "unknown")
    by_type: dict[str, list[dict]] = {}
    for claim in unknown:
        by_type.setdefault(claim["claim_type"], []).append(claim)

    # Each absent dimension is stated exactly once (bounded, no per-row
    # duplication) with a stable claim id and a gap-only status.
    expected = {
        "os_identity": ("unknown:evidence:os_identity", "not_supplied"),
        "os_lifecycle_patch": (
            "unknown:evidence:os_lifecycle_patch", "not_supplied",
        ),
        "endpoint_authentication": (
            "unknown:evidence:endpoint_authentication", "not_established",
        ),
        "write_authorization": (
            "unknown:evidence:write_authorization", "not_established",
        ),
        "zone_isolation_policy": (
            "unknown:evidence:zone_isolation_policy", "not_supplied",
        ),
    }
    for claim_type, (claim_id, status) in expected.items():
        gaps = by_type.get(claim_type, [])
        assert len(gaps) == 1, claim_type
        gap = gaps[0]
        assert gap["claim_id"] == claim_id
        assert gap["value"]["status"] == status
        assert gap["evidence_class"] == "evidence_gap_not_a_clean_result"
        assert gap["derived_from"] == []

    # Both OS dimensions account for every inventoried asset by id.
    for claim_type in ("os_identity", "os_lifecycle_patch"):
        gap = by_type[claim_type][0]
        assert gap["value"]["inventoried_assets"] == 3
        assert gap["value"]["assets_with_declared_evidence"] == 0
        assert gap["value"]["assets_without_declared_evidence"] == 3
        assert gap["value"]["asset_ids_without_declared_evidence"] == [
            "EWS-01", "HMI-01", "PLC-01",
        ]
        assert gap["value"]["asset_ids_truncated"] is False

    # The OS gaps name no operating system: they must not smuggle in a
    # guess derived from the WinCC product line, a hostname or catalog
    # knowledge.
    for claim_type in ("os_identity", "os_lifecycle_patch"):
        os_text = json.dumps(by_type[claim_type][0], ensure_ascii=False)
        for os_name in ("Windows", "Linux", "Ubuntu", "IoT Enterprise", "Server 201"):
            assert os_name not in os_text
        assert "never inferred" in by_type[claim_type][0]["reason"]

    # Curated protocol posture stays the only authentication text, and no
    # policy violation is ever derived from evidence alone.
    assert "never an endpoint verdict" in by_type["endpoint_authentication"][0]["reason"]
    assert "no zone_isolation_violation finding can be derived" in (
        by_type["zone_isolation_policy"][0]["reason"]
    )

    # The scope gaps lead the unknown class so the per-class emission cap
    # can never hide them behind per-row gaps on large inputs.
    is_scope = [
        claim["claim_id"].startswith("unknown:evidence:") for claim in unknown
    ]
    assert is_scope == sorted(is_scope, reverse=True)


def test_no_flow_file_covers_endpoint_dimensions_with_the_flow_gap():
    """Without flow evidence the endpoint dimensions are covered once, by the flow gap."""
    report = Workspace(ROOT).run_evidence_assessment(INVENTORY)
    unknown_types = {claim["claim_type"] for claim in claims_of(report, "unknown")}
    assert "endpoint_authentication" not in unknown_types
    assert "write_authorization" not in unknown_types
    assert "flow_evidence" in unknown_types
    # Inventory-side gaps still apply.
    assert "os_identity" in unknown_types
    assert "os_lifecycle_patch" in unknown_types
    assert "zone_isolation_policy" in unknown_types


def test_partial_os_coverage_keeps_per_asset_gaps_explicit():
    """One asset's declared OS covers no other asset and no lifecycle fact.

    Regression for the acceptance review of a1da6ed: the previous
    assessment-wide suppression removed the OS gap for every asset as soon
    as one asset declared an OS-like extra field, hiding the missing OS
    identity on the other assets and the missing lifecycle/patch state on
    the declaring asset itself.
    """
    report = Workspace(ROOT).run_evidence_assessment(INVENTORY_WITH_OS, FLOWS)
    by_type: dict[str, list[dict]] = {}
    for claim in claims_of(report, "unknown"):
        by_type.setdefault(claim["claim_type"], []).append(claim)

    # (a) One of multiple assets declares OS identity: the gap stays and
    # states partial coverage, naming exactly the uncovered assets.
    identity_gap = by_type["os_identity"][0]
    assert identity_gap["claim_id"] == "unknown:evidence:os_identity"
    assert identity_gap["value"]["status"] == "partial_coverage"
    assert identity_gap["value"]["inventoried_assets"] == 3
    assert identity_gap["value"]["assets_with_declared_evidence"] == 1
    assert identity_gap["value"]["assets_without_declared_evidence"] == 2
    assert identity_gap["value"]["asset_ids_without_declared_evidence"] == [
        "HMI-01", "PLC-01",
    ]
    assert identity_gap["value"]["asset_ids_truncated"] is False

    # (c) Absent, empty and placeholder OS extra values establish nothing:
    # HMI-01 declares os="unknown" and PLC-01 declares os="", yet both stay
    # uncovered, and the declared values are preserved verbatim as observed
    # evidence with a not-interpreted data-quality companion.
    extras = {
        claim["provenance"]["asset_id"]: claim["value"]["value"]
        for claim in claims_of(report, "observed")
        if claim["claim_type"] == "inventory_extra_fields"
    }
    assert extras == {
        "EWS-01": {"operating_system": OS_VALUE},
        "HMI-01": {"os": "unknown"},
        "PLC-01": {"os": ""},
    }
    dq_fields = {
        claim["subject"]["subject"]: claim["value"]["fields"]
        for claim in claims_of(report, "inferred")
        if claim["value"].get("rule") == "dq.unrecognized_asset_fields"
    }
    assert dq_fields == {
        "EWS-01": ["operating_system"], "HMI-01": ["os"], "PLC-01": ["os"],
    }
    for claim in claims_of(report, "inferred"):
        if claim["value"].get("rule") == "dq.unrecognized_asset_fields":
            assert "were not interpreted" in claim["value"]["statement"]

    # (b) OS identity present but lifecycle absent: the lifecycle/patch gap
    # stays UNKNOWN for every asset, including the one declaring identity,
    # because an identity string is not evidence of lifecycle or patch
    # state and nothing is derived from it.
    lifecycle_gap = by_type["os_lifecycle_patch"][0]
    assert lifecycle_gap["claim_id"] == "unknown:evidence:os_lifecycle_patch"
    assert lifecycle_gap["value"]["status"] == "not_supplied"
    assert lifecycle_gap["value"]["assets_with_declared_evidence"] == 0
    assert lifecycle_gap["value"]["asset_ids_without_declared_evidence"] == [
        "EWS-01", "HMI-01", "PLC-01",
    ]

    # No claim turns any declared string into an OS, lifecycle or patch
    # verdict: the only lifecycle/patch-bearing claim type is the unknown
    # gap, and identity matching is unaffected.
    for claim in report["claim_report"]["claims"]:
        if "lifecycle" in claim["claim_type"] or "patch" in claim["claim_type"]:
            assert claim["claim_class"] == "unknown"
    assert any(
        claim["claim_type"] == "cve_applicability"
        and claim["subject"]["asset_id"] == "EWS-01"
        for claim in claims_of(report, "matched")
    )


def test_scope_os_gap_asset_lists_are_bounded(tmp_path):
    """Per-asset id lists inside one scope claim stay bounded on large inventories."""
    from engine.ingest.evidence import ingest_inventory_file
    from engine.kb import KnowledgeBase
    from integrations.mcp_server import (
        _MAX_SCOPE_GAP_ASSET_IDS,
        _assessment_scope_unknown_claims,
    )

    assets = [
        {
            "asset_id": f"ASSET-{number:03d}",
            "vendor": "unknown",
            "zone": "Z-OT",
            "ip": f"10.60.0.{number}",
            "protocols": ["modbus"],
        }
        for number in range(40)
    ]
    assets[0]["operating_system"] = OS_VALUE
    inventory = tmp_path / "large-inventory.json"
    inventory.write_text(json.dumps({
        "schema": "cds.asset-inventory/1",
        "assets": assets,
    }), encoding="utf-8")
    envelope = ingest_inventory_file(inventory, KnowledgeBase.load(ROOT / "knowledge"))

    gaps = _assessment_scope_unknown_claims(envelope, None)
    identity_gap = next(c for c in gaps if c["claim_type"] == "os_identity")
    value = identity_gap["value"]
    assert value["inventoried_assets"] == 40
    assert value["assets_with_declared_evidence"] == 1
    assert value["assets_without_declared_evidence"] == 39
    assert len(value["asset_ids_without_declared_evidence"]) == _MAX_SCOPE_GAP_ASSET_IDS
    assert value["asset_ids_truncated"] is True
    # The bounded list is deterministic: record order, uncovered assets first.
    assert value["asset_ids_without_declared_evidence"][0] == "ASSET-001"
    assert "ASSET-000" not in value["asset_ids_without_declared_evidence"]


def test_derived_claims_always_reference_emitted_observations(report):
    """The twin-report traceability invariant holds for the combined report."""
    emitted_observed = {
        claim["claim_id"] for claim in claims_of(report, "observed")
    }
    for claim_class in ("matched", "inferred", "unknown"):
        for claim in claims_of(report, claim_class):
            refs = claim.get("derived_from", [])
            assert refs or claim_class == "unknown"
            assert set(refs) <= emitted_observed, claim["claim_id"]
