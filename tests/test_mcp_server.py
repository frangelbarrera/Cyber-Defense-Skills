from __future__ import annotations

import json
from pathlib import Path

import pytest

from integrations.mcp_server import Workspace

ROOT = Path(__file__).resolve().parent.parent
TWIN = "twin/labs/water_treatment_lab.yaml"
SCENARIO = "knowledge/scenarios/modbus-observation.yaml"
PROCESS_SIGNALS_FIXTURE = "tests/fixtures/process/behavior-series.json"


def test_workspace_resolves_only_files_inside_root(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    allowed = root / "input.json"
    allowed.write_text("{}", encoding="utf-8")
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    workspace = Workspace(root)

    assert workspace.resolve_file("input.json", label="input") == allowed.resolve()
    with pytest.raises(ValueError, match="inside the configured workspace"):
        workspace.resolve_file(str(outside), label="input")
    with pytest.raises(ValueError, match="inside the configured workspace"):
        workspace.resolve_file("../outside.json", label="input")


def test_workspace_rejects_symlink_escape(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    link = root / "linked.json"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")
    with pytest.raises(ValueError, match="inside the configured workspace"):
        Workspace(root).resolve_file("linked.json", label="input")


def test_list_and_inspect_simulation_twins():
    workspace = Workspace(ROOT)
    listed = workspace.list_simulation_twins()
    assert listed["count"] > 0
    assert any(item.get("path") == TWIN for item in listed["twins"])

    inspected = workspace.inspect_simulation_twin(TWIN)
    assert inspected["twin"]["simulation"] is True
    assert inspected["assets"]
    assert inspected["evidence_class"] == "declared_simulation_model_not_observed_device_state"


def test_mcp_lists_and_gets_curated_protocol_records():
    workspace = Workspace(ROOT)
    listed = workspace.list_knowledge_records("protocols", query="modbus", limit=5)
    assert listed["matched_count"] >= 1
    assert listed["evidence_class"] == "curated_knowledge_not_observed_environment"
    record_id = listed["records"][0]["id"]

    result = workspace.get_knowledge_record("protocols", record_id)
    assert result["record"]["id"] == record_id
    assert result["references"]
    assert result["evidence_class"] == "curated_knowledge_not_observed_environment"


def test_mcp_knowledge_query_is_bounded_and_catalog_allowlisted():
    workspace = Workspace(ROOT)
    with pytest.raises(ValueError, match="catalog must be one of"):
        workspace.list_knowledge_records("../twin/labs")
    with pytest.raises(ValueError, match="limit must be an integer"):
        workspace.list_knowledge_records("protocols", limit=0)
    with pytest.raises(ValueError, match="200 UTF-8 bytes"):
        workspace.list_knowledge_records("protocols", query="é" * 101)
    with pytest.raises(ValueError, match="not found"):
        workspace.get_knowledge_record("protocols", "../../README.md")


def test_mcp_knowledge_catalog_rejects_symlink_escape(tmp_path):
    root = tmp_path / "workspace"
    knowledge = root / "knowledge"
    (knowledge / "protocols").mkdir(parents=True)
    outside = tmp_path / "outside.yaml"
    outside.write_text("id: PROTO-OUTSIDE\n", encoding="utf-8")
    link = knowledge / "protocols" / "escape.yaml"
    try:
        link.symlink_to(outside)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")
    with pytest.raises(ValueError, match="inside the workspace"):
        Workspace(root).list_knowledge_records("protocols")


def test_mcp_knowledge_record_enforces_byte_limit_before_parsing(tmp_path):
    root = tmp_path / "workspace"
    directory = root / "knowledge" / "protocols"
    directory.mkdir(parents=True)
    record = directory / "oversized.yaml"
    record.write_bytes(b"x" * (32 * 1024 + 1))

    with pytest.raises(ValueError, match="32768-byte MCP record limit"):
        Workspace(root)._read_knowledge_record("protocols", record)


def test_knowledge_listing_marks_truncated_results():
    listed = Workspace(ROOT).list_knowledge_records("protocols", limit=1)
    assert listed["truncated"] is True
    assert listed["count"] == 1
    assert listed["matched_count"] > listed["count"]


def test_validate_scenario_is_validation_only():
    result = Workspace(ROOT).validate_scenario(SCENARIO)
    assert result["valid"] is True
    assert result["execution"] == "not_run_validation_only"
    assert set(result["actions"]) <= {"observe", "check"}


def test_assessment_refuses_non_simulation_manifest(tmp_path):
    # Phase 1 defense in depth at the tool boundary: a manifest that does not
    # declare simulation: true must never yield a report (the strict loader
    # rejects it, and the handler re-checks the loaded twin).
    root = tmp_path / "workspace"
    (root / "twin" / "labs").mkdir(parents=True)
    (root / "twin" / "labs" / "not_a_simulation.yaml").write_text(
        "meta:\n"
        "  id: not-a-simulation\n"
        "  name: Not A Simulation\n"
        "  simulation: false\n"
        "zones:\n"
        "  - id: Z-OT\n"
        "    kind: OT\n"
        "assets:\n"
        "  - id: PLC-1\n"
        "    type: PLC\n"
        "    zone: Z-OT\n",
        encoding="utf-8",
    )
    workspace = Workspace(root)
    with pytest.raises(ValueError) as excinfo:
        workspace.run_read_only_assessment("twin/labs/not_a_simulation.yaml")
    # No report dict is returned: the call raised instead.
    assert "simulation" in str(excinfo.value)


def test_assessment_is_deterministic_and_explicitly_offline():
    report = Workspace(ROOT).run_read_only_assessment(TWIN)
    assert report["status"] in {"completed", "inconclusive"}
    assert report["terminal_reached"] is True
    assert report["assessment_scope"]["simulation"] is True
    assert report["assessment_scope"]["planner"] == "deterministic"
    assert report["assessment_scope"]["network_connections"] is False
    assert report["assessment_scope"]["device_writes"] is False
    assert report["detection_correlation"]["status"] == "inconclusive"


def test_telemetry_input_must_be_inside_workspace(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    outside = tmp_path / "outside.jsonl"
    outside.write_text('{"event":"alert"}\n', encoding="utf-8")
    workspace = Workspace(root)
    with pytest.raises(ValueError, match="inside the configured workspace"):
        workspace.resolve_file(str(outside), label="telemetry_path")


def test_assessment_rejects_unbounded_protocol_identifiers():
    with pytest.raises(ValueError, match="normalized id"):
        Workspace(ROOT).run_read_only_assessment(TWIN, protocol="MODBUS/TCP")


def test_twin_errors_are_reported_with_workspace_relative_paths(tmp_path):
    # A client supplies workspace-relative paths; validation errors must not
    # disclose the server's absolute filesystem layout (regression: SEC-4).
    (tmp_path / "twin" / "labs").mkdir(parents=True)
    bad = tmp_path / "twin" / "labs" / "bad.yaml"
    bad.write_text("meta: {name: bad, simulation: false}\nzones: []\nassets: []\n",
                   encoding="utf-8")
    workspace = Workspace(tmp_path)
    listing = workspace.list_simulation_twins()
    entry = next(item for item in listing["twins"] if item["path"] == "twin/labs/bad.yaml")
    assert entry["status"] == "invalid"
    assert str(tmp_path) not in entry["error"]
    assert "<workspace>" in entry["error"]
    with pytest.raises(ValueError) as excinfo:
        workspace.inspect_simulation_twin("twin/labs/bad.yaml")
    assert str(tmp_path) not in str(excinfo.value)


def test_mcp_exposes_process_behavior_catalog_records():
    workspace = Workspace(ROOT)
    listed = workspace.list_knowledge_records(
        "process_behaviors", query="rotational_speed", limit=5
    )
    assert listed["matched_count"] >= 1
    assert listed["evidence_class"] == "curated_knowledge_not_observed_environment"
    record_id = listed["records"][0]["id"]
    assert record_id == "BEH-PROCESS-SPEED-OSCILLATION"

    record = workspace.get_knowledge_record("process_behaviors", record_id)
    assert record["record"]["evidence"]["class"] == "behavior_match"
    assert record["record"]["evidence"]["basis"] == "modeled"


def test_mcp_cold_path_emits_observed_matched_and_unknown_claims():
    workspace = Workspace(ROOT)
    protocols = workspace.list_knowledge_records("protocols", query="modbus", limit=5)
    behavior_rules = workspace.list_knowledge_records(
        "process_behaviors", query="speed", limit=5
    )
    assert protocols["matched_count"] >= 1
    assert behavior_rules["records"][0]["id"] == "BEH-PROCESS-SPEED-OSCILLATION"

    report = workspace.run_read_only_assessment(TWIN)
    claim_report = report["claim_report"]
    assert claim_report["schema"] == "htm.mcp.claims/1"
    assert set(claim_report["class_vocabulary"]) == {
        "observed", "matched", "inferred", "unknown",
    }

    claims = claim_report["claims"]
    observed = [claim for claim in claims if claim["claim_class"] == "observed"]
    matched = [claim for claim in claims if claim["claim_class"] == "matched"]
    unknown = [claim for claim in claims if claim["claim_class"] == "unknown"]
    assert observed and matched and unknown

    identity = next(claim for claim in observed if claim["claim_type"] == "asset_identity")
    assert identity["evidence_origin"] == "twin_declared"
    assert identity["evidence_class"] == "declared_simulation_model_not_observed_device_state"
    assert identity["provenance"]["source_path"] == TWIN
    assert identity["provenance"]["twin_id"] == "water-treatment-twin"

    protocol_match = next(
        claim for claim in matched
        if claim["claim_type"] == "protocol_knowledge"
        and claim["knowledge_record_id"] == "PROTO-MODBUS-TCP"
    )
    observed_ids = {claim["claim_id"] for claim in observed}
    assert protocol_match["derived_from"]
    assert set(protocol_match["derived_from"]) <= observed_ids
    assert protocol_match["source_urls"]
    assert "knowledge_record_id" not in identity
    assert all("knowledge_record_id" not in claim for claim in observed)
    assert all(claim.get("knowledge_record_id") for claim in matched)
    assert any(
        claim["claim_type"] in {"asset_identity_completeness", "cve_applicability"}
        for claim in unknown
    )
    assert any(
        claim["claim_type"] == "telemetry_evidence"
        and claim["value"]["status"] == "not_supplied"
        for claim in unknown
    )
    assert any(
        claim["claim_type"] == "process_behavior_assessment"
        and claim["value"]["status"] == "not_evaluated"
        for claim in unknown
    )


def test_mcp_claim_report_preserves_operator_file_line_provenance():
    workspace = Workspace(ROOT)
    report = workspace.run_read_only_assessment(
        TWIN,
        telemetry_path="tests/fixtures/mcp/claim-report-events.jsonl",
        telemetry_format="normalized-jsonl",
    )
    claim = next(
        item for item in report["claim_report"]["claims"]
        if item["claim_class"] == "observed" and item["claim_type"] == "telemetry_event"
    )
    assert claim["evidence_origin"] == "operator_supplied_file"
    assert claim["evidence_class"] == "imported_offline_evidence_normalized_projection"
    assert claim["provenance"]["source_path"] == "tests/fixtures/mcp/claim-report-events.jsonl"
    assert claim["provenance"]["record_line"] == 1
    assert claim["value"]["event"] == "alert"
    assert claim["value"]["protocol"] == "modbus-tcp"



PLANT_CELL_A_TWIN = "tests/fixtures/mcp/plant-cell-a.yaml"


def test_mcp_plant_cell_a_report_preserves_all_four_claimed_story_elements():
    """The plant-cell example keeps modeled posture, topology and CVE match distinct."""
    report = Workspace(ROOT).run_read_only_assessment(PLANT_CELL_A_TWIN)
    claim_report = report["claim_report"]
    claims = claim_report["claims"]

    assert claim_report["schema"] == "htm.mcp.claims/1"
    assert not claim_report["truncated"]
    assert report["assessment_scope"]["simulation"] is True
    assert report["assessment_scope"]["network_connections"] is False
    assert report["assessment_scope"]["device_writes"] is False

    ews_identity = next(
        item for item in claims
        if item["claim_class"] == "observed"
        and item["claim_type"] == "asset_identity"
        and item["subject"]["asset_id"] == "EWS-01"
    )
    assert ews_identity["value"]["vendor"] == "Siemens"
    assert ews_identity["value"]["product"] == "SIMATIC WinCC V7.5"
    assert ews_identity["value"]["software_version"] == "V7.5"
    assert ews_identity["evidence_origin"] == "twin_declared"
    assert ews_identity["evidence_class"] == (
        "declared_simulation_model_not_observed_device_state"
    )

    ews_context = next(
        item for item in claims
        if item["claim_class"] == "observed"
        and item["claim_type"] == "asset_context"
        and item["subject"]["asset_id"] == "EWS-01"
    )
    assert ews_context["value"]["asset_type"] == "ENGINEERING_STATION"
    assert ews_context["value"]["role"] == "engineering_station"
    assert ews_context["value"]["operating_system"] == "windows-7-embedded"
    assert ews_context["value"]["legacy_os"] is True
    assert ews_context["evidence_origin"] == "twin_declared"
    assert ews_context["evidence_class"] == (
        "declared_simulation_model_not_observed_device_state"
    )

    plc_service = next(
        item for item in claims
        if item["claim_class"] == "observed"
        and item["claim_type"] == "declared_service"
        and item["subject"]["asset_id"] == "PLC-01"
    )
    assert plc_service["value"] == {
        "protocol": "modbus-tcp",
        "port": 502,
        "authentication": "none",
        "direction": "listens",
    }
    assert plc_service["evidence_origin"] == "twin_declared"
    assert plc_service["evidence_class"] == (
        "declared_simulation_model_not_observed_device_state"
    )

    # The protocol record matches every asset that declares the protocol,
    # including the engineering station's client-side usage; anchor
    # the story on the PLC's exposure and assert both matches exist.
    protocol_match = next(
        item for item in claims
        if item["claim_class"] == "matched"
        and item["claim_type"] == "protocol_knowledge"
        and item["knowledge_record_id"] == "PROTO-MODBUS-TCP"
        and item["subject"]["asset_id"] == "PLC-01"
    )
    assert protocol_match["source_urls"]
    assert protocol_match["derived_from"] == [plc_service["claim_id"]]
    ews_protocol_match = next(
        item for item in claims
        if item["claim_class"] == "matched"
        and item["claim_type"] == "protocol_knowledge"
        and item["knowledge_record_id"] == "PROTO-MODBUS-TCP"
        and item["subject"]["asset_id"] == "EWS-01"
    )
    assert ews_protocol_match["derived_from"] == ["OBS:TWIN:EWS-01:SERVICE:0"]

    boundary = next(
        item for item in claims
        if item["claim_class"] == "observed"
        and item["claim_type"] == "declared_connection"
        and item["subject"] == {"source": "EWS-01", "destination": "PLC-01"}
    )
    assert boundary["value"]["allowed"] is True
    assert boundary["value"]["crosses_zone_boundary"] is True
    assert boundary["value"]["source_zone_kind"] == "IT"
    assert boundary["value"]["destination_zone_kind"] == "OT"
    assert boundary["evidence_origin"] == "twin_declared"
    assert boundary["evidence_class"] == (
        "declared_simulation_model_not_observed_device_state"
    )

    # Story element 3 is a genuine isolation/zone-boundary break, not just a
    # permitted conduit: the allowed EWS-01 -> PLC-01 row contradicts the
    # fixture's declared Z-IT -> Z-OT expected-deny rule, and the derived
    # violation claim keeps its own claim class and evidence semantics.
    isolation = next(
        item for item in claims
        if item["claim_class"] == "inferred"
        and item["claim_type"] == "zone_isolation_violation"
    )
    assert isolation["value"]["status"] == "violated"
    assert isolation["value"]["isolation_expectation"]["allowed"] is False
    assert isolation["value"]["violating_connection"]["allowed"] is True
    assert isolation["evidence_origin"] == "twin_declared"
    assert isolation["evidence_class"] == (
        "declared_simulation_model_not_observed_device_state"
    )
    # The isolation finding stays separate from the unauthenticated Modbus
    # service posture: it derives only from the two connection rows, never
    # from the service or protocol-catalog claims.
    connection_claim_ids = {
        item["claim_id"] for item in claims
        if item["claim_type"] == "declared_connection"
    }
    assert set(isolation["derived_from"]) <= connection_claim_ids

    cve_match = next(
        item for item in claims
        if item["claim_class"] == "matched"
        and item["claim_type"] == "cve_applicability"
        and item["knowledge_record_id"] == "CVE-2026-59241"
        and item["subject"]["asset_id"] == "EWS-01"
    )
    assert cve_match["value"]["applicability_status"] == "AFFECTED"
    assert cve_match["value"]["installed_version_field"] == "software_version"
    assert cve_match["value"]["installed_version"] == "V7.5"
    assert cve_match["value"]["promotion_eligible"] is False
    assert "https://cert-portal.siemens.com/productcert/html/ssa-550198.html" in (
        cve_match["source_urls"]
    )
    assert cve_match["derived_from"] == [ews_identity["claim_id"]]
    assert cve_match["evidence_class"] == "curated_knowledge_not_observed_environment"

    # The CVE is an exact WinCC product/version match, not a consequence of
    # the separate unauthenticated Modbus service posture on the PLC.
    assert cve_match["subject"]["asset_id"] != plc_service["subject"]["asset_id"]


def test_mcp_plant_cell_a_isolation_break_is_traceable_to_fixture_rows():
    """The zone-isolation finding traces to the exact declared deny rule and
    to the allowed connection row that contradicts it."""
    report = Workspace(ROOT).run_read_only_assessment(PLANT_CELL_A_TWIN)
    claims = report["claim_report"]["claims"]

    violations = [
        item for item in claims
        if item["claim_type"] == "zone_isolation_violation"
    ]
    assert len(violations) == 1
    violation = violations[0]
    assert violation["claim_class"] == "inferred"
    assert violation["subject"] == {
        "source_zone_id": "Z-IT",
        "destination_zone_id": "Z-OT",
    }
    assert violation["value"]["isolation_expectation"] == {
        "source_zone_id": "Z-IT",
        "destination_zone_id": "Z-OT",
        "protocol": "modbus-tcp",
        "allowed": False,
    }
    assert violation["value"]["violating_connection"]["source"] == "EWS-01"
    assert violation["value"]["violating_connection"]["destination"] == "PLC-01"
    assert violation["value"]["violating_connection"]["port"] == 502
    assert violation["evidence_origin"] == "twin_declared"
    assert violation["evidence_class"] == (
        "declared_simulation_model_not_observed_device_state"
    )
    assert "not an observed network flow" in violation["reason"]

    # Traceability: every parent claim id resolves to an observed
    # declared_connection claim actually present in this report.
    claim_index = {item["claim_id"]: item for item in claims}
    parents = [claim_index[claim_id] for claim_id in violation["derived_from"]]
    assert [parent["claim_type"] for parent in parents] == [
        "declared_connection",
        "declared_connection",
    ]
    denied_rule, allowed_edge = parents
    assert denied_rule["subject"] == {"source": "Z-IT", "destination": "Z-OT"}
    assert denied_rule["value"]["allowed"] is False
    assert denied_rule["value"]["source_zone_kind"] == "IT"
    assert denied_rule["value"]["destination_zone_kind"] == "OT"
    assert allowed_edge["subject"] == {"source": "EWS-01", "destination": "PLC-01"}
    assert allowed_edge["value"]["allowed"] is True
    assert allowed_edge["value"]["crosses_zone_boundary"] is True
    assert denied_rule["value"]["protocol"] == "modbus-tcp"
    assert allowed_edge["value"]["protocol"] == "modbus-tcp"
    # The modeled contradiction: same zone pair, opposite allowed flags.
    assert (
        denied_rule["value"]["source_zone_id"],
        denied_rule["value"]["destination_zone_id"],
    ) == (
        allowed_edge["value"]["source_zone_id"],
        allowed_edge["value"]["destination_zone_id"],
    )


def test_mcp_cross_zone_edge_without_declared_expectation_is_no_isolation_break():
    """A cross-zone edge alone must not produce an isolation finding: without
    a declared expected-deny rule there is no boundary violation to report."""
    report = Workspace(ROOT).run_read_only_assessment(
        "twin/labs/water_treatment_lab.yaml"
    )
    claims = report["claim_report"]["claims"]
    assert claims, "the lab assessment must still produce claims"
    assert not [
        item for item in claims
        if item["claim_type"] == "zone_isolation_violation"
    ]


EVIDENCE_FIXTURE = "tests/fixtures/evidence/asset_inventory_lab.json"
V2_INVENTORY_FIXTURE = "tests/fixtures/evidence/asset_inventory_v2_design_example.json"
EVE_FLOW_FIXTURE = "tests/fixtures/evidence/modbus_flows_eve.jsonl"


def test_mcp_ingest_evidence_file_returns_claim_typed_result():
    result = Workspace(ROOT).ingest_evidence_file(EVIDENCE_FIXTURE)
    assert result["status"] == "ingested"
    assert result["format"] == "asset-inventory-json"
    assert result["provenance"]["workspace_relative_path"] == EVIDENCE_FIXTURE
    assert result["counts"]["observed"] > 0
    cve_matches = [
        m for m in result["claims"]["matched"] if m["catalog"] == "cve_intelligence"
    ]
    assert cve_matches, "the committed fixture must demonstrate a knowledge-backed match"
    assert all(
        m["evidence_class"] == "curated_knowledge_not_observed_environment"
        for m in result["claims"]["matched"]
    )


def test_mcp_ingest_evidence_file_supports_v2_typed_inventory():
    result = Workspace(ROOT).ingest_evidence_file(V2_INVENTORY_FIXTURE)
    assert result["status"] == "ingested"
    assert result["format"] == "asset-inventory-json"
    assert result["provenance"]["workspace_relative_path"] == V2_INVENTORY_FIXTURE
    assert result["parser"]["version"] == 2
    assert result["limits"]["inventory_schema"] == "htm.asset-inventory/2"
    path_claim = next(
        claim for claim in result["claims"]["observed"]
        if claim.get("field") == "communication_path"
    )
    assert path_claim["evidence_class"] == "operator_supplied_declaration"
    assert path_claim["assertion_status"] == "declared_not_runtime_verified"
    assert "allowed" not in path_claim["value"]


def test_mcp_claim_reports_validate_against_shared_versioned_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = ROOT / "schemas" / "htm.mcp-claims-1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(
        schema, format_checker=jsonschema.FormatChecker()
    )

    workspace = Workspace(ROOT)
    reports = {
        # The assessment API takes workspace-relative path strings, never
        # absolute Path objects: that is the confinement contract.
        "simulation_twin": workspace.run_read_only_assessment(
            "twin/labs/water_treatment_lab.yaml"
        )["claim_report"],
        "v2_inventory": workspace.run_evidence_assessment(
            V2_INVENTORY_FIXTURE
        )["claim_report"],
        "v1_inventory_and_suricata": workspace.run_evidence_assessment(
            EVIDENCE_FIXTURE, EVE_FLOW_FIXTURE, "suricata-eve"
        )["claim_report"],
    }
    for name, claim_report in reports.items():
        errors = sorted(
            validator.iter_errors(claim_report),
            key=lambda error: (list(error.absolute_path), error.message),
        )
        assert not errors, (
            f"{name} claim report does not match htm.mcp.claims/1: "
            + "; ".join(
                f"{list(error.absolute_path)}: {error.message}"
                for error in errors[:12]
            )
        )


def test_intelligence_capability_registry_separates_loaded_catalogs_from_reference_indexes():
    registry = Workspace(ROOT).list_intelligence_capabilities()
    assert registry["schema"] == "htm.intelligence-capability-registry/1"
    assert registry["authority"] == "descriptive_only_not_an_authorization"

    catalogs = {entry["catalog"]: entry for entry in registry["catalogs"]}
    expected = {
        "protocols",
        "techniques",
        "playbooks",
        "malware_profiles",
        "vulnerabilities",
        "cve_intelligence",
        "process_behaviors",
    }
    assert set(catalogs) == expected
    for entry in catalogs.values():
        assert entry["status"] == "loaded"
        assert entry["records_loaded"] > 0
        assert entry["source_files_loaded"] > 0
        assert entry["offline_available"] is True
        assert entry["online_refresh"] is False
        assert entry["mcp_search_available"] is True
        assert entry["mcp_record_retrieval_available"] is True
        assert entry["evidence_class"] == "curated_knowledge_not_observed_environment"

    indexes = registry["specialized_indexes"]
    assert indexes["product_families"]["status"] == "loaded"
    assert indexes["product_families"]["records_loaded"] > 0
    assert indexes["product_families"]["mcp_search_available"] is False
    assert indexes["product_families"]["assessment_match_available"] is True

    protocol_reference = indexes["protocol_reference_index"]
    assert protocol_reference["status"] == "reference_only_not_runtime_loaded"
    assert protocol_reference["records_catalogued"] > 0
    assert protocol_reference["runtime_loaded"] is False
    assert protocol_reference["mcp_catalog_search_available"] is False

    source_registry = indexes["source_registry"]
    assert source_registry["status"] == "loaded"
    assert source_registry["records_loaded"] > 0
    assert len(source_registry["sha256"]) == 64

    cve = indexes["nvd_kev_epss"]
    assert cve["status"] == "implemented"
    assert cve["active_mode"] in {"remote", "local", "unknown"}
    assert cve["remote_queries_implemented"] is True
    assert cve["local_index_query_implemented"] is True
    assert cve["local_index_state"] in {"available", "missing", "stale", "unavailable"}
    assert cve["local_index_freshness_hours"] == 36
    assert cve["registry_query_network_access"] is False
    assert cve["registry_query_side_effects"] is False
    assert "refresh_command" not in cve["local_index_status"]
    assert "sync_command" not in cve["local_index_status"]
    # The producer emits its command hint under "command"; the registry view
    # must never announce a sync command regardless of the producer's keys.
    assert "command" not in cve["local_index_status"]


def test_capability_registries_validate_against_versioned_schemas():
    jsonschema = pytest.importorskip("jsonschema")
    workspace = Workspace(ROOT)
    registry_schemas = (
        (
            workspace.list_evidence_capabilities(),
            ROOT / "schemas" / "htm.evidence-capability-registry-1.schema.json",
            "evidence capability registry",
        ),
        (
            workspace.list_intelligence_capabilities(),
            ROOT / "schemas" / "htm.intelligence-capability-registry-1.schema.json",
            "intelligence capability registry",
        ),
    )
    for registry, schema_path, label in registry_schemas:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(schema)
        errors = list(
            jsonschema.Draft202012Validator(schema).iter_errors(registry)
        )
        assert not errors, (
            f"{label} does not match its versioned schema: "
            + "; ".join(
                f"{list(error.absolute_path)}: {error.message}"
                for error in errors[:12]
            )
        )


@pytest.mark.parametrize(
    ("age_hours", "expected_state"),
    [
        (35.9, "available"),
        (36.0, "available"),
        (36.1, "stale"),
        (None, "stale"),
    ],
)
def test_intelligence_capability_registry_uses_exact_nvd_freshness_boundary(
    monkeypatch, age_hours, expected_state
):
    monkeypatch.setattr(
        "intel.nvd_index.search.intel_sync_status",
        lambda: {"cve_count": 1, "age_hours": age_hours},
    )
    monkeypatch.setattr(
        "intel.nvd_index.source.cve_source_status",
        lambda: {"mode": "remote"},
    )

    registry = Workspace(ROOT).list_intelligence_capabilities()
    assert registry["specialized_indexes"]["nvd_kev_epss"]["local_index_state"] == (
        expected_state
    )


def test_intelligence_capability_registry_is_available_as_read_only_mcp_tool():
    import asyncio

    from integrations.mcp_server import create_server

    server = create_server(Workspace(ROOT))
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    assert "list_intelligence_capabilities" in tools
    description = tools["list_intelligence_capabilities"].description or ""
    assert "without remote queries or sync" in description


def test_evidence_capability_registry_is_descriptive_and_matches_registered_formats():
    registry = Workspace(ROOT).list_evidence_capabilities()
    assert registry["schema"] == "htm.evidence-capability-registry/1"
    assert registry["authority"] == "descriptive_only_not_an_authorization"
    by_format = {entry["format"]: entry for entry in registry["capabilities"]}

    assert {
        name for name, entry in by_format.items()
        if entry["status"] == "implemented"
    } == {
        "asset-inventory-json", "suricata-eve", "zeek-json",
        "syslog-text", "windows-evtx-json", "database-dump-sql",
        "database-select-export", "nmap-xml", "osv", "sbom", "wazuh",
    }

    for name in (
        "asset-inventory-json", "suricata-eve", "zeek-json", "syslog-text",
        "windows-evtx-json", "database-dump-sql", "database-select-export",
        "nmap-xml", "osv", "sbom", "wazuh",
    ):
        execution = by_format[name]["execution"]
        assert execution["offline_only"] is True
        assert execution["network_access"] is False
        assert execution["target_interaction"] is False
        assert execution["target_writes"] is False
        assert execution["product_state_writes"] is False

    assert by_format["pcap-pcapng"]["status"] == "not_implemented"
    assert by_format["robotics-domain-evidence"]["status"] == "not_implemented"
    assert by_format["aviation-avionics-domain-evidence"]["status"] == "not_implemented"
    assert by_format["defense-domain-evidence"]["status"] == "not_implemented"
    assert by_format["live-passive-telemetry"]["status"] == (
        "not_implemented_requires_impact_review"
    )
    assert by_format["active-network-scan"]["status"] == "prohibited_by_product_scope"
    assert by_format["exploit-or-remediation"]["status"] == "prohibited_by_product_scope"


def test_evidence_capability_registry_is_available_as_read_only_mcp_tool():
    import asyncio

    from integrations.mcp_server import create_server

    server = create_server(Workspace(ROOT))
    tools = {tool.name: tool for tool in asyncio.run(server.list_tools())}
    assert "list_evidence_capabilities" in tools
    description = tools["list_evidence_capabilities"].description or ""
    assert "descriptive only" in description
    assert "target-write action" in description


def _workspace_with_inventory_document(tmp_path, document, name="workspace"):
    import shutil

    root = tmp_path / name
    root.mkdir()
    shutil.copytree(ROOT / "knowledge", root / "knowledge")
    (root / "inventory.json").write_text(
        json.dumps(document), encoding="utf-8"
    )
    return Workspace(root)


def test_mcp_evidence_assessment_projects_v2_typed_claims_and_path_matches():
    report = Workspace(ROOT).run_evidence_assessment(V2_INVENTORY_FIXTURE)
    claim_report = report["claim_report"]
    claims = claim_report["claims"]
    observed = [claim for claim in claims if claim["claim_class"] == "observed"]

    expected_types = {
        "type": "asset_type_declaration",
        "role": "asset_role_declaration",
        "process_function": "process_function_declaration",
        "criticality": "asset_criticality_declaration",
        "depends_on": "functional_dependency_declaration",
        "feedback_dependencies": "feedback_dependency_declaration",
    }
    for field, expected_type in expected_types.items():
        assert any(
            claim["claim_type"] == expected_type
            and claim["value"].get("field") == field
            for claim in observed
        ), f"missing typed projection for {field}"

    path_claim = next(
        claim for claim in observed
        if claim["claim_type"] == "communication_path_declaration"
    )
    assert path_claim["subject"] == {"path_id": "PATH-001"}
    assert "asset_id" not in path_claim["subject"]
    path_value = path_claim["value"]["value"]
    assert path_value["source_asset_id"] == "AIT-01"
    assert path_value["destination_asset_id"] == "PLC-01"
    assert path_value["protocol"] == "modbus-tcp"
    assert "allowed" not in path_value
    assert path_claim["evidence_class"] == "operator_supplied_declaration"
    assert path_claim["value"]["assertion_status"] == "declared_not_runtime_verified"

    manifest = next(
        claim for claim in observed
        if claim["claim_type"] == "communication_path_inventory_manifest"
    )
    assert manifest["subject"] == {"file_field": "communication_paths"}
    assert manifest["value"]["value"] == {"declared": True, "count": 1}

    path_match = next(
        claim for claim in claims
        if claim["claim_class"] == "matched"
        and claim["claim_type"] == "protocol_knowledge"
        and claim["subject"] == {"path_id": "PATH-001"}
    )
    assert path_match["knowledge_record_id"] == "PROTO-MODBUS-TCP"
    assert path_match["source_urls"]
    assert path_match["derived_from"] == [path_claim["claim_id"]]

    # Functional process dependencies remain asset declarations, never
    # communication paths, packet events or simulation-twin connections.
    assert any(
        claim["claim_type"] == "functional_dependency_declaration"
        and claim["subject"] == {"asset_id": "PLC-01"}
        for claim in observed
    )
    assert not any(
        claim["claim_type"] in {"declared_connection", "flow_event"}
        for claim in observed
    )
    source = claim_report["sources"]["inventory"]
    assert source["completeness"]["complete"] is True
    assert source["claim_counts_built"]["observed"] >= len(observed)
    assert claim_report["completeness"]["complete"] is True


def test_mcp_v2_unknown_and_data_quality_projection_preserves_domain_subjects(tmp_path):
    document = json.loads(
        (ROOT / V2_INVENTORY_FIXTURE).read_text(encoding="utf-8")
    )
    document["assets"][0]["type"] = "MYSTERY_CONTROLLER"
    document["assets"][0]["role"] = "mystery_role"
    document["assets"][0]["depends_on"] = ["MISSING-ASSET"]
    document["assets"][1]["role"] = "process_controller"  # incompatible with SENSOR
    document["assets"][1]["process_function"]["basis"] = "unknown"
    document["communication_paths"][0]["source_asset_id"] = "MISSING-ENDPOINT"

    report = _workspace_with_inventory_document(
        tmp_path, document
    ).run_evidence_assessment("inventory.json")
    claims = report["claim_report"]["claims"]
    unknown = [claim for claim in claims if claim["claim_class"] == "unknown"]
    inferred = [claim for claim in claims if claim["claim_class"] == "inferred"]

    unsupported_type = next(
        claim for claim in unknown
        if claim["claim_type"] == "asset_type_completeness"
        and claim["subject"] == {"asset_id": "PLC-01"}
    )
    assert unsupported_type["value"]["status"] == "unsupported"
    assert unsupported_type["value"]["declared_value"] == "MYSTERY_CONTROLLER"

    unsupported_role = next(
        claim for claim in unknown
        if claim["claim_type"] == "asset_role_completeness"
        and claim["subject"] == {"asset_id": "PLC-01"}
    )
    assert unsupported_role["value"]["status"] == "unsupported"
    assert unsupported_role["value"]["declared_value"] == "mystery_role"

    type_finding = next(
        claim for claim in inferred
        if claim["value"].get("rule") == "dq.unrecognized_asset_type"
    )
    assert type_finding["subject"] == {"asset_id": "PLC-01"}
    role_finding = next(
        claim for claim in inferred
        if claim["value"].get("rule") == "dq.unrecognized_asset_role"
    )
    assert role_finding["subject"] == {"asset_id": "PLC-01"}

    incompatible = next(
        claim for claim in unknown
        if claim["claim_type"] == "asset_role_type_compatibility"
    )
    assert incompatible["value"]["status"] == "incompatible"
    assert incompatible["subject"] == {"asset_id": "AIT-01"}

    process_unknown = next(
        claim for claim in unknown
        if claim["claim_type"] == "process_function_completeness"
        and claim["subject"] == {"asset_id": "AIT-01"}
    )
    assert process_unknown["value"]["status"] == "declared_unknown"

    criticality_unknown = next(
        claim for claim in unknown
        if claim["claim_type"] == "asset_criticality_completeness"
        and claim["subject"] == {"asset_id": "AIT-01"}
    )
    assert criticality_unknown["value"]["status"] == "not_declared"

    dependency_unknown = next(
        claim for claim in unknown
        if claim["claim_type"] == "functional_dependency_completeness"
        and claim["subject"] == {"asset_id": "PLC-01"}
    )
    assert dependency_unknown["value"]["status"] == "unresolved_reference"
    assert dependency_unknown["value"]["declared_value"] == "MISSING-ASSET"

    endpoint_unknown = next(
        claim for claim in unknown
        if claim["claim_type"] == "communication_path_endpoint_completeness"
    )
    assert endpoint_unknown["subject"] == {
        "path_id": "PATH-001",
        "endpoint_field": "source_asset_id",
    }
    assert endpoint_unknown["value"]["status"] == "unresolved_reference"
    assert endpoint_unknown["value"]["declared_value"] == "MISSING-ENDPOINT"

    dependency_finding = next(
        claim for claim in inferred
        if claim["value"].get("rule") == "dq.unresolved_dependency_endpoint"
    )
    assert dependency_finding["subject"] == {
        "asset_id": "PLC-01",
        "target_asset_id": "MISSING-ASSET",
    }
    endpoint_finding = next(
        claim for claim in inferred
        if claim["value"].get("rule") == "dq.unresolved_communication_endpoint"
    )
    assert endpoint_finding["subject"] == {
        "path_id": "PATH-001",
        "endpoint_field": "source_asset_id",
    }

    observed_ids = {
        claim["claim_id"] for claim in claims if claim["claim_class"] == "observed"
    }
    for claim in (*inferred, *unknown):
        assert set(claim.get("derived_from", [])) <= observed_ids
    assert not any(
        claim["claim_type"] in {"declared_connection", "zone_isolation_violation"}
        for claim in claims
    )


def test_mcp_v2_distinguishes_missing_and_explicitly_empty_communication_paths(tmp_path):
    base = json.loads(
        (ROOT / V2_INVENTORY_FIXTURE).read_text(encoding="utf-8")
    )
    explicit_empty = json.loads(json.dumps(base))
    explicit_empty["communication_paths"] = []
    omitted = json.loads(json.dumps(base))
    omitted.pop("communication_paths")

    empty_report = _workspace_with_inventory_document(
        tmp_path, explicit_empty, "empty-paths"
    ).run_evidence_assessment("inventory.json")
    omitted_report = _workspace_with_inventory_document(
        tmp_path, omitted, "omitted-paths"
    ).run_evidence_assessment("inventory.json")

    empty_claims = empty_report["claim_report"]["claims"]
    omitted_claims = omitted_report["claim_report"]["claims"]
    manifest = next(
        claim for claim in empty_claims
        if claim["claim_type"] == "communication_path_inventory_manifest"
    )
    assert manifest["value"]["value"] == {"declared": True, "count": 0}
    assert not any(
        claim["claim_type"] == "communication_path_completeness"
        for claim in empty_claims
    )

    missing = next(
        claim for claim in omitted_claims
        if claim["claim_type"] == "communication_path_completeness"
    )
    assert missing["subject"] == {"file_field": "communication_paths"}
    assert missing["value"]["status"] == "not_declared"
    assert "communication_path_inventory_manifest" not in {
        claim["claim_type"] for claim in omitted_claims
    }


def test_mcp_v2_missing_path_attributes_remain_unknown_without_defaults(tmp_path):
    document = json.loads(
        (ROOT / V2_INVENTORY_FIXTURE).read_text(encoding="utf-8")
    )
    path = document["communication_paths"][0]
    for field in ("protocol", "transport", "port"):
        path.pop(field)
        path["field_provenance"].pop(field)

    report = _workspace_with_inventory_document(
        tmp_path, document
    ).run_evidence_assessment("inventory.json")
    claims = report["claim_report"]["claims"]
    unknown = [
        claim for claim in claims
        if claim["claim_type"] == "communication_path_attribute_completeness"
    ]
    by_field = {claim["subject"]["field"]: claim for claim in unknown}
    for field in ("protocol", "transport", "port"):
        assert by_field[field]["subject"]["path_id"] == "PATH-001"
        assert by_field[field]["value"]["status"] == "not_declared"

    path_claim = next(
        claim for claim in claims
        if claim["claim_type"] == "communication_path_declaration"
    )
    declared_path = path_claim["value"]["value"]
    assert "protocol" not in declared_path
    assert "transport" not in declared_path
    assert "port" not in declared_path
    assert "allowed" not in declared_path
    assert not any(
        claim["claim_type"] in {"declared_connection", "zone_isolation_violation"}
        for claim in claims
    )
    from integrations.mcp_server import _MAX_OUTPUT_BYTES

    assert len(json.dumps(report, ensure_ascii=False).encode("utf-8")) <= _MAX_OUTPUT_BYTES


def test_mcp_v2_unmatched_path_protocol_keeps_path_subject(tmp_path):
    document = json.loads(
        (ROOT / V2_INVENTORY_FIXTURE).read_text(encoding="utf-8")
    )
    document["communication_paths"][0]["protocol"] = "example-protocol-x"

    report = _workspace_with_inventory_document(
        tmp_path, document
    ).run_evidence_assessment("inventory.json")
    claims = report["claim_report"]["claims"]
    observed_path = next(
        claim for claim in claims
        if claim["claim_type"] == "communication_path_declaration"
    )
    assert observed_path["subject"] == {"path_id": "PATH-001"}
    assert observed_path["value"]["value"]["protocol"] == "example-protocol-x"

    unmatched = next(
        claim for claim in claims
        if claim["claim_class"] == "unknown"
        and claim["claim_type"] == "protocol_knowledge"
        and claim["subject"] == {"path_id": "PATH-001"}
    )
    assert unmatched["value"]["status"] == "unmatched"


def test_mcp_evidence_report_keeps_legacy_v1_mapping_and_flow_claims():
    report = Workspace(ROOT).run_evidence_assessment(
        EVIDENCE_FIXTURE, EVE_FLOW_FIXTURE, "suricata-eve"
    )
    claims = report["claim_report"]["claims"]
    assert any(
        claim["claim_class"] == "observed"
        and claim["claim_type"] == "asset_identity"
        for claim in claims
    )
    assert any(
        claim["claim_class"] == "observed"
        and claim["claim_type"] == "flow_event"
        for claim in claims
    )
    assert not any(
        claim["claim_type"] == "zone_isolation_violation"
        for claim in claims
    )


def test_mcp_evidence_report_propagates_source_incompleteness_and_avoids_partial_scope_counts(tmp_path):
    from integrations.mcp_server import _build_evidence_assessment_claim_report

    inventory_file = tmp_path / "inventory.json"
    inventory_file.write_text("{}", encoding="utf-8")
    inventory_result = {
        "provenance": {
            "sha256": "a" * 64,
            "size_bytes": 2,
            "parser": {"id": "htm.evidence-ingest", "version": 2},
            "declared": {},
        },
        "limits": {"inventory_schema": "htm.asset-inventory/2"},
        "claims": {
            "observed": [
                {
                    "claim_id": "observed:0:asset_id",
                    "field": "asset_id",
                    "asset_id": "A-1",
                    "record_index": 0,
                    "value": "A-1",
                },
                {
                    "claim_id": "observed:0:extra_fields",
                    "field": "extra_fields",
                    "asset_id": "A-1",
                    "record_index": 0,
                    "value": {"os": "Ubuntu"},
                },
            ],
            "matched": [],
            "inferred": [],
            "unknown": [],
        },
        "counts": {"observed": 20, "matched": 0, "inferred": 0, "unknown": 0, "emitted": 2},
        "emission": {
            "claim_class": "all",
            "claim_offset": 0,
            "emitted_per_class": {"observed": 2, "matched": 0, "inferred": 0, "unknown": 0},
            "next_offset": None,
        },
        "truncated": True,
        "analysis_complete": False,
        "analysis_budget": {"exceeded": True},
        "transport": {"truncated": False, "serialized_bytes": 512},
    }
    report = _build_evidence_assessment_claim_report(
        workspace_root=tmp_path,
        inventory_file=inventory_file,
        inventory_result=inventory_result,
        flow_file=None,
        flow_format="suricata-eve",
        flow_result=None,
    )

    source = report["sources"]["inventory"]
    assert source["completeness"]["complete"] is False
    assert source["completeness"]["truncation_causes"] == [
        "analysis_budget_exceeded", "source_emission_truncated"
    ]
    assert report["truncated"] is True
    assert report["analysis_complete"] is False
    assert report["completeness"]["source_emission_complete"] is False
    assert report["completeness"]["complete"] is False
    os_identity = next(
        claim for claim in report["claims"]
        if claim["claim_id"] == "unknown:evidence:os_identity"
    )
    assert os_identity["value"]["status"] == "not_assessable_due_to_incomplete_inventory"
    assert os_identity["value"]["source_roster_complete"] is False
    assert "inventoried_assets" not in os_identity["value"]


def test_mcp_ingest_evidence_file_supports_flow_exports():
    result = Workspace(ROOT).ingest_evidence_file(EVE_FLOW_FIXTURE, "suricata-eve")
    assert result["status"] == "ingested"
    assert result["provenance"]["workspace_relative_path"] == EVE_FLOW_FIXTURE
    assert result["counts"]["observed"] == 4


def test_mcp_ingest_evidence_file_supports_nmap_xml_offline_import():
    fixture = "tests/fixtures/evidence/nmap_sample.xml"
    result = Workspace(ROOT).ingest_evidence_file(fixture, "nmap-xml")
    assert result["status"] == "ingested"
    assert result["provenance"]["workspace_relative_path"] == fixture
    assert result["counts"]["observed"] == 2
    assert result["claims"]["matched"] == []
    assert result["claims"]["unknown"][0]["status"] == "not_assessed"


def test_mcp_ingest_evidence_file_rejects_paths_outside_workspace(tmp_path):
    root = tmp_path / "workspace"
    (root / "knowledge").mkdir(parents=True)
    outside = tmp_path / "outside.json"
    outside.write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="inside the configured workspace"):
        Workspace(root).ingest_evidence_file(str(outside))
    with pytest.raises(ValueError, match="inside the configured workspace"):
        Workspace(root).ingest_evidence_file("../outside.json")


def test_mcp_ingest_evidence_file_validates_format_and_limit():
    workspace = Workspace(ROOT)
    with pytest.raises(ValueError, match="evidence_format must be one of"):
        workspace.ingest_evidence_file(EVIDENCE_FIXTURE, "nessus-export")
    with pytest.raises(ValueError, match="max_claims must be an integer"):
        workspace.ingest_evidence_file(EVIDENCE_FIXTURE, max_claims=0)
    with pytest.raises(ValueError, match="max_claims must be an integer"):
        workspace.ingest_evidence_file(EVIDENCE_FIXTURE, max_claims=501)
    with pytest.raises(ValueError, match="max_claims must be an integer"):
        workspace.ingest_evidence_file(EVIDENCE_FIXTURE, max_claims=True)


def test_mcp_ingest_evidence_file_respects_claim_limit():
    result = Workspace(ROOT).ingest_evidence_file(EVIDENCE_FIXTURE, max_claims=10)
    assert result["truncated"] is True
    assert result["counts"]["emitted"] == 10
    assert result["counts"]["observed"] > 10


def test_mcp_ingest_evidence_file_requires_knowledge_in_workspace(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "inventory.json").write_text(
        json.dumps({"schema": "htm.asset-inventory/1", "assets": [{"asset_id": "A-1"}]}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="knowledge directory not found"):
        Workspace(root).ingest_evidence_file("inventory.json")


def test_mcp_ingest_evidence_file_reports_malformed_input_fail_closed(tmp_path):
    root = tmp_path / "workspace"
    (root / "knowledge").mkdir(parents=True)
    (root / "bad.json").write_text('{"schema": "wrong", "assets": []}', encoding="utf-8")
    with pytest.raises(ValueError, match="schema must be"):
        Workspace(root).ingest_evidence_file("bad.json")


def test_mcp_ingest_evidence_file_exposes_analysis_budget_and_completeness():
    """The analysis-budget visibility crosses the MCP boundary unchanged."""
    result = Workspace(ROOT).ingest_evidence_file(EVIDENCE_FIXTURE)
    assert result["analysis_complete"] is True
    budget = result["analysis_budget"]
    assert budget["exceeded"] is False
    assert budget["records_declared"] == 5
    assert budget["records_fully_claimed"] == 5
    assert budget["matching_evaluations_used"] == 42
    assert budget["intermediate_claims_budget"] >= budget["intermediate_claims_built"]


def test_mcp_ingest_output_stays_within_budget_with_large_extra_fields(tmp_path):
    """Regression at the MCP output limit: a preserved extra field far larger
    than the 128 KiB response budget must degrade to a bounded marker instead
    of making Workspace._bounded() reject the whole response."""
    import shutil

    from integrations.mcp_server import _MAX_OUTPUT_BYTES

    root = tmp_path / "workspace"
    root.mkdir()
    shutil.copytree(ROOT / "knowledge", root / "knowledge")
    nested = {"blob": "X" * 900_000, "rows": [["y" * 900] * 900]}
    (root / "inventory.json").write_text(json.dumps({
        "schema": "htm.asset-inventory/1",
        "assets": [
            {"asset_id": "A-1", "vendor": "Siemens", "product": "P",
             "last_export": nested},
        ],
    }), encoding="utf-8")
    result = Workspace(root).ingest_evidence_file("inventory.json")
    encoded = json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")
    assert len(encoded) <= _MAX_OUTPUT_BYTES
    # The transport block describes the ingestion-level fit; the provenance
    # path overhead is reserved by the workspace, so the final response is
    # still within the shared bound.
    assert result["transport"]["max_output_bytes"] < _MAX_OUTPUT_BYTES
    assert result["transport"]["serialized_bytes"] <= result["transport"]["max_output_bytes"]
    assert result["transport"]["truncated"] is False
    claim = next(c for c in result["claims"]["observed"]
                 if c["field"] == "extra_fields")
    marker = claim["value"]["last_export"]
    assert marker["value_truncated"] is True
    assert marker["serialized_bytes"] > _MAX_OUTPUT_BYTES
    assert len(marker["sha256"]) == 64
    assert len(marker["preview"].encode("utf-8")) <= 256
    assert claim["fields_bounded"] is True
    # A paged call for the same file stays equally bounded and honest.
    paged = Workspace(root).ingest_evidence_file(
        "inventory.json", claim_class="observed", claim_offset=0
    )
    assert len(json.dumps(paged, ensure_ascii=False).encode("utf-8")) <= _MAX_OUTPUT_BYTES


def test_mcp_ingest_response_composes_transport_fit_with_path_overhead():
    """Round-4 boundary regression, end to end: the workspace reserves the
    provenance path overhead before ingestion and appends the path after,
    so the final tool response is exactly the settled transport size plus
    that reserved overhead and stays within the shared 128 KiB output
    bound — the ingestion-level fit can no longer be invalidated by the
    serialized_bytes field being written after the fit decision."""
    from integrations.mcp_server import _MAX_OUTPUT_BYTES

    result = Workspace(ROOT).ingest_evidence_file(EVIDENCE_FIXTURE)
    encoded = json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")
    relative_path = result["provenance"]["workspace_relative_path"]
    path_overhead = len((
        ', "workspace_relative_path": ' + json.dumps(relative_path, ensure_ascii=False)
    ).encode("utf-8"))
    assert len(encoded) == result["transport"]["serialized_bytes"] + path_overhead
    assert len(encoded) <= _MAX_OUTPUT_BYTES
    assert result["transport"]["serialized_bytes"] <= result["transport"]["max_output_bytes"]


def test_mcp_ingest_rejects_invalid_class_paging_arguments():
    with pytest.raises(ValueError, match="claim_class must be one of"):
        Workspace(ROOT).ingest_evidence_file(EVIDENCE_FIXTURE, claim_class="all+")
    with pytest.raises(ValueError, match="claim_offset must be a non-negative integer"):
        Workspace(ROOT).ingest_evidence_file(EVIDENCE_FIXTURE, claim_offset=-2)
    with pytest.raises(ValueError, match="claim_offset must be a non-negative integer"):
        Workspace(ROOT).ingest_evidence_file(EVIDENCE_FIXTURE, claim_offset=True)


def test_workspace_ingest_binds_acquisition_to_the_resolved_file(monkeypatch):
    """The workspace passes the resolved file's (st_dev, st_ino) identity to
    the ingestion library, so the no-follow acquisition is bound to exactly
    the file the workspace resolved and confinement-checked (round-4
    review: closing the swap window between resolution and the read)."""
    import integrations.mcp_server as mcp_module

    captured: dict = {}

    def fake_ingest(path, evidence_format, kb, **kwargs):
        captured["path"] = Path(path)
        captured.update(kwargs)
        return {"provenance": {}}

    monkeypatch.setattr(mcp_module, "ingest_evidence_file", fake_ingest)
    Workspace(ROOT).ingest_evidence_file(EVIDENCE_FIXTURE)
    st = (ROOT / EVIDENCE_FIXTURE).stat()
    assert captured["expected_file_identity"] == (st.st_dev, st.st_ino)
    assert captured["path"] == (ROOT / EVIDENCE_FIXTURE).resolve()
    assert captured["max_output_bytes"] < 128 * 1024  # path overhead reserved


def test_mcp_ingest_claim_class_pages_across_the_boundary():
    first = Workspace(ROOT).ingest_evidence_file(EVIDENCE_FIXTURE, max_claims=10)
    assert first["emission"]["emitted_per_class"]["matched"] > 0
    matched = Workspace(ROOT).ingest_evidence_file(
        EVIDENCE_FIXTURE, max_claims=50, claim_class="matched"
    )
    assert len(matched["claims"]["matched"]) == matched["counts"]["matched"] == 7


def test_mcp_assessment_reports_calm_and_abnormal_process_behavior_series():
    report = Workspace(ROOT).run_read_only_assessment(
        TWIN, process_signals_path=PROCESS_SIGNALS_FIXTURE
    )
    claims = report["claim_report"]["claims"]
    observed_series = [
        item for item in claims
        if item["claim_class"] == "observed" and item["claim_type"] == "process_signal_series"
    ]
    process_results = [
        item for item in claims if item["claim_type"] == "process_behavior_assessment"
    ]
    assert report["assessment_scope"]["process_signals_source"] == "offline_file"
    assert len(observed_series) == 2
    assert {item["value"]["series_id"] for item in observed_series} == {
        "plc01-calm-window", "plc01-oscillating-window"
    }
    assert all(item["evidence_origin"] == "operator_supplied_file" for item in observed_series)
    assert all(
        item["provenance"]["source_path"] == PROCESS_SIGNALS_FIXTURE
        and item["provenance"]["parser"] == "htm.process-signals/1"
        for item in observed_series
    )
    assert len(process_results) == 2
    calm = next(item for item in process_results if item["subject"]["asset_id"] == "PLC-01"
                and item["value"]["status"] == "not_matched")
    abnormal = next(item for item in process_results if item["value"]["status"] == "behavior_match")
    assert calm["claim_class"] == "matched"
    assert calm["value"]["peak_to_peak"] == 4.0
    assert "does not establish normality" in calm["limitations"]
    assert abnormal["claim_class"] == "matched"
    assert abnormal["knowledge_record_id"] == "BEH-PROCESS-SPEED-OSCILLATION"
    assert abnormal["knowledge_catalog"] == "process_behaviors"
    assert abnormal["evidence_class"] == "behavior_match"
    assert abnormal["value"]["peak_to_peak"] == 60.0
    assert abnormal["value"]["severity"] == "medium"
    assert "not a CVE" in abnormal["limitations"]
    observed_ids = {item["claim_id"] for item in observed_series}
    assert all(set(item["derived_from"]) <= observed_ids for item in process_results)
    assert all("cve_id" not in item["value"] for item in process_results)
    assert not any(
        item["claim_type"] == "process_behavior_assessment"
        and item["value"]["status"] == "not_evaluated"
        for item in claims
    )


def test_process_signal_file_must_stay_inside_workspace(tmp_path):
    outside = tmp_path / "outside.json"
    outside.write_text('{"schema":"htm.process-signals/1","series":[]}', encoding="utf-8")
    root = tmp_path / "workspace"
    root.mkdir()
    workspace = Workspace(root)
    with pytest.raises(ValueError, match="inside the configured workspace"):
        workspace._load_process_signal_file(str(outside), object(), object())
    with pytest.raises(ValueError, match="inside the configured workspace"):
        workspace._load_process_signal_file("../outside.json", object(), object())


def test_process_signal_file_rejects_wrong_schema_and_duplicate_keys(tmp_path):
    root = tmp_path / "workspace"
    root.mkdir()
    path = root / "bad.json"
    workspace = Workspace(root)
    path.write_text('{"schema":"wrong","series":[]}', encoding="utf-8")
    with pytest.raises(ValueError, match="schema must be htm.process-signals/1"):
        workspace._load_process_signal_file("bad.json", object(), object())
    path.write_text('{"schema":"htm.process-signals/1","schema":"wrong","series":[]}', encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate JSON object key"):
        workspace._load_process_signal_file("bad.json", object(), object())


def test_product_family_dimension_is_always_accounted_for():
    """#151: every asset with a declared identity yields either a matched
    family or an explicit unknown claim — the dimension never vanishes."""
    report = Workspace(ROOT).run_read_only_assessment(
        "twin/labs/multi_vendor_utility_lab.yaml")
    claims = report["claim_report"]["claims"]
    matched = {
        c["subject"]["asset_id"]: c["knowledge_record_id"]
        for c in claims
        if c.get("claim_type") == "product_family"
    }
    unknown = {
        c["subject"]["asset_id"]: c["value"]["status"]
        for c in claims
        if c.get("claim_type") == "product_family_match"
    }
    # Model-field matching: the ControlLogix resolves through its model even
    # though the product field declares the vendor family label.
    assert matched["L5X-CTRL-01"] == "ROCKWELL-LOGIX"
    # Version-suffix resolution: "…arm64 V1.27" extends the curated label.
    for edge in ("EDGE-DEV-01", "EDGE-DEV-02", "EDGE-DEV-03"):
        assert matched[edge] == "SIEMENS-INDUSTRIAL-EDGE-DEVICE-KIT"
    # The previously unattributed OS-host families now carry sources.
    assert matched["HIST-WIN-01"] == "MICROSOFT-WINDOWS-OT"
    assert matched["JUMP-01"] == "UBUNTU-OT-HOST"
    # A declared identity with no curated family is an explicit unknown.
    assert unknown["M340-PLC-01"] == "unmatched"
    # Every asset with a known product/model identity is accounted for.
    twin = Workspace(ROOT).inspect_simulation_twin(
        "twin/labs/multi_vendor_utility_lab.yaml")
    for asset in twin["assets"]:
        asset_id = asset["asset_id"]
        if asset_id in matched or asset_id in unknown:
            continue
        # Assets whose product AND model are UNKNOWN are identity-unknown and
        # carry their own completeness claim, not a product-family claim.
        product = str(asset.get("product", "UNKNOWN"))
        model = str(asset.get("model", "UNKNOWN"))
        identity_known = not (
            product.casefold() == "unknown" and model.casefold() == "unknown")
        assert not identity_known, (
            f"{asset_id}: product-family dimension silently vanished")


def test_list_simulation_twins_does_not_disclose_absolute_layout():
    """#151: success payloads use a workspace-relative marker, not the
    server's absolute path."""
    listed = Workspace(ROOT).list_simulation_twins()
    assert listed["workspace"] == "workspace-root"
    assert all(not entry["path"].startswith("/") for entry in listed["twins"])


def test_validate_scenario_honours_the_shared_output_bound(monkeypatch):
    """#151 finding 4: every tool honours the 128 KiB bound — including
    validate_scenario, which used to return an unbounded dict."""
    import integrations.mcp_server as mcp_module

    monkeypatch.setattr(mcp_module, "_MAX_OUTPUT_BYTES", 10)
    with pytest.raises(ValueError, match="tool output exceeds"):
        Workspace(ROOT).validate_scenario(SCENARIO)


def test_assessment_tool_description_names_all_four_claim_classes():
    """#151 finding 3: the published tool contract matches the code — the
    vocabulary is observed / matched / inferred / unknown."""
    import asyncio

    from integrations.mcp_server import Workspace, create_server

    server = create_server(Workspace(ROOT))
    tools = {t.name: t for t in asyncio.run(server.list_tools())}
    description = tools["run_read_only_assessment"].description or ""
    assert "observed, matched, inferred and unknown" in description.replace(
        "\n", " "), description


def test_assessments_support_bounded_summary_before_full_report():
    twin_summary = Workspace(ROOT).run_read_only_assessment(TWIN, detail="summary")
    assert twin_summary["detail"] == "summary"
    assert twin_summary["full_report_available"] is True
    assert "by_class" in twin_summary["claim_summary"]

    evidence_summary = Workspace(ROOT).run_evidence_assessment(
        "tests/fixtures/evidence/asset_inventory_lab.json", detail="summary"
    )
    assert evidence_summary["detail"] == "summary"
    assert evidence_summary["full_report_available"] is True
    assert "by_class" in evidence_summary["claim_summary"]


def test_assessment_detail_rejects_unknown_mode():
    with pytest.raises(ValueError, match="detail must be one of"):
        Workspace(ROOT).run_read_only_assessment(TWIN, detail="compact")
