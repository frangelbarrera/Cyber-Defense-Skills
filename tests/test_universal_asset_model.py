"""Universal asset model tests.

Covers the canonical core, identity states, typed identifiers, profiles,
adapters, deduplication safety and fail-closed input handling, plus schema
conformance for the interchange document.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.assets import (
    ASSET_KINDS,
    FIELD_STATUS_VALUES,
    IDENTITY_RESOLUTION_STATUSES,
    KNOWN_PROFILES,
    PLACEHOLDERS,
    UNIVERSAL_SCHEMA_TAG,
    CanonicalAsset,
    FieldValue,
    Identifier,
    Interface,
    ProfileRef,
    Relationship,
    UniversalAssetCollection,
    UniversalAssetModelError,
    canonical_uid,
    classify_identity,
    dedup_findings,
    from_inventory_v2,
    from_twin,
    load_universal_assets,
    load_universal_assets_text,
    resolution_report,
    validate_rfc3339,
)
from twin.adapters.yaml_loader import load_twin

FIXTURES = Path(__file__).parent / "fixtures"
UNIVERSAL_FIXTURE = FIXTURES / "universal" / "heterogeneous_assets.json"
LABS = Path(__file__).parent.parent / "twin" / "labs"


def _document(assets: list[dict], **extra: object) -> dict:
    document: dict = {"schema": UNIVERSAL_SCHEMA_TAG, "source_label": "test", "assets": assets}
    document.update(extra)
    return document


def _asset(asset_id: str = "a1", **overrides: object) -> dict:
    asset: dict = {"asset_id": asset_id}
    asset.update(overrides)
    return asset


def _parse(assets: list[dict], **extra: object) -> UniversalAssetCollection:
    return load_universal_assets_text(json.dumps(_document(assets, **extra)))


# ---------------------------------------------------------------------------
# Fixture, taxonomy and identity states
# ---------------------------------------------------------------------------


def test_heterogeneous_fixture_loads_and_spans_domains() -> None:
    collection = load_universal_assets_text(UNIVERSAL_FIXTURE.read_text(encoding="utf-8"))
    kinds = {asset.kind for asset in collection.assets}
    assert {"server", "firewall", "cloud_workload", "container", "camera", "plc",
            "hmi", "database", "bmc", "other"} <= kinds
    assert len(collection.assets) == 11


def test_every_identity_field_is_explicit_and_unknown_stays_unknown() -> None:
    collection = _parse([_asset("bare")])
    asset = collection.assets[0]
    assert set(asset.identity) == {
        "vendor", "product", "model", "catalog_number", "hardware_revision",
        "software_version", "firmware", "hostname",
    }
    for value in asset.identity.values():
        assert value.status == "unknown"
        assert value.value == ""
    assert classify_identity(asset)[0] == "unknown"


@pytest.mark.parametrize("placeholder", sorted(PLACEHOLDERS))
def test_placeholder_strings_never_become_known_values(placeholder: str) -> None:
    collection = _parse([_asset("x", identity={"vendor": placeholder})])
    assert collection.assets[0].identity["vendor"].status == "unknown"
    assert collection.assets[0].identity["vendor"].value == ""


def test_conflicting_values_are_recorded_not_resolved() -> None:
    collection = _parse([_asset("x", identity={
        "firmware": {
            "value": "7.4.3", "status": "conflicting",
            "alternatives": ["7.2.1", "7.4.4"],
            "provenance": {"basis": "source_documented", "source_ref": "two reports"},
        },
    })])
    field = collection.assets[0].identity["firmware"]
    assert field.status == "conflicting"
    assert field.value == "7.4.3"
    assert field.alternatives == ("7.2.1", "7.4.4")
    assert field.provenance is not None and field.provenance.basis == "source_documented"
    assert classify_identity(collection.assets[0])[0] == "conflicting"


def test_conflicting_requires_alternatives_and_vice_versa() -> None:
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", identity={"firmware": {"value": "1", "status": "conflicting"}})])
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", identity={"firmware": {"value": "1", "alternatives": ["2"]}})])


def test_identity_classification_statuses() -> None:
    exact = _parse([_asset("e", identity={
        "vendor": "Rockwell Automation", "model": "1756-L83E", "software_version": "35.011",
    })]).assets[0]
    candidate = _parse([_asset("c", identity={"vendor": "Siemens", "model": "TP1500"})]).assets[0]
    partial = _parse([_asset("p", identity={"vendor": "Dell"})]).assets[0]
    assert classify_identity(exact)[0] == "exact"
    assert classify_identity(candidate)[0] == "candidate"
    assert classify_identity(partial)[0] == "partial"


def test_two_different_serials_on_one_asset_is_ambiguous() -> None:
    collection = _parse([_asset("x", identity={"vendor": "Dell"}, identifiers=[
        {"type": "serial", "value": "S1"}, {"type": "serial", "value": "S2"},
    ])])
    status, reason = classify_identity(collection.assets[0])
    assert status == "ambiguous"
    assert "serial" in reason


def test_kind_taxonomy_is_closed_and_classed() -> None:
    assert "plc" in ASSET_KINDS and "container" in ASSET_KINDS and "bmc" in ASSET_KINDS
    assert set(FIELD_STATUS_VALUES) == {"declared", "unknown", "conflicting"}
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", kind="spaceship")])


# ---------------------------------------------------------------------------
# Typed identifiers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("value", [
    "cpe:2.3:o:microsoft:windows_server_2019:-:*:*:*:*:*:*:*",
    "cpe:2.3:h:dell:poweredge_r740:*:*:*:*:*:*:*:*",
    "cpe:2.3:a:nginx:nginx:1.25.3:*:*:*:*:*:*:*",
])
def test_valid_cpe23_identifiers(value: str) -> None:
    assert Identifier(type="cpe23", value=value).value == value


@pytest.mark.parametrize("value", [
    "cpe:2.3:o:microsoft:windows",          # too few components
    "cpe:/o:microsoft:windows:*",           # 2.2 URI binding, not 2.3
    "cpe:2.3:x:microsoft:windows:*:*:*:*:*:*:*:*",  # bad part
    "not-a-cpe",
])
def test_invalid_cpe23_identifiers_fail_closed(value: str) -> None:
    with pytest.raises(UniversalAssetModelError):
        Identifier(type="cpe23", value=value)


def test_purl_and_mac_structural_validation() -> None:
    assert Identifier(type="purl", value="pkg:oci/nginx@1.25.3").value
    assert Identifier(type="purl", value="pkg:generic/postgresql@16.2").value
    with pytest.raises(UniversalAssetModelError):
        Identifier(type="purl", value="https://example.com/pkg")
    assert Identifier(type="mac", value="44:47:CC:1A:2B:3C").value
    with pytest.raises(UniversalAssetModelError):
        Identifier(type="mac", value="44:47:CC:1A:2B")
    with pytest.raises(UniversalAssetModelError):
        Identifier(type="unknown-type", value="x")


# ---------------------------------------------------------------------------
# Canonical uid, fingerprints, serialization
# ---------------------------------------------------------------------------


def test_uid_is_deterministic_and_separate_from_external_ids() -> None:
    assert canonical_uid("src", "a1") == canonical_uid("src", "a1")
    assert canonical_uid("src", "a1") != canonical_uid("other", "a1")
    collection = _parse([_asset("a1", identifiers=[{"type": "cpe23",
        "value": "cpe:2.3:h:dell:poweredge_r740:*:*:*:*:*:*:*:*"}])])
    asset = collection.assets[0]
    assert asset.uid.startswith("u1-") and len(asset.uid) == 67
    assert asset.uid != asset.identifiers[0].value


def test_roundtrip_is_stable_and_fingerprint_reproducible() -> None:
    original = load_universal_assets_text(UNIVERSAL_FIXTURE.read_text(encoding="utf-8"))
    once = load_universal_assets_text(json.dumps(original.to_dict()))
    twice = load_universal_assets_text(json.dumps(once.to_dict()))
    assert once.to_dict() == original.to_dict()
    assert twice.to_dict() == once.to_dict()
    assert original.fingerprint() == once.fingerprint() == twice.fingerprint()


def test_declared_uid_must_match_derived_uid() -> None:
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("a1", uid="u1-" + "0" * 64)])


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------


def test_relationships_are_typed_and_cycles_fail_closed() -> None:
    # connected_to is not a DAG type: reciprocal edges are legitimate.
    collection = _parse([
        _asset("a", relationships=[{"target_asset_id": "b", "type": "connected_to"}]),
        _asset("b", relationships=[{"target_asset_id": "a", "type": "connected_to"}]),
    ])
    assert collection.assets[0].relationships[0].type == "connected_to"
    # A cycle within ONE relationship type is a real hierarchy violation.
    with pytest.raises(UniversalAssetModelError, match="contains.*cycle"):
        _parse([
            _asset("a", relationships=[{"target_asset_id": "b", "type": "contains"}]),
            _asset("b", relationships=[{"target_asset_id": "a", "type": "contains"}]),
        ])
    # Inverse pairs across DIFFERENT types do not compose into a cycle:
    # contains/component_of are separate declared perspectives.
    _parse([
        _asset("a", relationships=[{"target_asset_id": "b", "type": "contains"}]),
        _asset("b", relationships=[{"target_asset_id": "a", "type": "component_of"}]),
    ])
    # runs_on/hosts inverse pair equally allowed.
    _parse([
        _asset("a", relationships=[{"target_asset_id": "b", "type": "runs_on"}]),
        _asset("b", relationships=[{"target_asset_id": "a", "type": "hosts"}]),
    ])


def test_feedback_dependency_may_cycle_but_dag_types_may_not() -> None:
    _parse([
        _asset("a", relationships=[{"target_asset_id": "b", "type": "feedback_dependency"}]),
        _asset("b", relationships=[{"target_asset_id": "a", "type": "feedback_dependency"}]),
    ])


def test_dangling_relationship_and_unknown_type_fail_closed() -> None:
    with pytest.raises(UniversalAssetModelError, match="not in this document"):
        _parse([_asset("a", relationships=[{"target_asset_id": "ghost", "type": "contains"}])])
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("a", relationships=[{"target_asset_id": "a", "type": "contains"}])])
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("a"), _asset("b", relationships=[{
            "target_asset_id": "a", "type": "flavour_of"}])])


# ---------------------------------------------------------------------------
# Deduplication safety
# ---------------------------------------------------------------------------


def test_identical_serial_proposes_merge_but_never_merges() -> None:
    # A namespaced serial may propose a merge candidate (operator confirms).
    collection = _parse([
        _asset("one", identifiers=[
            {"type": "serial", "value": "SN-77", "namespace": "siemens"}]),
        _asset("two", identifiers=[
            {"type": "serial", "value": "SN-77", "namespace": "siemens"}]),
    ])
    findings = dedup_findings(collection)
    strong = [f for f in findings if f["finding"] == "merge_candidate_strong_identifier"]
    assert len(strong) == 1
    assert strong[0]["action"] == "never_merged_requires_operator_confirmation"
    assert strong[0]["identifier"]["type"] == "serial@siemens"
    assert isinstance(strong[0]["identifier"]["value"], str)
    assert len(collection.assets) == 2  # nothing merged
    report = resolution_report(collection)
    assert report["merged"] == []


def test_mac_hostname_ip_overlaps_stay_informational() -> None:
    collection = _parse([
        _asset("one", identity={"hostname": "server01"},
               identifiers=[{"type": "mac", "value": "AA:BB:CC:DD:EE:FF"}],
               interfaces=[{"ip": "10.0.0.5"}]),
        _asset("two", identity={"hostname": "SERVER01"},
               identifiers=[{"type": "mac", "value": "AA:BB:CC:DD:EE:FF"}],
               interfaces=[{"ip": "10.0.0.5"}]),
    ])
    findings = dedup_findings(collection)
    assert {f["finding"] for f in findings} == {
        "merge_candidate_weak_identifier", "shared_hostname_not_identity",
        "shared_ip_not_identity",
    }
    assert all(f["finding"] != "merge_candidate_strong_identifier" for f in findings)
    assert len(collection.assets) == 2


def test_class_level_identifiers_never_propose_merges() -> None:
    collection = _parse([
        _asset("one", identifiers=[{"type": "cpe23",
            "value": "cpe:2.3:h:dell:poweredge_r740:*:*:*:*:*:*:*:*", "exactness": "exact"}]),
        _asset("two", identifiers=[{"type": "cpe23",
            "value": "cpe:2.3:h:dell:poweredge_r740:*:*:*:*:*:*:*:*", "exactness": "exact"}]),
    ])
    findings = dedup_findings(collection)
    assert [f["finding"] for f in findings] == ["same_product_class_not_same_instance"]
    assert len(collection.assets) == 2


def test_same_serial_different_documents_would_need_operator_action() -> None:
    # Two assets sharing one namespaced cloud resource id: candidate only.
    collection = _parse([
        _asset("a", identifiers=[
            {"type": "cloud_resource_id", "value": "i-123", "namespace": "aws/acct-42"}]),
        _asset("b", identifiers=[
            {"type": "cloud_resource_id", "value": "i-123", "namespace": "aws/acct-42"}]),
    ])
    assert any(f["finding"] == "merge_candidate_strong_identifier"
               for f in dedup_findings(collection))


def test_duplicate_asset_ids_fail_closed() -> None:
    with pytest.raises(UniversalAssetModelError, match="ambiguous"):
        _parse([_asset("dup", identity={"vendor": "One"}),
                _asset("dup", identity={"vendor": "Two"})])


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------


def test_known_profile_payloads_are_validated() -> None:
    collection = _parse([_asset("x", profiles=[
        {"name": "operating-system", "version": 1,
         "payload": {"distribution": "Debian", "architecture": "x86_64"}},
    ])])
    profile = collection.assets[0].profiles[0]
    assert profile.status == "validated"
    assert profile.payload == {"distribution": "Debian", "architecture": "x86_64"}


def test_invalid_known_profile_payload_fails_closed() -> None:
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", profiles=[
            {"name": "operating-system", "version": 1,
             "payload": {"architecture": "risc-v-quantum"}}])])
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", profiles=[
            {"name": "operating-system", "version": 1,
             "payload": {"surprise": "value"}}])])


def test_unknown_profile_version_is_preserved_bounded_not_interpreted() -> None:
    collection = _parse([_asset("x", profiles=[
        {"name": "aviation", "version": 7, "payload": {"mode": "fdmu", "seats": 2}},
    ])])
    profile = collection.assets[0].profiles[0]
    assert profile.status == "unknown_profile"
    assert profile.payload == {"mode": "fdmu", "seats": 2}


def test_unknown_profile_rejects_unbounded_payloads() -> None:
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", profiles=[
            {"name": "aviation", "version": 7, "payload": {"nested": {"deep": "object"}}}])])
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", profiles=[
            {"name": "aviation", "version": 7,
             "payload": {f"k{i}": "v" for i in range(20)}}])])


def test_profile_catalog_lists_versioned_profiles() -> None:
    from engine.assets import profile_catalog
    catalog = profile_catalog()
    assert set(KNOWN_PROFILES) == set(catalog)
    assert catalog["ot-device"]["payload_version"] == 1


# ---------------------------------------------------------------------------
# Fail-closed input handling
# ---------------------------------------------------------------------------


def test_malformed_json_fails_closed() -> None:
    with pytest.raises(UniversalAssetModelError, match="malformed JSON"):
        load_universal_assets_text('{"schema": "cds.universal-assets/1", ')


def test_duplicate_json_keys_fail_closed() -> None:
    with pytest.raises(UniversalAssetModelError, match="duplicate JSON object key"):
        load_universal_assets_text(
            '{"schema": "cds.universal-assets/1", "schema": "cds.universal-assets/1",'
            ' "source_label": "t", "assets": []}'
        )


def test_excessive_nesting_fails_closed() -> None:
    deep = json.dumps(_document([])).replace(
        "[]", "[" * 200 + "]" * 200)
    with pytest.raises((UniversalAssetModelError, ValueError)):
        load_universal_assets_text(deep)


def test_oversized_document_fails_closed() -> None:
    big = "x" * (21 * 1024 * 1024)
    with pytest.raises((UniversalAssetModelError, ValueError)):
        load_universal_assets_text('{"schema": "cds.universal-assets/1",'
                                   f' "source_label": "{big}", "assets": []}}')


def test_invalid_timestamps_fail_closed() -> None:
    with pytest.raises(UniversalAssetModelError):
        _parse([], generated_at="2026-11-24 09:00")  # no UTC offset
    with pytest.raises(UniversalAssetModelError):
        _parse([], generated_at="not-a-date")


def test_asset_count_limit_is_enforced(monkeypatch: pytest.MonkeyPatch) -> None:
    import engine.assets.core as assets_core
    many = [_asset(f"a{i}") for i in range(6)]
    monkeypatch.setattr(assets_core, "MAX_ASSETS", 5)
    with pytest.raises(UniversalAssetModelError, match="at most"):
        _parse(many)


def test_unknown_top_level_and_asset_keys_fail_closed() -> None:
    with pytest.raises(UniversalAssetModelError):
        load_universal_assets_text(json.dumps(
            {"schema": UNIVERSAL_SCHEMA_TAG, "surprise": 1, "assets": []}))
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", surprise=True)])


# ---------------------------------------------------------------------------
# Adapters
# ---------------------------------------------------------------------------


def _v2_document() -> dict:
    return {
        "schema": "cds.asset-inventory/2",
        "generated_at": "2026-11-24T09:00:00Z",
        "collection": {"method": "manual", "source_system": "site-walkthrough",
                       "collected_at": "2026-11-20T10:00:00Z"},
        "assets": [
            {
                "asset_id": "plc-01", "type": "PLC", "role": "process_controller",
                "vendor": "Rockwell Automation", "product": "ControlLogix",
                "model": "1756-L83E", "catalog_number": "1756-L83E",
                "software_version": "35.011", "zone": "line2", "ip": "10.0.1.10",
                "protocols": ["ethernet-ip"], "depends_on": ["hmi-01"],
                "description": "Line 2 mixer controller",
                "field_provenance": {
                    "asset_id": {"basis": "operator_declared", "source_ref": "sheet"},
                    "vendor": {"basis": "operator_declared", "source_ref": "sheet"},
                    "product": {"basis": "operator_declared", "source_ref": "sheet"},
                    "model": {"basis": "operator_declared", "source_ref": "sheet"},
                    "catalog_number": {"basis": "operator_declared", "source_ref": "sheet"},
                    "software_version": {"basis": "read_only_export",
                                          "source_ref": "export.csv"},
                    "zone": {"basis": "operator_declared", "source_ref": "sheet"},
                    "ip": {"basis": "operator_declared", "source_ref": "sheet"},
                    "protocols": {"basis": "operator_declared", "source_ref": "sheet"},
                    "description": {"basis": "operator_declared", "source_ref": "sheet"},
                    "type": {"basis": "operator_declared", "source_ref": "sheet"},
                    "role": {"basis": "operator_declared", "source_ref": "sheet"},
                    "depends_on": {"basis": "operator_declared", "source_ref": "sheet"},
                },
            },
            {
                "asset_id": "hmi-01", "type": "HMI", "role": "operator_interface",
                "vendor": "Siemens", "model": "TP1500 Comfort",
                # No depends_on here: plc-01 already depends on hmi-01. A
                # reciprocal depends_on pair would be a cycle in BOTH the
                # V2 prerequisite graph (unless feedback-marked) and the
                # canonical per-type DAG.
                "field_provenance": {
                    "asset_id": {"basis": "operator_declared", "source_ref": "sheet"},
                    "vendor": {"basis": "operator_declared", "source_ref": "sheet"},
                    "model": {"basis": "operator_declared", "source_ref": "sheet"},
                    "type": {"basis": "operator_declared", "source_ref": "sheet"},
                    "role": {"basis": "operator_declared", "source_ref": "sheet"},
                },
            },
            {
                "asset_id": "weird-01", "type": "TELEMETRY_UNIT",
                "vendor": "Acme", "ip": "not-an-ip",
                "field_provenance": {
                    "asset_id": {"basis": "operator_declared", "source_ref": "sheet"},
                    "vendor": {"basis": "operator_declared", "source_ref": "sheet"},
                    "type": {"basis": "operator_declared", "source_ref": "sheet"},
                    "ip": {"basis": "operator_declared", "source_ref": "sheet"},
                },
            },
        ],
        "communication_paths": [
            {"path_id": "p1", "source_asset_id": "plc-01",
             "destination_asset_id": "hmi-01", "direction": "bidirectional",
             "protocol": "ethernet-ip",
             "field_provenance": {
                 "path_id": {"basis": "operator_declared", "source_ref": "sheet"},
                 "source_asset_id": {"basis": "operator_declared", "source_ref": "sheet"},
                 "destination_asset_id": {"basis": "operator_declared", "source_ref": "sheet"},
                 "direction": {"basis": "operator_declared", "source_ref": "sheet"},
                 "protocol": {"basis": "operator_declared", "source_ref": "sheet"},
             }},
        ],
    }


def test_inventory_v2_adapter_maps_identity_provenance_and_relationships() -> None:
    collection = from_inventory_v2(_v2_document(), source_label="v2-test")
    by_id = collection.by_asset_id()
    plc = by_id["plc-01"]
    assert plc.kind == "plc" and plc.kind_source == "declared"
    assert plc.identity["vendor"].status == "declared"
    provenance = plc.identity["software_version"].provenance
    assert provenance is not None and provenance.basis == "read_only_export"
    assert plc.identifiers[0].type == "catalog_number"
    assert plc.interfaces[0].ip == "10.0.1.10"
    rels = {(r.target_asset_id, r.type) for r in plc.relationships}
    assert ("hmi-01", "depends_on") in rels
    assert ("hmi-01", "connected_to") in rels
    profile_names = {profile.name for profile in plc.profiles}
    assert "ot-device" in profile_names
    ot_profile = next(p for p in plc.profiles if p.name == "ot-device")
    assert ot_profile.payload == {"role": "process_controller"}
    # Round-2: V2 process context is preserved (no longer dropped).
    assert "declared-context" in profile_names
    declared = next(p for p in plc.profiles if p.name == "declared-context")
    assert declared.payload["role"] == "process_controller"


def test_inventory_v2_adapter_preserves_unsupported_values() -> None:
    collection = from_inventory_v2(_v2_document(), source_label="v2-test")
    weird = collection.by_asset_id()["weird-01"]
    assert weird.kind == "other"
    assert weird.kind_source == "fallback_unspecified"
    assert weird.extra["inventory_type"] == "TELEMETRY_UNIT"
    assert weird.extra["inventory_ip"] == "not-an-ip"  # preserved, not coerced
    assert all(interface.ip is None for interface in weird.interfaces)


def test_inventory_v1_documents_are_rejected_without_provenance_fabrication() -> None:
    with pytest.raises(UniversalAssetModelError, match="cds.asset-inventory/2 only"):
        from_inventory_v2({"schema": "cds.asset-inventory/1", "assets": []})


def test_inventory_adapter_fails_closed_on_duplicates_and_dangling_refs() -> None:
    document = _v2_document()
    document["assets"][1]["asset_id"] = "plc-01"
    document["assets"][1]["depends_on"] = []
    document["assets"][1]["feedback_dependencies"] = []
    document["assets"][1]["field_provenance"]["depends_on"] = {
        "basis": "operator_declared", "source_ref": "sheet"}
    document["assets"][1]["field_provenance"]["feedback_dependencies"] = {
        "basis": "operator_declared", "source_ref": "sheet"}
    with pytest.raises(UniversalAssetModelError, match="duplicate"):
        from_inventory_v2(document, source_label="v2-test")
    dangling = _v2_document()
    dangling["assets"][0]["depends_on"] = ["ghost"]
    with pytest.raises(UniversalAssetModelError, match="not in this document"):
        from_inventory_v2(dangling, source_label="v2-test")


def test_twin_adapter_maps_declarations_without_inventing_provenance() -> None:
    twin = load_twin(LABS / "minimal_lab.yaml")
    collection = from_twin(twin)
    assert collection.source_label.startswith("twin:")
    assert len(collection.assets) == len(twin.assets)
    for asset in collection.assets:
        for value in asset.identity.values():
            assert value.provenance is None  # modeled declarations, not evidence
    # Roundtrip through the interchange document stays parseable.
    reparsed = load_universal_assets_text(json.dumps(collection.to_dict()))
    assert reparsed.fingerprint() == collection.fingerprint()


# ---------------------------------------------------------------------------
# JSON Schema conformance (dev dependency, same split as the V2 contract)
# ---------------------------------------------------------------------------


def test_universal_fixture_and_outputs_validate_against_schema() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(
        (Path(__file__).parent.parent / "schemas" / "cds.universal-assets-1.schema.json")
        .read_text(encoding="utf-8")
    )
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    fixture = json.loads(UNIVERSAL_FIXTURE.read_text(encoding="utf-8"))
    validator.validate(fixture)
    twin = load_twin(LABS / "minimal_lab.yaml")
    validator.validate(from_twin(twin).to_dict())
    validator.validate(from_inventory_v2(_v2_document()).to_dict())


def test_identity_resolution_statuses_vocabulary() -> None:
    assert set(IDENTITY_RESOLUTION_STATUSES) == {
        "exact", "candidate", "partial", "ambiguous", "conflicting", "unknown",
    }


# ---------------------------------------------------------------------------
# Review-cycle regression tests (P1/P2 fixes)
# ---------------------------------------------------------------------------


def test_interface_rejects_non_ip_strings() -> None:
    for bad in ("foo:bar", "999.999.999.999", "10.0.0", "http://10.0.0.1"):
        with pytest.raises(UniversalAssetModelError):
            Interface(ip=bad)
    for good in ("1.2.3.4", "::1", "2001:db8::1"):
        Interface(ip=good)


def test_uid_delimiter_collision_is_impossible() -> None:
    # Length-prefixed hashing: ("ab", "c") and ("a", "bc") must differ.
    assert canonical_uid("ab", "c") != canonical_uid("a", "bc")
    assert canonical_uid("a\x00b", "c") != canonical_uid("a", "b\x00c")


def test_input_errors_always_surface_as_model_errors() -> None:
    # (a) oversized extra value
    with pytest.raises(UniversalAssetModelError):
        load_universal_assets_text(json.dumps(_document([
            {"asset_id": "a", "extra": {"k": "x" * 300}}])))
    # (b) deep nesting (raw ValueError must be wrapped)
    deep = json.dumps(_document([])).replace("[]", "[" * 200 + "]" * 200)
    with pytest.raises(UniversalAssetModelError):
        load_universal_assets_text(deep)
    # (c) unknown-profile payload preserved bounded -> still model error
    with pytest.raises(UniversalAssetModelError):
        load_universal_assets_text(json.dumps(_document([
            {"asset_id": "a", "profiles": [
                {"name": "x", "version": 9, "payload": {"n": {"deep": 1}}}]}])))


def test_non_exact_strong_identifiers_stay_informational() -> None:
    collection = _parse([
        _asset("one", identifiers=[
            {"type": "serial", "value": "SN", "exactness": "descriptive"}]),
        _asset("two", identifiers=[
            {"type": "serial", "value": "SN", "exactness": "family"}]),
    ])
    findings = dedup_findings(collection)
    assert [f["finding"] for f in findings] == [
        "shared_strong_identifier_not_exact"]
    assert findings[0]["severity"] == "info"
    # A bare serial (no namespace) can no longer propose a merge candidate:
    # the issuer scope is unknown, so it stays informational.
    collection = _parse([
        _asset("one", identifiers=[{"type": "serial", "value": "SN"}]),
        _asset("two", identifiers=[{"type": "serial", "value": "SN"}]),
    ])
    assert [f["finding"] for f in dedup_findings(collection)] == [
        "shared_strong_identifier_not_exact"]


def test_strong_identifier_namespaces_do_not_collide() -> None:
    collection = _parse([
        _asset("one", identifiers=[
            {"type": "serial", "value": "123", "namespace": "vendorA"}]),
        _asset("two", identifiers=[
            {"type": "serial", "value": "123", "namespace": "vendorB"}]),
    ])
    assert dedup_findings(collection) == []
    same_ns = _parse([
        _asset("one", identifiers=[
            {"type": "serial", "value": "123", "namespace": "vendorA"}]),
        _asset("two", identifiers=[
            {"type": "serial", "value": "123", "namespace": "vendorA"}]),
    ])
    assert [f["finding"] for f in dedup_findings(same_ns)] == [
        "merge_candidate_strong_identifier"]


def test_profileref_direct_construction_validates() -> None:
    with pytest.raises(UniversalAssetModelError):
        ProfileRef(name="ot-device", version=1, status="validated",
                   payload={"role": "not-a-real-role"})
    # Consistent direct construction still works (adapters rely on it).
    ProfileRef(name="ot-device", version=1, status="validated",
               payload={"role": "process_controller"})


def test_adapter_output_cannot_violate_core_invariants() -> None:
    # Cycle via depends_on must be rejected although the V2 source contract
    # validated the source: adapters route through full validation now.
    document = _v2_document()
    document["assets"][1]["depends_on"] = ["plc-01"]
    document["assets"][1]["feedback_dependencies"] = []
    document["assets"][1]["field_provenance"]["depends_on"] = {
        "basis": "operator_declared", "source_ref": "sheet"}
    document["assets"][1]["field_provenance"]["feedback_dependencies"] = {
        "basis": "operator_declared", "source_ref": "sheet"}
    with pytest.raises(UniversalAssetModelError, match="cycle"):
        from_inventory_v2(document, source_label="v2-test")
    # Twin depends_on cycles cannot even reach from_twin: the twin loader
    # itself enforces the DAG (twin/models.py, _find_directed_cycle). The
    # inventory case above is the reachable path, and both adapters route
    # through the same full validation (_validated -> from_document).


def test_load_universal_assets_uses_hardened_file_reader(tmp_path: Path) -> None:
    good = tmp_path / "good.json"
    good.write_text(json.dumps(_document([_asset("a")])), encoding="utf-8")
    collection = load_universal_assets(good)
    assert collection.assets[0].asset_id == "a"
    # Non-UTF-8 bytes fail closed with a model error, not a raw exception.
    binary = tmp_path / "binary.json"
    binary.write_bytes(b"\xff\xfe\x00schemad")
    with pytest.raises(UniversalAssetModelError):
        load_universal_assets(binary)
    missing = tmp_path / "missing.json"
    with pytest.raises(UniversalAssetModelError):
        load_universal_assets(missing)


# ---------------------------------------------------------------------------
# Round-2 review regression tests (source contract, paths, namespace policy,
# PURL ECMA-427, constructor guarantees, twin context, per-type DAG)
# ---------------------------------------------------------------------------


def _prov(basis: str = "operator_declared", source_ref: str = "sheet") -> dict:
    return {"basis": basis, "source_ref": source_ref}


def _v2_asset(asset_id: str, **fields: object) -> dict:
    payload = {"asset_id": asset_id, **fields}
    payload["field_provenance"] = {key: _prov() for key in payload}
    return payload


def _v2_path(path_id: str, **fields: object) -> dict:
    payload = {"path_id": path_id, **fields}
    payload["field_provenance"] = {key: _prov() for key in payload}
    return payload


def test_v2_adapter_requires_source_contract_provenance() -> None:
    # P1-3: a declared recognized field without provenance is rejected by the
    # shared source-contract validator, before any canonical record exists.
    document = {
        "schema": "cds.asset-inventory/2",
        "assets": [{"asset_id": "a1", "type": "PLC", "vendor": "Siemens",
                    "model": "S7-1500"}],
    }
    with pytest.raises(UniversalAssetModelError, match="source.*contract"):
        from_inventory_v2(document, source_label="p")
    # Missing provenance object entirely.
    document2 = {
        "schema": "cds.asset-inventory/2",
        "assets": [{"asset_id": "a1", "vendor": "Siemens"}],
    }
    with pytest.raises(UniversalAssetModelError, match="source.*contract"):
        from_inventory_v2(document2, source_label="p")
    # Orphaned provenance key (declared nowhere).
    good = _v2_asset("a1", vendor="Siemens")
    good["field_provenance"]["ip"] = _prov()
    with pytest.raises(UniversalAssetModelError, match="source.*contract"):
        from_inventory_v2({"schema": "cds.asset-inventory/2", "assets": [good]},
                          source_label="p")
    # Invalid provenance basis / bad timestamp / bad confidence.
    bad_basis = _v2_asset("a1", vendor="Siemens")
    bad_basis["field_provenance"]["vendor"]["basis"] = "guessed"
    with pytest.raises(UniversalAssetModelError, match="source.*contract"):
        from_inventory_v2({"schema": "cds.asset-inventory/2", "assets": [bad_basis]},
                          source_label="p")
    bad_time = _v2_asset("a1", vendor="Siemens")
    bad_time["field_provenance"]["vendor"]["collected_at"] = "2026-13-45T99:00:00Z"
    with pytest.raises(UniversalAssetModelError, match="source.*contract"):
        from_inventory_v2({"schema": "cds.asset-inventory/2", "assets": [bad_time]},
                          source_label="p")
    # Asset count limit from the source contract.
    with pytest.raises(UniversalAssetModelError, match="source.*contract"):
        from_inventory_v2({
            "schema": "cds.asset-inventory/2",
            "assets": [_v2_asset(f"a{i}") for i in range(10_001)],
        }, source_label="p")


def test_v2_adapter_rejects_invalid_paths_and_duplicate_path_ids() -> None:
    base = {
        "schema": "cds.asset-inventory/2",
        "assets": [_v2_asset("a", type="PLC"), _v2_asset("b", type="HMI")],
    }
    # Duplicate path ids.
    dup = dict(base, communication_paths=[
        _v2_path("p1", source_asset_id="a", destination_asset_id="b",
                 direction="bidirectional"),
        _v2_path("p1", source_asset_id="a", destination_asset_id="b",
                 direction="bidirectional"),
    ])
    with pytest.raises(UniversalAssetModelError, match="duplicate communication path id"):
        from_inventory_v2(dup, source_label="p")
    # Invalid endpoint.
    ghost = dict(base, communication_paths=[
        _v2_path("p1", source_asset_id="a", destination_asset_id="ghost",
                 direction="bidirectional"),
    ])
    with pytest.raises(UniversalAssetModelError, match="is not a declared asset"):
        from_inventory_v2(ghost, source_label="p")
    # Invalid port and direction.
    bad_port = dict(base, communication_paths=[
        _v2_path("p1", source_asset_id="a", destination_asset_id="b",
                 direction="bidirectional", port=99999),
    ])
    with pytest.raises(UniversalAssetModelError, match="contract|port"):
        from_inventory_v2(bad_port, source_label="p")
    bad_dir = dict(base, communication_paths=[
        {"path_id": "p1", "source_asset_id": "a", "destination_asset_id": "b",
         "direction": "sideways"},
    ])
    with pytest.raises(UniversalAssetModelError):
        from_inventory_v2(bad_dir, source_label="p")


def test_multiple_paths_between_same_endpoints_are_preserved() -> None:
    # P1-4: two distinct paths (different ports/protocols/directions) between
    # the same ordered pair are preserved, with one synthetic relationship.
    document = {
        "schema": "cds.asset-inventory/2",
        "assets": [_v2_asset("hmi", type="HMI"), _v2_asset("plc", type="PLC")],
        "communication_paths": [
            _v2_path("p1", source_asset_id="hmi", destination_asset_id="plc",
                 direction="source_to_destination", protocol="s7comm",
                 transport="tcp", port=102),
            _v2_path("p2", source_asset_id="hmi", destination_asset_id="plc",
                     direction="bidirectional", protocol="http",
                     transport="tcp", port=80),
            _v2_path("p3", source_asset_id="plc", destination_asset_id="hmi",
                     direction="destination_to_source", protocol="s7comm",
                     transport="tcp", port=102, description="reverse ack channel"),
        ],
    }
    collection = from_inventory_v2(document, source_label="paths")
    assert len(collection.communication_paths) == 3
    by_id = {p.path_id: p for p in collection.communication_paths}
    assert by_id["p1"].port == 102 and by_id["p1"].protocol == "s7comm"
    assert by_id["p2"].port == 80 and by_id["p2"].direction == "bidirectional"
    assert by_id["p3"].description == "reverse ack channel"
    assert by_id["p1"].field_provenance["protocol"].basis == "operator_declared"
    # Direction preserved verbatim, never silently made undirected.
    assert {p.direction for p in collection.communication_paths} == {
        "source_to_destination", "bidirectional", "destination_to_source"}
    # Exactly one synthetic connected_to per ordered pair.
    hmi = collection.by_asset_id()["hmi"]
    plc = collection.by_asset_id()["plc"]
    assert [(r.target_asset_id, r.type) for r in hmi.relationships] == [
        ("plc", "connected_to")]
    assert [(r.target_asset_id, r.type) for r in plc.relationships] == [
        ("hmi", "connected_to")]
    # Roundtrip and fingerprint stability with paths.
    reparsed = load_universal_assets_text(json.dumps(collection.to_dict()))
    assert len(reparsed.communication_paths) == 3
    assert reparsed.fingerprint() == collection.fingerprint()


def test_dedup_identifier_fields_are_always_strings() -> None:
    # P2-5: shared MAC / cpe / purl / catalog findings serialize
    # identifier.type and identifier.value as strings, and the whole
    # resolution report JSON-roundtrips.
    collection = _parse([
        _asset("m1", identifiers=[{"type": "mac", "value": "AA:BB:CC:DD:EE:01"}]),
        _asset("m2", identifiers=[{"type": "mac", "value": "AA:BB:CC:DD:EE:01"}]),
        _asset("c1", identifiers=[{"type": "cpe23",
            "value": "cpe:2.3:o:v:p:1.0:-:*:*:*:*:*:*", "exactness": "exact"}]),
        _asset("c2", identifiers=[{"type": "cpe23",
            "value": "cpe:2.3:o:v:p:1.0:-:*:*:*:*:*:*", "exactness": "exact"}]),
        _asset("p1", identifiers=[{"type": "purl",
            "value": "pkg:pypi/django@4.2", "exactness": "exact"}]),
        _asset("p2", identifiers=[{"type": "purl",
            "value": "pkg:pypi/django@4.2", "exactness": "exact"}]),
        _asset("k1", identifiers=[{"type": "catalog_number", "value": "CAT-1",
            "exactness": "exact"}]),
        _asset("k2", identifiers=[{"type": "catalog_number", "value": "CAT-1",
            "exactness": "exact"}]),
    ])
    report = resolution_report(collection)
    decoded = json.loads(json.dumps(report))
    assert decoded["merge_policy"] == (
        "no automatic merges; candidates require operator confirmation")
    assert decoded["merged"] == []
    types = {f["identifier"]["type"] for f in decoded["dedup_findings"]}
    assert types == {"mac", "cpe23", "purl", "catalog_number"}
    for finding in decoded["dedup_findings"]:
        assert isinstance(finding["identifier"]["type"], str)
        assert isinstance(finding["identifier"]["value"], str)


def test_purl_structural_validation_corpus() -> None:
    # P2-6: ECMA-427 structural corpus (valid examples from the spec's
    # Clause 5 examples plus grammar edge cases).
    from engine.assets.core import _valid_purl
    valid = [
        "pkg:pypi/django", "pkg:pypi/django@4.2", "pkg:npm/foobar@12.3.1",
        "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?packaging=sources",
        "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie",
        "pkg:golang/google.golang.org/genproto", "pkg:gem/ruby-advisory-db@1222",
        "pkg:generic/x", "pkg://pypi/django", "pkg:pypi/django/",
        "pkg:composer/symfony/http-foundation@7.0",
        "pkg:npm/%40angular/animation@12.3.1",
        "pkg:pypi/django@4.2#dist/Django-4.2.tar.gz",
        "pkg:oci/name@sha256:abc?repository_url=registry.io",
        "pkg:pypi/dja%2Fngo",
    ]
    invalid = [
        "pkg:pypi/", "pkg:/django", "pkg:", "pkg", "http://example.com/x",
        "PKG:pypi/django", "pkg:Pypi/django", "pkg:1pypi/django",
        "pkg:pypi/dja ngo", "pkg:pypi/django@4.2?arch=",
        "pkg:pypi/django@4.2?arch=i386&arch=amd64",
        "pkg:pypi/django@4.2?1arch=i386",
        "pkg:pypi/django#../etc/passwd", "pkg:pypi/django#./setup.py",
        "pkg:pypi/django%", "pkg:pypi/a%2Fb/django", "pkg:pypi/django@",
        "pkg:pypi//django", "pkg:pypi/django@4.2?arch",
        "pkg:pypi/django@4.2#sub//path",
    ]
    for value in valid:
        assert _valid_purl(value), value
    for value in invalid:
        assert not _valid_purl(value), value
    # The model rejects invalid purls at identifier level.
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", identifiers=[{"type": "purl", "value": "pkg:pypi/"}])])


def test_strong_identifiers_require_namespace_for_merge_candidates() -> None:
    # P2-7: bare serials / cloud ids stay informational; namespaced ones may
    # propose candidates; exactness stays separate from namespace policy.
    collection = _parse([
        _asset("s1", identifiers=[{"type": "serial", "value": "SN1"}]),
        _asset("s2", identifiers=[{"type": "serial", "value": "SN1"}]),
        _asset("c1", identifiers=[{"type": "cloud_resource_id", "value": "i-9"}]),
        _asset("c2", identifiers=[{"type": "cloud_resource_id", "value": "i-9"}]),
    ])
    findings = dedup_findings(collection)
    assert {f["finding"] for f in findings} == {"shared_strong_identifier_not_exact"}
    assert all(f["severity"] == "info" for f in findings)
    # With namespaces (issuer / provider+tenant scope): candidates.
    namespaced = _parse([
        _asset("s1", identifiers=[
            {"type": "serial", "value": "SN1", "namespace": "siemens"}]),
        _asset("s2", identifiers=[
            {"type": "serial", "value": "SN1", "namespace": "siemens"}]),
        _asset("c1", identifiers=[
            {"type": "cloud_resource_id", "value": "i-9", "namespace": "aws/acct-7"}]),
        _asset("c2", identifiers=[
            {"type": "cloud_resource_id", "value": "i-9", "namespace": "aws/acct-7"}]),
    ])
    findings = dedup_findings(namespaced)
    assert {f["identifier"]["type"] for f in findings
            if f["finding"] == "merge_candidate_strong_identifier"} == {
        "serial@siemens", "cloud_resource_id@aws/acct-7"}
    # exactness="unknown" (unstated) WITH namespace still asserts value
    # identity and may propose a candidate.
    unstated = _parse([
        _asset("s1", identifiers=[
            {"type": "serial", "value": "SN2", "namespace": "abb"}]),
        _asset("s2", identifiers=[
            {"type": "serial", "value": "SN2", "namespace": "abb",
             "exactness": "unknown"}]),
    ])
    assert any(f["finding"] == "merge_candidate_strong_identifier"
               for f in dedup_findings(unstated))


def test_direct_construction_cannot_smuggle_placeholders_or_mutate() -> None:
    # P2-8: placeholder strings cannot become declared values directly.
    with pytest.raises(UniversalAssetModelError):
        FieldValue(value="unknown", status="declared")
    with pytest.raises(UniversalAssetModelError):
        FieldValue(value="n/a", status="declared")
    # Unknown with value is still rejected.
    with pytest.raises(UniversalAssetModelError):
        FieldValue(value="something", status="unknown")
    # Defensive copies: mutating the caller's mappings after construction
    # cannot alter the validated asset or its serialization.
    identity = {name: FieldValue() for name in
                ("vendor", "product", "model", "catalog_number",
                 "hardware_revision", "software_version", "firmware", "hostname")}
    identity["vendor"] = FieldValue(value="Dell", status="declared")
    extra = {"note": "kept"}
    asset = CanonicalAsset(
        asset_id="a", uid=canonical_uid("t", "a"), kind="server",
        kind_source="declared", identity=identity, extra=extra,
    )
    identity["vendor"] = FieldValue()  # would invalidate if shared
    identity["hostname"] = FieldValue(value="h", status="declared")
    extra["note"] = "mutated"
    extra["injected"] = "x"
    assert asset.identity["vendor"].value == "Dell"
    assert asset.identity["hostname"].value == ""
    assert asset.extra == {"note": "kept"}
    serialized = asset.to_dict()
    assert serialized["extra"] == {"note": "kept"}
    # Profile payloads are equally immune.
    payload = {"role": "process_controller"}
    profile = ProfileRef(name="ot-device", version=1, status="validated",
                         payload=payload)
    payload["role"] = "historian"
    assert profile.payload["role"] == "process_controller"
    # A mutated mapping cannot produce an invalid to_dict.
    assert profile.to_dict()["payload"] == {"role": "process_controller"}


def test_mixed_delimiter_macs_are_rejected() -> None:
    # P2-11: one delimiter style per MAC (colon, hyphen or dot).
    for good in ("AA:BB:CC:DD:EE:FF", "AA-BB-CC-DD-EE-FF"):
        Interface(mac=good)
    for bad in ("AA:BB-CC:DD:EE:FF", "AA:BB.CC:DD:EE:FF", "AA:BB:CC:DD:EE:F",
                "AABB.CCDD.EEFF"):
        with pytest.raises(UniversalAssetModelError):
            Interface(mac=bad)
    with pytest.raises(UniversalAssetModelError):
        _parse([_asset("x", identifiers=[
            {"type": "mac", "value": "AA:BB-CC:DD:EE:FF"}])])


def test_twin_adapter_preserves_process_context() -> None:
    # P2-9: twin context fields survive as bounded twin_* summaries.
    twin_document = {
        "meta": {"id": "ctx", "name": "Context", "industry": "test",
                 "version": "1.0", "simulation": True},
        "zones": [{"id": "z1", "name": "Z1", "kind": "OT", "trust": 3}],
        "assets": [
            {"id": "a1", "name": "Mixer Controller", "type": "PLC", "zone": "z1",
             "vendor": "Siemens", "model": "S7-1500", "ip": "10.0.0.10",
             "protocols": ["s7comm", "profinet"],
             "role": "process_controller",
             "process_function": {"process_area": "mixing", "function": "control",
                                   "description": "mix speed", "basis": "modeled",
                                   "inputs": ["speed_sp"], "outputs": ["rpm"]},
             "criticality": {"level": "high", "basis": "modeled",
                              "rationale": "line stoppage",
                              "consequence_of_loss": "batch loss",
                              "impact_dimensions": ["safety", "availability"]},
             "operating_limits": [
                 {"parameter": "max_rpm", "unit": "rpm", "basis": "modeled",
                  "minimum": 0, "maximum": 1800, "description": "motor limit"}],
             "deployment_generation": "legacy",
             "deployment_generation_basis": "modeled",
             "deployment_generation_rationale": "site records 2011",
             "attributes": {"engineering_access_open": True,
                             "default_credentials": True},
             "services": [{"protocol": "s7comm", "port": 102, "auth": "none",
                            "direction": "listens"}]},
        ],
        "connections": [],
    }
    from twin.models import DigitalTwin
    collection = from_twin(DigitalTwin.from_dict(twin_document))
    context = collection.assets[0].profiles[0]
    assert context.name == "twin-context" and context.status == "validated"
    payload = context.payload
    assert payload["zone"] == "z1"
    assert payload["name"] == "Mixer Controller"
    assert payload["protocols"] == ["s7comm", "profinet"]
    assert payload["process_function"]["process_area"] == "mixing"
    assert payload["process_function"]["basis"] == "modeled"
    assert payload["criticality"]["level"] == "high"
    assert payload["criticality"]["impact_dimensions"] == ["safety", "availability"]
    assert payload["operating_limits"][0]["maximum"] == 1800
    assert payload["deployment_generation"] == "legacy"
    assert payload["deployment_generation_basis"] == "modeled"
    assert payload["deployment_generation_rationale"] == "site records 2011"
    assert payload["attributes"] == ["default_credentials",
                                      "engineering_access_open"]
    assert payload["services"] == ["s7comm:102:listens:none"]
    # Still modeled declarations: no provenance invented anywhere.
    assert all(value.provenance is None
               for value in collection.assets[0].identity.values())
    # Roundtrip keeps everything (profiles serialize with the asset).
    reparsed = load_universal_assets_text(json.dumps(collection.to_dict()))
    roundtrip_context = reparsed.assets[0].profiles[0]
    assert roundtrip_context.payload["criticality"]["level"] == "high"
    assert reparsed.fingerprint() == collection.fingerprint()


def test_per_type_dag_semantics() -> None:
    # P2-10: cycles are evaluated per relationship type. Cross-type inverse
    # pairs do not compose into a cycle.
    _parse([
        _asset("a", relationships=[{"target_asset_id": "b", "type": "contains"}]),
        _asset("b", relationships=[{"target_asset_id": "a", "type": "component_of"}]),
    ])
    _parse([
        _asset("a", relationships=[{"target_asset_id": "b", "type": "runs_on"}]),
        _asset("b", relationships=[{"target_asset_id": "a", "type": "hosts"}]),
    ])
    _parse([
        _asset("a", relationships=[{"target_asset_id": "b", "type": "manages"}]),
        _asset("b", relationships=[{"target_asset_id": "a", "type": "depends_on"}]),
    ])
    # But a cycle within one type is rejected with the type named.
    with pytest.raises(UniversalAssetModelError, match="depends_on.*cycle"):
        _parse([
            _asset("a", relationships=[{"target_asset_id": "b", "type": "depends_on"}]),
            _asset("b", relationships=[{"target_asset_id": "a", "type": "depends_on"}]),
        ])
    with pytest.raises(UniversalAssetModelError, match="contains.*cycle"):
        _parse([
            _asset("a", relationships=[{"target_asset_id": "b", "type": "contains"}]),
            _asset("b", relationships=[{"target_asset_id": "c", "type": "contains"}]),
            _asset("c", relationships=[{"target_asset_id": "a", "type": "contains"}]),
        ])
    with pytest.raises(UniversalAssetModelError, match="runs_on.*cycle"):
        _parse([
            _asset("a", relationships=[{"target_asset_id": "b", "type": "runs_on"}]),
            _asset("b", relationships=[{"target_asset_id": "a", "type": "runs_on"}]),
        ])


def test_interchange_document_carries_communication_paths() -> None:
    # Paths round-trip through the interchange document itself.
    def _path(path_id: str, source: str, destination: str, **extra: object) -> dict:
        payload = {"path_id": path_id, "source_asset_id": source,
                   "destination_asset_id": destination, "direction": "bidirectional"}
        payload.update(extra)
        payload["field_provenance"] = {key: _prov() for key in payload}
        return payload

    document = {
        "schema": UNIVERSAL_SCHEMA_TAG, "source_label": "paths-doc",
        "assets": [_asset("a"), _asset("b")],
        "communication_paths": [
            _path("p1", "a", "b", protocol="modbus-tcp", transport="tcp", port=502),
        ],
    }
    collection = load_universal_assets_text(json.dumps(document))
    assert len(collection.communication_paths) == 1
    path = collection.communication_paths[0]
    assert path.protocol == "modbus-tcp" and path.port == 502
    assert path.field_provenance["port"].basis == "operator_declared"
    # Duplicate path ids fail closed.
    document["communication_paths"].append(_path("p1", "a", "b"))
    with pytest.raises(UniversalAssetModelError, match="duplicate communication path id"):
        load_universal_assets_text(json.dumps(document))
    # Unknown endpoint fails closed.
    document["communication_paths"][1] = _path("p2", "a", "ghost")
    with pytest.raises(UniversalAssetModelError, match="is not an asset in this document"):
        load_universal_assets_text(json.dumps(document))
    # Path provenance must match declared fields exactly.
    document["communication_paths"] = [{
        "path_id": "p3", "source_asset_id": "a", "destination_asset_id": "b",
        "direction": "bidirectional",
        "field_provenance": {"orphan": _prov()}}]
    with pytest.raises(UniversalAssetModelError, match="orphaned"):
        load_universal_assets_text(json.dumps(document))


# ---------------------------------------------------------------------------
# Independent-reviewer round-2 findings: regression tests
# ---------------------------------------------------------------------------

from engine.assets.paths import CommunicationPath  # noqa: E402

# ---------------------------------------------------------------------------


def test_declared_feedback_loops_convert_without_depends_on_cycles() -> None:
    # Reviewer A-F1 / C-F3: legal feedback-marked V2 cycles (and twins)
    # must convert; feedback-marked edges are feedback_dependency only.
    document = {
        "schema": "cds.asset-inventory/2",
        "assets": [
            _v2_asset("a", type="PLC", depends_on=["b"], feedback_dependencies=["b"]),
            _v2_asset("b", type="HMI", depends_on=["a"], feedback_dependencies=["a"]),
        ],
    }
    collection = from_inventory_v2(document, source_label="fb")
    a = collection.by_asset_id()["a"]
    assert [(r.target_asset_id, r.type) for r in a.relationships] == [
        ("b", "feedback_dependency")]
    # The same rule in the twin adapter.
    twin_document = {
        "meta": {"id": "fb", "name": "FB", "industry": "test", "version": "1",
                  "simulation": True},
        "zones": [{"id": "z", "name": "Z", "kind": "OT", "trust": 3}],
        "assets": [
            {"id": "a1", "name": "A", "type": "PLC", "zone": "z",
             "depends_on": ["a2"], "feedback_dependencies": ["a2"]},
            {"id": "a2", "name": "B", "type": "HMI", "zone": "z",
             "depends_on": ["a1"], "feedback_dependencies": ["a1"]},
        ],
        "connections": [],
    }
    from twin.models import DigitalTwin
    twin_collection = from_twin(DigitalTwin.from_dict(twin_document))
    assert all(r.type == "feedback_dependency"
               for asset in twin_collection.assets
               for r in asset.relationships)
    # Undeclared cycles are still rejected.
    undeclared = {
        "schema": "cds.asset-inventory/2",
        "assets": [
            _v2_asset("a", type="PLC", depends_on=["b"]),
            _v2_asset("b", type="HMI", depends_on=["a"]),
        ],
    }
    with pytest.raises(UniversalAssetModelError, match="cycle"):
        from_inventory_v2(undeclared, source_label="fb")


def test_placeholder_namespace_does_not_unlock_merge_candidates() -> None:
    # Reviewer B-F1: "unknown"/"n/a"/blank namespaces stay informational.
    for namespace in ("unknown", "n/a", " ", "not specified"):
        collection = _parse([
            _asset("one", identifiers=[
                {"type": "serial", "value": "SN", "namespace": namespace}]),
            _asset("two", identifiers=[
                {"type": "serial", "value": "SN", "namespace": namespace}]),
        ])
        findings = dedup_findings(collection)
        assert [f["finding"] for f in findings] == [
            "shared_strong_identifier_not_exact"], (namespace, findings)
        assert all(f["severity"] == "info" for f in findings)
        assert not any(f["finding"] == "merge_candidate_strong_identifier"
                       for f in findings)


def test_duck_typed_provenance_is_rejected() -> None:
    # Reviewer A-F2: fake provenance objects cannot launder assertions.
    class FakeProvenance:
        def to_dict(self) -> dict:
            return {"basis": "operator_declared", "source_ref": "fake"}

    with pytest.raises(UniversalAssetModelError, match="FieldProvenance"):
        FieldValue(value="x", status="declared", provenance=FakeProvenance())
    with pytest.raises(UniversalAssetModelError, match="FieldProvenance"):
        CommunicationPath(
            path_id="p", source_asset_id="a", destination_asset_id="b",
            direction="bidirectional",
            field_provenance={"path_id": FakeProvenance()},
        )


def test_relationship_cap_covers_v2_source_limits_plus_paths() -> None:
    # Reviewer A-F3: 200 distinct paths from one asset (fan-out historian)
    # must convert; the canonical cap covers the source limits.
    targets = [_v2_asset(f"t{i}", type="PLC") for i in range(200)]
    document = {
        "schema": "cds.asset-inventory/2",
        "assets": [_v2_asset("hist", type="HISTORIAN")] + targets,
        "communication_paths": [
            _v2_path(f"p{i}", source_asset_id="hist",
                     destination_asset_id=f"t{i}", direction="bidirectional")
            for i in range(200)
        ],
    }
    collection = from_inventory_v2(document, source_label="fanout")
    hist = collection.by_asset_id()["hist"]
    assert len(hist.relationships) == 200
    assert len(collection.communication_paths) == 200


def test_direction_aware_path_relationship_synthesis() -> None:
    # Reviewer A-F6: destination_to_source synthesizes from destination.
    document = {
        "schema": "cds.asset-inventory/2",
        "assets": [_v2_asset("a", type="PLC"), _v2_asset("b", type="HMI")],
        "communication_paths": [
            _v2_path("p1", source_asset_id="a", destination_asset_id="b",
                     direction="destination_to_source"),
            _v2_path("p2", source_asset_id="a", destination_asset_id="b",
                     direction="bidirectional"),
        ],
    }
    collection = from_inventory_v2(document, source_label="dir")
    a = collection.by_asset_id()["a"]
    b = collection.by_asset_id()["b"]
    a_targets = [r.target_asset_id for r in a.relationships]
    b_targets = [r.target_asset_id for r in b.relationships]
    assert "b" in a_targets  # from the bidirectional path
    assert "a" in b_targets  # from bidirectional AND destination_to_source



def test_path_description_and_schema_mac_alignment() -> None:
    # Reviewer A-F4: empty path description is rejected (schema parity).
    with pytest.raises(UniversalAssetModelError):
        CommunicationPath(path_id="p", source_asset_id="a",
                          destination_asset_id="b", direction="bidirectional",
                          description="")
    # Reviewer A-F7/C-F5: schema no longer accepts dotted MACs.
    jsonschema = pytest.importorskip("jsonschema")
    import json as _json
    schema = _json.loads(
        (Path(__file__).parent.parent / "schemas"
         / "cds.universal-assets-1.schema.json").read_text(encoding="utf-8")
    )
    validator = jsonschema.Draft202012Validator(schema)
    document = _document([_asset("x", interfaces=[{"mac": "AA.BB.CC.DD.EE.FF"}])])
    errors = list(validator.iter_errors(document))
    assert errors, "dotted MAC must be schema-invalid now"
    # Reviewer C-F1/F2: whitespace path ids and self-loops are rejected by
    # the shared source contract itself.
    base = {"schema": "cds.asset-inventory/2",
            "assets": [_v2_asset("a", type="PLC")]}
    whitespace = dict(base, communication_paths=[
        {"path_id": "pa th", "source_asset_id": "a",
         "destination_asset_id": "a", "direction": "bidirectional",
         "field_provenance": {}}])
    with pytest.raises(UniversalAssetModelError, match="no whitespace|must differ"):
        from_inventory_v2(whitespace, source_label="p")
    self_loop = dict(base, communication_paths=[
        _v2_path("p1", source_asset_id="a", destination_asset_id="a",
                 direction="bidirectional")])
    with pytest.raises(UniversalAssetModelError, match="must differ"):
        from_inventory_v2(self_loop, source_label="p")


def test_v2_process_function_and_criticality_are_preserved() -> None:
    # Reviewer A-F5/C-F4: V2 process/criticality declarations survive in
    # the declared-context profile instead of being dropped.
    document = {
        "schema": "cds.asset-inventory/2",
        "assets": [
            _v2_asset("p1", type="PLC", role="process_controller",
                      process_function={"process_area": "mixing",
                                        "function": "control",
                                        "description": "speed ctrl",
                                        "basis": "modeled",
                                        "inputs": ["sp"], "outputs": ["rpm"]},
                      criticality={"level": "high", "basis": "modeled",
                                   "rationale": "line stop",
                                   "consequence_of_loss": "batch loss",
                                   "impact_dimensions": ["safety"]}),
        ],
    }
    collection = from_inventory_v2(document, source_label="ctx")
    declared = next(p for p in collection.assets[0].profiles
                    if p.name == "declared-context")
    assert declared.payload["process_function"]["process_area"] == "mixing"
    assert declared.payload["criticality"]["level"] == "high"
    assert declared.payload["role"] == "process_controller"
    # Roundtrip keeps it.
    reparsed = load_universal_assets_text(json.dumps(collection.to_dict()))
    roundtrip = next(p for p in reparsed.assets[0].profiles
                     if p.name == "declared-context")
    assert roundtrip.payload["criticality"]["level"] == "high"


def test_direct_collection_construction_enforces_invariants() -> None:
    # Reviewer A-F8: UniversalAssetCollection.__post_init__ validates.
    from engine.assets.core import UniversalAssetCollection as Collection
    good_identity = {name: FieldValue() for name in
                     ("vendor", "product", "model", "catalog_number",
                      "hardware_revision", "software_version", "firmware",
                      "hostname")}
    asset_one = CanonicalAsset(asset_id="a", uid=canonical_uid("t", "a"),
                               kind="server", kind_source="declared",
                               identity=dict(good_identity))
    asset_two = CanonicalAsset(asset_id="a", uid=canonical_uid("t", "a2"),
                               kind="server", kind_source="declared",
                               identity=dict(good_identity))
    with pytest.raises(UniversalAssetModelError, match="duplicate"):
        Collection(assets=(asset_one, asset_two))
    dangling = CanonicalAsset(
        asset_id="a", uid=canonical_uid("t", "a"), kind="server",
        kind_source="declared", identity=dict(good_identity),
        relationships=(Relationship(target_asset_id="ghost", type="contains"),))
    with pytest.raises(UniversalAssetModelError, match="not in this document"):
        Collection(assets=(dangling,))
    with pytest.raises(UniversalAssetModelError, match="source_label"):
        Collection(assets=(), source_label="")


def test_purl_subpath_percent_decoded_dot_segments_rejected() -> None:
    # Reviewer B-F3: "%2E%2E" decodes to ".." and is rejected.
    from engine.assets.core import _valid_purl
    assert not _valid_purl("pkg:pypi/django#%2E%2E")
    assert not _valid_purl("pkg:pypi/django#dist/%2E%2E/etc")
    assert not _valid_purl("pkg:pypi/django#%2E")
    assert _valid_purl("pkg:pypi/django#dist/Django-4.2.tar.gz")


# ---------------------------------------------------------------------------
# Merge-gate reviewer findings (round 3): regression tests
# ---------------------------------------------------------------------------


def test_non_finite_profile_json_is_rejected_fail_closed() -> None:
    # B-F1: NaN/Infinity must surface as UniversalAssetModelError, never
    # break fingerprinting later with a bare ValueError.
    for bad in ("NaN", "Infinity", "-Infinity"):
        document = json.dumps({
            "schema": UNIVERSAL_SCHEMA_TAG, "source_label": "t",
            "assets": [{"asset_id": "a", "profiles": [
                {"name": "twin-context", "version": 1,
                 "payload": {"process_function": {"limit": bad}}}]}],
        }).replace('{"limit": "' + bad + '"}', '{"limit": ' + bad + '}')
        with pytest.raises(UniversalAssetModelError):
            load_universal_assets_text(document)


def test_v2_process_context_at_contract_maximum_converts() -> None:
    # A-F1: a contract-legal near-maximum process_function converts.
    document = {
        "schema": "cds.asset-inventory/2",
        "assets": [
            _v2_asset("p1", type="PLC",
                      process_function={"process_area": "mixing",
                                        "function": "control",
                                        "description": "x" * 1024,
                                        "basis": "modeled",
                                        "inputs": [f"i{j}{'x'*250}" for j in range(16)],
                                        "outputs": [f"o{j}{'x'*250}" for j in range(16)]}),
        ],
    }
    collection = from_inventory_v2(document, source_label="max")
    declared = next(p for p in collection.assets[0].profiles
                    if p.name == "declared-context")
    assert len(declared.payload["process_function"]["description"]) == 1024
    assert declared.payload["process_function"]["inputs_truncated"] is False \
        if "inputs_truncated" in declared.payload["process_function"] else True


def test_twin_oversized_text_truncates_with_markers() -> None:
    # C-F3/A-F1: twin text beyond the profile bounds truncates and marks.
    twin_document = {
        "meta": {"id": "big", "name": "Big", "industry": "test", "version": "1",
                  "simulation": True},
        "zones": [{"id": "z", "name": "Z", "kind": "OT", "trust": 3}],
        "assets": [
            {"id": "a1", "name": "A", "type": "PLC", "zone": "z",
             "process_function": {"process_area": "mixing", "function": "control",
                                   "description": "d" * 3000, "basis": "modeled",
                                   "inputs": ["i" * 300], "outputs": []},
             "criticality": {"level": "high", "basis": "modeled",
                              "rationale": "r" * 2000,
                              "consequence_of_loss": "c" * 2000}},
        ],
        "connections": [],
    }
    from twin.models import DigitalTwin
    collection = from_twin(DigitalTwin.from_dict(twin_document))
    payload = collection.assets[0].profiles[0].payload
    assert len(payload["process_function"]["description"]) == 1024
    assert payload["process_function"]["description_truncated"] is True
    assert payload["process_function"]["inputs"][0] == "i" * 256
    assert payload["process_function"]["inputs_truncated"] is True
    assert len(payload["criticality"]["rationale"]) == 1024
    assert payload["criticality"]["rationale_truncated"] is True


def test_self_loop_paths_rejected_everywhere() -> None:
    # A-F4/C-F4: the canonical layer now shares the V2 self-loop rule.
    with pytest.raises(UniversalAssetModelError, match="must differ"):
        CommunicationPath(path_id="p", source_asset_id="a",
                          destination_asset_id="a", direction="bidirectional")
    document = {
        "schema": UNIVERSAL_SCHEMA_TAG, "source_label": "t",
        "assets": [_asset("a")],
        "communication_paths": [{"path_id": "p1", "source_asset_id": "a",
                                  "destination_asset_id": "a",
                                  "direction": "bidirectional",
                                  "field_provenance": {
                                      "path_id": _prov(),
                                      "source_asset_id": _prov(),
                                      "destination_asset_id": _prov(),
                                      "direction": _prov()}}],
    }
    with pytest.raises(UniversalAssetModelError, match="must differ"):
        load_universal_assets_text(json.dumps(document))


def test_v2_unknown_collection_fields_rejected() -> None:
    # C-F2: the shared validator now matches the ingestor's collection rule.
    document = {
        "schema": "cds.asset-inventory/2",
        "collection": {"method": "manual", "surprise": 1},
        "assets": [_v2_asset("a", type="PLC")],
    }
    with pytest.raises(UniversalAssetModelError, match="collection declares unrecognized"):
        from_inventory_v2(document, source_label="p")


def test_rfc3339_separator_parity_with_evidence_ingestor() -> None:
    # A-F6: the core validator accepts exactly what the ingestor accepts.
    validate_rfc3339("2026-11-24T09:00:00Z", "ctx")
    validate_rfc3339("2026-11-24T09:00:00.123456Z", "ctx")
    validate_rfc3339("2026-11-24T09:00:00+02:00", "ctx")
    for bad in ("2026-11-24 09:00:00Z", "2026-11-24t09:00:00Z",
                "2026-11-24T09:00:00"):
        with pytest.raises(UniversalAssetModelError):
            validate_rfc3339(bad, "ctx")


def test_oversized_integer_payload_rejected() -> None:
    # B-F3: unknown-profile integers beyond 64 bits fail closed.
    huge = "9" * 40
    document = json.dumps({
        "schema": UNIVERSAL_SCHEMA_TAG, "source_label": "t",
        "assets": [{"asset_id": "a", "profiles": [
            {"name": "not-a-known-profile", "version": 1,
             "payload": {"count": huge}}]}],
    }).replace('{"count": "' + huge + '"}', '{"count": ' + huge + '}')
    with pytest.raises(UniversalAssetModelError):
        load_universal_assets_text(document)


def test_nested_payload_mutations_cannot_leak() -> None:
    # A-F5: deep copies keep nested json payload state private.
    payload = {"process_function": {"description": "d", "inputs": ["x"]}}
    profile = ProfileRef(name="twin-context", version=1, status="validated",
                         payload=payload)
    payload["process_function"]["description"] = "mutated"
    payload["process_function"]["inputs"].append("y")
    assert profile.payload["process_function"]["description"] == "d"
    assert profile.payload["process_function"]["inputs"] == ["x"]
    asset_extra = {"tags": ["a"]}
    identity = {name: FieldValue() for name in
                ("vendor", "product", "model", "catalog_number",
                 "hardware_revision", "software_version", "firmware", "hostname")}
    asset = CanonicalAsset(asset_id="a", uid=canonical_uid("t", "a"),
                           kind="server", kind_source="declared",
                           identity=identity, extra=asset_extra)
    asset_extra["tags"].append("b")
    assert asset.extra["tags"] == ["a"]
