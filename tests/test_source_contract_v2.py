"""Contract and compatibility tests for the v2 intelligence source registry.

Covers: the real registry validates with zero findings, all 256 v1 records
stay loadable (plus the one new approved id), v1-only registries remain valid,
the JSON Schema document agrees with the Python validator, and fail-closed
rules reject invented quotas, non-read-only operations, host mismatches,
unknown contract keys and secret-looking values.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
import yaml

from engine.kb import KnowledgeBase
from knowledge.source_contract import load_source_registry, validate_source_registry
from twin.strict_yaml import load_yaml_text

ROOT = Path(__file__).resolve().parents[1]
REGISTRY_PATH = ROOT / "knowledge" / "intelligence" / "sources.yaml"
SCHEMA_PATH = ROOT / "schemas" / "cds.intelligence-source-registry-2.schema.json"

REVIEWED_RUNTIME_IDS = (
    "CVE-PROJECT", "NVD", "CISA-KEV", "CISA-ICS", "MITRE-ATTACK-ICS",
    "SIEMENS-PRODUCTCERT", "ROCKWELL-PSIRT", "OASIS-MQTT",
    "SCHNEIDER-SECURITY-NOTIFICATIONS", "APPLE-SECURITY-RELEASES",
    "NIST-SP800-82-R3", "DEBIAN-SECURITY",
)


def _real_registry() -> dict[str, Any]:
    data = load_yaml_text(REGISTRY_PATH.read_text(encoding="utf-8"), source="sources.yaml")
    assert isinstance(data, dict)
    return data


def _nvd_contract() -> dict[str, Any]:
    entry = next(s for s in _real_registry()["sources"] if s["id"] == "NVD")
    contract = dict(entry["contract"])
    contract["access"] = dict(contract["access"])
    contract["security"] = dict(contract["security"])
    contract["freshness"] = dict(contract["freshness"])
    return contract


def _registry_with_contract(mutate: Any) -> dict[str, Any]:
    """Build a one-entry v2 registry around a mutated copy of the NVD contract."""
    contract = _nvd_contract()
    mutate(contract)
    return {
        "schema_version": 2,
        "reviewed_at": "2026-11-24",
        "sources": [{
            "id": "TEST-SOURCE",
            "organization": "Test Organization",
            "type": "vulnerability_enrichment_api",
            "url": "https://example.test/developers",
            "contract": contract,
        }],
    }


def _finding_codes(data: dict[str, Any]) -> list[str]:
    return [finding.code for finding in validate_source_registry(data)]


def test_real_registry_validates_and_keeps_every_record() -> None:
    registry = load_source_registry(REGISTRY_PATH)
    assert registry.findings == []
    assert registry.schema_version == 2
    assert registry.reviewed_at == "2026-12-09"
    # The registry adds the Android security-bulletin source used by the
    # technology-domain taxonomy to the previously reconciled source set.
    assert len(registry.sources) == 299
    assert len(set(registry.ids)) == 299
    for source_id in REVIEWED_RUNTIME_IDS:
        assert source_id in registry.ids
    assert "FIRST-EPSS" in registry.ids
    assert "ANDROID-SECURITY-BULLETINS" in registry.ids


def test_real_registry_operational_set_matches_the_reconciliation() -> None:
    registry = load_source_registry(REGISTRY_PATH)
    assert registry.operational_source_ids == {"NVD", "CISA-KEV", "FIRST-EPSS"}
    siemens = next(s for s in registry.sources if s["id"] == "SIEMENS-PRODUCTCERT")
    assert siemens["url"] == "https://productcert.siemens.com/"
    assert "cert-portal" not in siemens["notes"] or "403" in siemens["notes"]


def test_engine_kb_still_loads_the_v2_registry() -> None:
    kb = KnowledgeBase.load(ROOT / "knowledge")
    assert len(kb.source_registry) == 299
    assert "contract" in kb.source_registry["FIRST-EPSS"]
    assert kb.source_registry_reviewed_at == "2026-12-09"


def test_v1_registry_remains_valid_without_contracts(tmp_path: Path) -> None:
    v1 = {
        "schema_version": 1,
        "reviewed_at": "2026-11-14",
        "sources": [
            {"id": "OLD-ONE", "organization": "Org", "type": "documentation",
             "url": "https://example.test/one", "notes": "plain v1 record"},
            {"id": "OLD-TWO", "organization": "Org", "type": "documentation",
             "url": "https://example.test/two",
             "machine_readable_url": "https://example.test/two.json"},
        ],
    }
    assert validate_source_registry(v1) == []
    path = tmp_path / "sources.yaml"
    path.write_text(yaml.safe_dump(v1), encoding="utf-8")
    registry = load_source_registry(path)
    assert registry.findings == []
    assert registry.contracts == {}
    assert registry.operational_source_ids == set()


def test_contract_block_requires_schema_v2() -> None:
    data = _registry_with_contract(lambda contract: None)
    data["schema_version"] = 1
    codes = _finding_codes(data)
    assert "CONTRACT_REQUIRES_V2" in codes


def test_duplicate_ids_and_plain_urls_fail_closed() -> None:
    data = _real_registry()
    codes = _finding_codes(data)
    assert codes == []
    data["sources"][0] = dict(data["sources"][0], url="http://insecure.example/")
    assert "SOURCE_URL" in _finding_codes(data)
    duplicate = dict(data["sources"][1])
    data["sources"].append(duplicate)
    assert "SOURCE_ID_DUPLICATE" in _finding_codes(data)


def test_read_only_and_operation_rules() -> None:
    def set_read_only(contract: dict[str, Any]) -> None:
        contract["access"]["read_only"] = False
    assert "ACCESS_READ_ONLY" in _finding_codes(_registry_with_contract(set_read_only))

    def set_method(contract: dict[str, Any]) -> None:
        contract["access"]["operations"][0]["method"] = "POST"
    assert "OPERATION_METHOD" in _finding_codes(_registry_with_contract(set_method))

    def set_path(contract: dict[str, Any]) -> None:
        contract["access"]["operations"][0]["path"] = "/rest/json/other/1.0"
    assert "OPERATION_PATH_OUTSIDE_BASE" in _finding_codes(_registry_with_contract(set_path))


def test_base_url_must_match_declared_host() -> None:
    def mismatch(contract: dict[str, Any]) -> None:
        contract["access"]["base_url"] = "https://evil.example.test/rest/json/cves/2.0"
    assert "ACCESS_BASE_URL_HOST_MISMATCH" in _finding_codes(_registry_with_contract(mismatch))

    def userinfo(contract: dict[str, Any]) -> None:
        contract["access"]["base_url"] = (
            "https://user:pass@services.nvd.nist.gov/rest/json/cves/2.0")
    codes = _finding_codes(_registry_with_contract(userinfo))
    assert "ACCESS_BASE_URL_CREDENTIALS" in codes


def test_provider_quotas_cannot_be_invented() -> None:
    def invented(contract: dict[str, Any]) -> None:
        contract["security"]["rate_limit"] = {
            "provider_documented": False,
            "requests_per_rolling_30s_without_key": 100,
        }
    assert "RATE_LIMIT_INVENTED" in _finding_codes(_registry_with_contract(invented))

    def missing(contract: dict[str, Any]) -> None:
        contract["security"]["rate_limit"] = {"provider_documented": True}
    assert "RATE_LIMIT_DOCUMENTED_MISSING" in _finding_codes(_registry_with_contract(missing))


def test_freshness_must_be_observable() -> None:
    def collapse(contract: dict[str, Any]) -> None:
        contract["freshness"]["stale_after_seconds"] = contract["freshness"]["cache_ttl_seconds"]
    assert "FRESHNESS_STALE_BEFORE_TTL" in _finding_codes(_registry_with_contract(collapse))


def test_authentication_needs_a_protected_env_name() -> None:
    def required_without_env(contract: dict[str, Any]) -> None:
        contract["access"]["authentication"] = {"required": True}
    assert "AUTH_KEY_ENV_REQUIRED" in _finding_codes(
        _registry_with_contract(required_without_env))

    def literal_secret(contract: dict[str, Any]) -> None:
        contract["access"]["authentication"] = {
            "required": False, "optional_key_env": "not-a-secret-value"}
    codes = _finding_codes(_registry_with_contract(literal_secret))
    assert "AUTH_KEY_ENV_NAME" in codes


def test_unknown_contract_keys_are_rejected() -> None:
    def unknown(contract: dict[str, Any]) -> None:
        contract["quota"] = "invented"
    assert "UNKNOWN_CONTRACT_KEY" in _finding_codes(_registry_with_contract(unknown))

    def unknown_section(contract: dict[str, Any]) -> None:
        contract["security"]["max_queries_per_day"] = 50
    assert "UNKNOWN_CONTRACT_KEY" in _finding_codes(_registry_with_contract(unknown_section))


def test_operational_requires_complete_access() -> None:
    def without_access(contract: dict[str, Any]) -> None:
        del contract["access"]
    codes = _finding_codes(_registry_with_contract(without_access))
    assert "CONTRACT_OPERATIONAL_REQUIRES_ACCESS" in codes


def test_missing_sections_rejected_by_python_and_json_schema_in_parity() -> None:
    """Parity regression (#366 review): the Python validator used to accept
    contracts without security/usage/freshness (and non-operational
    contracts without access) while the JSON Schema rejected them. Both
    validators must reject each missing section."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    for section in ("access", "security", "usage", "freshness"):

        def drop(contract: dict[str, Any], dropped: str = section) -> None:
            del contract[dropped]

        data = _registry_with_contract(drop)
        codes = _finding_codes(data)
        assert "CONTRACT_MISSING_SECTION" in codes, section
        assert list(validator.iter_errors(data)), section


def test_incomplete_contract_fails_the_connector_registry_controlled(
    tmp_path: Path,
) -> None:
    """Regression (#366 review): an operational contract without 'usage'
    used to pass validation (only 'access' was required) and later explode
    with a KeyError deep inside the connector base. The registry must
    reject an incomplete contract at load time with a typed error."""
    from intel.connectors.registry import ConnectorRegistry, ConnectorRegistryError

    contract = _nvd_contract()
    del contract["usage"]
    data = {
        "schema_version": 2,
        "reviewed_at": "2026-11-25",
        "sources": [{
            "id": "TEST-SOURCE",
            "organization": "Test Organization",
            "type": "vulnerability_enrichment_api",
            "url": "https://example.test/developers",
            "contract": contract,
        }],
    }
    path = tmp_path / "sources.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    registry = load_source_registry(path)
    assert not registry.is_valid
    assert "CONTRACT_MISSING_SECTION" in [f.code for f in registry.findings]
    with pytest.raises(ConnectorRegistryError) as excinfo:
        ConnectorRegistry(registry)
    assert excinfo.value.code == "INVALID_REGISTRY"


def test_empty_data_types_fail() -> None:
    def empty(contract: dict[str, Any]) -> None:
        contract["data_types"] = []
    assert "CONTRACT_DATA_TYPES" in _finding_codes(_registry_with_contract(empty))


def test_missing_security_field_is_a_finding() -> None:
    def drop_timeout(contract: dict[str, Any]) -> None:
        del contract["security"]["timeout_seconds"]
    codes = _finding_codes(_registry_with_contract(drop_timeout))
    assert "MISSING_CONTRACT_FIELD" in codes


def test_registry_json_schema_document_agrees(tmp_path: Path) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    data = _real_registry()
    assert list(validator.iter_errors(data)) == []

    def bad(contract: dict[str, Any]) -> None:
        contract["access"]["operations"][0]["method"] = "DELETE"
    bad_data = _registry_with_contract(bad)
    errors = list(validator.iter_errors(bad_data))
    assert errors, "DELETE operation must fail the JSON Schema"
    path_strings = ["/".join(str(part) for part in error.absolute_path) for error in errors]
    assert any("method" in path for path in path_strings)


def test_registry_never_contains_secret_material() -> None:
    text = REGISTRY_PATH.read_text(encoding="utf-8")
    for marker in ("github_pat_", "ghp_", "gho_", "AKIA", "BEGIN PRIVATE KEY"):
        assert marker not in text
    nvd = next(s for s in _real_registry()["sources"] if s["id"] == "NVD")
    auth = nvd["contract"]["access"]["authentication"]
    assert auth == {"required": False, "optional_key_env": "NVD_API_KEY",
                    "key_header": "apiKey"}


def test_v1_reader_ignores_unknown_keys(tmp_path: Path) -> None:
    """A v1-style consumer (engine.kb) only reads known fields; contract survives."""
    kb = KnowledgeBase.load(ROOT / "knowledge")
    entry = kb.source_registry["CISA-KEV"]
    assert entry["id"] == "CISA-KEV"
    assert entry["url"].startswith("https://")
    assert entry["organization"]
    assert entry["type"]
    machine_url = entry.get("machine_readable_url", "")
    assert machine_url.endswith("known_exploited_vulnerabilities.json")


def test_unknown_keys_at_entry_and_root_level_fail_in_parity() -> None:
    """Parity regression (audit round 3): the Python gate used to accept
    unknown keys at the entry and header level while the JSON Schema's
    additionalProperties: false rejected them — the runtime gate was
    laxer than the published document."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)

    data = _registry_with_contract(lambda contract: None)
    data["sources"][0]["relations"] = ["x"]
    assert "SOURCE_UNKNOWN_KEY" in _finding_codes(data)
    assert list(validator.iter_errors(data))

    data = _registry_with_contract(lambda contract: None)
    data["extra_header"] = 1
    assert "REGISTRY_UNKNOWN_KEY" in _finding_codes(data)
    assert list(validator.iter_errors(data))


def test_operation_parameters_are_required_in_parity() -> None:
    """Parity regression (audit round 3): an operation without parameters
    passed the Python gate while the JSON Schema lists parameters as
    required."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)

    def drop_parameters(contract: dict[str, Any]) -> None:
        del contract["access"]["operations"][0]["parameters"]

    data = _registry_with_contract(drop_parameters)
    assert "OPERATION_PARAMETERS_REQUIRED" in _finding_codes(data)
    assert list(validator.iter_errors(data))


def test_access_section_must_be_a_mapping_in_parity() -> None:
    """Parity regression (audit round 3): a contract with a non-mapping
    access block passed the Python gate with zero findings while the JSON
    Schema rejected the type — and a corrupted access block would later
    explode inside host_policy_from_contract."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)

    def corrupt(contract: dict[str, Any]) -> None:
        contract["status"] = "documented_reference"
        contract["access"] = "https://example.test"

    data = _registry_with_contract(corrupt)
    assert "CONTRACT_ACCESS_TYPE" in _finding_codes(data)
    assert list(validator.iter_errors(data))


def test_host_pattern_and_id_length_match_the_schema() -> None:
    """Parity regression (audit round 3): the JSON Schema's host pattern
    ([a-z0-9.-]+) and id maxLength (128) are now enforced by the Python
    gate too."""
    data = _registry_with_contract(lambda contract: None)
    data["sources"][0]["id"] = "A" * 200
    assert "SOURCE_ID_LENGTH" in _finding_codes(data)

    def bad_host(contract: dict[str, Any]) -> None:
        contract["access"]["host"] = "services_nvd"
        contract["access"]["base_url"] = (
            "https://services_nvd/rest/json/cves/2.0")

    data = _registry_with_contract(bad_host)
    assert "ACCESS_HOST" in _finding_codes(data)


def test_circuit_breaker_is_required_and_registry_fails_typed(
    tmp_path: Path,
) -> None:
    """Regression (cycle 5): circuit_breaker was the only security field
    the registry reads that the validator did not require — a contract
    without it passed validation and then crashed with a bare KeyError
    inside host_policy_from_contract."""
    from intel.connectors.registry import ConnectorRegistry, ConnectorRegistryError

    def drop_breaker(contract: dict[str, Any]) -> None:
        del contract["security"]["circuit_breaker"]

    data = _registry_with_contract(drop_breaker)
    assert "SECURITY_CIRCUIT_BREAKER_TYPE" in _finding_codes(data)

    contract = _nvd_contract()
    del contract["security"]["circuit_breaker"]
    data = {
        "schema_version": 2,
        "reviewed_at": "2026-11-25",
        "sources": [{
            "id": "TEST-SOURCE",
            "organization": "Test Organization",
            "type": "vulnerability_enrichment_api",
            "url": "https://example.test/developers",
            "contract": contract,
        }],
    }
    path = tmp_path / "sources.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    registry = load_source_registry(path)
    assert not registry.is_valid
    assert "SECURITY_CIRCUIT_BREAKER_TYPE" in [f.code for f in registry.findings]
    with pytest.raises(ConnectorRegistryError) as excinfo:
        ConnectorRegistry(registry)
    assert excinfo.value.code == "INVALID_REGISTRY"
