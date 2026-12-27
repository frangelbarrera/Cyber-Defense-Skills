from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.endpoint_inventory import (
    CANONICALIZATION,
    MAX_DOCUMENT_BYTES,
    SCHEMA,
    EndpointInventoryError,
    inventory_digest,
    load_endpoint_inventory_file,
    normalize_endpoint_inventory,
    parse_endpoint_inventory_text,
)

FIXTURE = Path(__file__).parent / "fixtures" / "endpoint_inventory_read_only.json"


def inventory() -> dict:
    return json.loads(FIXTURE.read_text(encoding="utf-8"))


def test_fixture_is_normalized_and_digest_is_provenance_bound():
    result = load_endpoint_inventory_file(FIXTURE)
    assert result["schema"] == SCHEMA
    assert result["digest"]["algorithm"] == "sha256"
    assert result["digest"]["canonicalization"] == CANONICALIZATION
    assert result["digest"]["sha256"] == inventory_digest(result)
    assert result["endpoints"][0]["endpoint_id"] == "ep-controller-01"
    assert "command" not in json.dumps(result)


def test_digest_tampering_and_unknown_dangerous_fields_are_rejected():
    value = normalize_endpoint_inventory(inventory())
    value["endpoints"][0]["hostname"] = "changed"
    with pytest.raises(EndpointInventoryError, match="digest"):
        normalize_endpoint_inventory(value)

    bad = inventory()
    bad["endpoints"][0]["exec"] = "ssh host id"
    with pytest.raises(EndpointInventoryError, match="dangerous fields"):
        normalize_endpoint_inventory(bad)

    bad = inventory()
    bad["provenance"]["credentials"] = "secret"
    with pytest.raises(EndpointInventoryError, match="unknown fields"):
        normalize_endpoint_inventory(bad)


def test_parser_rejects_duplicate_keys_nonfinite_deep_json_and_oversized_input():
    with pytest.raises(EndpointInventoryError, match="duplicate"):
        parse_endpoint_inventory_text('{"schema":"x","schema":"y"}')
    with pytest.raises(EndpointInventoryError, match="non-finite"):
        parse_endpoint_inventory_text('{"value":NaN}')
    with pytest.raises(EndpointInventoryError):
        parse_endpoint_inventory_text("[" * 256 + "0" + "]" * 256)
    with pytest.raises(EndpointInventoryError, match="byte limit"):
        parse_endpoint_inventory_text("x" * (MAX_DOCUMENT_BYTES + 1))


def test_semantic_limits_and_duplicate_endpoint_ids_are_rejected():
    bad = inventory()
    bad["endpoints"][1]["endpoint_id"] = bad["endpoints"][0]["endpoint_id"]
    with pytest.raises(EndpointInventoryError, match="duplicate endpoint_id"):
        normalize_endpoint_inventory(bad)
    bad = inventory()
    bad["endpoints"][0]["addresses"] = ["one", "one"]
    with pytest.raises(EndpointInventoryError, match="duplicates"):
        normalize_endpoint_inventory(bad)
    bad = inventory()
    bad["endpoints"][0]["status"] = "active; execute"
    with pytest.raises(EndpointInventoryError, match="status"):
        normalize_endpoint_inventory(bad)


def test_file_loader_rejects_symlinks(tmp_path):
    link = tmp_path / "inventory.json"
    try:
        link.symlink_to(FIXTURE)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(EndpointInventoryError, match="symbolic link"):
        load_endpoint_inventory_file(link)


def test_schema_is_valid_and_rejects_extra_properties():
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = Path(__file__).parents[1] / "schemas" / "cds.endpoint-inventory-1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    jsonschema.Draft202012Validator(schema).validate(inventory())
    bad = inventory()
    bad["endpoints"][0]["shell"] = "not allowed"
    errors = list(jsonschema.Draft202012Validator(schema).iter_errors(bad))
    assert errors
