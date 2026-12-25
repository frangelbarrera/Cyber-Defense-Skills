from __future__ import annotations

import shutil
from pathlib import Path

from integrations.mcp_server import Workspace

ROOT = Path(__file__).resolve().parents[1]
HOME_IOT_TWIN = "tests/fixtures/mcp/home-iot-lan.yaml"
SMART_TV_CLASS = "Network-connected smart television (consumer IoT device class)"
ETSI_URL = "https://www.etsi.org/deliver/etsi_en/303600_303699/303645/03.01.03_60/en_303645v030103p.pdf"
NIST_URL = "https://csrc.nist.gov/pubs/ir/8425/final"


def test_home_iot_report_matches_only_the_sourced_generic_smart_tv_class():
    report = Workspace(ROOT).run_read_only_assessment(HOME_IOT_TWIN)
    claim_report = report["claim_report"]
    claims = claim_report["claims"]

    assert claim_report["schema"] == "cds.mcp.claims/1"
    assert set(claim_report["class_vocabulary"]) == {
        "observed", "matched", "inferred", "unknown"
    }
    assert not any(item["claim_class"] == "inferred" for item in claims)
    assert report["assessment_scope"]["simulation"] is True
    assert report["assessment_scope"]["network_connections"] is False
    assert report["assessment_scope"]["device_writes"] is False

    observed = [item for item in claims if item["claim_class"] == "observed"]
    matched = [item for item in claims if item["claim_class"] == "matched"]
    unknown = [item for item in claims if item["claim_class"] == "unknown"]
    assert observed and matched and unknown

    tv_identity = next(
        item for item in observed
        if item["claim_type"] == "asset_identity" and item["subject"]["asset_id"] == "TV-01"
    )
    assert tv_identity["evidence_origin"] == "twin_declared"
    assert tv_identity["evidence_class"] == "declared_simulation_model_not_observed_device_state"
    assert tv_identity["provenance"]["source_path"] == HOME_IOT_TWIN
    assert tv_identity["value"]["product"] == SMART_TV_CLASS
    assert tv_identity["value"]["vendor"].casefold() == "unknown"
    assert tv_identity["value"]["model"].casefold() == "unknown"
    assert tv_identity["value"]["software_version"].casefold() == "unknown"
    assert tv_identity["value"]["firmware"].casefold() == "unknown"

    product_match = next(
        item for item in matched
        if item["claim_type"] == "product_family"
        and item["subject"]["asset_id"] == "TV-01"
    )
    assert product_match["knowledge_record_id"] == "GENERIC-CONSUMER-SMART-TV"
    assert product_match["knowledge_catalog"] == "product_families"
    assert product_match["value"]["match_basis"] == "exact_curated_product_label"
    assert product_match["value"]["vendor_scope"] == "generic_device_class"
    assert set(product_match["source_urls"]) == {ETSI_URL, NIST_URL}
    assert product_match["derived_from"] == [tv_identity["claim_id"]]
    assert "does not establish a vendor" in product_match["limitations"]

    version_unknown = next(
        item for item in unknown
        if item["claim_type"] == "product_version_applicability"
        and item["subject"]["asset_id"] == "TV-01"
    )
    assert version_unknown["value"]["status"] == "unknown"
    assert "software_version" in version_unknown["value"]["missing_fields"]
    assert version_unknown["derived_from"] == [tv_identity["claim_id"]]
    assert "remain UNKNOWN" in version_unknown["reason"]

    assert not any(
        item["claim_class"] == "matched"
        and item["claim_type"] == "cve_applicability"
        and item["subject"]["asset_id"] == "TV-01"
        for item in claims
    )
    assert not any(
        item["claim_type"] in {"privacy_behavior", "spyware_finding"}
        for item in claims
    )


def test_product_family_match_requires_the_exact_curated_class_label(tmp_path):
    root = tmp_path / "workspace"
    shutil.copytree(ROOT / "knowledge", root / "knowledge")
    twin_path = root / HOME_IOT_TWIN
    twin_path.parent.mkdir(parents=True)
    twin_path.write_text(
        (ROOT / HOME_IOT_TWIN).read_text(encoding="utf-8").replace(
            SMART_TV_CLASS, "Smart TV"
        ),
        encoding="utf-8",
    )

    report = Workspace(root).run_read_only_assessment(HOME_IOT_TWIN)
    assert not any(
        item["claim_class"] == "matched"
        and item["claim_type"] == "product_family"
        and item["subject"]["asset_id"] == "TV-01"
        for item in report["claim_report"]["claims"]
    )
