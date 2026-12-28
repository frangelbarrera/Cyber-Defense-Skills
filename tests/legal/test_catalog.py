"""Tests for the bounded legal knowledge catalog."""

from __future__ import annotations

from pathlib import Path

import yaml

from knowledge.legal import load

ROOT = Path(__file__).resolve().parents[2]


def test_bounded_legal_catalog_loads_without_cross_reference_findings():
    catalog = load(ROOT / "knowledge" / "legal")
    assert catalog.is_valid, catalog.findings
    assert {"EU-GDPR", "EU-NIS2", "BR-LGPD", "US-CA-CCPA"} <= catalog.instrument_ids
    assert "EU-GDPR-ART-33-BREACH" in {item["id"] for item in catalog.obligations}


def test_catalog_exposes_non_authorizing_policy_and_primary_sources():
    catalog = load(ROOT / "knowledge" / "legal")
    sources = {item["id"]: item for item in catalog.sources}
    policy = yaml.safe_load(
        (ROOT / "knowledge" / "legal" / "sources.yaml").read_text(encoding="utf-8")
    )["policy"]
    assert policy["legal_advice"] is False
    assert policy["automatic_compliance_determination"] is False
    assert sources["EURLEX-GDPR"]["authority_level"] == "primary_official"
    assert sources["CISA-INFO-SHARING"]["type"] == "cybersecurity_guidance"


def test_catalog_rejects_unknown_cross_references(tmp_path):
    for filename in (
        "sources.yaml",
        "jurisdictions.yaml",
        "instruments.yaml",
        "obligations.yaml",
        "mappings.yaml",
    ):
        (tmp_path / filename).write_text(
            (ROOT / "knowledge" / "legal" / filename).read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    obligations = (tmp_path / "obligations.yaml").read_text(encoding="utf-8")
    (tmp_path / "obligations.yaml").write_text(
        obligations.replace("source_ids: [EURLEX-GDPR]", "source_ids: [NOT-A-SOURCE]", 1),
        encoding="utf-8",
    )
    catalog = load(tmp_path)
    assert not catalog.is_valid
    assert any("unknown id 'NOT-A-SOURCE'" in finding for finding in catalog.findings)
