"""Focused regression tests for the Ubuntu LTS lifecycle records.

These tests validate the Ubuntu records directly with Canonical-specific
constraints and reuse the vendor-neutral shared helpers
(``lifecycle_status_at``, ``select_exact_record``) where they fit.

Since the repository-wide gate generalization, the
``review_knowledge`` lifecycle gate validates every batch registered in
``scripts.os_lifecycle.LIFECYCLE_BATCHES`` — including the Ubuntu batch — under
its per-batch publisher (Canonical) and source URL prefixes, and fails closed
on unregistered lifecycle files. This module pins the registry entry for the
Ubuntu batch with an explicit test so the coverage claim can be neither
silently narrowed nor silently widened.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import date
from pathlib import Path

import pytest
import yaml

from engine.strict_yaml import load_yaml_text
from scripts.os_lifecycle import (
    INDEPENDENT_UNKNOWN_FIELDS,
    LIFECYCLE_BATCHES,
    LIFECYCLE_STATES,
    lifecycle_status_at,
    select_exact_record,
    validate_os_lifecycle,
)

ROOT = Path(__file__).resolve().parents[1]
UBUNTU_CATALOG = ROOT / "knowledge" / "os_lifecycle" / "ubuntu_lts.v1.yaml"
UBUNTU_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "ubuntu_lts_coverage.v1.yaml"
WINDOWS_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "coverage.v1.yaml"
REVIEW_DATE = "2026-11-07"
ALLOWED_SOURCE_PREFIXES = (
    "https://ubuntu.com/",
    "https://canonical.com/",
    "https://releases.ubuntu.com/",
    "https://documentation.ubuntu.com/",
)
RELEASE_CYCLE_URL = "https://ubuntu.com/about/release-cycle"
RELEASE_NOTES_URLS = {
    "22.04": "https://documentation.ubuntu.com/release-notes/22.04/",
    "24.04": "https://documentation.ubuntu.com/release-notes/24.04/",
}
RELEASE_22 = "CANONICAL-UBUNTU-22-04-LTS"
RELEASE_24 = "CANONICAL-UBUNTU-24-04-LTS"
EXPECTED_IDENTITY = {
    f"{RELEASE_22}-DESKTOP": {
        "vendor": "Canonical",
        "name": "Ubuntu 22.04 LTS",
        "version": "22.04",
        "edition": "Desktop",
        "channel": "LTS",
    },
    f"{RELEASE_22}-SERVER": {
        "vendor": "Canonical",
        "name": "Ubuntu 22.04 LTS",
        "version": "22.04",
        "edition": "Server",
        "channel": "LTS",
    },
    f"{RELEASE_24}-DESKTOP": {
        "vendor": "Canonical",
        "name": "Ubuntu 24.04 LTS",
        "version": "24.04",
        "edition": "Desktop",
        "channel": "LTS",
    },
    f"{RELEASE_24}-SERVER": {
        "vendor": "Canonical",
        "name": "Ubuntu 24.04 LTS",
        "version": "24.04",
        "edition": "Server",
        "channel": "LTS",
    },
}
RECORD_IDS = sorted(EXPECTED_IDENTITY)


def _is_iso_date(value: object) -> bool:
    if not isinstance(value, str):
        return False
    try:
        return date.fromisoformat(value).isoformat() == value
    except ValueError:
        return False


def _catalog() -> dict:
    value = load_yaml_text(UBUNTU_CATALOG.read_text(encoding="utf-8"), source=str(UBUNTU_CATALOG))
    assert isinstance(value, dict)
    return value


def _records() -> list[dict]:
    return _catalog()["records"]


def _record(record_id: str) -> dict:
    return next(item for item in _records() if item["id"] == record_id)


def _coverage() -> dict:
    return yaml.safe_load(UBUNTU_COVERAGE.read_text(encoding="utf-8"))


def _condition_text(record: dict, section: str) -> str:
    return " ".join(record[section]["conditions"])


def _identity_for_edition(version: str, edition: str) -> dict:
    return {
        "vendor": "Canonical",
        "name": f"Ubuntu {version} LTS",
        "version": version,
        "edition": edition,
        "channel": "LTS",
    }


# ---------------------------------------------------------------------------
# Exact per-edition identity and fail-closed selection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_ubuntu_records_carry_exact_non_unknown_identity(record_id: str):
    records = _records()
    record = next(item for item in records if item["id"] == record_id)
    assert record["product"]["vendor"] == "Canonical"
    assert record["product"]["build"] == "UNKNOWN"
    assert record["product"]["architecture"] == "UNKNOWN"
    identity = {field: record["product"][field] for field in EXPECTED_IDENTITY[record_id]}
    assert identity == EXPECTED_IDENTITY[record_id]
    assert select_exact_record(records, identity) is record


@pytest.mark.parametrize("version", ["22.04", "24.04"])
def test_both_edition_identities_select_their_own_release_record(version: str):
    records = _records()
    for edition in ("Desktop", "Server"):
        selected = select_exact_record(records, _identity_for_edition(version, edition))
        assert selected is not None
        assert selected["product"]["version"] == version
        assert selected["product"]["edition"] == edition


def test_unrelated_editions_fail_closed_for_every_release():
    for version in ("22.04", "24.04"):
        for edition in (
            "Cloud",
            "Core",
            "WSL",
            "Desktop, Server",
            "Server, Desktop",
            "IoT Enterprise",
            "Flavour",
            "",
        ):
            identity = _identity_for_edition(version, edition)
            assert select_exact_record(_records(), identity) is None, (version, edition)


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_partial_or_unknown_identity_never_matches_an_ubuntu_record(record_id: str):
    identity = EXPECTED_IDENTITY[record_id]
    for missing in ("version", "edition", "channel"):
        partial = dict(identity)
        partial.pop(missing)
        assert select_exact_record(_records(), partial) is None
    unknown = dict(identity)
    unknown["version"] = "UNKNOWN"
    assert select_exact_record(_records(), unknown) is None


def test_family_level_and_out_of_scope_ubuntu_identities_do_not_match():
    # twin/labs/multi_vendor_utility_lab.yaml declares a family-level "Ubuntu LTS"
    # jump host without a release; a family label must never select a record.
    family = {
        "vendor": "Canonical",
        "name": "Ubuntu LTS",
        "version": "UNKNOWN",
        "edition": "Server",
        "channel": "LTS",
    }
    assert select_exact_record(_records(), family) is None
    for version in ("16.04", "18.04", "20.04", "22.10", "23.10", "26.04", "22.04.5", "24.04.1"):
        for edition in ("Desktop", "Server", "Desktop, Server"):
            other = _identity_for_edition(version, edition)
            other["name"] = f"Ubuntu {version} LTS"
            assert select_exact_record(_records(), other) is None, (version, edition)


def test_sibling_edition_records_of_one_release_carry_identical_boundaries():
    for version in ("22.04", "24.04"):
        desktop = _record(f"{RELEASE_22 if version == '22.04' else RELEASE_24}-DESKTOP")
        server = _record(f"{RELEASE_22 if version == '22.04' else RELEASE_24}-SERVER")
        for section in ("standard_support", "extended_support"):
            for field in ("start_date", "end_date", "reported_end_dates", "status"):
                if field == "status" and section == "standard_support":
                    continue
                assert desktop[section][field] == server[section][field], (version, section, field)


# ---------------------------------------------------------------------------
# Vocabulary, derivation, and fail-closed month-level discipline
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_status_uses_the_shared_vocabulary_and_matches_derivation(record_id: str):
    record = _record(record_id)
    assert record["lifecycle_policy"] == "fixed_lifecycle"
    assert record["lifecycle_status_at_review"] in LIFECYCLE_STATES
    assert record["reviewed_at"] == REVIEW_DATE == _catalog()["reviewed_at"]
    assert _catalog()["schema_version"] == "cds.os-lifecycle/1"
    assert lifecycle_status_at(record, REVIEW_DATE) == record["lifecycle_status_at_review"]
    # Canonical publishes month-level boundaries only (the 24.04 release notes name
    # one day-level standard boundary that this batch deliberately does not
    # normalize), so the derived state at review must stay needs_review.
    assert record["lifecycle_status_at_review"] == "needs_review"


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_month_level_only_boundaries_stay_fail_closed(record_id: str):
    record = _record(record_id)
    assert record["standard_support"]["end_date"] == "NEEDS_REVIEW"
    assert record["extended_support"]["end_date"] == "NEEDS_REVIEW"
    assert record["extended_support"]["start_date"] == "UNKNOWN"
    assert record["standard_support"]["reported_end_dates"] == []
    assert record["extended_support"]["reported_end_dates"] == []
    # Without exact source dates the record must never assert an affirmative
    # lifecycle stage for any review date, including far past every reported
    # month-level boundary; it cannot be flipped into end_of_support by time.
    for as_of in ("2022-04-20", REVIEW_DATE, "2027-06-01", "2033-01-01", "2060-01-01"):
        assert lifecycle_status_at(record, as_of) == "needs_review", as_of


def test_22_04_release_notes_day_is_never_fabricated_from_conflicting_months():
    for suffix in ("DESKTOP", "SERVER"):
        record = _record(f"{RELEASE_22}-{suffix}")
        standard_text = _condition_text(record, "standard_support")
        caveats_text = " ".join(record["caveats"])
        # Both conflicting month-level primary statements are preserved verbatim.
        assert "until April 2027 for Ubuntu Desktop, Ubuntu Server, Ubuntu Cloud, and" in standard_text
        assert '"April 2027"' in standard_text and '"May 2027"' in standard_text
        assert "not reconciled" in standard_text
        assert "April 2027" in caveats_text and "May 2027" in caveats_text
        # The conflict is never resolved into a day or an affirmative stage.
        assert record["standard_support"]["end_date"] == "NEEDS_REVIEW"
        assert record["standard_support"]["reported_end_dates"] == []
        assert record["lifecycle_status_at_review"] == "needs_review"


def test_24_04_release_notes_day_level_statement_is_preserved_but_not_normalized():
    for suffix in ("DESKTOP", "SERVER"):
        record = _record(f"{RELEASE_24}-{suffix}")
        standard_text = _condition_text(record, "standard_support")
        caveats_text = " ".join(record["caveats"])
        assert "until 31 May 2029" in standard_text
        assert "does not normalize the stated day" in standard_text
        assert "31 May 2029" in caveats_text
        assert "not normalized" in caveats_text
        # The stated day stays out of the normalized and reported date fields.
        assert record["standard_support"]["end_date"] == "NEEDS_REVIEW"
        assert record["standard_support"]["reported_end_dates"] == []
        assert record["lifecycle_status_at_review"] == "needs_review"
        assert lifecycle_status_at(record, REVIEW_DATE) == "needs_review"


def test_ubuntu_24_04_legacy_discrepancy_is_preserved_across_all_three_sources():
    for suffix in ("DESKTOP", "SERVER"):
        record = _record(f"{RELEASE_24}-{suffix}")
        extended_text = _condition_text(record, "extended_support")
        caveats_text = " ".join(record["caveats"])
        # Release-announcement terms (2024-04-25).
        assert "12 year commitment" in extended_text
        assert "extra two years" in extended_text
        # Release-notes terms.
        assert "12 years with the Legacy add-on" in extended_text
        # Release-cycle and Ubuntu Pro terms (checked 2026-11-07).
        assert "additional 5 years" in extended_text
        assert '"Legacy add-on May 2039"' in extended_text
        assert "All statements are preserved" in extended_text
        assert record["extended_support"]["end_date"] == "NEEDS_REVIEW"
        assert "12-year commitment" in caveats_text
        assert "15-year total" in caveats_text


@pytest.mark.parametrize(
    ("record_id", "standard_month", "esm_month", "legacy_month"),
    [
        (f"{RELEASE_22}-DESKTOP", "May 2027", "May 2032", "May 2037"),
        (f"{RELEASE_22}-SERVER", "May 2027", "May 2032", "May 2037"),
        (f"{RELEASE_24}-DESKTOP", "May 2029", "May 2034", "May 2039"),
        (f"{RELEASE_24}-SERVER", "May 2029", "May 2034", "May 2039"),
    ],
)
def test_standard_pro_and_legacy_tiers_are_recorded_separately(
    record_id: str, standard_month: str, esm_month: str, legacy_month: str
):
    record = _record(record_id)
    standard_text = _condition_text(record, "standard_support")
    extended_text = _condition_text(record, "extended_support")
    assert f"Standard security maintenance {standard_month}" in standard_text
    assert f"Expanded security maintenance {esm_month}" in extended_text
    assert f"Legacy add-on {legacy_month}" in extended_text
    assert "free for personal use on up to five machines" in extended_text
    assert "Legacy add-on can be purchased" in extended_text
    assert "15 years" in extended_text
    # The three coverage tiers must be named as separate programs.
    assert "not conflated" in extended_text
    assert "no subscription state is assumed" in extended_text


# ---------------------------------------------------------------------------
# Sources, provenance, and scope grounding
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_every_source_is_canonical_primary_https_with_provenance(record_id: str):
    sources = _record(record_id)["source_evidence"]
    assert sources
    urls: set[str] = set()
    for source in sources:
        assert source["publisher"] == "Canonical"
        assert source["url"].startswith(ALLOWED_SOURCE_PREFIXES)
        assert isinstance(source["role"], str) and source["role"].strip()
        assert source["retrieved_at"] == REVIEW_DATE
        assert source["source_revision_date"] == "UNKNOWN" or _is_iso_date(
            source["source_revision_date"]
        )
        urls.add(source["url"])
    assert RELEASE_CYCLE_URL in urls


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_official_release_notes_are_cited_for_each_record(record_id: str):
    record = _record(record_id)
    expected_url = RELEASE_NOTES_URLS[record["product"]["version"]]
    urls = {source["url"] for source in record["source_evidence"]}
    assert expected_url in urls
    notes_source = next(s for s in record["source_evidence"] if s["url"] == expected_url)
    assert notes_source["publisher"] == "Canonical"
    assert notes_source["retrieved_at"] == REVIEW_DATE
    assert notes_source["source_revision_date"] == "UNKNOWN"


@pytest.mark.parametrize(
    ("record_id", "ga_date", "announcement"),
    [
        (f"{RELEASE_22}-DESKTOP", "2022-04-21", "https://canonical.com/blog/ubuntu-22-04-lts-released"),
        (f"{RELEASE_22}-SERVER", "2022-04-21", "https://canonical.com/blog/ubuntu-22-04-lts-released"),
        (
            f"{RELEASE_24}-DESKTOP",
            "2024-04-25",
            "https://canonical.com/blog/canonical-releases-ubuntu-24-04-noble-numbat",
        ),
        (
            f"{RELEASE_24}-SERVER",
            "2024-04-25",
            "https://canonical.com/blog/canonical-releases-ubuntu-24-04-noble-numbat",
        ),
    ],
)
def test_standard_support_start_is_the_documented_general_availability_date(
    record_id: str, ga_date: str, announcement: str
):
    record = _record(record_id)
    assert record["standard_support"]["start_date"] == ga_date
    assert announcement in {source["url"] for source in record["source_evidence"]}
    announcement_source = next(
        source for source in record["source_evidence"] if source["url"] == announcement
    )
    assert announcement_source["source_revision_date"] == ga_date


def test_ubuntu_22_04_edition_scope_is_grounded_in_published_install_images():
    for suffix in ("DESKTOP", "SERVER"):
        record = _record(f"{RELEASE_22}-{suffix}")
        assert "https://releases.ubuntu.com/jammy/" in {
            source["url"] for source in record["source_evidence"]
        }
        caveats_text = " ".join(record["caveats"])
        assert "WSL" in caveats_text and "flavours" in caveats_text


def test_each_record_is_scoped_to_one_exact_edition():
    for record_id in RECORD_IDS:
        record = _record(record_id)
        caveats_text = " ".join(record["caveats"])
        edition = record["product"]["edition"]
        assert edition in ("Desktop", "Server")
        assert f'exact edition identity "{edition}"' in caveats_text


# ---------------------------------------------------------------------------
# Separation from host, vulnerability, and repository-platform semantics
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_lifecycle_records_stay_separate_from_host_and_vulnerability_semantics(record_id: str):
    record = _record(record_id)
    for field in INDEPENDENT_UNKNOWN_FIELDS:
        assert record["independent_assessments"][field] == "UNKNOWN"
    assert "vulnerability" not in record
    assert "exploitation" not in record
    caveats_text = " ".join(record["caveats"])
    assert "not evidence of vulnerability" in caveats_text
    assert "do not prove that any host has this release installed" in caveats_text


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_a_stale_ubuntu_lifecycle_record_is_still_not_a_security_finding(record_id: str):
    record = deepcopy(_record(record_id))
    record["standard_support"]["end_date"] = "2020-01-01"
    record["extended_support"]["start_date"] = "2020-01-02"
    record["extended_support"]["end_date"] = "2021-01-01"
    assert lifecycle_status_at(record, "2026-11-07") == "end_of_support"
    # Even a fully elapsed lifecycle changes no independent assessment.
    for field in INDEPENDENT_UNKNOWN_FIELDS:
        assert record["independent_assessments"][field] == "UNKNOWN"
    assert "vulnerability" not in record
    assert "exploitation" not in record


# ---------------------------------------------------------------------------
# Batch coverage and the disclosed repository-gate boundary
# ---------------------------------------------------------------------------


def test_ubuntu_coverage_batch_is_bounded_and_lists_exactly_its_records():
    coverage = _coverage()
    record_ids = {record["id"] for record in _records()}
    assert len(record_ids) == 4
    assert coverage["schema_version"] == "cds.os-lifecycle-coverage/1"
    assert coverage["record_file"] == UBUNTU_CATALOG.name
    assert coverage["reviewed_at"] == REVIEW_DATE == _catalog()["reviewed_at"]
    assert coverage["exhaustive_claim"] is False
    covered = {item["record_id"] for item in coverage["covered_records"]}
    assert covered == record_ids
    gaps = coverage["not_yet_represented"]
    gaps_text = "\n".join(gaps)
    assert gaps and all(item.strip() for item in gaps)
    for expected_gap in ("16.04", "18.04", "20.04", "26.04", "interim", "WSL", "flavours"):
        assert expected_gap in gaps_text
    assert "Ubuntu Cloud" in gaps_text and "Ubuntu Core" in gaps_text
    assert any("Debian" in item for item in gaps)
    assert any("macOS" in item for item in gaps)
    assert any("Windows Server" in item for item in gaps)


def test_repository_lifecycle_gate_registry_is_pinned():
    """Pin the generalized gate registry so it can only change consciously.

    The repository-wide ``review_knowledge`` lifecycle gate validates every
    batch registered in ``scripts.os_lifecycle.LIFECYCLE_BATCHES`` with its
    coverage partner and per-batch publisher/URL-prefix table, and fails
    closed on unregistered lifecycle files. Any new batch,
    publisher, or source prefix must extend the registry consciously in the
    same change.
    """
    assert [batch["lifecycle_path"] for batch in LIFECYCLE_BATCHES] == [
        Path("knowledge/os_lifecycle/windows_iot_ltsc.v1.yaml"),
        Path("knowledge/os_lifecycle/ubuntu_lts.v1.yaml"),
        Path("knowledge/os_lifecycle/windows_server_2012r2_2016.v1.yaml"),
        Path("knowledge/os_lifecycle/debian_stable_oldstable.v1.yaml"),
        Path("knowledge/os_lifecycle/macos.v1.yaml"),
        Path("knowledge/os_lifecycle/vxworks.v1.yaml"),
        Path("knowledge/os_lifecycle/qnx.v1.yaml"),
        Path("knowledge/os_lifecycle/zephyr.v1.yaml"),
        Path("knowledge/os_lifecycle/freertos.v1.yaml"),
        Path("knowledge/os_lifecycle/windows_desktop.v1.yaml"),
        Path("knowledge/os_lifecycle/android.v1.yaml"),
        Path("knowledge/os_lifecycle/ios.v1.yaml"),
    ]
    assert [batch["coverage_path"] for batch in LIFECYCLE_BATCHES] == [
        Path("knowledge/os_lifecycle/coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/ubuntu_lts_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/windows_server_2012r2_2016_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/debian_stable_oldstable_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/macos_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/vxworks_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/qnx_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/zephyr_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/freertos_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/windows_desktop_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/android_coverage.v1.yaml"),
        Path("knowledge/os_lifecycle/ios_coverage.v1.yaml"),
    ]
    assert [batch["publisher"] for batch in LIFECYCLE_BATCHES] == [
        "Microsoft",
        "Canonical",
        "Microsoft",
        "Debian",
        "Apple Inc.",
        "Wind River",
        "BlackBerry",
        "Zephyr Project",
        "FreeRTOS",
        "Microsoft",
        "Google",
        "Apple Inc.",
    ]
    assert set(LIFECYCLE_BATCHES[1]["url_prefixes"]) == {
        "https://ubuntu.com/",
        "https://documentation.ubuntu.com/",
        "https://canonical.com/",
        "https://releases.ubuntu.com/",
    }
    for index in (0, 2):
        assert LIFECYCLE_BATCHES[index]["url_prefixes"] == (
            "https://learn.microsoft.com/",
        )
    assert LIFECYCLE_BATCHES[3]["url_prefixes"] == ("https://www.debian.org/", "https://wiki.debian.org/")
    assert LIFECYCLE_BATCHES[4]["url_prefixes"] == ("https://support.apple.com/",)


def test_repository_gate_enforces_canonical_sources_for_this_batch(tmp_path):
    """Gate acceptance: the shared gate must reject non-Canonical
    publisher/URL evidence introduced into the Ubuntu batch."""
    root = tmp_path / "repo"
    target = root / "knowledge" / "os_lifecycle"
    target.mkdir(parents=True)
    source_dir = UBUNTU_CATALOG.parent
    for path in sorted(source_dir.glob("*.v1.yaml")):
        (target / path.name).write_text(
            path.read_text(encoding="utf-8"), encoding="utf-8"
        )
    catalog = yaml.safe_load(UBUNTU_CATALOG.read_text(encoding="utf-8"))
    record = catalog["records"][0]
    record["source_evidence"][0]["publisher"] = "Microsoft"
    record["source_evidence"][0]["url"] = (
        "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016"
    )
    (target / "ubuntu_lts.v1.yaml").write_text(
        yaml.safe_dump(catalog, sort_keys=False), encoding="utf-8"
    )
    findings = validate_os_lifecycle(root)
    assert any(
        code == "OS_LIFECYCLE_PUBLISHER" and "ubuntu_lts.v1.yaml" in message
        for _level, code, message in findings
    )
    assert any(
        code == "OS_LIFECYCLE_SOURCE_URL" and "ubuntu_lts.v1.yaml" in message
        for _level, code, message in findings
    )


def test_windows_batch_coverage_remains_untouched_by_the_ubuntu_batch():
    windows_coverage = yaml.safe_load(WINDOWS_COVERAGE.read_text(encoding="utf-8"))
    assert windows_coverage["record_file"] == "windows_iot_ltsc.v1.yaml"
    covered = {item["record_id"] for item in windows_coverage["covered_records"]}
    assert covered == {
        "MS-WINDOWS-10-IOT-ENTERPRISE-LTSC-2021",
        "MS-WINDOWS-11-IOT-ENTERPRISE-LTSC-2024",
    }
    assert not any("UBUNTU" in record_id for record_id in covered)
    assert any("Ubuntu" in item for item in windows_coverage["not_yet_represented"])


def test_shared_windows_gate_still_passes_with_the_ubuntu_batch_present():
    assert validate_os_lifecycle(ROOT) == []
