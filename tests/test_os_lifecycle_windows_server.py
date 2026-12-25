"""Focused regression tests for the Windows Server 2012 R2 / 2016 lifecycle records.

These tests validate the Windows Server records directly and reuse the
vendor-neutral shared helpers (``lifecycle_status_at``,
``select_exact_record``).

Since the repository-wide gate generalization, the
``review_knowledge`` lifecycle gate validates every batch registered in
``scripts.os_lifecycle.LIFECYCLE_BATCHES`` — including this batch — under its
per-batch publisher and source URL prefixes, and fails closed on unregistered
lifecycle files. This module pins the registry entry for this batch with an
explicit test so the coverage claim can be neither silently narrowed nor
silently widened.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import date
from pathlib import Path

import pytest

from engine.strict_yaml import load_yaml_text
from scripts.os_lifecycle import (
    INDEPENDENT_UNKNOWN_FIELDS,
    LIFECYCLE_BATCHES,
    LIFECYCLE_STATES,
    lifecycle_status_at,
    select_exact_record,
)

ROOT = Path(__file__).resolve().parents[1]
SERVER_CATALOG = ROOT / "knowledge" / "os_lifecycle" / "windows_server_2012r2_2016.v1.yaml"
SERVER_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "windows_server_2012r2_2016_coverage.v1.yaml"
IOT_CATALOG = ROOT / "knowledge" / "os_lifecycle" / "windows_iot_ltsc.v1.yaml"
IOT_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "coverage.v1.yaml"
UBUNTU_CATALOG = ROOT / "knowledge" / "os_lifecycle" / "ubuntu_lts.v1.yaml"
UBUNTU_COVERAGE = ROOT / "knowledge" / "os_lifecycle" / "ubuntu_lts_coverage.v1.yaml"
REVIEW_DATE = "2026-11-07"
LIFECYCLE_PRODUCT_2012 = "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2012-r2"
LIFECYCLE_PRODUCT_2016 = "https://learn.microsoft.com/en-us/lifecycle/products/windows-server-2016"
RELEASE_INFO_URL = "https://learn.microsoft.com/en-us/windows-server/get-started/windows-server-release-info"
ESU_FAQ_URL = "https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates"
ANNOUNCEMENT_URL = "https://learn.microsoft.com/en-us/lifecycle/announcements/windows-server-2012-r2-end-of-support"
SAC_LISTING_URL = "https://learn.microsoft.com/en-us/lifecycle/products/windows-server"
RELEASE_2012 = "MS-WINDOWS-SERVER-2012-R2"
RELEASE_2016 = "MS-WINDOWS-SERVER-2016"
EXPECTED_IDENTITY = {
    f"{RELEASE_2012}-STANDARD": {
        "vendor": "Microsoft",
        "name": "Windows Server 2012 R2",
        "version": "2012 R2",
        "edition": "Standard",
        "channel": "Fixed Lifecycle",
    },
    f"{RELEASE_2012}-DATACENTER": {
        "vendor": "Microsoft",
        "name": "Windows Server 2012 R2",
        "version": "2012 R2",
        "edition": "Datacenter",
        "channel": "Fixed Lifecycle",
    },
    f"{RELEASE_2016}-STANDARD": {
        "vendor": "Microsoft",
        "name": "Windows Server 2016",
        "version": "2016",
        "edition": "Standard",
        "channel": "LTSC",
    },
    f"{RELEASE_2016}-DATACENTER": {
        "vendor": "Microsoft",
        "name": "Windows Server 2016",
        "version": "2016",
        "edition": "Datacenter",
        "channel": "LTSC",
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
    value = load_yaml_text(SERVER_CATALOG.read_text(encoding="utf-8"), source=str(SERVER_CATALOG))
    assert isinstance(value, dict)
    return value


def _records() -> list[dict]:
    return _catalog()["records"]


def _record(record_id: str) -> dict:
    return next(item for item in _records() if item["id"] == record_id)


def _coverage() -> dict:
    return load_yaml_text(SERVER_COVERAGE.read_text(encoding="utf-8"), source=str(SERVER_COVERAGE))


def _condition_text(record: dict, section: str) -> str:
    return " ".join(record[section]["conditions"])


def _identity(edition: str, name: str, version: str, channel: str) -> dict:
    return {
        "vendor": "Microsoft",
        "name": name,
        "version": version,
        "edition": edition,
        "channel": channel,
    }


# ---------------------------------------------------------------------------
# Exact per-edition identity and fail-closed selection
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_windows_server_records_carry_exact_non_unknown_identity(record_id: str):
    records = _records()
    record = next(item for item in records if item["id"] == record_id)
    assert record["product"]["vendor"] == "Microsoft"
    assert record["product"]["build"] == "UNKNOWN"
    assert record["product"]["architecture"] == "UNKNOWN"
    identity = {field: record["product"][field] for field in EXPECTED_IDENTITY[record_id]}
    assert identity == EXPECTED_IDENTITY[record_id]
    assert select_exact_record(records, identity) is record


@pytest.mark.parametrize(
    ("name", "version", "channel"),
    [
        ("Windows Server 2012 R2", "2012 R2", "Fixed Lifecycle"),
        ("Windows Server 2016", "2016", "LTSC"),
    ],
)
def test_both_edition_identities_select_their_own_release_record(name, version, channel):
    records = _records()
    for edition in ("Standard", "Datacenter"):
        selected = select_exact_record(records, _identity(edition, name, version, channel))
        assert selected is not None
        assert selected["product"]["edition"] == edition
        assert selected["product"]["version"] == version


def test_unrelated_editions_fail_closed_for_every_release():
    for edition in (
        "Essentials",
        "Foundation",
        "for Embedded Systems",
        "MultiPoint Premium",
        "Standard, Datacenter",
        "Datacenter, Standard",
        "IoT Enterprise",
        "",
    ):
        for identity in (
            _identity(edition, "Windows Server 2012 R2", "2012 R2", "Fixed Lifecycle"),
            _identity(edition, "Windows Server 2016", "2016", "LTSC"),
        ):
            assert select_exact_record(_records(), identity) is None, (identity["name"], edition)


def test_family_level_and_out_of_scope_release_identities_do_not_match():
    # The generic "Windows Server" family name must never select a record; the
    # generic lifecycle page is a Semi-Annual Channel view and is not evidence
    # for any specific release.
    family = _identity("Standard", "Windows Server", "UNKNOWN", "LTSC")
    assert select_exact_record(_records(), family) is None
    for name, version in (
        ("Windows Server 2012", "2012"),
        ("Windows Server 2019", "2019"),
        ("Windows Server 2022", "2022"),
        ("Windows Server 2025", "2025"),
        ("Windows Server, version 2019", "1809"),
    ):
        for edition in ("Standard", "Datacenter"):
            other = _identity(edition, name, version, "LTSC")
            assert select_exact_record(_records(), other) is None, (name, edition)


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_partial_or_unknown_identity_never_matches_a_server_record(record_id: str):
    identity = EXPECTED_IDENTITY[record_id]
    for missing in ("version", "edition", "channel"):
        partial = dict(identity)
        partial.pop(missing)
        assert select_exact_record(_records(), partial) is None
    unknown = dict(identity)
    unknown["edition"] = "UNKNOWN"
    assert select_exact_record(_records(), unknown) is None


def test_cross_batch_family_identities_stay_disjoint():
    ubuntu = load_yaml_text(UBUNTU_CATALOG.read_text(encoding="utf-8"), source=str(UBUNTU_CATALOG))["records"]
    servers = _records()
    # A Windows Server identity must never select an Ubuntu record and vice versa.
    assert select_exact_record(ubuntu, EXPECTED_IDENTITY[f"{RELEASE_2016}-STANDARD"]) is None
    assert select_exact_record(servers, {
        "vendor": "Canonical",
        "name": "Ubuntu 22.04 LTS",
        "version": "22.04",
        "edition": "Standard",
        "channel": "LTS",
    }) is None


def test_sibling_batch_coverage_files_acknowledge_this_batch():
    """Pin cross-batch coverage consistency in both directions.

    When this batch lands, the Ubuntu and Windows IoT coverage files must no
    longer list the Windows Server releases covered here as entirely
    unrepresented; their gap items must name this batch file and the exact
    editions covered, so no pair of coverage files contradicts another (the
    same defect class as the IoT versus Ubuntu coverage mismatch reported in
    review item 11).
    """
    for coverage_path, catalog_path, sibling_name in (
        (UBUNTU_COVERAGE, UBUNTU_CATALOG, "ubuntu_lts_coverage.v1.yaml"),
        (IOT_COVERAGE, IOT_CATALOG, "coverage.v1.yaml"),
    ):
        coverage = load_yaml_text(coverage_path.read_text(encoding="utf-8"), source=str(coverage_path))
        assert coverage["record_file"] == catalog_path.name
        gaps = [item for item in coverage["not_yet_represented"] if "Windows Server" in item]
        assert gaps, f"{sibling_name} must keep a Windows Server gap item"
        text = "\n".join(gaps)
        assert "windows_server_2012r2_2016.v1.yaml" in text, sibling_name
        for scope in ("2012 R2", "2016", "Standard", "Datacenter"):
            assert scope in text, (sibling_name, scope)
    # The IoT coverage file must also scope its Ubuntu gap item to the four
    # records the Ubuntu batch represents instead of claiming a total absence.
    iot = load_yaml_text(IOT_COVERAGE.read_text(encoding="utf-8"), source=str(IOT_COVERAGE))
    ubuntu_gaps = [item for item in iot["not_yet_represented"] if "Ubuntu" in item]
    assert ubuntu_gaps
    assert "ubuntu_lts_coverage.v1.yaml" in "\n".join(ubuntu_gaps)


def test_sibling_edition_records_of_one_release_carry_identical_boundaries():
    for prefix in (RELEASE_2012, RELEASE_2016):
        standard = _record(f"{prefix}-STANDARD")
        datacenter = _record(f"{prefix}-DATACENTER")
        for section in ("standard_support", "extended_support"):
            for field in ("start_date", "end_date", "reported_end_dates", "status"):
                if field == "status" and section == "standard_support":
                    continue
                assert standard[section][field] == datacenter[section][field], (prefix, section, field)


# ---------------------------------------------------------------------------
# Published boundaries, normalization, and shared derivation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_status_uses_the_shared_vocabulary_and_matches_derivation(record_id: str):
    record = _record(record_id)
    assert record["lifecycle_policy"] == "fixed_lifecycle"
    assert record["lifecycle_status_at_review"] in LIFECYCLE_STATES
    assert record["reviewed_at"] == REVIEW_DATE == _catalog()["reviewed_at"]
    assert _catalog()["schema_version"] == "cds.os-lifecycle/1"
    assert lifecycle_status_at(record, REVIEW_DATE) == record["lifecycle_status_at_review"]


def test_2012_r2_boundaries_are_the_published_values_and_derive_end_of_support():
    for suffix in ("STANDARD", "DATACENTER"):
        record = _record(f"{RELEASE_2012}-{suffix}")
        assert record["standard_support"]["start_date"] == "2013-11-25"
        assert record["standard_support"]["end_date"] == "2018-10-09"
        assert record["extended_support"]["end_date"] == "2023-10-10"
        assert record["extended_support"]["start_date"] == "UNKNOWN"
        assert record["lifecycle_status_at_review"] == "end_of_support"
        # Derivation across the whole timeline, including the ESU years: the base
        # lifecycle ended 2023-10-10 and ESU does not extend it.
        assert lifecycle_status_at(record, "2016-01-01") == "mainstream_support"
        assert lifecycle_status_at(record, "2020-01-01") == "needs_review"
        assert lifecycle_status_at(record, "2023-10-11") == "end_of_support"
        assert lifecycle_status_at(record, "2024-10-08") == "end_of_support"
        assert lifecycle_status_at(record, "2026-10-13") == "end_of_support"


def test_2012_r2_extended_end_is_corroborated_by_three_agreeing_sources():
    for suffix in ("STANDARD", "DATACENTER"):
        record = _record(f"{RELEASE_2012}-{suffix}")
        extended_text = _condition_text(record, "extended_support")
        assert '"Oct 10, 2023"' in extended_text
        assert '"October 10, 2023"' in extended_text
        assert "will end on October 10, 2023" in extended_text
        assert "All three checked sources agree" in extended_text
        urls = {source["url"] for source in record["source_evidence"]}
        assert {LIFECYCLE_PRODUCT_2012, ESU_FAQ_URL, ANNOUNCEMENT_URL} <= urls


def test_2016_boundaries_are_the_published_values_and_stay_fail_closed_in_extended_window():
    for suffix in ("STANDARD", "DATACENTER"):
        record = _record(f"{RELEASE_2016}-{suffix}")
        assert record["standard_support"]["start_date"] == "2016-10-15"
        assert record["standard_support"]["end_date"] == "2022-01-11"
        assert record["extended_support"]["end_date"] == "2027-01-12"
        assert record["extended_support"]["start_date"] == "UNKNOWN"
        assert record["lifecycle_status_at_review"] == "needs_review"
        # Microsoft publishes no separate extended-support start date, so the
        # shared derivation refuses to affirm an extended-support stage between
        # the mainstream end and the published extended end.
        assert lifecycle_status_at(record, "2016-11-01") == "mainstream_support"
        assert lifecycle_status_at(record, "2022-06-01") == "needs_review"
        assert lifecycle_status_at(record, REVIEW_DATE) == "needs_review"
        assert lifecycle_status_at(record, "2027-02-01") == "end_of_support"


def test_2016_extended_end_is_corroborated_by_two_agreeing_sources():
    for suffix in ("STANDARD", "DATACENTER"):
        record = _record(f"{RELEASE_2016}-{suffix}")
        extended_text = _condition_text(record, "extended_support")
        assert '"Jan 12, 2027"' in extended_text
        assert '"2027-01-12"' in extended_text
        assert "Both checked sources agree" in extended_text
        urls = {source["url"] for source in record["source_evidence"]}
        assert {LIFECYCLE_PRODUCT_2016, RELEASE_INFO_URL} <= urls


def test_esu_is_a_separate_program_that_does_not_extend_the_lifecycle():
    for suffix in ("STANDARD", "DATACENTER"):
        record = _record(f"{RELEASE_2012}-{suffix}")
        extended_text = _condition_text(record, "extended_support")
        # FAQ verbatim: ESU does not extend the lifecycle.
        assert "does not extend the" in extended_text
        assert "does not provide technical support beyond the original support timeline" in extended_text
        # Product-page ESU year ranges and FAQ end dates, preserved verbatim.
        assert "Oct 11, 2023 to Oct 8, 2024" in extended_text
        assert "Oct 9, 2024 to Oct 14, 2025" in extended_text
        assert "Oct 15, 2025 to Oct 13, 2026" in extended_text
        assert '"October 8, 2024"' in extended_text
        assert '"October 14, 2025"' in extended_text
        assert '"October 13, 2026"' in extended_text
        # The one-day Year 1 start framing difference is preserved, not reconciled.
        assert "differs by one day between the two pages" in extended_text
        # ESU availability is program-dependent; no entitlement is assumed.
        assert "available for free in Azure or need to be purchased for on-premises" in extended_text
        assert "Azure Arc-enabled" in extended_text
        assert "not established by any checked source" in extended_text
        # ESU dates stay out of the normalized and reported lifecycle fields.
        assert record["extended_support"]["end_date"] == "2023-10-10"
        assert record["extended_support"]["reported_end_dates"] == []
        assert record["standard_support"]["reported_end_dates"] == []


def test_2016_records_assert_no_esu_program_and_no_post_2027_prediction():
    for suffix in ("STANDARD", "DATACENTER"):
        record = _record(f"{RELEASE_2016}-{suffix}")
        extended_text = _condition_text(record, "extended_support")
        caveats_text = " ".join(record["caveats"])
        assert "No Extended Security Update rows are listed" in extended_text
        assert "remains UNKNOWN" in extended_text
        assert "does not predict what support Microsoft will publish after that boundary" in caveats_text


# ---------------------------------------------------------------------------
# Channel identity grounding and scope limitations
# ---------------------------------------------------------------------------


def test_2012_r2_channel_is_the_grounded_policy_designation_with_an_explicit_limit():
    for suffix in ("STANDARD", "DATACENTER"):
        record = _record(f"{RELEASE_2012}-{suffix}")
        assert record["product"]["channel"] == "Fixed Lifecycle"
        standard_text = _condition_text(record, "standard_support")
        assert "name no servicing channel for this release" in standard_text
        assert "no LTSC or Annual Channel assignment is asserted" in standard_text
        # The Semi-Annual Channel listing is cited only as a negative check.
        sac_source = next(
            source for source in record["source_evidence"] if source["url"] == SAC_LISTING_URL
        )
        assert "channel_scope_limitation" in sac_source["role"]


def test_2016_channel_is_grounded_in_the_release_information_page():
    for suffix in ("STANDARD", "DATACENTER"):
        record = _record(f"{RELEASE_2016}-{suffix}")
        assert record["product"]["channel"] == "LTSC"
        standard_text = _condition_text(record, "standard_support")
        assert "the Long-Term Servicing Channel" in standard_text
        assert "versions 1709 through 20H2" in standard_text
        urls = {source["url"] for source in record["source_evidence"]}
        assert RELEASE_INFO_URL in urls


def test_2016_records_preserve_release_information_page_label_divergences():
    """Pin the two divergent primary-source labelings checked 2026-11-07.

    The cited release information page's table labels the Windows Server 2016
    servicing option "Long-Term Servicing Branch (LTSB)" and lists an
    "Availability date" of "2016-08-02", while the page's channel statement and
    the lifecycle product page remain the recorded bases for the channel and the
    start boundary. Both divergences must stay preserved and unreconciled.
    """
    for suffix in ("STANDARD", "DATACENTER"):
        record = _record(f"{RELEASE_2016}-{suffix}")
        standard_text = _condition_text(record, "standard_support")
        caveats_text = " ".join(record["caveats"])
        # LTSB channel-label divergence preserved next to the LTSC grounding.
        assert '"Long-Term Servicing Branch (LTSB)"' in standard_text
        assert '"the Long-Term Servicing Channel (LTSC)"' in standard_text
        assert "no equivalence asserted between the two labels" in standard_text
        # Availability-date divergence preserved next to the lifecycle Release Date.
        assert '"Availability date" of "2016-08-02"' in standard_text
        assert 'Release Date of "Oct 15, 2016"' in standard_text
        assert "no separate availability event is normalized into any boundary field" in standard_text
        # Recorded boundaries are unchanged by either divergence.
        assert record["standard_support"]["start_date"] == "2016-10-15"
        assert record["standard_support"]["end_date"] == "2022-01-11"
        assert record["product"]["channel"] == "LTSC"
        # Caveats repeat the divergence preservation.
        assert "Long-Term Servicing Branch" in caveats_text
        assert '"2016-08-02"' in caveats_text
        assert "not reconciled" in caveats_text


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_timezone_and_display_notes_are_recorded(record_id: str):
    record = _record(record_id)
    standard_text = _condition_text(record, "standard_support")
    assert "Pacific Time Zone" in standard_text
    assert "no timezone conversion is applied" in standard_text
    if record["product"]["version"] == "2016":
        extended_text = _condition_text(record, "extended_support")
        assert "ISO 8601" in extended_text


# ---------------------------------------------------------------------------
# Sources, provenance, and separation semantics
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_every_source_is_microsoft_learn_https_with_provenance(record_id: str):
    sources = _record(record_id)["source_evidence"]
    assert sources
    for source in sources:
        assert source["publisher"] == "Microsoft"
        assert source["url"].startswith("https://learn.microsoft.com/")
        assert isinstance(source["role"], str) and source["role"].strip()
        assert source["retrieved_at"] == REVIEW_DATE
        assert source["source_revision_date"] == "UNKNOWN" or _is_iso_date(
            source["source_revision_date"]
        )


@pytest.mark.parametrize("record_id", RECORD_IDS)
def test_lifecycle_records_stay_separate_from_host_and_vulnerability_semantics(record_id: str):
    record = _record(record_id)
    for field in INDEPENDENT_UNKNOWN_FIELDS:
        assert record["independent_assessments"][field] == "UNKNOWN"
    assert "vulnerability" not in record
    assert "exploitation" not in record
    caveats_text = " ".join(record["caveats"])
    assert "not evidence of vulnerability" in caveats_text
    assert "do not prove that any host has this OS installed" in caveats_text


def test_a_stale_record_is_still_not_a_security_finding():
    record = deepcopy(_record(f"{RELEASE_2016}-STANDARD"))
    record["standard_support"]["end_date"] = "2020-01-01"
    record["extended_support"]["end_date"] = "2021-01-01"
    assert lifecycle_status_at(record, REVIEW_DATE) == "end_of_support"
    for field in INDEPENDENT_UNKNOWN_FIELDS:
        assert record["independent_assessments"][field] == "UNKNOWN"
    assert "vulnerability" not in record
    assert "exploitation" not in record


# ---------------------------------------------------------------------------
# Batch coverage and the disclosed repository-gate boundary
# ---------------------------------------------------------------------------


def test_windows_server_coverage_batch_is_bounded_and_lists_exactly_its_records():
    coverage = _coverage()
    record_ids = {record["id"] for record in _records()}
    assert len(record_ids) == 4
    assert coverage["schema_version"] == "cds.os-lifecycle-coverage/1"
    assert coverage["record_file"] == SERVER_CATALOG.name
    assert coverage["reviewed_at"] == REVIEW_DATE == _catalog()["reviewed_at"]
    assert coverage["exhaustive_claim"] is False
    covered = {item["record_id"] for item in coverage["covered_records"]}
    assert covered == record_ids
    gaps = coverage["not_yet_represented"]
    gaps_text = "\n".join(gaps)
    assert gaps and all(item.strip() for item in gaps)
    for expected_gap in ("2012", "2019", "2022", "2025", "Semi-Annual", "Essentials", "Foundation"):
        assert expected_gap in gaps_text
    assert any("Debian" in item for item in gaps)
    assert any("macOS" in item for item in gaps)
    assert any("Ubuntu" in item for item in gaps)
    assert "ESU" in coverage["coverage_statement"]


def test_repository_lifecycle_gate_registry_is_pinned():
    """Pin the generalized gate registry so it can only change consciously.

    The repository-wide ``review_knowledge`` lifecycle gate validates every
    batch registered in ``scripts.os_lifecycle.LIFECYCLE_BATCHES`` with its
    coverage partner and per-batch publisher/URL-prefix table, and fails
    closed on unregistered lifecycle files. This batch is one of
    the registered batches; any new batch, publisher, or source prefix must
    extend the registry consciously in the same change.
    """
    assert [batch["lifecycle_path"].name for batch in LIFECYCLE_BATCHES] == [
        "windows_iot_ltsc.v1.yaml",
        "ubuntu_lts.v1.yaml",
        "windows_server_2012r2_2016.v1.yaml",
        "debian_stable_oldstable.v1.yaml",
        "macos.v1.yaml",
        "vxworks.v1.yaml",
        "qnx.v1.yaml",
        "zephyr.v1.yaml",
        "freertos.v1.yaml",
        "windows_desktop.v1.yaml",
        "android.v1.yaml",
        "ios.v1.yaml",
    ]
    server_batch = LIFECYCLE_BATCHES[2]
    assert server_batch["publisher"] == "Microsoft"
    assert server_batch["url_prefixes"] == ("https://learn.microsoft.com/",)
    assert server_batch["coverage_path"].name == "windows_server_2012r2_2016_coverage.v1.yaml"
    debian_batch = LIFECYCLE_BATCHES[3]
    assert debian_batch["publisher"] == "Debian"
    assert debian_batch["url_prefixes"] == ("https://www.debian.org/", "https://wiki.debian.org/")
    assert debian_batch["coverage_path"].name == "debian_stable_oldstable_coverage.v1.yaml"
    macos_batch = LIFECYCLE_BATCHES[4]
    assert macos_batch["publisher"] == "Apple Inc."
    assert macos_batch["url_prefixes"] == ("https://support.apple.com/",)
    assert macos_batch["coverage_path"].name == "macos_coverage.v1.yaml"


def test_windows_iot_batch_remains_untouched_by_the_server_batch():
    iot = load_yaml_text(IOT_CATALOG.read_text(encoding="utf-8"), source=str(IOT_CATALOG))
    assert {record["id"] for record in iot["records"]} == {
        "MS-WINDOWS-10-IOT-ENTERPRISE-LTSC-2021",
        "MS-WINDOWS-11-IOT-ENTERPRISE-LTSC-2024",
    }
    iot_coverage = load_yaml_text(IOT_COVERAGE.read_text(encoding="utf-8"), source=str(IOT_COVERAGE))
    assert iot_coverage["record_file"] == IOT_CATALOG.name
    covered = {item["record_id"] for item in iot_coverage["covered_records"]}
    assert covered == {
        "MS-WINDOWS-10-IOT-ENTERPRISE-LTSC-2021",
        "MS-WINDOWS-11-IOT-ENTERPRISE-LTSC-2024",
    }
    assert not any("SERVER-2012" in record_id or "SERVER-2016" in record_id for record_id in covered)


def test_shared_iot_gate_still_passes_with_the_server_batch_present():
    from scripts.os_lifecycle import validate_os_lifecycle

    assert validate_os_lifecycle(ROOT) == []
