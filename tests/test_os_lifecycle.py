from __future__ import annotations

import os
from copy import deepcopy
from pathlib import Path

import pytest
import yaml

from scripts import os_lifecycle
from scripts.os_lifecycle import (
    INDEPENDENT_UNKNOWN_FIELDS,
    lifecycle_status_at,
    select_exact_record,
    validate_os_lifecycle,
)

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / "knowledge" / "os_lifecycle" / "windows_iot_ltsc.v1.yaml"


def _catalog() -> dict:
    return yaml.safe_load(CATALOG.read_text(encoding="utf-8"))


def _identity(record: dict) -> dict:
    product = record["product"]
    return {field: product[field] for field in ("vendor", "name", "version", "edition", "channel")}


def _write_catalog(root: Path, catalog: dict) -> Path:
    target = root / "knowledge" / "os_lifecycle"
    target.mkdir(parents=True)
    (target / "windows_iot_ltsc.v1.yaml").write_text(
        yaml.safe_dump(catalog, sort_keys=False), encoding="utf-8"
    )
    # The gate validates every registered batch, so isolated
    # trees under test carry all registered batch files verbatim; only the
    # IoT catalog is replaced with the caller's (possibly mutated) copy.
    source_dir = ROOT / "knowledge" / "os_lifecycle"
    for name in (
        "coverage.v1.yaml",
        "ubuntu_lts.v1.yaml",
        "ubuntu_lts_coverage.v1.yaml",
        "windows_server_2012r2_2016.v1.yaml",
        "windows_server_2012r2_2016_coverage.v1.yaml",
        "debian_stable_oldstable.v1.yaml",
        "debian_stable_oldstable_coverage.v1.yaml",
    ):
        (target / name).write_text(
            (source_dir / name).read_text(encoding="utf-8"), encoding="utf-8"
        )
    return root


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_os_lifecycle_catalog_passes_deterministic_validation():
    assert validate_os_lifecycle(ROOT) == []


def _write_real_tree(root: Path) -> Path:
    target = root / "knowledge" / "os_lifecycle"
    target.mkdir(parents=True)
    source_dir = ROOT / "knowledge" / "os_lifecycle"
    for path in sorted(source_dir.glob("*.v1.yaml")):
        (target / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    return root


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_read_yaml_rejects_files_over_the_configured_size_limit(tmp_path):
    lifecycle_dir = tmp_path / "knowledge" / "os_lifecycle"
    lifecycle_dir.mkdir(parents=True)
    oversized = lifecycle_dir / "oversized.v1.yaml"
    with oversized.open("wb") as stream:
        stream.truncate(os_lifecycle.MAX_LIFECYCLE_YAML_BYTES + 1)

    root_fd, knowledge_fd, directory_fd = os_lifecycle._open_lifecycle_directory(tmp_path)
    try:
        value, error = os_lifecycle._read_yaml(oversized, directory_fd=directory_fd)
    finally:
        os.close(directory_fd)
        os.close(knowledge_fd)
        os.close(root_fd)

    assert value is None
    assert error is not None
    assert "byte limit" in error


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_validator_rejects_a_symlinked_repository_parent(tmp_path, monkeypatch):
    actual_root = _write_real_tree(tmp_path / "actual-parent" / "repository")
    linked_parent = tmp_path / "repository-parent-link"
    linked_parent.symlink_to(actual_root.parent, target_is_directory=True)
    linked_root = linked_parent / actual_root.name

    def unexpected_yaml_read(*_args, **_kwargs):
        pytest.fail("validator must reject a root-parent symlink before reading YAML")

    monkeypatch.setattr(os_lifecycle, "_read_yaml", unexpected_yaml_read)
    findings = validate_os_lifecycle(linked_root)

    assert any(
        code == "OS_LIFECYCLE_SYMLINK"
        and "repository path components" in message
        for _level, code, message in findings
    )


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_validator_rejects_a_symlinked_repository_root(tmp_path, monkeypatch):
    actual_root = _write_real_tree(tmp_path / "actual-repository")
    linked_root = tmp_path / "repository-link"
    linked_root.symlink_to(actual_root, target_is_directory=True)

    def unexpected_yaml_read(*_args, **_kwargs):
        pytest.fail("validator must reject the root symlink before reading YAML")

    monkeypatch.setattr(os_lifecycle, "_read_yaml", unexpected_yaml_read)
    findings = validate_os_lifecycle(linked_root)

    assert any(
        code == "OS_LIFECYCLE_SYMLINK" and "repository root" in message
        for _level, code, message in findings
    )


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_validator_rejects_a_registered_catalog_replaced_with_a_hard_link(tmp_path):
    root = _write_real_tree(tmp_path)
    lifecycle_dir = root / "knowledge" / "os_lifecycle"
    iot_catalog = lifecycle_dir / "windows_iot_ltsc.v1.yaml"
    ubuntu_catalog = lifecycle_dir / "ubuntu_lts.v1.yaml"
    iot_catalog.unlink()
    os.link(ubuntu_catalog, iot_catalog)

    findings = validate_os_lifecycle(root)

    assert any(
        code == "OS_LIFECYCLE_YAML"
        and iot_catalog.name in message
        and "hard links" in message
        for _level, code, message in findings
    )


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_read_yaml_rejects_a_symlink_swapped_in_after_lstat(tmp_path, monkeypatch):
    root = _write_real_tree(tmp_path)
    lifecycle_dir = root / "knowledge" / "os_lifecycle"
    registered = lifecycle_dir / "windows_iot_ltsc.v1.yaml"
    target = lifecycle_dir / "ubuntu_lts.v1.yaml"
    original_open = os.open
    swapped = False

    def swap_before_open(path, flags, *args, **kwargs):
        nonlocal swapped
        if path == registered.name and kwargs.get("dir_fd") is not None and not swapped:
            registered.unlink()
            registered.symlink_to(target)
            swapped = True
        return original_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", swap_before_open)
    # Patching os.open breaks the identity check os.open in os.supports_dir_fd,
    # so the validator would otherwise (correctly) fail closed before reaching
    # the simulated race. Pin the capability predicate for this test only.
    monkeypatch.setattr(
        os_lifecycle, "_supports_descriptor_relative_reads", lambda: True
    )
    findings = validate_os_lifecycle(root)

    assert swapped
    assert any(
        code == "OS_LIFECYCLE_SYMLINK" and registered.name in message
        for _level, code, message in findings
    )


def test_validator_fails_closed_without_descriptor_relative_no_follow_support(
    tmp_path, monkeypatch
):
    def unexpected_open(_root):
        pytest.fail("unsupported platforms must not use pathname-only directory access")

    def unexpected_yaml_read(*_args, **_kwargs):
        pytest.fail("unsupported platforms must not read lifecycle YAML")

    monkeypatch.setattr(os_lifecycle, "_supports_descriptor_relative_reads", lambda: False)
    monkeypatch.setattr(os_lifecycle, "_open_lifecycle_directory", unexpected_open)
    monkeypatch.setattr(os_lifecycle, "_read_yaml", unexpected_yaml_read)

    findings = validate_os_lifecycle(tmp_path)

    assert any(
        code == "OS_LIFECYCLE_REGISTRY"
        and "refusing an unsafe pathname-only" in message
        for _level, code, message in findings
    )


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_gate_rejects_an_unregistered_symlink_to_a_registered_catalog(tmp_path):
    root = _write_real_tree(tmp_path)
    lifecycle_dir = root / "knowledge" / "os_lifecycle"
    registered = lifecycle_dir / "windows_iot_ltsc.v1.yaml"
    (lifecycle_dir / "STRAY.v1.yaml").symlink_to(registered)
    findings = validate_os_lifecycle(root)
    assert any(code == "OS_LIFECYCLE_SYMLINK" and "STRAY.v1.yaml" in message
        for _level, code, message in findings)


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_gate_rejects_a_symlinked_knowledge_parent_before_reading_batches(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    real_knowledge = tmp_path / "real-knowledge"
    lifecycle_dir = real_knowledge / "os_lifecycle"
    lifecycle_dir.mkdir(parents=True)
    source_dir = ROOT / "knowledge" / "os_lifecycle"
    for path in sorted(source_dir.glob("*.v1.yaml")):
        (lifecycle_dir / path.name).write_text(path.read_text(encoding="utf-8"), encoding="utf-8")
    root.mkdir()
    (root / "knowledge").symlink_to(real_knowledge, target_is_directory=True)

    def unexpected_yaml_read(*_args, **_kwargs):
        pytest.fail("validator must reject the parent symlink before reading YAML")

    monkeypatch.setattr(os_lifecycle, "_read_yaml", unexpected_yaml_read)
    findings = validate_os_lifecycle(root)
    assert any(code == "OS_LIFECYCLE_SYMLINK" and "knowledge" in message
        for _level, code, message in findings)


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
@pytest.mark.parametrize("component", ["knowledge", "os_lifecycle"])
def test_gate_detects_directory_replacement_after_opening_descriptor(
    tmp_path, monkeypatch, component
):
    root = _write_real_tree(tmp_path)
    knowledge = root / "knowledge"
    lifecycle_dir = knowledge / "os_lifecycle"
    redirect = tmp_path / f"redirect-{component}"
    redirect.mkdir()
    original_open = os.open
    replaced = False

    def replace_after_open(path, flags, *args, **kwargs):
        nonlocal replaced
        descriptor = original_open(path, flags, *args, **kwargs)
        if path == component and kwargs.get("dir_fd") is not None and not replaced:
            if component == "knowledge":
                knowledge.rename(root / "knowledge.original")
                knowledge.symlink_to(redirect, target_is_directory=True)
            else:
                lifecycle_dir.rename(knowledge / "os_lifecycle.original")
                lifecycle_dir.symlink_to(redirect, target_is_directory=True)
            replaced = True
        return descriptor

    def unexpected_yaml_read(*_args, **_kwargs):
        pytest.fail("validator must detect directory replacement before reading YAML")

    monkeypatch.setattr(os, "open", replace_after_open)
    # Same identity-check caveat as the symlink-swap test above: pin the
    # capability predicate so the descriptor-relative path is exercised.
    monkeypatch.setattr(
        os_lifecycle, "_supports_descriptor_relative_reads", lambda: True
    )
    monkeypatch.setattr(os_lifecycle, "_read_yaml", unexpected_yaml_read)
    findings = validate_os_lifecycle(root)
    assert replaced
    assert any(code == "OS_LIFECYCLE_REGISTRY" and "changed while it was opened" in message
        for _level, code, message in findings)


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_read_yaml_rejects_a_file_that_grows_after_initial_stat(tmp_path, monkeypatch):
    lifecycle_dir = tmp_path / "knowledge" / "os_lifecycle"
    lifecycle_dir.mkdir(parents=True)
    oversized = lifecycle_dir / "growing.v1.yaml"
    oversized.write_text("schema_version: test\n", encoding="utf-8")

    root_fd, knowledge_fd, directory_fd = os_lifecycle._open_lifecycle_directory(tmp_path)
    original_fstat = os.fstat
    grew = False

    def grow_after_initial_stat(descriptor):
        nonlocal grew
        metadata = original_fstat(descriptor)
        if not grew:
            append_fd = os.open(
                oversized.name,
                os.O_WRONLY | os.O_APPEND,
                dir_fd=directory_fd,
            )
            try:
                os.ftruncate(
                    append_fd, os_lifecycle.MAX_LIFECYCLE_YAML_BYTES + 1
                )
            finally:
                os.close(append_fd)
            grew = True
        return metadata

    monkeypatch.setattr(os, "fstat", grow_after_initial_stat)
    try:
        value, error = os_lifecycle._read_yaml(
            oversized, directory_fd=directory_fd
        )
    finally:
        os.close(directory_fd)
        os.close(knowledge_fd)
        os.close(root_fd)

    assert grew
    assert value is None
    assert error is not None
    assert "byte limit" in error


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_gate_detects_lifecycle_directory_replacement_during_validation(
    tmp_path, monkeypatch
):
    root = _write_real_tree(tmp_path)
    knowledge = root / "knowledge"
    lifecycle_dir = knowledge / "os_lifecycle"
    redirect = tmp_path / "replacement-target"
    redirect.mkdir()
    original_read = os_lifecycle._read_yaml
    replaced = False

    def replace_after_first_read(path, *, directory_fd):
        nonlocal replaced
        result = original_read(path, directory_fd=directory_fd)
        if not replaced:
            lifecycle_dir.rename(knowledge / "os_lifecycle.original")
            lifecycle_dir.symlink_to(redirect, target_is_directory=True)
            replaced = True
        return result

    monkeypatch.setattr(os_lifecycle, "_read_yaml", replace_after_first_read)
    findings = validate_os_lifecycle(root)

    assert replaced
    assert any(
        code == "OS_LIFECYCLE_REGISTRY"
        and "changed during validation" in message
        for _level, code, message in findings
    )


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_gate_rejects_a_symlinked_lifecycle_directory_before_reading_batches(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    knowledge = root / "knowledge"
    knowledge.mkdir(parents=True)
    external_target = tmp_path / "external-os-lifecycle"
    source = ROOT / "knowledge" / "os_lifecycle"
    external_target.symlink_to(source, target_is_directory=True)
    (knowledge / "os_lifecycle").symlink_to(external_target, target_is_directory=True)

    def unexpected_yaml_read(*_args, **_kwargs):
        pytest.fail("validator must reject the directory symlink before reading YAML")

    monkeypatch.setattr(os_lifecycle, "_read_yaml", unexpected_yaml_read)
    findings = validate_os_lifecycle(root)
    assert any(code == "OS_LIFECYCLE_SYMLINK" and "knowledge/os_lifecycle" in message
        for _level, code, message in findings)


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_gate_rejects_a_registered_catalog_replaced_with_a_symlink(tmp_path):
    root = _write_real_tree(tmp_path)
    lifecycle_dir = root / "knowledge" / "os_lifecycle"
    registered = lifecycle_dir / "windows_iot_ltsc.v1.yaml"
    target = lifecycle_dir / "ubuntu_lts.v1.yaml"
    registered.unlink()
    registered.symlink_to(target)
    findings = validate_os_lifecycle(root)
    assert any(code == "OS_LIFECYCLE_SYMLINK" and "windows_iot_ltsc.v1.yaml" in message
        for _level, code, message in findings)


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_gate_catches_a_mutation_outside_the_iot_batch(tmp_path):
    """Gate acceptance: the repository-wide gate must fail on a defect
    reintroduced into a lifecycle batch other than the one it was born with."""
    root = _write_real_tree(tmp_path)
    ubuntu_path = root / "knowledge" / "os_lifecycle" / "ubuntu_lts.v1.yaml"
    catalog = yaml.safe_load(ubuntu_path.read_text(encoding="utf-8"))
    catalog["reviewed_at"] = "not-a-date"
    ubuntu_path.write_text(yaml.safe_dump(catalog, sort_keys=False), encoding="utf-8")
    findings = validate_os_lifecycle(root)
    assert any(
        code == "OS_LIFECYCLE_REVIEW_DATE" and "ubuntu_lts.v1.yaml" in message
        for _level, code, message in findings
    )


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_gate_rejects_an_unregistered_lifecycle_batch_file(tmp_path):
    """A lifecycle catalog dropped into the knowledge directory without a
    registry entry must fail the gate instead of silently bypassing it."""
    root = _write_real_tree(tmp_path)
    stray = root / "knowledge" / "os_lifecycle" / "MS-EXAMPLE-OS.v1.yaml"
    stray.write_text("schema_version: cds.os-lifecycle/1\n", encoding="utf-8")
    codes = {code for _level, code, _message in validate_os_lifecycle(root)}
    assert "OS_LIFECYCLE_UNREGISTERED_BATCH" in codes


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_gate_rejects_a_record_id_reused_across_batches(tmp_path):
    """Record ids must be unique across registered batches: a duplicated id
    would make cross-batch exact-identity selection ambiguous."""
    root = _write_real_tree(tmp_path)
    ubuntu_path = root / "knowledge" / "os_lifecycle" / "ubuntu_lts.v1.yaml"
    catalog = yaml.safe_load(ubuntu_path.read_text(encoding="utf-8"))
    iot_ids = {
        record["id"]
        for record in yaml.safe_load(
            (root / "knowledge" / "os_lifecycle" / "windows_iot_ltsc.v1.yaml")
            .read_text(encoding="utf-8")
        )["records"]
    }
    catalog["records"][0]["id"] = sorted(iot_ids)[0]
    ubuntu_path.write_text(yaml.safe_dump(catalog, sort_keys=False), encoding="utf-8")
    findings = validate_os_lifecycle(root)
    assert any(
        code == "OS_LIFECYCLE_CROSS_BATCH_DUPLICATE" and "ubuntu_lts.v1.yaml" in message
        for _level, code, message in findings
    )


def test_exact_iot_ltsc_release_identity_is_required_for_a_record_match():
    catalog = _catalog()
    record = catalog["records"][0]
    assert select_exact_record(catalog["records"], _identity(record)) is record

    for missing in ("version", "edition", "channel"):
        partial = _identity(record)
        partial.pop(missing)
        assert select_exact_record(catalog["records"], partial) is None

    unknown = _identity(record)
    unknown["version"] = "UNKNOWN"
    assert select_exact_record(catalog["records"], unknown) is None


def test_lifecycle_status_does_not_promote_end_of_support_to_vulnerability_or_exploitation():
    record = deepcopy(_catalog()["records"][0])
    record["standard_support"]["end_date"] = "2020-01-01"
    record["standard_support"]["reported_end_dates"] = []
    record["extended_support"]["end_date"] = "2021-01-01"
    record["extended_support"]["reported_end_dates"] = []

    assert lifecycle_status_at(record, "2026-11-07") == "end_of_support"
    assert set(INDEPENDENT_UNKNOWN_FIELDS) <= set(record["independent_assessments"])
    assert all(record["independent_assessments"][field] == "UNKNOWN" for field in INDEPENDENT_UNKNOWN_FIELDS)
    assert "vulnerability" not in record
    assert "exploitation" not in record


def test_disagreeing_microsoft_end_dates_remain_needs_review_without_guessing():
    records = _catalog()["records"]
    windows_10 = next(item for item in records if "WINDOWS-10" in item["id"])
    windows_11 = next(item for item in records if "WINDOWS-11" in item["id"])
    assert windows_10["standard_support"]["end_date"] == "NEEDS_REVIEW"
    assert windows_10["extended_support"]["end_date"] == "NEEDS_REVIEW"
    assert windows_11["standard_support"]["end_date"] == "NEEDS_REVIEW"
    assert windows_11["extended_support"]["end_date"] == "NEEDS_REVIEW"
    assert len(windows_10["standard_support"]["reported_end_dates"]) == 2
    assert len(windows_10["extended_support"]["reported_end_dates"]) == 2
    assert len(windows_11["standard_support"]["reported_end_dates"]) == 2
    assert len(windows_11["extended_support"]["reported_end_dates"]) == 2

    windows_11_standard = windows_11["standard_support"]["reported_end_dates"]
    assert {item["date"] for item in windows_11_standard} == {"2029-10-09", "2029-10-10"}
    release_info_url = (
        "https://learn.microsoft.com/en-us/windows/release-health/"
        "windows11-release-information"
    )
    assert any(item["source_url"] == release_info_url for item in windows_11_standard)
    assert any(source["url"] == release_info_url for source in windows_11["source_evidence"])
    assert windows_11["lifecycle_status_at_review"] == "mainstream_support"
    assert lifecycle_status_at(windows_11, "2026-11-07") == "mainstream_support"
    assert any(
        "only Windows 11 IoT Enterprise LTSC 2024 has extended support" in item
        for item in windows_11["extended_support"]["conditions"]
    )


@pytest.mark.parametrize(
    ("record_id", "section_name"),
    [
        ("MS-WINDOWS-10-IOT-ENTERPRISE-LTSC-2021", "standard_support"),
        ("MS-WINDOWS-10-IOT-ENTERPRISE-LTSC-2021", "extended_support"),
        ("MS-WINDOWS-11-IOT-ENTERPRISE-LTSC-2024", "standard_support"),
        ("MS-WINDOWS-11-IOT-ENTERPRISE-LTSC-2024", "extended_support"),
    ],
)
@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_validator_rejects_a_selected_end_date_when_reported_dates_conflict(
    tmp_path, record_id: str, section_name: str
):
    catalog = _catalog()
    record = next(item for item in catalog["records"] if item["id"] == record_id)
    section = record[section_name]
    assert len({item["date"] for item in section["reported_end_dates"]}) > 1
    section["end_date"] = section["reported_end_dates"][0]["date"]

    codes = {
        code for _level, code, _message
        in validate_os_lifecycle(_write_catalog(tmp_path, catalog))
    }
    assert "OS_LIFECYCLE_END_DATE_CONFLICT" in codes


@pytest.mark.parametrize(
    "bad_source_url",
    [None, "https://learn.microsoft.com/en-us/lifecycle/not-a-declared-source"],
)
@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_validator_rejects_missing_or_undeclared_reported_date_source_urls(
    tmp_path, bad_source_url: str | None
):
    catalog = _catalog()
    reported = catalog["records"][1]["standard_support"]["reported_end_dates"][0]
    if bad_source_url is None:
        reported.pop("source_url")
    else:
        reported["source_url"] = bad_source_url

    codes = {
        code for _level, code, _message
        in validate_os_lifecycle(_write_catalog(tmp_path, catalog))
    }
    assert "OS_LIFECYCLE_REPORTED_SOURCE_REF" in codes


@pytest.mark.parametrize(
    ("record_id", "after_standard_support"),
    [
        ("MS-WINDOWS-10-IOT-ENTERPRISE-LTSC-2021", "2027-01-14"),
        ("MS-WINDOWS-11-IOT-ENTERPRISE-LTSC-2024", "2029-10-11"),
    ],
)
def test_unknown_extended_start_boundary_does_not_imply_extended_support(
    record_id: str, after_standard_support: str
):
    record = next(
        item for item in _catalog()["records"] if item["id"] == record_id
    )
    assert record["extended_support"]["start_date"] == "UNKNOWN"
    assert lifecycle_status_at(record, after_standard_support) == "needs_review"


def test_architecture_host_installation_and_repository_test_support_stay_unknown():
    for record in _catalog()["records"]:
        assert record["product"]["architecture"] == "UNKNOWN"
        for field in INDEPENDENT_UNKNOWN_FIELDS:
            assert record["independent_assessments"][field] == "UNKNOWN"


def test_coverage_is_limited_to_the_two_records_added():
    catalog = _catalog()
    coverage_path = ROOT / "knowledge" / "os_lifecycle" / "coverage.v1.yaml"
    coverage = yaml.safe_load(coverage_path.read_text(encoding="utf-8"))
    record_ids = {item["id"] for item in catalog["records"]}
    covered_ids = {item["record_id"] for item in coverage["covered_records"]}
    assert record_ids == covered_ids
    assert coverage["exhaustive_claim"] is False
    assert coverage["not_yet_represented"]
    assert any("Windows Server" in item for item in coverage["not_yet_represented"])
    assert any("Ubuntu" in item for item in coverage["not_yet_represented"])
    assert any("Debian" in item for item in coverage["not_yet_represented"])
    assert any("macOS" in item for item in coverage["not_yet_represented"])


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_validator_rejects_a_lifecycle_date_that_is_not_iso_8601(tmp_path):
    catalog = _catalog()
    catalog["records"][0]["standard_support"]["start_date"] = "11/16/2021"
    codes = {
        code for _level, code, _message
        in validate_os_lifecycle(_write_catalog(tmp_path, catalog))
    }
    assert "OS_LIFECYCLE_DATE" in codes


def test_shared_knowledge_review_invokes_the_os_lifecycle_gate(monkeypatch):
    reviewer = pytest.importorskip("scripts.review_knowledge")

    monkeypatch.setattr(
        reviewer,
        "validate_os_lifecycle",
        lambda _root: [("ERROR", "OS_LIFECYCLE_TEST_GATE", "synthetic reviewer probe")],
    )
    findings = []
    reviewer._os_lifecycle_reviewer(findings)
    assert any(item.code == "OS_LIFECYCLE_TEST_GATE" for item in findings)


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_validator_default_root_does_not_resolve_a_symlink(tmp_path, monkeypatch):
    actual_root = _write_real_tree(tmp_path / "actual-repository")
    linked_root = tmp_path / "repository-link"
    linked_root.symlink_to(actual_root, target_is_directory=True)
    monkeypatch.setattr(os_lifecycle, "ROOT", linked_root)

    findings = validate_os_lifecycle()

    assert any(
        code == "OS_LIFECYCLE_SYMLINK" and "repository root" in message
        for _level, code, message in findings
    )


@pytest.mark.skipif(
    not os_lifecycle._supports_descriptor_relative_reads(),
    reason="requires descriptor-relative no-follow filesystem support",
)
def test_shared_knowledge_review_preserves_a_symlinked_repository_root(tmp_path, monkeypatch):
    reviewer = pytest.importorskip("scripts.review_knowledge")
    linked_root = tmp_path / "repository-link"
    linked_root.symlink_to(ROOT, target_is_directory=True)

    monkeypatch.setattr(reviewer, "_source_reviewer", lambda _findings: {})
    monkeypatch.setattr(reviewer, "_review_cve_records", lambda _findings, _registry: set())
    for name in (
        "_protocol_reviewer",
        "_coverage_reviewer",
        "_product_reviewer",
        "_advisory_reviewer",
        "_threat_reviewer",
        "_predicate_reviewer",
        "_safety_reviewer",
        "_cross_reference_reviewer",
    ):
        monkeypatch.setattr(reviewer, name, lambda _findings, *_args: None)

    findings = reviewer.run_review(linked_root)

    assert any(
        item.code == "OS_LIFECYCLE_SYMLINK"
        and "repository root" in item.message
        for item in findings
    )
