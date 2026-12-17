"""Deterministic validation helpers for versioned vendor OS lifecycle evidence.

This module validates declarative knowledge only. It is not an installed-host
fingerprinter, vulnerability matcher, exploitation detector, compatibility
claim, or runtime interface.
"""
from __future__ import annotations

import errno
import os
import re
import stat
from datetime import date
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

from engine.strict_yaml import load_yaml_text

ROOT = Path(os.path.abspath(__file__)).parents[1]
# Every registered OS-lifecycle batch: the deterministic gate validates each
# catalog with its coverage partner and enforces that batch's publisher and
# source URL prefixes. A lifecycle catalog or coverage file placed in
# knowledge/os_lifecycle/ that is not registered here is a gate finding, so a
# new batch can never silently bypass the repository-wide review.
LIFECYCLE_BATCHES: tuple[dict[str, Any], ...] = (
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/windows_iot_ltsc.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/coverage.v1.yaml"),
        "publisher": "Microsoft",
        "url_prefixes": ("https://learn.microsoft.com/",),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/ubuntu_lts.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/ubuntu_lts_coverage.v1.yaml"),
        "publisher": "Canonical",
        "url_prefixes": (
            "https://ubuntu.com/",
            "https://documentation.ubuntu.com/",
            "https://canonical.com/",
            "https://releases.ubuntu.com/",
        ),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/windows_server_2012r2_2016.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/windows_server_2012r2_2016_coverage.v1.yaml"),
        "publisher": "Microsoft",
        "url_prefixes": ("https://learn.microsoft.com/",),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/debian_stable_oldstable.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/debian_stable_oldstable_coverage.v1.yaml"),
        "publisher": "Debian",
        "url_prefixes": (
            "https://www.debian.org/",
            "https://wiki.debian.org/",
        ),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/macos.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/macos_coverage.v1.yaml"),
        "publisher": "Apple Inc.",
        "url_prefixes": (
            "https://support.apple.com/",
        ),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/vxworks.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/vxworks_coverage.v1.yaml"),
        "publisher": "Wind River",
        "url_prefixes": (
            "https://www.windriver.com/",
        ),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/qnx.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/qnx_coverage.v1.yaml"),
        "publisher": "BlackBerry",
        "url_prefixes": (
            "https://lifecycle.qnx.com/",
            "https://www.qnx.com/",
        ),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/zephyr.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/zephyr_coverage.v1.yaml"),
        "publisher": "Zephyr Project",
        "url_prefixes": (
            "https://docs.zephyrproject.org/",
        ),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/freertos.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/freertos_coverage.v1.yaml"),
        "publisher": "FreeRTOS",
        "url_prefixes": (
            "https://github.com/FreeRTOS/",
        ),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/windows_desktop.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/windows_desktop_coverage.v1.yaml"),
        "publisher": "Microsoft",
        "url_prefixes": (
            "https://learn.microsoft.com/",
        ),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/android.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/android_coverage.v1.yaml"),
        "publisher": "Google",
        "url_prefixes": (
            "https://android-developers.googleblog.com/",
            "https://developer.android.com/",
            "https://source.android.com/",
        ),
    },
    {
        "lifecycle_path": Path("knowledge/os_lifecycle/ios.v1.yaml"),
        "coverage_path": Path("knowledge/os_lifecycle/ios_coverage.v1.yaml"),
        "publisher": "Apple Inc.",
        "url_prefixes": (
            "https://support.apple.com/",
        ),
    },
)
LIFECYCLE_PATH = LIFECYCLE_BATCHES[0]["lifecycle_path"]
COVERAGE_PATH = LIFECYCLE_BATCHES[0]["coverage_path"]
SCHEMA_VERSION = "htm.os-lifecycle/1"
COVERAGE_SCHEMA_VERSION = "htm.os-lifecycle-coverage/1"
MAX_LIFECYCLE_YAML_BYTES = 8 * 1024 * 1024
UNKNOWN_VALUES = {"UNKNOWN", "NEEDS_REVIEW"}
LIFECYCLE_STATES = {
    "mainstream_support", "extended_support", "end_of_support", "unknown", "needs_review"
}
EXTENDED_STATES = {"scheduled", "available", "not_offered", "unknown", "needs_review"}
REQUIRED_IDENTITY = ("vendor", "name", "version", "edition", "channel")
INDEPENDENT_UNKNOWN_FIELDS = (
    "installed_host_fact",
    "vulnerability_applicability",
    "exploitation_status",
    "repository_tested_platform_support",
    "package_set",
)
_ID_RE = re.compile(r"^[A-Z0-9][A-Z0-9-]{2,95}$")


def _is_date(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return False
    return parsed.isoformat() == value


def _date_or_unknown(value: Any) -> bool:
    return _is_date(value) or (isinstance(value, str) and value in UNKNOWN_VALUES)


def _metadata_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int, int]:
    """Return stable identity and mutation metadata for a filesystem entry."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_nlink,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


def _supports_descriptor_relative_reads() -> bool:
    """Whether this platform can anchor directory and file opens without following links."""
    return (
        hasattr(os, "O_DIRECTORY")
        and hasattr(os, "O_NOFOLLOW")
        and os.open in os.supports_dir_fd
        and os.stat in os.supports_dir_fd
        and os.stat in os.supports_follow_symlinks
        and os.listdir in os.supports_fd
    )


def _open_directory_entry(parent_fd: int, name: str, flags: int) -> int:
    """Open a child directory without following a symlink and classify link errors."""
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        # On Linux, O_DIRECTORY | O_NOFOLLOW reports ENOTDIR for a symlink
        # rather than ELOOP. Inspect without following to classify it consistently.
        try:
            entry_info = os.stat(name, dir_fd=parent_fd, follow_symlinks=False)
        except OSError:
            raise
        if stat.S_ISLNK(entry_info.st_mode):
            raise OSError(errno.ELOOP, "symbolic-link directory is not permitted", name) from exc
        raise


def _open_repository_root(root: Path) -> int:
    """Open every absolute repository path component without following symlinks."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory_flags |= getattr(os, "O_CLOEXEC", 0)
    root_fd = os.open(root.anchor, directory_flags)
    try:
        for component in root.parts[1:]:
            child_fd = _open_directory_entry(root_fd, component, directory_flags)
            os.close(root_fd)
            root_fd = child_fd
    except Exception:
        os.close(root_fd)
        raise
    return root_fd


def _open_lifecycle_directory(root: Path) -> tuple[int, int, int]:
    """Open the complete repository/knowledge/lifecycle hierarchy without following links."""
    directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    directory_flags |= getattr(os, "O_CLOEXEC", 0)
    root_fd = _open_repository_root(root)
    try:
        knowledge_fd = _open_directory_entry(root_fd, "knowledge", directory_flags)
    except Exception:
        os.close(root_fd)
        raise
    try:
        lifecycle_fd = _open_directory_entry(knowledge_fd, "os_lifecycle", directory_flags)
    except Exception:
        os.close(knowledge_fd)
        os.close(root_fd)
        raise
    return root_fd, knowledge_fd, lifecycle_fd


def _read_yaml(
    path: Path, *, directory_fd: int
) -> tuple[dict[str, Any] | None, str | None]:
    """Read bounded YAML relative to a pinned directory without following links."""
    name = path.name
    try:
        path_before = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        if stat.S_ISLNK(path_before.st_mode):
            return None, "symbolic-link lifecycle files are not permitted"
        if not stat.S_ISREG(path_before.st_mode):
            return None, "lifecycle YAML entry must be a regular file"
        if path_before.st_nlink != 1:
            return None, "lifecycle YAML entry must not have multiple hard links"

        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
        for flag_name in ("O_NOFOLLOW", "O_NONBLOCK", "O_NOCTTY"):
            flags |= getattr(os, flag_name, 0)
        descriptor = os.open(name, flags, dir_fd=directory_fd)
        try:
            stream = os.fdopen(descriptor, "rb")
        except Exception:
            os.close(descriptor)
            raise

        with stream:
            opened_before = os.fstat(stream.fileno())
            if not stat.S_ISREG(opened_before.st_mode):
                return None, "lifecycle YAML entry must be a regular file"
            if opened_before.st_nlink != 1:
                return None, "lifecycle YAML entry must not have multiple hard links"
            if opened_before.st_size > MAX_LIFECYCLE_YAML_BYTES:
                return None, f"lifecycle YAML exceeds {MAX_LIFECYCLE_YAML_BYTES} byte limit"
            raw = stream.read(MAX_LIFECYCLE_YAML_BYTES + 1)
            if len(raw) > MAX_LIFECYCLE_YAML_BYTES:
                return None, f"lifecycle YAML exceeds {MAX_LIFECYCLE_YAML_BYTES} byte limit"
            opened_after = os.fstat(stream.fileno())
        path_after = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            return None, "symbolic-link lifecycle files are not permitted"
        return None, str(exc)
    except ValueError as exc:
        return None, str(exc)

    if (
        not stat.S_ISREG(path_after.st_mode)
        or _metadata_identity(path_before) != _metadata_identity(opened_before)
        or _metadata_identity(opened_before) != _metadata_identity(opened_after)
        or _metadata_identity(opened_after) != _metadata_identity(path_after)
        or len(raw) != opened_after.st_size
    ):
        return None, "lifecycle YAML path changed while it was read"

    try:
        value = load_yaml_text(raw.decode("utf-8"), source=str(path))
    except (UnicodeError, ValueError, yaml.YAMLError) as exc:
        return None, str(exc)
    if not isinstance(value, dict):
        return None, "YAML root must be a mapping"
    return value, None


def _candidate_dates(section: Mapping[str, Any]) -> list[date]:
    candidates: list[date] = []
    direct = section.get("end_date")
    if _is_date(direct):
        candidates.append(date.fromisoformat(str(direct)))
    reported = section.get("reported_end_dates", [])
    if isinstance(reported, list):
        for item in reported:
            if isinstance(item, dict) and _is_date(item.get("date")):
                candidates.append(date.fromisoformat(item["date"]))
    return sorted(set(candidates))


def lifecycle_status_at(record: Mapping[str, Any], as_of: str) -> str:
    """Derive the vendor product lifecycle stage without inferring host security.

    Conflicting end dates remain NEEDS_REVIEW between the reported boundaries.
    An unknown extended-support start boundary also prevents deriving
    extended_support solely from a passed standard-support end date.
    """
    if not _is_date(as_of):
        return "unknown"
    as_of_date = date.fromisoformat(as_of)
    standard = record.get("standard_support")
    extended = record.get("extended_support")
    if not isinstance(standard, Mapping) or not isinstance(extended, Mapping):
        return "unknown"
    standard_dates = _candidate_dates(standard)
    if not standard_dates:
        return "needs_review"
    if as_of_date <= standard_dates[0]:
        return "mainstream_support"
    if as_of_date <= standard_dates[-1]:
        return "needs_review"

    if extended.get("status") == "not_offered":
        return "end_of_support"
    if extended.get("status") not in {"scheduled", "available"}:
        return "needs_review"

    extended_dates = _candidate_dates(extended)
    if not extended_dates:
        return "needs_review"

    # Do not infer that extended support has started just because the
    # standard-support boundary has passed. The transition needs its own
    # source-backed start boundary. If that boundary is still unknown, retain
    # needs_review until even the latest reported extended end has passed.
    extended_start = extended.get("start_date")
    if not _is_date(extended_start):
        return (
            "needs_review"
            if as_of_date <= extended_dates[-1]
            else "end_of_support"
        )
    if as_of_date < date.fromisoformat(str(extended_start)):
        return "needs_review"
    if as_of_date <= extended_dates[0]:
        return "extended_support"
    if as_of_date <= extended_dates[-1]:
        return "needs_review"
    return "end_of_support"


def select_exact_record(
    records: Sequence[Mapping[str, Any]], identity: Mapping[str, Any]
) -> Mapping[str, Any] | None:
    """Return a record only for a complete exact vendor/product/version/edition/channel.

    Partial identity is deliberately non-matching. This is a data-review
    primitive and is not wired into assessment reports or vulnerability logic.
    """
    values: dict[str, str] = {}
    for field in REQUIRED_IDENTITY:
        value = identity.get(field)
        if not isinstance(value, str) or not value.strip() or value.strip().upper() in UNKNOWN_VALUES:
            return None
        values[field] = value.strip().casefold()

    matches = []
    for record in records:
        product = record.get("product")
        if not isinstance(product, Mapping):
            continue
        if all(
            isinstance(product.get(field), str)
            and product[field].strip().casefold() == expected
            for field, expected in values.items()
        ):
            matches.append(record)
    return matches[0] if len(matches) == 1 else None


def validate_os_lifecycle(root: Path | None = None) -> list[tuple[str, str, str]]:
    """Return (level, code, message) findings for every registered lifecycle batch.

    Each registered batch's catalog is validated with its coverage partner
    under that batch's publisher and source URL prefixes. After the batches,
    the registry itself is checked: a lifecycle catalog or coverage file in
    knowledge/os_lifecycle/ that is not registered is a finding, and record
    ids must be unique across batches. Findings are prefixed with the batch's
    catalog file name.
    """
    # Normalize relative components without resolving symlinks; the final root
    # component is subsequently opened with O_NOFOLLOW.
    root = Path(os.path.abspath(ROOT if root is None else root))
    findings: list[tuple[str, str, str]] = []

    def add(level: str, code: str, message: str) -> None:
        findings.append((level, code, message))

    if not _supports_descriptor_relative_reads():
        add(
            "ERROR",
            "OS_LIFECYCLE_REGISTRY",
            "platform lacks descriptor-relative no-follow filesystem operations; "
            "refusing an unsafe pathname-only lifecycle validation",
        )
        return findings

    try:
        root_fd, knowledge_fd, lifecycle_fd = _open_lifecycle_directory(root)
    except OSError as exc:
        root_is_symlink = False
        if exc.errno in {errno.ELOOP, errno.ENOTDIR}:
            try:
                root_is_symlink = stat.S_ISLNK(root.lstat().st_mode)
            except OSError:
                root_is_symlink = False
        if root_is_symlink:
            add(
                "ERROR",
                "OS_LIFECYCLE_SYMLINK",
                "repository root must not be a symbolic link",
            )
        elif exc.errno == errno.ELOOP:
            add(
                "ERROR",
                "OS_LIFECYCLE_SYMLINK",
                "repository path components, knowledge, and knowledge/os_lifecycle "
                "must not be symbolic links",
            )
        else:
            add(
                "ERROR",
                "OS_LIFECYCLE_REGISTRY",
                f"cannot securely open lifecycle directory hierarchy: {exc}",
            )
        return findings

    try:
        knowledge_entry_before = os.stat(
            "knowledge", dir_fd=root_fd, follow_symlinks=False
        )
        lifecycle_entry_before = os.stat(
            "os_lifecycle", dir_fd=knowledge_fd, follow_symlinks=False
        )
        knowledge_before = os.fstat(knowledge_fd)
        lifecycle_before = os.fstat(lifecycle_fd)

        if (
            not stat.S_ISDIR(knowledge_entry_before.st_mode)
            or not stat.S_ISDIR(lifecycle_entry_before.st_mode)
            or _metadata_identity(knowledge_entry_before)
            != _metadata_identity(knowledge_before)
            or _metadata_identity(lifecycle_entry_before)
            != _metadata_identity(lifecycle_before)
        ):
            add(
                "ERROR",
                "OS_LIFECYCLE_REGISTRY",
                "lifecycle directory hierarchy changed while it was opened",
            )
            return findings

        seen_ids: dict[str, str] = {}
        for batch in LIFECYCLE_BATCHES:
            _validate_lifecycle_batch(
                root, batch, add, seen_ids, directory_fd=lifecycle_fd
            )
        _validate_lifecycle_registry(add, directory_fd=lifecycle_fd)

        knowledge_entry_after = os.stat(
            "knowledge", dir_fd=root_fd, follow_symlinks=False
        )
        lifecycle_entry_after = os.stat(
            "os_lifecycle", dir_fd=knowledge_fd, follow_symlinks=False
        )
        knowledge_after = os.fstat(knowledge_fd)
        lifecycle_after = os.fstat(lifecycle_fd)

        if (
            _metadata_identity(knowledge_entry_before)
            != _metadata_identity(knowledge_entry_after)
            or _metadata_identity(lifecycle_entry_before)
            != _metadata_identity(lifecycle_entry_after)
            or _metadata_identity(knowledge_before)
            != _metadata_identity(knowledge_after)
            or _metadata_identity(lifecycle_before)
            != _metadata_identity(lifecycle_after)
        ):
            add(
                "ERROR",
                "OS_LIFECYCLE_REGISTRY",
                "lifecycle directory hierarchy changed during validation",
            )
    except OSError as exc:
        add(
            "ERROR",
            "OS_LIFECYCLE_REGISTRY",
            f"cannot verify lifecycle directory hierarchy: {exc}",
        )
    finally:
        os.close(lifecycle_fd)
        os.close(knowledge_fd)
        os.close(root_fd)
    return findings


def _validate_lifecycle_registry(
    add: Any, *, directory_fd: int
) -> None:
    """Fail closed on symlinked or unregistered entries in the pinned directory."""
    registered_names = {
        batch[key].name
        for batch in LIFECYCLE_BATCHES
        for key in ("lifecycle_path", "coverage_path")
    }
    try:
        entries = sorted(os.listdir(directory_fd))
    except OSError as exc:
        add("ERROR", "OS_LIFECYCLE_REGISTRY", f"cannot enumerate lifecycle directory: {exc}")
        return
    for name in entries:
        if not name.endswith(".v1.yaml"):
            continue
        try:
            entry_info = os.stat(name, dir_fd=directory_fd, follow_symlinks=False)
        except OSError as exc:
            add("ERROR", "OS_LIFECYCLE_REGISTRY", f"{name}: cannot inspect directory entry: {exc}")
            continue
        if stat.S_ISLNK(entry_info.st_mode):
            add(
                "ERROR",
                "OS_LIFECYCLE_SYMLINK",
                f"{name}: lifecycle catalog or coverage entry must not be a symbolic link",
            )
        elif name not in registered_names:
            add(
                "ERROR",
                "OS_LIFECYCLE_UNREGISTERED_BATCH",
                f"{name}: lifecycle catalog or coverage file is not registered in "
                "scripts/os_lifecycle.py LIFECYCLE_BATCHES",
            )


def _validate_lifecycle_batch(
    root: Path,
    batch: Mapping[str, Any],
    emit: Any,
    seen_ids: dict[str, str],
    *,
    directory_fd: int,
) -> None:
    """Validate one registered lifecycle catalog with its coverage partner."""
    lifecycle_path = root / batch["lifecycle_path"]
    coverage_path = root / batch["coverage_path"]
    batch_label = batch["lifecycle_path"].name

    def add(code: str, message: str, level: str = "ERROR") -> None:
        emit(level, code, f"{batch_label}: {message}")

    for candidate in (lifecycle_path, coverage_path):
        try:
            candidate_info = os.stat(
                candidate.name, dir_fd=directory_fd, follow_symlinks=False
            )
        except FileNotFoundError:
            continue
        except OSError as exc:
            add("OS_LIFECYCLE_REGISTRY", f"cannot inspect {candidate.name}: {exc}")
            return
        if stat.S_ISLNK(candidate_info.st_mode):
            add("OS_LIFECYCLE_SYMLINK", f"{candidate.name} must not be a symbolic link")
            return

    catalog, error = _read_yaml(lifecycle_path, directory_fd=directory_fd)
    if error:
        code = "OS_LIFECYCLE_SYMLINK" if "symbolic-link" in error else "OS_LIFECYCLE_YAML"
        add(code, error)
        return
    if catalog is None:  # defensive: _read_yaml returned no error and no catalog
        add("OS_LIFECYCLE_YAML", "catalog parse returned no record")
        return
    if catalog.get("schema_version") != SCHEMA_VERSION:
        add("OS_LIFECYCLE_SCHEMA", f"schema_version must be {SCHEMA_VERSION!r}")
    review_date = catalog.get("reviewed_at")
    if not _is_date(review_date):
        add("OS_LIFECYCLE_REVIEW_DATE", "reviewed_at must be YYYY-MM-DD")
    records = catalog.get("records")
    if not isinstance(records, list) or not records:
        add("OS_LIFECYCLE_RECORDS", "records must be a non-empty list")
        records = []

    seen: set[str] = set()
    record_ids: set[str] = set()
    for index, record in enumerate(records):
        label = f"records[{index}]"
        if not isinstance(record, dict):
            add("OS_LIFECYCLE_RECORD", f"{label} must be a mapping")
            continue
        record_id = record.get("id")
        if not isinstance(record_id, str) or not _ID_RE.fullmatch(record_id):
            add("OS_LIFECYCLE_ID", f"{label}.id must be a normalized uppercase id")
        elif record_id in seen:
            add("OS_LIFECYCLE_DUPLICATE", f"duplicate lifecycle record id {record_id}")
        else:
            seen.add(record_id)
            record_ids.add(record_id)
            if record_id in seen_ids:
                add(
                    "OS_LIFECYCLE_CROSS_BATCH_DUPLICATE",
                    f"lifecycle record id {record_id} already appears in "
                    f"{seen_ids[record_id]}",
                )
            else:
                seen_ids[record_id] = batch_label

        product = record.get("product")
        if not isinstance(product, dict):
            add("OS_LIFECYCLE_PRODUCT", f"{label}.product must be a mapping")
            product = {}
        for field in REQUIRED_IDENTITY:
            value = product.get(field)
            if not isinstance(value, str) or not value.strip() or value.strip().upper() in UNKNOWN_VALUES:
                add("OS_LIFECYCLE_IDENTITY", f"{label}.product.{field} must be exact and non-unknown")
        for field in ("build", "architecture"):
            value = product.get(field)
            if not isinstance(value, str) or not value.strip():
                add("OS_LIFECYCLE_PRODUCT_FIELD", f"{label}.product.{field} must be explicit or UNKNOWN")
        if product.get("architecture") != "UNKNOWN":
            add("OS_LIFECYCLE_ARCHITECTURE", f"{label}.product.architecture must remain UNKNOWN until sourced")

        if record.get("lifecycle_policy") not in {"fixed_lifecycle", "modern_lifecycle", "continuous_lifecycle", "unknown"}:
            add("OS_LIFECYCLE_POLICY", f"{label}.lifecycle_policy is not a recognized lifecycle policy")
        if record.get("lifecycle_status_at_review") not in LIFECYCLE_STATES:
            add("OS_LIFECYCLE_STATUS", f"{label}.lifecycle_status_at_review is not recognized")
        if not _is_date(record.get("reviewed_at")):
            add("OS_LIFECYCLE_RECORD_REVIEW_DATE", f"{label}.reviewed_at must be YYYY-MM-DD")
        elif review_date != record.get("reviewed_at"):
            add("OS_LIFECYCLE_REVIEW_DATE_MISMATCH", f"{label}.reviewed_at must match catalog reviewed_at")

        sources = record.get("source_evidence")
        declared_source_urls = {
            source.get("url")
            for source in sources
            if isinstance(source, dict) and isinstance(source.get("url"), str)
        } if isinstance(sources, list) else set()

        for section_name in ("standard_support", "extended_support"):
            section = record.get(section_name)
            if not isinstance(section, dict):
                add("OS_LIFECYCLE_SUPPORT_SECTION", f"{label}.{section_name} must be a mapping")
                continue
            for field in ("start_date", "end_date"):
                if not _date_or_unknown(section.get(field)):
                    add("OS_LIFECYCLE_DATE", f"{label}.{section_name}.{field} must be YYYY-MM-DD, UNKNOWN or NEEDS_REVIEW")
            reported = section.get("reported_end_dates", [])
            if not isinstance(reported, list):
                add("OS_LIFECYCLE_REPORTED_DATES", f"{label}.{section_name}.reported_end_dates must be a list")
            else:
                for date_index, item in enumerate(reported):
                    date_label = f"{label}.{section_name}.reported_end_dates[{date_index}]"
                    if not isinstance(item, dict) or not _is_date(item.get("date")):
                        add("OS_LIFECYCLE_REPORTED_DATE", f"{date_label}.date must be YYYY-MM-DD")
                        continue
                    if not isinstance(item.get("statement"), str) or not item["statement"].strip():
                        add("OS_LIFECYCLE_REPORTED_STATEMENT", f"{date_label}.statement is required")
                    source_url = item.get("source_url")
                    if not isinstance(source_url, str) or not source_url.startswith("https://"):
                        add("OS_LIFECYCLE_REPORTED_SOURCE", f"{date_label}.source_url must use HTTPS")
                    if source_url not in declared_source_urls:
                        add(
                            "OS_LIFECYCLE_REPORTED_SOURCE_REF",
                            f"{date_label}.source_url must exactly match a declared source_evidence.url",
                        )
                distinct_reported_dates = {
                    item.get("date")
                    for item in reported
                    if isinstance(item, dict) and _is_date(item.get("date"))
                }
                if (
                    len(distinct_reported_dates) > 1
                    and section.get("end_date") != "NEEDS_REVIEW"
                ):
                    add(
                        "OS_LIFECYCLE_END_DATE_CONFLICT",
                        f"{label}.{section_name}.end_date must be NEEDS_REVIEW when reported end dates disagree",
                    )
            reported_starts = section.get("reported_start_dates", [])
            if not isinstance(reported_starts, list):
                add(
                    "OS_LIFECYCLE_REPORTED_START_DATES",
                    f"{label}.{section_name}.reported_start_dates must be a list",
                )
            else:
                for date_index, item in enumerate(reported_starts):
                    date_label = (
                        f"{label}.{section_name}.reported_start_dates[{date_index}]"
                    )
                    if not isinstance(item, dict) or not _is_date(item.get("date")):
                        add(
                            "OS_LIFECYCLE_REPORTED_START_DATE",
                            f"{date_label}.date must be YYYY-MM-DD",
                        )
                        continue
                    if not isinstance(item.get("statement"), str) or not item["statement"].strip():
                        add(
                            "OS_LIFECYCLE_REPORTED_START_STATEMENT",
                            f"{date_label}.statement is required",
                        )
                    source_url = item.get("source_url")
                    if not isinstance(source_url, str) or not source_url.startswith("https://"):
                        add(
                            "OS_LIFECYCLE_REPORTED_START_SOURCE",
                            f"{date_label}.source_url must use HTTPS",
                        )
                    if source_url not in declared_source_urls:
                        add(
                            "OS_LIFECYCLE_REPORTED_START_SOURCE_REF",
                            f"{date_label}.source_url must exactly match a declared source_evidence.url",
                        )
                distinct_start_dates = {
                    item.get("date")
                    for item in reported_starts
                    if isinstance(item, dict) and _is_date(item.get("date"))
                }
                if (
                    len(distinct_start_dates) > 1
                    and section.get("start_date") != "NEEDS_REVIEW"
                ):
                    add(
                        "OS_LIFECYCLE_START_DATE_CONFLICT",
                        f"{label}.{section_name}.start_date must be NEEDS_REVIEW when reported start dates disagree",
                    )

            if section_name == "extended_support":
                if section.get("status") not in EXTENDED_STATES:
                    add("OS_LIFECYCLE_EXTENDED_STATUS", f"{label}.extended_support.status is not recognized")
                conditions = section.get("conditions")
                if not isinstance(conditions, list) or not conditions or any(
                    not isinstance(item, str) or not item.strip() for item in conditions
                ):
                    add("OS_LIFECYCLE_EXTENDED_CONDITIONS", f"{label}.extended_support.conditions must be non-empty, or explicitly UNKNOWN")

        if not isinstance(sources, list) or not sources:
            add("OS_LIFECYCLE_SOURCES", f"{label}.source_evidence must be a non-empty list")
        else:
            for source_index, source in enumerate(sources):
                source_label = f"{label}.source_evidence[{source_index}]"
                if not isinstance(source, dict):
                    add("OS_LIFECYCLE_SOURCE", f"{source_label} must be a mapping")
                    continue
                if source.get("publisher") != batch["publisher"]:
                    add("OS_LIFECYCLE_PUBLISHER", f"{source_label}.publisher must identify {batch['publisher']}")
                if not isinstance(source.get("url"), str) or not any(
                    source["url"].startswith(prefix) for prefix in batch["url_prefixes"]
                ):
                    add(
                        "OS_LIFECYCLE_SOURCE_URL",
                        f"{source_label}.url must be a checked {batch['publisher']} HTTPS URL",
                    )
                if not isinstance(source.get("role"), str) or not source["role"].strip():
                    add("OS_LIFECYCLE_SOURCE_ROLE", f"{source_label}.role is required")
                if not _date_or_unknown(source.get("source_revision_date")):
                    add("OS_LIFECYCLE_SOURCE_REVISION", f"{source_label}.source_revision_date must be YYYY-MM-DD or UNKNOWN")
                if not _is_date(source.get("retrieved_at")):
                    add("OS_LIFECYCLE_RETRIEVED_AT", f"{source_label}.retrieved_at must be YYYY-MM-DD")

        independent = record.get("independent_assessments")
        if not isinstance(independent, dict):
            add("OS_LIFECYCLE_SEPARATION", f"{label}.independent_assessments must be a mapping")
        else:
            for field in INDEPENDENT_UNKNOWN_FIELDS:
                if independent.get(field) != "UNKNOWN":
                    add("OS_LIFECYCLE_SEPARATION", f"{label}.independent_assessments.{field} must remain UNKNOWN")

        caveats = record.get("caveats")
        if not isinstance(caveats, list) or not caveats or any(
            not isinstance(item, str) or not item.strip() for item in caveats
        ):
            add("OS_LIFECYCLE_CAVEATS", f"{label}.caveats must be a non-empty list of explicit limitations")

        if _is_date(review_date) and record.get("lifecycle_status_at_review") in LIFECYCLE_STATES:
            derived = lifecycle_status_at(record, str(review_date))
            if derived != record.get("lifecycle_status_at_review"):
                add(
                    "OS_LIFECYCLE_STATUS_DERIVATION",
                    f"{label}.lifecycle_status_at_review is {record.get('lifecycle_status_at_review')!r}; "
                    f"source dates support {derived!r} on {review_date}",
                )

    coverage, error = _read_yaml(coverage_path, directory_fd=directory_fd)
    if error:
        code = "OS_LIFECYCLE_SYMLINK" if "symbolic-link" in error else "OS_LIFECYCLE_COVERAGE_YAML"
        add(code, error)
        return
    if coverage is None:  # defensive: _read_yaml returned no error and no coverage
        add("OS_LIFECYCLE_COVERAGE_YAML", "coverage parse returned no record")
        return
    if coverage.get("schema_version") != COVERAGE_SCHEMA_VERSION:
        add("OS_LIFECYCLE_COVERAGE_SCHEMA", f"schema_version must be {COVERAGE_SCHEMA_VERSION!r}")
    if not _is_date(coverage.get("reviewed_at")) or coverage.get("reviewed_at") != review_date:
        add("OS_LIFECYCLE_COVERAGE_DATE", "coverage reviewed_at must match catalog reviewed_at")
    if coverage.get("exhaustive_claim") is not False:
        add("OS_LIFECYCLE_COVERAGE_EXHAUSTIVE", "coverage must explicitly set exhaustive_claim: false")
    if coverage.get("record_file") != batch["lifecycle_path"].name:
        add("OS_LIFECYCLE_COVERAGE_FILE", f"record_file must be {batch['lifecycle_path'].name!r}")
    if not isinstance(coverage.get("coverage_statement"), str) or not coverage["coverage_statement"].strip():
        add("OS_LIFECYCLE_COVERAGE_STATEMENT", "coverage_statement must be explicit and non-empty")
    covered = coverage.get("covered_records")
    if not isinstance(covered, list):
        add("OS_LIFECYCLE_COVERED_RECORDS", "covered_records must be a list")
        covered = []
    covered_ids: list[str] = []
    for index, item in enumerate(covered):
        if not isinstance(item, dict) or not isinstance(item.get("record_id"), str):
            add("OS_LIFECYCLE_COVERED_RECORD", f"covered_records[{index}] must name a record_id")
            continue
        covered_ids.append(item["record_id"])
        if item["record_id"] not in record_ids:
            add("OS_LIFECYCLE_COVERED_UNKNOWN", f"coverage references unknown lifecycle id {item['record_id']!r}")
    if len(covered_ids) != len(set(covered_ids)):
        add("OS_LIFECYCLE_COVERED_DUPLICATE", "coverage contains duplicate record ids")
    if set(covered_ids) != record_ids:
        add("OS_LIFECYCLE_COVERAGE_MISMATCH", "coverage must list exactly the lifecycle records in this batch")
    outside = coverage.get("not_yet_represented")
    if not isinstance(outside, list) or not outside or any(
        not isinstance(item, str) or not item.strip() for item in outside
    ):
        add("OS_LIFECYCLE_COVERAGE_GAPS", "not_yet_represented must enumerate remaining unrepresented OS scopes")


__all__ = [
    "INDEPENDENT_UNKNOWN_FIELDS",
    "LIFECYCLE_BATCHES",
    "LIFECYCLE_STATES",
    "ROOT",
    "lifecycle_status_at",
    "select_exact_record",
    "validate_os_lifecycle",
]
