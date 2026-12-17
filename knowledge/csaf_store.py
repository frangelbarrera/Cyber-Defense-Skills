"""Append-only local revision store for imported CSAF advisories.

The store is content-addressed. A per-advisory exclusive lock prevents
concurrent writers from accepting conflicting content under one version.
Opaque CSAF versions are never sorted or interpreted as newer/older.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, cast
from urllib.parse import urlsplit

from knowledge.csaf import (
    CSAF_MAX_SOURCE_BYTES,
    IMPORT_FORMAT,
    CSAFImportError,
    import_csaf_document,
    load_csaf_json_bytes,
    serialize_csaf_import,
)


def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def _sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _unique_store_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CSAFImportError(f"duplicate JSON object key in stored revision: {key}")
        result[key] = value
    return result


def _reject_store_json_constant(value: str) -> None:
    raise CSAFImportError(f"non-standard JSON constant in stored revision: {value}")


def _revision_metadata_sha256(metadata: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in metadata.items() if key != "metadata_sha256"}
    return _sha256(_canonical_json(unsigned))


def _verify_revision_metadata_digest(metadata: dict[str, Any], path: Path) -> bool:
    if "metadata_integrity_version" not in metadata:
        if "metadata_sha256" in metadata:
            raise CSAFImportError(f"stored revision metadata integrity version is missing: {path}")
        return False
    version = metadata.get("metadata_integrity_version")
    if isinstance(version, bool) or not isinstance(version, int) or version != 1:
        raise CSAFImportError(f"stored revision metadata integrity version is unsupported: {path}")
    if "metadata_sha256" not in metadata:
        raise CSAFImportError(f"stored revision metadata digest is missing: {path}")
    supplied = metadata.get("metadata_sha256")
    if (
        not isinstance(supplied, str)
        or len(supplied) != 64
        or any(char not in "0123456789abcdef" for char in supplied)
    ):
        raise CSAFImportError(f"stored revision metadata SHA-256 is invalid: {path}")
    actual = _revision_metadata_sha256(metadata)
    if supplied != actual:
        raise CSAFImportError(f"stored revision metadata digest mismatch: {path}")
    return True


def _revision_identity(imported: dict[str, Any]) -> tuple[str, str, str]:
    publisher = imported.get("publisher")
    tracking = imported.get("tracking")
    if not isinstance(publisher, dict) or not isinstance(tracking, dict):
        raise CSAFImportError("imported publisher and tracking must be objects")
    namespace = publisher.get("namespace")
    advisory_id = imported.get("advisory_id")
    version = tracking.get("version")
    for label, value in (
        ("publisher.namespace", namespace),
        ("advisory_id", advisory_id),
        ("tracking.version", version),
    ):
        if not isinstance(value, str) or not value.strip():
            raise CSAFImportError(f"{label} must be a non-empty string for revision storage")
    namespace = cast(str, namespace)
    version = cast(str, version)
    identity_bytes = _canonical_json([namespace, advisory_id])
    return _sha256(identity_bytes), namespace, version


@contextmanager
def _exclusive_advisory_lock(root: Path, identity_digest: str) -> Iterator[None]:
    lock_dir = root / f".{identity_digest}.lock"
    try:
        lock_dir.mkdir()
    except FileExistsError as exc:
        raise CSAFImportError(
            f"revision store is locked for advisory identity {identity_digest}; "
            "if no writer is active, inspect and remove the stale lock directory manually"
        ) from exc
    try:
        (lock_dir / "owner.pid").write_text(str(os.getpid()), encoding="ascii")
        yield
    finally:
        try:
            (lock_dir / "owner.pid").unlink(missing_ok=True)
            lock_dir.rmdir()
        except OSError as exc:
            raise CSAFImportError(f"could not release CSAF revision lock {lock_dir}: {exc}") from exc


def _read_stored_revision(path: Path, expected_identity: str) -> dict[str, Any]:
    if path.is_symlink():
        raise CSAFImportError(f"stored revision must not be a symbolic link: {path}")
    try:
        record = json.loads(
            path.read_text(encoding="utf-8"),
            object_pairs_hook=_unique_store_object,
            parse_constant=_reject_store_json_constant,
        )
    except (OSError, UnicodeError, json.JSONDecodeError, ValueError) as exc:
        raise CSAFImportError(f"cannot verify existing stored revision {path}: {exc}") from exc
    if not isinstance(record, dict) or record.get("import_format") != IMPORT_FORMAT:
        raise CSAFImportError(f"unrecognized stored revision format: {path}")
    metadata = record.get("revision_store")
    if not isinstance(metadata, dict) or metadata.get("identity_sha256") != expected_identity:
        raise CSAFImportError(f"stored revision identity metadata is invalid: {path}")
    _verify_revision_metadata_digest(metadata, path)
    source = record.get("source_document")
    if not isinstance(source, dict):
        raise CSAFImportError(f"stored revision has no source_document: {path}")
    actual_digest = _sha256(_canonical_json(source))
    if metadata.get("source_sha256") != actual_digest or path.stem != actual_digest:
        raise CSAFImportError(f"stored revision content digest mismatch: {path}")
    try:
        canonical_import = import_csaf_document(source)
    except CSAFImportError as exc:
        raise CSAFImportError(f"stored source document no longer validates: {path}: {exc}") from exc
    stored_import = {key: value for key, value in record.items() if key != "revision_store"}
    if serialize_csaf_import(stored_import) != serialize_csaf_import(canonical_import):
        raise CSAFImportError(f"stored indexed data does not match its source document: {path}")
    canonical_identity, canonical_namespace, canonical_version = _revision_identity(canonical_import)
    if (
        canonical_identity != expected_identity
        or canonical_namespace != metadata.get("publisher_namespace")
        or canonical_version != metadata.get("version")
        or metadata.get("revision_policy") != "append_only_opaque_version_no_latest_inference"
    ):
        raise CSAFImportError(f"stored revision metadata does not match source document: {path}")

    if "source_capture" in metadata:
        capture = metadata["source_capture"]
        if not isinstance(capture, dict):
            raise CSAFImportError(f"stored source capture metadata is invalid: {path}")
        _verify_source_capture(capture, path, source)
    if "source_retrieval" in metadata:
        retrieval = metadata["source_retrieval"]
        if "source_capture" not in metadata or not isinstance(retrieval, dict):
            raise CSAFImportError(f"stored source retrieval metadata is invalid: {path}")
        _verify_source_retrieval(retrieval, path)
    return record


def _validate_capture_timestamp(value: Any) -> str:
    if not isinstance(value, str) or not value.endswith("Z") or len(value) > 40:
        raise CSAFImportError("source capture timestamp must be an explicit UTC ISO-8601 value ending in Z")
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError as exc:
        raise CSAFImportError("source capture timestamp is not a valid ISO-8601 UTC value") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise CSAFImportError("source capture timestamp must use UTC")
    return value


_RETRIEVED_AT_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$"
)


def _normalize_retrieved_at(value: Any) -> str:
    if (
        not isinstance(value, str)
        or len(value) > 48
        or value.endswith("-00:00")
        or not _RETRIEVED_AT_PATTERN.fullmatch(value)
    ):
        raise CSAFImportError(
            "retrieved_at must be an RFC 3339 date-time with a known UTC offset "
            "and at most six fractional-second digits"
        )
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError as exc:
        raise CSAFImportError("retrieved_at is not a valid RFC 3339 date-time") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CSAFImportError("retrieved_at must include an explicit timezone")
    return parsed.astimezone(timezone.utc).isoformat(timespec="auto").replace("+00:00", "Z")


def _validate_retrieval_url(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 2048
        or any(ord(char) <= 32 or ord(char) == 127 for char in value)
        or "?" in value
        or "#" in value
    ):
        raise CSAFImportError("source_url must be a clean HTTPS URL of at most 2048 characters")
    try:
        parsed = urlsplit(value)
        hostname = parsed.hostname
        _port = parsed.port
    except ValueError as exc:
        raise CSAFImportError("source_url is not a valid HTTPS URL") from exc
    if (
        parsed.scheme != "https"
        or not parsed.netloc
        or not hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise CSAFImportError(
            "source_url must use HTTPS and must not contain credentials, query parameters or fragments"
        )
    return value


def _verify_source_retrieval(retrieval: dict[str, Any], revision_path: Path) -> None:
    if set(retrieval) != {"retrieved_at", "source_url", "provenance"}:
        raise CSAFImportError(f"stored source retrieval metadata has unexpected fields: {revision_path}")
    normalized = _normalize_retrieved_at(retrieval.get("retrieved_at"))
    if normalized != retrieval.get("retrieved_at"):
        raise CSAFImportError(f"stored source retrieval timestamp is not normalized UTC: {revision_path}")
    _validate_retrieval_url(retrieval.get("source_url"))
    if retrieval.get("provenance") != "operator_asserted":
        raise CSAFImportError(f"stored source retrieval provenance is invalid: {revision_path}")


def _validate_source_name(value: Any) -> str:
    if (
        not isinstance(value, str)
        or not value
        or len(value) > 255
        or value in {".", ".."}
        or "/" in value
        or "\\" in value
        or any(ord(char) < 32 or ord(char) == 127 for char in value)
    ):
        raise CSAFImportError("source file name must be a safe basename of at most 255 characters")
    return value


def _read_source_snapshot_bytes(path: Path) -> bytes:
    try:
        with path.open("rb") as stream:
            raw = stream.read(CSAF_MAX_SOURCE_BYTES + 1)
    except OSError as exc:
        raise CSAFImportError(f"cannot read source snapshot {path}: {exc}") from exc
    if len(raw) > CSAF_MAX_SOURCE_BYTES:
        raise CSAFImportError(f"source snapshot exceeds the {CSAF_MAX_SOURCE_BYTES}-byte limit: {path}")
    return raw


def _verify_source_capture(
    capture: dict[str, Any], revision_path: Path, source_document: dict[str, Any]
) -> None:
    expected_keys = {
        "capture_method", "captured_at", "source_file_name",
        "source_bytes_sha256", "source_bytes_size", "snapshot_file",
    }
    if set(capture) != expected_keys:
        raise CSAFImportError(f"stored source capture metadata has unexpected fields: {revision_path}")
    if capture.get("capture_method") != "local_file_import":
        raise CSAFImportError(f"stored source capture method is invalid: {revision_path}")
    _validate_capture_timestamp(capture.get("captured_at"))
    _validate_source_name(capture.get("source_file_name"))
    digest = capture.get("source_bytes_sha256")
    if (
        not isinstance(digest, str)
        or len(digest) != 64
        or any(char not in "0123456789abcdef" for char in digest)
    ):
        raise CSAFImportError(f"stored raw source SHA-256 is invalid: {revision_path}")
    size = capture.get("source_bytes_size")
    if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= CSAF_MAX_SOURCE_BYTES:
        raise CSAFImportError(f"stored raw source size is invalid: {revision_path}")
    snapshot_name = capture.get("snapshot_file")
    if snapshot_name != f"{digest}.source":
        raise CSAFImportError(f"stored source snapshot path is invalid: {revision_path}")
    snapshot_path = revision_path.parent / snapshot_name
    if snapshot_path.is_symlink() or not snapshot_path.is_file():
        raise CSAFImportError(f"stored source snapshot is missing or not a regular file: {snapshot_path}")
    raw = _read_source_snapshot_bytes(snapshot_path)
    if len(raw) != size or _sha256(raw) != digest:
        raise CSAFImportError(f"stored raw source snapshot digest or size mismatch: {snapshot_path}")
    try:
        parsed = load_csaf_json_bytes(raw, str(snapshot_path))
    except CSAFImportError as exc:
        raise CSAFImportError(f"stored raw source snapshot is invalid: {snapshot_path}: {exc}") from exc
    if parsed != source_document:
        raise CSAFImportError(f"stored raw source snapshot does not match indexed source document: {snapshot_path}")


def _publish_source_snapshot(advisory_dir: Path, raw: bytes) -> tuple[str, bool]:
    digest = _sha256(raw)
    destination = advisory_dir / f"{digest}.source"
    if destination.is_symlink():
        raise CSAFImportError(f"source snapshot must not be a symbolic link: {destination}")
    if destination.exists():
        existing = _read_source_snapshot_bytes(destination)
        if existing != raw:
            raise CSAFImportError(f"raw source content-address collision at {destination}")
        return destination.name, False

    temporary_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=advisory_dir, prefix=".source-", suffix=".tmp", delete=False
        ) as temporary:
            temporary_path = temporary.name
            temporary.write(raw)
            temporary.flush()
            os.fsync(temporary.fileno())
        try:
            os.link(temporary_path, destination)
        except FileExistsError as exc:
            if destination.is_symlink() or not destination.is_file():
                raise CSAFImportError(f"raw source content-address collision at {destination}") from exc
            if _read_source_snapshot_bytes(destination) != raw:
                raise CSAFImportError(f"raw source content-address collision at {destination}") from exc
            return destination.name, False
        return destination.name, True
    except OSError as exc:
        raise CSAFImportError(f"cannot persist raw source snapshot in {advisory_dir}: {exc}") from exc
    finally:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass


def store_csaf_revision(
    imported: dict[str, Any],
    store_dir: str | Path,
    *,
    source_bytes: bytes | None = None,
    captured_at: str | None = None,
    source_name: str | None = None,
    retrieved_at: str | None = None,
    source_url: str | None = None,
) -> dict[str, Any]:
    """Store one immutable revision and optionally capture local/retrieval provenance.

    The canonical CSAF document remains the revision identity. Raw local bytes
    are preserved separately from operator-asserted upstream retrieval metadata.
    Neither timestamp is evidence of publisher authenticity.
    """
    if not isinstance(imported, dict) or imported.get("import_format") != IMPORT_FORMAT:
        raise CSAFImportError("store expects a validated CSAF import record")
    source = imported.get("source_document")
    if not isinstance(source, dict):
        raise CSAFImportError("validated import is missing source_document")
    try:
        canonical_import = import_csaf_document(source)
    except CSAFImportError as exc:
        raise CSAFImportError(f"source_document no longer validates: {exc}") from exc
    if serialize_csaf_import(imported) != serialize_csaf_import(canonical_import):
        raise CSAFImportError("indexed import data does not match source_document")
    identity_digest, namespace, version = _revision_identity(canonical_import)
    source_digest = _sha256(_canonical_json(source))

    capture_requested = any(value is not None for value in (source_bytes, captured_at, source_name))
    capture_input: dict[str, Any] | None = None
    if capture_requested:
        if not isinstance(source_bytes, bytes):
            raise CSAFImportError("source_bytes must be supplied as bytes for source capture")
        if captured_at is None or source_name is None:
            raise CSAFImportError("captured_at and source_name are required when source_bytes are supplied")
        if len(source_bytes) > CSAF_MAX_SOURCE_BYTES:
            raise CSAFImportError(
                f"source document exceeds the {CSAF_MAX_SOURCE_BYTES}-byte limit"
            )
        _validate_capture_timestamp(captured_at)
        _validate_source_name(source_name)
        try:
            parsed_source = load_csaf_json_bytes(source_bytes, source_name)
        except CSAFImportError as exc:
            raise CSAFImportError(f"captured source bytes are not a valid CSAF JSON document: {exc}") from exc
        if parsed_source != source:
            raise CSAFImportError("captured source bytes do not match the imported source_document")
        capture_input = {
            "capture_method": "local_file_import",
            "captured_at": captured_at,
            "source_file_name": source_name,
            "source_bytes_sha256": _sha256(source_bytes),
            "source_bytes_size": len(source_bytes),
        }

    retrieval_requested = retrieved_at is not None or source_url is not None
    retrieval_input: dict[str, str] | None = None
    if retrieval_requested:
        if not capture_requested or capture_input is None:
            raise CSAFImportError("retrieval metadata requires exact local source capture")
        if retrieved_at is None or source_url is None:
            raise CSAFImportError("retrieved_at and source_url must be supplied together")
        retrieval_input = {
            "retrieved_at": _normalize_retrieved_at(retrieved_at),
            "source_url": _validate_retrieval_url(source_url),
            "provenance": "operator_asserted",
        }

    root = Path(store_dir)
    try:
        if root.is_symlink():
            raise CSAFImportError(f"store directory must not be a symbolic link: {root}")
        root.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise CSAFImportError(f"cannot initialize CSAF revision store {root}: {exc}") from exc

    with _exclusive_advisory_lock(root, identity_digest):
        advisory_dir = root / identity_digest
        try:
            advisory_dir.mkdir(parents=True, exist_ok=True)
            if advisory_dir.is_symlink():
                raise CSAFImportError(f"advisory store path must not be a symbolic link: {advisory_dir}")
        except OSError as exc:
            raise CSAFImportError(f"cannot initialize advisory history {advisory_dir}: {exc}") from exc

        revisions: list[tuple[Path, dict[str, Any]]] = []
        for path in sorted(advisory_dir.glob("*.json")):
            existing = _read_stored_revision(path, identity_digest)
            revisions.append((path, existing))

        for path, existing in revisions:
            metadata = existing["revision_store"]
            if metadata.get("version") == version:
                if metadata.get("source_sha256") == source_digest:
                    existing_capture = metadata.get("source_capture")
                    existing_retrieval = metadata.get("source_retrieval")
                    if capture_input is not None and (
                        not isinstance(existing_capture, dict)
                        or existing_capture.get("source_bytes_sha256") != capture_input["source_bytes_sha256"]
                        or existing_capture.get("source_bytes_size") != capture_input["source_bytes_size"]
                    ):
                        raise CSAFImportError(
                            "same canonical CSAF revision already exists with different or absent raw source bytes; "
                            "existing immutable history was preserved"
                        )
                    if retrieval_input is not None and existing_retrieval != retrieval_input:
                        raise CSAFImportError(
                            "same canonical CSAF revision already exists with different or absent retrieval metadata; "
                            "existing immutable history was preserved"
                        )
                    return {
                        "status": "duplicate",
                        "advisory_id": imported["advisory_id"],
                        "publisher_namespace": namespace,
                        "version": version,
                        "identity_sha256": identity_digest,
                        "source_sha256": source_digest,
                        "source_capture": existing_capture,
                        "source_retrieval": existing_retrieval,
                        "metadata_integrity_version": metadata.get("metadata_integrity_version"),
                        "metadata_sha256": metadata.get("metadata_sha256"),
                        "path": str(path),
                        "revision_count": len(revisions),
                    }
                raise CSAFImportError(
                    f"conflicting CSAF content for publisher namespace {namespace!r}, "
                    f"advisory {imported['advisory_id']!r}, version {version!r}; "
                    "existing history was preserved and manual review is required"
                )

        record = json.loads(serialize_csaf_import(canonical_import))
        record_metadata: dict[str, Any] = {
            "identity_sha256": identity_digest,
            "source_sha256": source_digest,
            "publisher_namespace": namespace,
            "version": version,
            "revision_policy": "append_only_opaque_version_no_latest_inference",
        }
        snapshot_created = False
        if capture_input is not None and source_bytes is not None:
            snapshot_name, snapshot_created = _publish_source_snapshot(advisory_dir, source_bytes)
            record_metadata["source_capture"] = {
                **capture_input,
                "snapshot_file": snapshot_name,
            }
        if retrieval_input is not None:
            record_metadata["source_retrieval"] = retrieval_input
        record_metadata["metadata_integrity_version"] = 1
        record_metadata["metadata_sha256"] = _revision_metadata_sha256(record_metadata)
        record["revision_store"] = record_metadata
        destination = advisory_dir / f"{source_digest}.json"
        payload = (json.dumps(
            record, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2
        ) + "\n").encode("utf-8")

        temp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=advisory_dir, prefix=".revision-", suffix=".tmp", delete=False
            ) as temporary:
                temp_path = temporary.name
                temporary.write(payload)
                temporary.flush()
                os.fsync(temporary.fileno())
            try:
                os.link(temp_path, destination)
            except FileExistsError as link_exc:
                existing = _read_stored_revision(destination, identity_digest)
                if existing.get("revision_store", {}).get("source_sha256") != source_digest:
                    raise CSAFImportError(f"content-address collision at {destination}") from link_exc
                existing_metadata = existing.get("revision_store", {})
                existing_capture = existing_metadata.get("source_capture")
                existing_retrieval = existing_metadata.get("source_retrieval")
                if capture_input is not None and (
                    not isinstance(existing_capture, dict)
                    or existing_capture.get("source_bytes_sha256") != capture_input["source_bytes_sha256"]
                    or existing_capture.get("source_bytes_size") != capture_input["source_bytes_size"]
                ):
                    raise CSAFImportError(
                        "same canonical CSAF revision already exists with different or absent raw source bytes; "
                        "existing immutable history was preserved"
                    ) from link_exc
                if retrieval_input is not None and existing_retrieval != retrieval_input:
                    raise CSAFImportError(
                        "same canonical CSAF revision already exists with different or absent retrieval metadata; "
                        "existing immutable history was preserved"
                    ) from link_exc
                return {
                    "status": "duplicate",
                    "advisory_id": imported["advisory_id"],
                    "publisher_namespace": namespace,
                    "version": version,
                    "identity_sha256": identity_digest,
                    "source_sha256": source_digest,
                    "source_capture": existing_capture,
                    "source_retrieval": existing_retrieval,
                    "metadata_integrity_version": existing_metadata.get("metadata_integrity_version"),
                    "metadata_sha256": existing_metadata.get("metadata_sha256"),
                    "path": str(destination),
                    "revision_count": len(revisions) + 1,
                }
        except (OSError, CSAFImportError):
            if snapshot_created and capture_input is not None:
                snapshot_path = advisory_dir / f"{capture_input['source_bytes_sha256']}.source"
                if not destination.exists():
                    try:
                        snapshot_path.unlink(missing_ok=True)
                    except OSError:
                        pass
            raise
        finally:
            if temp_path is not None:
                try:
                    os.unlink(temp_path)
                except FileNotFoundError:
                    pass

        return {
            "status": "stored",
            "advisory_id": imported["advisory_id"],
            "publisher_namespace": namespace,
            "version": version,
            "identity_sha256": identity_digest,
            "source_sha256": source_digest,
            "source_capture": record_metadata.get("source_capture"),
            "source_retrieval": record_metadata.get("source_retrieval"),
            "metadata_integrity_version": record_metadata.get("metadata_integrity_version"),
            "metadata_sha256": record_metadata.get("metadata_sha256"),
            "path": str(destination),
            "revision_count": len(revisions) + 1,
        }


def inspect_csaf_store(store_dir: str | Path) -> dict[str, Any]:
    """List and verify every stored revision without modifying the store.

    The report is deterministic for a stable directory. It validates each
    record from its retained source document, checks content-addressed paths
    and identity directories, and flags conflicting content under one version.
    """
    root = Path(store_dir)
    findings: list[dict[str, str]] = []
    advisories: dict[str, dict[str, Any]] = {}

    def finding(level: str, code: str, path: Path, message: str) -> None:
        findings.append({
            "level": level,
            "code": code,
            "path": str(path),
            "message": message,
        })

    if root.is_symlink():
        finding("ERROR", "STORE_SYMLINK", root, "store directory must not be a symbolic link")
        return _inspection_report(advisories, findings)
    if not root.exists():
        finding("ERROR", "STORE_MISSING", root, "store directory does not exist")
        return _inspection_report(advisories, findings)
    if not root.is_dir():
        finding("ERROR", "STORE_NOT_DIRECTORY", root, "store path is not a directory")
        return _inspection_report(advisories, findings)

    try:
        entries = sorted(root.iterdir(), key=lambda item: item.name)
    except OSError as exc:
        finding("ERROR", "STORE_READ", root, f"cannot enumerate store directory: {exc}")
        return _inspection_report(advisories, findings)

    for entry in entries:
        if entry.name.startswith(".") and entry.name.endswith(".lock"):
            if entry.is_symlink() or not entry.is_dir():
                finding("ERROR", "LOCK_INVALID", entry, "lock entry is not a regular directory")
            else:
                finding("WARNING", "LOCK_PRESENT", entry,
                        "advisory lock exists; inspect owner and active processes before removal")
            continue
        if entry.is_symlink():
            finding("ERROR", "ADVISORY_DIRECTORY_SYMLINK", entry,
                    "advisory directory must not be a symbolic link")
            continue
        if not entry.is_dir():
            finding("ERROR", "UNEXPECTED_ROOT_ENTRY", entry,
                    "store root contains an unexpected non-directory entry")
            continue
        identity_digest = entry.name
        if len(identity_digest) != 64 or any(char not in "0123456789abcdef" for char in identity_digest):
            finding("ERROR", "IDENTITY_DIRECTORY_NAME", entry,
                    "advisory directory name must be a lowercase SHA-256 digest")
            continue

        advisory_records: list[dict[str, Any]] = []
        observed_source_snapshots: set[str] = set()
        referenced_source_snapshots: set[str] = set()
        lock_path = root / f".{identity_digest}.lock"
        active_lock = lock_path.is_dir() and not lock_path.is_symlink()
        try:
            children = sorted(entry.iterdir(), key=lambda item: item.name)
        except OSError as exc:
            finding("ERROR", "ADVISORY_DIRECTORY_READ", entry, f"cannot enumerate advisory history: {exc}")
            continue

        if not children:
            finding("WARNING", "EMPTY_ADVISORY_HISTORY", entry,
                    "advisory identity directory contains no stored revisions")

        for path in children:
            if path.is_symlink():
                finding("ERROR", "REVISION_SYMLINK", path, "revision file must not be a symbolic link")
                continue
            if path.name.startswith(".revision-") and path.name.endswith(".tmp") and path.is_file():
                if active_lock:
                    finding("WARNING", "TRANSIENT_WRITE_ENTRY", path,
                            "temporary revision file is present while the advisory writer lock is active")
                else:
                    finding("ERROR", "ORPHANED_TEMP_ENTRY", path,
                            "temporary revision file exists without an active advisory lock")
                continue
            if path.name.startswith(".source-") and path.name.endswith(".tmp") and path.is_file():
                if active_lock:
                    finding("WARNING", "TRANSIENT_SOURCE_ENTRY", path,
                            "temporary source snapshot is present while the advisory writer lock is active")
                else:
                    finding("ERROR", "ORPHANED_SOURCE_TEMP_ENTRY", path,
                            "temporary source snapshot exists without an active advisory lock")
                continue
            if path.suffix == ".source" and path.is_file():
                digest = path.stem
                if len(digest) != 64 or any(char not in "0123456789abcdef" for char in digest):
                    finding("ERROR", "SOURCE_SNAPSHOT_NAME", path,
                            "source snapshot filename must be a lowercase SHA-256 digest")
                else:
                    observed_source_snapshots.add(path.name)
                continue
            if not path.is_file() or path.suffix != ".json":
                finding("ERROR", "UNEXPECTED_REVISION_ENTRY", path,
                        "advisory history contains a non-JSON or non-regular entry")
                continue
            try:
                record = _read_stored_revision(path, identity_digest)
                metadata = record["revision_store"]
                namespace = record["publisher"]["namespace"]
                advisory_id = record["advisory_id"]
                version = record["tracking"]["version"]
                canonical_identity = _sha256(_canonical_json([namespace, advisory_id]))
                if canonical_identity != identity_digest:
                    raise CSAFImportError("revision identity digest does not match its directory")
                revision = {
                    "version": version,
                    "source_sha256": metadata["source_sha256"],
                    "path": str(path),
                    "advisory_id": advisory_id,
                    "publisher_namespace": namespace,
                    "verified": True,
                    "metadata_integrity": (
                        "PASS" if _verify_revision_metadata_digest(metadata, path) else "NOT_PRESENT"
                    ),
                    "metadata_integrity_version": metadata.get("metadata_integrity_version"),
                    "metadata_sha256": metadata.get("metadata_sha256"),
                }
                capture = metadata.get("source_capture")
                if isinstance(capture, dict):
                    referenced_source_snapshots.add(capture["snapshot_file"])
                    revision["source_capture"] = {
                        "capture_method": capture["capture_method"],
                        "captured_at": capture["captured_at"],
                        "source_file_name": capture["source_file_name"],
                        "source_bytes_sha256": capture["source_bytes_sha256"],
                        "source_bytes_size": capture["source_bytes_size"],
                        "snapshot_verified": True,
                    }
                retrieval = metadata.get("source_retrieval")
                if isinstance(retrieval, dict):
                    revision["source_retrieval"] = dict(retrieval)
                advisory_records.append(revision)
            except (CSAFImportError, OSError, KeyError, TypeError, ValueError) as exc:
                finding("ERROR", "REVISION_INVALID", path, str(exc))

        for orphan_name in sorted(observed_source_snapshots - referenced_source_snapshots):
            finding(
                "ERROR", "ORPHANED_SOURCE_SNAPSHOT", entry / orphan_name,
                "source snapshot is not referenced by any verified revision record",
            )

        if advisory_records:
            first = advisory_records[0]
            by_version: dict[str, list[dict[str, Any]]] = {}
            for revision in advisory_records:
                by_version.setdefault(revision["version"], []).append(revision)
            for version, same_version in sorted(by_version.items()):
                digests = {item["source_sha256"] for item in same_version}
                if len(digests) > 1:
                    finding(
                        "ERROR", "VERSION_CONTENT_CONFLICT", entry,
                        f"version {version!r} has {len(digests)} distinct source documents",
                    )
            advisories[identity_digest] = {
                "identity_sha256": identity_digest,
                "publisher_namespace": first["publisher_namespace"],
                "advisory_id": first["advisory_id"],
                "revision_count": len(advisory_records),
                "revisions": advisory_records,
            }

    return _inspection_report(advisories, findings)


def _inspection_report(
    advisories: dict[str, dict[str, Any]], findings: list[dict[str, str]]
) -> dict[str, Any]:
    ordered_findings = sorted(
        findings, key=lambda item: (item["path"], item["code"], item["message"])
    )
    ordered_advisories = [advisories[key] for key in sorted(advisories)]
    revision_count = sum(item["revision_count"] for item in ordered_advisories)
    error_count = sum(item["level"] == "ERROR" for item in ordered_findings)
    warning_count = sum(item["level"] == "WARNING" for item in ordered_findings)
    return {
        "status": "PASS" if error_count == 0 else "FAIL",
        "summary": {
            "advisory_count": len(ordered_advisories),
            "revision_count": revision_count,
            "error_count": error_count,
            "warning_count": warning_count,
        },
        "advisories": ordered_advisories,
        "findings": ordered_findings,
        "verification_scope": (
            "validates stored source hashes (canonical JSON and exact raw source snapshots when "
            "present), revision metadata digests when present, identity metadata and derived "
            "indexes; does not authenticate publishers or protect against an administrator "
            "rewriting content, metadata and their digests"
        ),
    }
