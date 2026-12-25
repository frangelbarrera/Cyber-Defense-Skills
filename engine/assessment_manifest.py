"""Content fingerprints and self-checking manifests for offline twin assessments."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from engine import __version__ as ENGINE_VERSION

_MANIFEST_SCHEMA = "cyber-defense-skills.assessment-manifest"
_MANIFEST_SCHEMA_VERSION = 1
_HASH_PATTERN = re.compile(r"^[0-9a-f]{64}$")
_COMMIT_PATTERN = re.compile(r"^[0-9a-f]{7,64}$")
_INPUT_ROLES = frozenset({"simulation_twin", "offline_telemetry", "detection_rules"})


class AssessmentManifestError(ValueError):
    """Raised when assessment inputs change or a manifest is malformed."""


def _canonical_json(value: Mapping[str, Any]) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def fingerprint_input(path: str | Path, role: str) -> dict[str, Any]:
    """Hash one stable regular input file without retaining its contents or full path."""
    source = Path(path)
    if source.is_symlink():
        raise AssessmentManifestError(f"{role} input must not be a symbolic link: {source.name}")
    try:
        with source.open("rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise AssessmentManifestError(f"{role} input must be a regular file: {source.name}")
            digest = hashlib.sha256()
            size = 0
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                digest.update(chunk)
                size += len(chunk)
            after = os.fstat(stream.fileno())
        current = source.stat()
    except OSError as exc:
        raise AssessmentManifestError(f"cannot fingerprint {role} input {source.name}: {exc}") from exc

    identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
    identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
    identity_current = (current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns)
    if identity_before != identity_after or identity_after != identity_current or size != after.st_size:
        raise AssessmentManifestError(f"{role} input changed while it was fingerprinted: {source.name}")

    return {
        "role": role,
        "file_name": source.name,
        "size_bytes": size,
        "sha256": digest.hexdigest(),
    }


def fingerprint_inputs(
    inputs: Iterable[tuple[str, str | Path | None]],
) -> list[dict[str, Any]]:
    """Fingerprint supplied inputs in the caller's explicit, stable order."""
    return [
        fingerprint_input(path, role)
        for role, path in inputs
        if path is not None
    ]


def build_assessment_manifest(
    inputs: list[dict[str, Any]],
    *,
    protocol: str,
    telemetry_format: str,
    telemetry_supplied: bool,
    generated_at: datetime | None = None,
    git_commit: str | None = None,
) -> dict[str, Any]:
    """Build a versioned assessment manifest and bind it with a SHA-256 digest."""
    timestamp = generated_at or datetime.now(timezone.utc)
    if timestamp.tzinfo is None or timestamp.utcoffset() is None:
        raise AssessmentManifestError("manifest timestamp must be timezone-aware")
    timestamp = timestamp.astimezone(timezone.utc).replace(microsecond=0)
    commit = git_commit if git_commit is not None else os.environ.get("GITHUB_SHA")
    if commit is not None and not _COMMIT_PATTERN.fullmatch(commit):
        commit = None

    manifest: dict[str, Any] = {
        "schema": _MANIFEST_SCHEMA,
        "schema_version": _MANIFEST_SCHEMA_VERSION,
        "generated_at": timestamp.isoformat().replace("+00:00", "Z"),
        "engine": {
            "name": "cyber-defense-skills",
            "version": ENGINE_VERSION,
            "python_version": platform.python_version(),
            "git_commit": commit,
        },
        "execution": {
            "mode": "offline_read_only_simulation",
            "protocol": protocol,
            "telemetry_format": telemetry_format,
            "telemetry_supplied": telemetry_supplied,
        },
        "digest_algorithm": "sha256",
        "inputs": inputs,
    }
    manifest["manifest_sha256"] = hashlib.sha256(_canonical_json(manifest)).hexdigest()
    return manifest


def verify_manifest_inputs(
    manifest: Mapping[str, Any],
    input_paths: Mapping[str, str | Path],
) -> list[dict[str, Any]]:
    """Verify exact input bytes against a self-consistent offline assessment manifest."""
    verify_manifest_digest(manifest)
    if (
        manifest.get("schema") != _MANIFEST_SCHEMA
        or manifest.get("schema_version") != _MANIFEST_SCHEMA_VERSION
        or manifest.get("digest_algorithm") != "sha256"
    ):
        raise AssessmentManifestError("unsupported assessment manifest schema or digest algorithm")

    declared_inputs = manifest.get("inputs")
    if not isinstance(declared_inputs, list) or not declared_inputs:
        raise AssessmentManifestError("assessment manifest inputs must be a non-empty list")

    roles = [item.get("role") if isinstance(item, Mapping) else None for item in declared_inputs]
    if any(not isinstance(role, str) or role not in _INPUT_ROLES for role in roles):
        raise AssessmentManifestError("assessment manifest contains an unsupported input role")
    valid_roles = [role for role in roles if isinstance(role, str)]
    if len(set(valid_roles)) != len(valid_roles):
        raise AssessmentManifestError("assessment manifest contains duplicate input roles")

    declared_roles = set(valid_roles)
    supplied_roles = set(input_paths)
    if any(not isinstance(role, str) or role not in _INPUT_ROLES for role in supplied_roles):
        raise AssessmentManifestError("supplied input mapping contains an unsupported role")
    if declared_roles != supplied_roles:
        missing = sorted(declared_roles - supplied_roles)
        unexpected = sorted(supplied_roles - declared_roles)
        details = []
        if missing:
            details.append(f"missing input paths for roles: {', '.join(missing)}")
        if unexpected:
            details.append(f"unexpected input paths for roles: {', '.join(unexpected)}")
        raise AssessmentManifestError("; ".join(details))

    verified: list[dict[str, Any]] = []
    for entry in declared_inputs:
        if not isinstance(entry, Mapping) or set(entry) != {
            "role", "file_name", "size_bytes", "sha256"
        }:
            raise AssessmentManifestError("assessment manifest contains an invalid input fingerprint")
        role = entry["role"]
        file_name = entry["file_name"]
        size_bytes = entry["size_bytes"]
        expected_hash = entry["sha256"]
        if (
            not isinstance(file_name, str)
            or not file_name
            or Path(file_name).name != file_name
            or "/" in file_name
            or "\\" in file_name
            or any(ord(char) < 32 or ord(char) == 127 for char in file_name)
            or isinstance(size_bytes, bool)
            or not isinstance(size_bytes, int)
            or size_bytes < 0
            or not isinstance(expected_hash, str)
            or not _HASH_PATTERN.fullmatch(expected_hash)
        ):
            raise AssessmentManifestError(f"assessment manifest fingerprint for {role!r} is malformed")

        actual = fingerprint_input(input_paths[role], role)
        if actual["size_bytes"] != size_bytes or actual["sha256"] != expected_hash:
            raise AssessmentManifestError(
                f"{role} input does not match the assessment manifest "
                f"(expected {expected_hash}/{size_bytes} bytes, "
                f"received {actual['sha256']}/{actual['size_bytes']} bytes)"
            )
        verified.append({
            "role": role,
            "expected_file_name": file_name,
            "supplied_file_name": actual["file_name"],
            "file_name_matches": actual["file_name"] == file_name,
            "size_bytes": actual["size_bytes"],
            "sha256": actual["sha256"],
            "status": "PASS",
        })
    return verified


def add_report_integrity(report: Mapping[str, Any]) -> dict[str, Any]:
    """Return a report bound to a canonical SHA-256 digest of its complete content."""
    if not isinstance(report, Mapping):
        raise AssessmentManifestError("assessment report must be an object")
    if "assessment_report_integrity" in report:
        raise AssessmentManifestError("assessment report already contains an integrity block")
    unsigned = dict(report)
    integrity = {
        "algorithm": "sha256",
        "canonicalization": "json-utf8-sorted-keys-compact-v1",
        "sha256": hashlib.sha256(_canonical_json(unsigned)).hexdigest(),
    }
    return {**unsigned, "assessment_report_integrity": integrity}


def verify_report_integrity(report: Mapping[str, Any]) -> bool:
    """Verify the canonical report digest; this does not authenticate its author."""
    if not isinstance(report, Mapping):
        raise AssessmentManifestError("assessment report must be an object")
    integrity = report.get("assessment_report_integrity")
    if not isinstance(integrity, Mapping) or set(integrity) != {
        "algorithm", "canonicalization", "sha256"
    }:
        raise AssessmentManifestError("assessment report has an invalid integrity block")
    if (
        integrity.get("algorithm") != "sha256"
        or integrity.get("canonicalization") != "json-utf8-sorted-keys-compact-v1"
    ):
        raise AssessmentManifestError("assessment report uses an unsupported integrity algorithm")
    supplied_digest = integrity.get("sha256")
    if not isinstance(supplied_digest, str) or not _HASH_PATTERN.fullmatch(supplied_digest):
        raise AssessmentManifestError("assessment report has an invalid SHA-256 digest")
    unsigned = {
        key: value for key, value in report.items()
        if key != "assessment_report_integrity"
    }
    actual_digest = hashlib.sha256(_canonical_json(unsigned)).hexdigest()
    if supplied_digest != actual_digest:
        raise AssessmentManifestError("assessment report digest mismatch")
    return True


def verify_manifest_digest(manifest: Mapping[str, Any]) -> bool:
    """Verify a manifest's self-digest; this does not authenticate its author."""
    if not isinstance(manifest, Mapping):
        raise AssessmentManifestError("assessment manifest must be an object")
    supplied_digest = manifest.get("manifest_sha256")
    if not isinstance(supplied_digest, str) or not _HASH_PATTERN.fullmatch(supplied_digest):
        raise AssessmentManifestError("assessment manifest has an invalid manifest_sha256")
    unsigned = {key: value for key, value in manifest.items() if key != "manifest_sha256"}
    actual_digest = hashlib.sha256(_canonical_json(unsigned)).hexdigest()
    if supplied_digest != actual_digest:
        raise AssessmentManifestError("assessment manifest digest mismatch")
    return True
