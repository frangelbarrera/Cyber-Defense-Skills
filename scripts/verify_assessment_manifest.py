"""Verify an offline assessment manifest and report/audit artifact integrity."""
from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from pathlib import Path
from typing import Any

from engine.assessment_manifest import (
    AssessmentManifestError,
    verify_manifest_inputs,
    verify_report_integrity,
)
from engine.execution.audit import verify_report_attestation

_MAX_ARTIFACT_BYTES = 50 * 1024 * 1024


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-standard JSON constant is not permitted: {value}")


def _load_artifact(path: Path) -> tuple[dict[str, Any], bytes, dict[str, Any] | None, str]:
    if path.is_symlink():
        raise AssessmentManifestError("manifest artifact must not be a symbolic link")
    try:
        with path.open("rb") as stream:
            metadata = os.fstat(stream.fileno())
            if not stat.S_ISREG(metadata.st_mode):
                raise AssessmentManifestError("manifest artifact must be a regular file")
            raw = stream.read(_MAX_ARTIFACT_BYTES + 1)
            after = os.fstat(stream.fileno())
        current = path.stat(follow_symlinks=False)
    except OSError as exc:
        raise AssessmentManifestError(
            f"cannot read manifest artifact {path.name}: {type(exc).__name__}"
        ) from exc
    if len(raw) > _MAX_ARTIFACT_BYTES:
        raise AssessmentManifestError(
            f"manifest artifact exceeds the {_MAX_ARTIFACT_BYTES}-byte limit"
        )
    if (
        (metadata.st_dev, metadata.st_ino) != (after.st_dev, after.st_ino)
        or (after.st_dev, after.st_ino) != (current.st_dev, current.st_ino)
        or stat.S_ISLNK(current.st_mode)
    ):
        raise AssessmentManifestError("manifest artifact path changed while it was read")
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except ValueError as exc:
        raise AssessmentManifestError(
            f"manifest artifact is not valid strict UTF-8 JSON: {exc}"
        ) from exc
    if not isinstance(document, dict):
        raise AssessmentManifestError("manifest artifact JSON root must be an object")

    # Orchestrator reports use report_schema and must always carry the
    # canonical digest plus the final audit attestation. Generic read-only
    # reports may embed an assessment_manifest; preserve the older verifier
    # contract for those reports, including the explicit NOT_PRESENT status.
    is_orchestrator_report = "report_schema" in document
    has_embedded_manifest = "assessment_manifest" in document
    if is_orchestrator_report:
        if "assessment_report_integrity" not in document:
            raise AssessmentManifestError(
                "orchestrator assessment report is missing its required integrity block"
            )
        verify_report_integrity(document)
        manifest = document.get("assessment_manifest")
        if manifest is not None and not isinstance(manifest, dict):
            raise AssessmentManifestError("assessment_manifest must be a JSON object")
        return document, raw, manifest, "PASS"

    if has_embedded_manifest:
        manifest = document["assessment_manifest"]
        if not isinstance(manifest, dict):
            raise AssessmentManifestError("assessment_manifest must be a JSON object")
        if "assessment_report_integrity" in document:
            verify_report_integrity(document)
            report_integrity = "PASS"
        else:
            report_integrity = "NOT_PRESENT"
        return document, raw, manifest, report_integrity

    # Backward-compatible standalone manifest verification.
    return document, raw, document, "NOT_APPLICABLE"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "artifact",
        type=Path,
        help="standalone manifest JSON or assessment report containing assessment_manifest",
    )
    parser.add_argument("--twin", type=Path, help="original simulation twin YAML file")
    parser.add_argument("--telemetry-jsonl", type=Path, help="original offline telemetry file")
    parser.add_argument("--detection-rules", type=Path, help="original detection-rules JSON file")
    args = parser.parse_args(argv)

    input_paths = {
        role: path
        for role, path in (
            ("simulation_twin", args.twin),
            ("offline_telemetry", args.telemetry_jsonl),
            ("detection_rules", args.detection_rules),
        )
        if path is not None
    }
    try:
        document, raw, manifest, report_integrity = _load_artifact(args.artifact)
        if manifest is None:
            if input_paths:
                raise AssessmentManifestError(
                    "input paths were supplied but the report contains no assessment_manifest"
                )
            verified = []
            manifest_sha256 = None
        else:
            verified = verify_manifest_inputs(manifest, input_paths)
            manifest_sha256 = manifest["manifest_sha256"]

        audit_attestation = "NOT_APPLICABLE"
        if "audit" in document:
            audit = document["audit"]
            if not isinstance(audit, dict) or audit.get("log_file") != "audit-log.jsonl":
                raise AssessmentManifestError("assessment report has an invalid audit log reference")
            head_hash = audit.get("head_hash")
            if not isinstance(head_hash, str):
                raise AssessmentManifestError("assessment report audit head_hash must be a string")
            markdown_path = args.artifact.with_name("report.md")
            try:
                verify_report_attestation(
                    args.artifact.parent / audit["log_file"],
                    raw,
                    args.artifact.name,
                    markdown_path,
                    head_hash,
                )
            except (OSError, ValueError, TypeError) as exc:
                raise AssessmentManifestError(
                    f"assessment report audit attestation failed: {exc}"
                ) from exc
            audit_attestation = "PASS"
        elif "report_schema" in document:
            raise AssessmentManifestError(
                "orchestrator assessment report is missing its audit attestation"
            )

        result = {
            "status": "PASS",
            "manifest_sha256": manifest_sha256,
            "report_integrity": report_integrity,
            "audit_attestation": audit_attestation,
            "verified_input_count": len(verified),
            "verified_inputs": verified,
            "verification_scope": (
                "verifies any manifest self-digest and supplied input byte hashes; verifies "
                "the report's canonical digest and, for orchestrator reports, the final "
                "hash-chain attestation of exact report.json/report.md bytes. SHA-256 and "
                "the hash chain provide tamper evidence, not author authentication."
            ),
        }
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False))
        return 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Assessment manifest verification failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
