#!/usr/bin/env python3
"""Offline, deterministic normalization of the Andromeda Evolution research pack.

This tool preserves source-native identifiers and semantics. It does not fetch
network data, promote records to query-ready, or modify the runtime KnowledgeBase.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as exc:  # pragma: no cover - fail closed at runtime
    raise SystemExit("PyYAML is required; install the project dependencies.") from exc

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError as exc:  # pragma: no cover - fail closed at runtime
    raise SystemExit("jsonschema is required; install the dev dependencies.") from exc

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "intelligence-corpus/raw/andromeda-evolution/research/cti"
SOURCE_REGISTRY = ROOT / "intelligence-corpus/raw/shared/knowledge/intelligence/research-source-catalog.yaml"
CATALOGUE = RAW / "master_dataset_catalogue.yaml"
EVIDENCE = RAW / "evidence_ledger.jsonl"
MATRIX = RAW / "corroboration_matrix.yaml"
SCHEMA_DIR = ROOT / "intelligence-corpus/schemas"
DEFAULT_OUTPUT = ROOT / "intelligence-corpus/normalized/andromeda-evolution"
SOURCE_ID = "SRC-ANDROMEDA-EVOLUTION-RESEARCH"
DATASET_IDS = {
    "source_registry": "DS-ANDROMEDA-SOURCE-REGISTRY",
    "catalogue": "DS-ANDROMEDA-EVOLUTION-MASTER-CATALOGUE",
    "evidence": "DS-ANDROMEDA-EVOLUTION-EVIDENCE-LEDGER",
    "matrix": "DS-ANDROMEDA-EVOLUTION-CORROBORATION-MATRIX",
}
SNAPSHOT_IDS = {
    "source_registry": "SS-ANDROMEDA-SOURCE-REGISTRY",
    "catalogue": "SS-ANDROMEDA-EVOLUTION-MASTER-CATALOGUE",
    "evidence": "SS-ANDROMEDA-EVOLUTION-EVIDENCE-LEDGER",
    "matrix": "SS-ANDROMEDA-EVOLUTION-CORROBORATION-MATRIX",
}
PREDICATE_MAP = {
    "aggregates": "AGGREGATES",
    "mirrors": "MIRRORS",
    "references": "REFERENCES",
}
SEMANTIC_MAP = {
    "publisher_reported": "OBSERVED",
    "measured": "OBSERVED",
    "calculated": "DERIVED",
    "estimate": "INFERRED",
    "unknown": "UNKNOWN",
}
REVIEW_MAP = {
    "DISCOVERED": "DISCOVERED",
    "SOURCE_VERIFIED": "SOURCE_VERIFIED",
    "TECHNICALLY_VERIFIED": "SOURCE_VERIFIED",
    "MEASURED": "MEASURED",
    "CORROBORATED": "CORROBORATED",
    "ACCEPTED_FOR_INGESTION": "REVIEW_REQUIRED",
    "REVIEW_REQUIRED": "REVIEW_REQUIRED",
    "QUARANTINED": "QUARANTINED",
    "REJECTED": "REJECTED",
}


def stable_id(prefix: str, native: Any, limit: int = 100) -> str:
    token = re.sub(r"[^A-Z0-9._-]+", "-", str(native).upper()).strip("-._")
    token = token or "UNKNOWN"
    suffix = hashlib.sha256(str(native).encode("utf-8")).hexdigest()[:8].upper()
    max_token = max(2, limit - len(prefix) - 1)
    if len(token) > max_token:
        token = token[: max_token - 9].rstrip("-._") + "-" + suffix
    return f"{prefix}-{token}"


def read_yaml(path: Path) -> Any:
    with path.open("r", encoding="utf-8") as handle:
        value = yaml.safe_load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected a YAML mapping at document root")
    return value


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line_no, line in enumerate(handle, start=1):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no}: invalid JSONL: {exc}") from exc
            if not isinstance(record, dict):
                raise ValueError(f"{path}:{line_no}: expected a JSON object")
            records.append(record)
    return records


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def snapshot_time(repo: Path, commit: str) -> str:
    result = subprocess.run(  # noqa: S603  # intentional subprocess call to a vetted external tool over local files in an offline analysis script
        ["git", "-C", str(repo), "show", "-s", "--format=%cI", commit],  # noqa: S607  # deliberate PATH-resolved executable in an offline analysis script
        check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode:
        raise RuntimeError(
            "Cannot resolve the pinned Andromeda Evolution commit timestamp. "
            "Ensure the source commit exists locally and fetch the branch."
        )
    value = result.stdout.strip()
    if not value:
        raise RuntimeError("Pinned source commit has no committer timestamp")
    return value


def text_value(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
    return str(value)


def list_value(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def domain_scopes(value: Any) -> list[str]:
    domains = []
    for item in list_value(value):
        token = re.sub(r"[^a-z0-9._-]+", "_", str(item).strip().lower()).strip("_")
        if token and token not in domains:
            domains.append(token)
    return sorted(domains or ["cross_domain"])


def native_format(value: Any) -> str:
    formats = [str(x).lower() for x in list_value(value)]
    for token in formats:
        if "csaf" in token:
            return "csaf"
        if "jsonl" in token or "json lines" in token:
            return "jsonl"
        if "json" in token or "cve" in token:
            return "json"
        if "xml" in token or "stix" in token:
            return "xml" if "xml" in token else "stix"
        if "yaml" in token or "yml" in token:
            return "yaml"
        if "csv" in token:
            return "csv"
        if "pdf" in token:
            return "pdf"
        if "docx" in token:
            return "docx"
        if "xlsx" in token:
            return "xlsx"
        if "text" in token or "txt" in token:
            return "text"
    return "other"


def source_type(record: dict[str, Any]) -> str:
    values = " ".join(
        str(x).lower()
        for x in list_value(record.get("data_types")) + list_value(record.get("domains"))
    )
    if any(x in values for x in ("cve", "vulnerability", "cpe", "advisory")):
        return "vulnerability_database"
    if any(x in values for x in ("threat", "malware", "campaign", "indicator")):
        return "threat_intelligence"
    if any(x in values for x in ("telemetry", "pcap", "zeek", "suricata")):
        return "telemetry"
    if any(x in values for x in ("methodology", "framework", "attack", "control")):
        return "framework"
    if "standard" in values:
        return "standard"
    if "vendor" in str(record.get("publisher_kind", "")).lower():
        return "vendor_portal"
    return "other"


def authority(record: dict[str, Any]) -> str:
    kind = str(record.get("publisher_kind", "")).lower()
    if kind in {"primary", "original_publisher"}:
        return "primary"
    if kind in {"national_db", "standards_body", "regulator", "government"}:
        return "authoritative"
    if "aggregator" in kind or kind in {"secondary", "secondary_db"}:
        return "secondary"
    if "community" in kind or kind in {"oss", "community_project"}:
        return "community"
    if "research" in kind or kind in {"academic", "research_lab"}:
        return "research"
    return "unknown"


def access_method(record: dict[str, Any]) -> str:
    value = str(record.get("access_method", "")).lower()
    if "api" in value:
        return "api"
    if "git" in value or "repository" in value:
        return "git"
    if "download" in value or "bulk" in value or "feed" in value:
        return "public_download"
    if "manual" in value or "portal" in value or "browser" in value:
        return "manual"
    if "licens" in value:
        return "licensed_delivery"
    return "unknown"


def license_disposition(record: dict[str, Any]) -> str:
    licensing = record.get("licensing") or {}
    state = str(licensing.get("state", "")).upper()
    redistribution = str(licensing.get("redistribution", "")).lower()
    if state == "PROHIBITED" or "prohibited" in redistribution:
        return "prohibited"
    if state == "METADATA_ONLY":
        return "restricted"
    if state == "ATTRIBUTION_REQUIRED" or "attribution" in redistribution:
        return "attribution_required"
    if state == "CONFIRMED" and redistribution in {
        "permitted", "permitted_with_attribution", "yes", "allowed"
    }:
        return "approved" if "attribution" not in redistribution else "attribution_required"
    # PER_RECORD, REVIEW_REQUIRED, absent or unclear license are not promoted.
    return "review_required"


def registry_license_disposition(record: dict[str, Any]) -> str:
    licensing = record.get("licensing") or {}
    state = str(licensing.get("status", "")).lower()
    redistribution = str(licensing.get("redistribution", "")).lower()
    if state in {"prohibited", "rejected"} or "prohibited" in redistribution:
        return "prohibited"
    if state in {"confirmed", "approved"}:
        if "attribution" in redistribution:
            return "attribution_required"
        if any(token in redistribution for token in ("permitted", "allowed", "yes")):
            return "approved"
    if state in {"metadata_only", "restricted"} or "metadata_only" in redistribution:
        return "restricted"
    return "review_required"


def dataset_status(record: dict[str, Any], license_state: str) -> str:
    native = str(record.get("verification_state", "DISCOVERED")).upper()
    mapped = REVIEW_MAP.get(native, "DISCOVERED")
    if mapped == "REVIEW_REQUIRED" or license_state in {
        "review_required", "restricted", "prohibited"
    }:
        return "rejected" if license_state == "prohibited" else "review_required"
    return mapped.lower()


def semantic_type(record: dict[str, Any]) -> str:
    return SEMANTIC_MAP.get(str(record.get("value_kind", "unknown")).lower(), "UNKNOWN")


def review_state(record: dict[str, Any]) -> str:
    return REVIEW_MAP.get(str(record.get("state", "DISCOVERED")).upper(), "REVIEW_REQUIRED")


def schema_validator(name: str) -> Draft202012Validator:
    path = SCHEMA_DIR / name
    schema = json.loads(path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate_records(
    records: list[dict[str, Any]], validator: Draft202012Validator, label: str
) -> None:
    problems = []
    for index, record in enumerate(records):
        for error in validator.iter_errors(record):
            location = ".".join(str(part) for part in error.absolute_path) or "<root>"
            problems.append(f"{label}[{index}].{location}: {error.message}")
    if problems:
        raise ValueError("Schema validation failed:\n" + "\n".join(problems[:50]))


def write_jsonl(path: Path, records: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            handle.write(json.dumps(
                record, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
            ))
            handle.write("\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check-only", action="store_true", help="Validate without writing output.")
    parser.add_argument("--force", action="store_true", help="Replace an existing normalized output directory.")
    args = parser.parse_args()
    repo = args.repo.resolve()
    output = args.output if args.output.is_absolute() else repo / args.output

    catalogue_path = repo / CATALOGUE.relative_to(ROOT)
    evidence_path = repo / EVIDENCE.relative_to(ROOT)
    matrix_path = repo / MATRIX.relative_to(ROOT)
    catalogue = read_yaml(catalogue_path)
    registry = read_yaml(repo / SOURCE_REGISTRY.relative_to(ROOT))
    registry_sources = registry.get("sources")
    if not isinstance(registry_sources, list):
        raise ValueError("Andromeda source registry must contain a sources array")
    registry_by_id: dict[str, dict[str, Any]] = {}
    for record in registry_sources:
        native_id = str(record.get("id", "")).strip()
        if not native_id or native_id in registry_by_id:
            raise ValueError(f"Missing or duplicate Andromeda source id: {native_id!r}")
        registry_by_id[native_id] = record
    evidence = read_jsonl(evidence_path)
    matrix = read_yaml(matrix_path)
    datasets_native = catalogue.get("sources")
    matrix_native = matrix.get("records")
    if not isinstance(datasets_native, list) or not isinstance(matrix_native, list):
        raise ValueError("Catalogue.sources and corroboration_matrix.records must be arrays")

    evidence_by_id: dict[str, dict[str, Any]] = {}
    for record in evidence:
        claim_id = str(record.get("claim_id", "")).strip()
        if not claim_id or claim_id in evidence_by_id:
            raise ValueError(f"Missing or duplicate evidence claim_id: {claim_id!r}")
        evidence_by_id[claim_id] = record

    dataset_by_native_id: dict[str, dict[str, Any]] = {}
    for record in datasets_native:
        native_id = str(record.get("id", "")).strip()
        if not native_id or native_id in dataset_by_native_id:
            raise ValueError(f"Missing or duplicate dataset id: {native_id!r}")
        dataset_by_native_id[native_id] = record

    matrix_by_claim: dict[str, dict[str, Any]] = {}
    for record in matrix_native:
        claim_id = str(record.get("claim_id", "")).strip()
        if not claim_id or claim_id in matrix_by_claim:
            raise ValueError(f"Missing or duplicate matrix claim_id: {claim_id!r}")
        matrix_by_claim[claim_id] = record

    if set(matrix_by_claim) - set(evidence_by_id):
        missing = sorted(set(matrix_by_claim) - set(evidence_by_id))
        raise ValueError(f"Corroboration matrix references claims absent from ledger: {missing[:20]}")

    migration_ledger = json.loads((repo / "intelligence-corpus/migrations/ledger.json").read_text(encoding="utf-8"))
    checkpoint = migration_ledger["source_checkpoints"]["andromeda-evolution"]["commit"]
    acquired_at = snapshot_time(repo, checkpoint)

    input_files = {
        "source_registry": repo / SOURCE_REGISTRY.relative_to(ROOT),
        "catalogue": catalogue_path,
        "evidence": evidence_path,
        "matrix": matrix_path,
    }
    snapshot_records: list[dict[str, Any]] = []
    for key, path in input_files.items():
        snapshot_records.append({
            "snapshot_id": SNAPSHOT_IDS[key],
            "dataset_id": DATASET_IDS[key],
            "source_id": SOURCE_ID,
            "acquired_at": acquired_at,
            "publisher_revision": checkpoint,
            "publisher_version": str(catalogue.get("reviewed_at", "")) or None,
            "sha256": file_sha256(path),
            "size_bytes": path.stat().st_size,
            "artifact_ref": path.relative_to(repo).as_posix(),
            "format": path.suffix.lstrip("."),
            "retrieved_by": "centaurus-offline-normalizer",
            "verification_state": "hash_verified",
            "license_disposition": "review_required",
            "completeness": "complete",
            "record_count": (
                len(datasets_native) if key == "catalogue"
                else len(evidence) if key == "evidence"
                else len(matrix_native)
            ),
            "measurement_method": "Exact record count from parsed immutable repository snapshot; SHA-256 computed from raw bytes.",
            "notes": "Internal research-workspace snapshot. External record licenses remain dataset-specific and are not inherited from this repository artifact.",
        })

    source_records: dict[str, dict[str, Any]] = {
        SOURCE_ID: {
            "source_id": SOURCE_ID,
            "name": "Andromeda Evolution research workspace",
            "publisher": {"publisher_id": "CYBER-DEFENSE-SKILLS-REPO", "name": "Cyber Defense Skills repository"},
            "source_type": "research",
            "domain_scopes": ["cross_domain"],
            "authority": "research",
            "homepage": "https://cyber-defense-skills.invalid/CYBER-DEFENSE-SKILLS",
            "access_method": "git",
            "license": {
                "spdx_id": None,
                "disposition": "unknown",
                "notes": "The research workspace contains per-source content with heterogeneous licensing. No blanket content license is inferred.",
            },
            "review": {"status": "source_verified", "notes": f"Immutable source branch snapshot {checkpoint}."},
        }
    }
    source_id_by_native: dict[str, str] = {}
    for native_source in registry_sources:
        native_id = str(native_source["id"])
        source_id = stable_id("SRC", native_id, 84)
        source_id_by_native[native_id] = source_id
        publisher = text_value(native_source.get("publisher") or "Unknown publisher")
        canonical_url = native_source.get("canonical_url")
        licensing = native_source.get("licensing") or {}
        disposition = registry_license_disposition(native_source)
        domains = domain_scopes(native_source.get("domains"))
        source_records[source_id] = {
            "source_id": source_id,
            "name": text_value(native_source.get("name") or native_id),
            "publisher": {
                "publisher_id": stable_id("PUB", publisher, 80),
                "name": publisher,
                **({"url": canonical_url} if isinstance(canonical_url, str) and canonical_url.startswith(("https://", "http://")) else {}),
            },
            "source_type": source_type(native_source),
            "domain_scopes": domains,
            "authority": authority(native_source),
            **({"homepage": canonical_url} if isinstance(canonical_url, str) and canonical_url.startswith(("https://", "http://")) else {}),
            "access_method": access_method(native_source),
            "license": {
                "spdx_id": None,
                "disposition": disposition,
                "notes": text_value(licensing.get("review_note") or licensing.get("obligations") or "Native license details preserved in source registry; no blanket license inferred."),
            },
            "review": {
                "status": "review_required" if disposition in {"review_required", "restricted", "prohibited"} else "source_verified",
                "notes": f"Imported from Andromeda source registry; native id {native_id}; native licensing state {licensing.get('status', 'UNKNOWN')}.",
            },
        }

    normalized_datasets: list[dict[str, Any]] = []
    source_reference_crosswalk: list[dict[str, Any]] = []
    alias_suggestions = {"CVE-PROJECT": "CVE-LIST-V5", "NVD": "NVD-API-2"}
    for native in datasets_native:
        native_id = str(native["id"])
        native_source_ref = str(native.get("source_ref") or "").strip()
        exact_source_id = source_id_by_native.get(native_source_ref)
        canonical_url = native.get("canonical_url") or native.get("repository_url")
        domains = domain_scopes(native.get("domains"))
        publisher = text_value(native.get("publisher") or "Unresolved publisher")
        provisional_source_id = None
        if exact_source_id:
            source_id = exact_source_id
            crosswalk_status = "exact_match"
            candidate_source_id = exact_source_id
        else:
            crosswalk_status = "unresolved_native_alias" if native_source_ref else "missing_source_ref"
            candidate_source_id = None
            # Create a provisional source only from explicit native publisher/URL
            # fields. It is not merged with the canonical registry or promoted.
            if native.get("publisher") or canonical_url:
                provisional_source_id = stable_id("SRC", f"PROVISIONAL-{native_id}", 84)
                source_id = provisional_source_id
                source_records[provisional_source_id] = {
                    "source_id": provisional_source_id,
                    "name": text_value(native.get("name") or publisher),
                    "publisher": {
                        "publisher_id": stable_id("PUB", publisher, 80),
                        "name": publisher,
                        **({"url": canonical_url} if isinstance(canonical_url, str) and canonical_url.startswith(("https://", "http://")) else {}),
                    },
                    "source_type": source_type(native),
                    "domain_scopes": domains,
                    "authority": authority(native),
                    **({"homepage": canonical_url} if isinstance(canonical_url, str) and canonical_url.startswith(("https://", "http://")) else {}),
                    "access_method": access_method(native),
                    "license": {
                        "spdx_id": None,
                        "disposition": "review_required",
                        "notes": "Provisional source identity derived only from this dataset's explicit native publisher/URL fields; license and source identity require review.",
                    },
                    "review": {
                        "status": "review_required",
                        "notes": f"Provisional source for dataset {native_id}; native source_ref={native_source_ref or 'MISSING'}; no canonical source-registry match accepted.",
                    },
                }
            else:
                source_id = SOURCE_ID
        source_reference_crosswalk.append({
            "native_dataset_id": native_id,
            "native_source_ref": native_source_ref or None,
            "matched_source_id": exact_source_id,
            "candidate_source_id": candidate_source_id,
            "provisional_source_id": provisional_source_id,
            "suggested_native_source_id": alias_suggestions.get(native_source_ref),
            "suggested_source_id": source_id_by_native.get(alias_suggestions.get(native_source_ref, "")),
            "status": crosswalk_status,
            "decision": "exact ID match only; otherwise a provisional source is created from explicit publisher/URL metadata, never fuzzy-matched to another source",
        })
        licensing = native.get("licensing") or {}
        license_state = license_disposition(native)
        volume = native.get("volume") or {}
        provenance = native.get("provenance") or {}
        native_version = provenance.get("artifact_version") or native.get("dataset_version")
        count = volume.get("records")
        count = count if type(count) is int and count >= 0 else None
        native_formats = native.get("format")
        normalized_datasets.append({
            "dataset_id": stable_id("DS", native_id, 104),
            "source_id": source_id,
            "native_dataset_id": native_id,
            "name": text_value(native.get("name") or native_id),
            "description": text_value(native.get("notes") or native.get("measurement_note") or ""),
            "native_format": native_format(native_formats),
            "dataset_version": text_value(native_version) or None,
            "publisher_revision": text_value(provenance.get("source_revision")) or None,
            "domain_scopes": domains,
            **({"canonical_uri": canonical_url} if isinstance(canonical_url, str) and canonical_url.startswith(("https://", "http://")) else {}),
            "license_disposition": license_state,
            "expected_cadence": text_value(native.get("cadence")) or None,
            "record_count": count,
            "count_method": text_value(volume.get("method")) or None,
            "status": dataset_status(native, license_state),
            "snapshot_ids": [],
            "notes": json.dumps({
                "native_verification_state": native.get("verification_state"),
                "native_volume": volume,
                "native_licensing": licensing,
                "native_quality": native.get("quality"),
                "native_evidence_refs": native.get("evidence_refs"),
                "native_source_ref": native.get("source_ref"),
                "native_safety_class": native.get("safety_class"),
                "native_notes": native.get("notes"),
            }, ensure_ascii=False, sort_keys=True, default=str),
        })

    internal_dataset_names = {
        "source_registry": ("Andromeda source registry", len(registry_sources), "yaml"),
        "catalogue": ("Master dataset catalogue", len(datasets_native), "yaml"),
        "evidence": ("Evidence ledger", len(evidence), "jsonl"),
        "matrix": ("Corroboration matrix", len(matrix_native), "yaml"),
    }
    for key, (name, count, fmt) in internal_dataset_names.items():
        normalized_datasets.append({
            "dataset_id": DATASET_IDS[key],
            "source_id": SOURCE_ID,
            "native_dataset_id": f"andromeda-evolution:{key}",
            "name": name,
            "description": "Immutable research artifact from the Andromeda Evolution source snapshot.",
            "native_format": fmt,
            "dataset_version": checkpoint,
            "publisher_revision": checkpoint,
            "domain_scopes": ["cross_domain"],
        "license_disposition": "review_required",
        "record_count": count,
        "count_method": "Exact parsed row count in the immutable Git source snapshot.",
        "status": "review_required",
        "snapshot_ids": [SNAPSHOT_IDS[key]],
            "notes": "Internal evidence artifact; source-content license is evaluated independently per claim/dataset.",
        })

    entity_domains = {
        str(item["id"]): domain_scopes(item.get("domains"))
        for item in datasets_native
    }
    normalized_claims: list[dict[str, Any]] = []
    for native in evidence:
        claim_id = str(native["claim_id"])
        entity = str(native.get("entity") or claim_id)
        kind = str(native.get("claim_type") or "research_claim")
        primary_source = native.get("primary_source") or {}
        evidence_ref = primary_source.get("url") or (
            f"{input_files['evidence'].relative_to(repo).as_posix()}#{claim_id}"
        )
        related_domains = entity_domains.get(entity, ["cross_domain"])
        normalized_claims.append({
            "claim_id": claim_id,
            "native_record_id": claim_id,
            "subject": {"entity_type": kind, "entity_id": entity},
            "predicate": re.sub(r"[^A-Z0-9_]+", "_", kind.upper()).strip("_") or "RESEARCH_CLAIM",
            "object": text_value(native.get("claim_text") or ""),
            "semantic_type": semantic_type(native),
            "source_id": SOURCE_ID,
            "dataset_id": DATASET_IDS["evidence"],
            "snapshot_id": SNAPSHOT_IDS["evidence"],
            "evidence_refs": [str(evidence_ref)],
            "domain_scopes": related_domains,
            "review_state": review_state(native),
            "qualifiers": {
                "source_native": native,
                "normalization_policy": "The claim record is attributed to the research ledger snapshot; primary_source details are preserved without claiming direct ingestion of the publisher's underlying dataset.",
            },
        })

    evidence_ids = set(evidence_by_id)
    matrix_snapshot = SNAPSHOT_IDS["matrix"]
    evidence_snapshot = SNAPSHOT_IDS["evidence"]
    normalized_relationships: list[dict[str, Any]] = []
    quarantined: list[dict[str, Any]] = []
    seen_relationships: set[str] = set()

    def append_relationship(
        matrix_record: dict[str, Any], relation: str, target: str,
        support_ids: list[str], native_relation: str,
    ) -> None:
        missing_ids = sorted(set(support_ids) - evidence_ids)
        if missing_ids:
            quarantined.append({
                "source_claim_id": matrix_record.get("claim_id"),
                "native_relation": native_relation,
                "target": target,
                "supporting_claim_ids": support_ids,
                "reason": "Supporting claim reference not present in the captured evidence ledger.",
                "missing_claim_ids": missing_ids,
                "source_native_record": matrix_record,
            })
            return
        key = "\0".join([str(matrix_record.get("claim_id")), relation, target, *sorted(support_ids)])
        relationship_id = "RL-" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:32].upper()
        if relationship_id in seen_relationships:
            return
        seen_relationships.add(relationship_id)
        relationship_review_state = REVIEW_MAP.get(
            str(matrix_record.get("conclusion_state", "REVIEW_REQUIRED")).upper(),
            "REVIEW_REQUIRED",
        )
        if relationship_review_state == "MEASURED":
            relationship_review_state = "REVIEW_REQUIRED"
        normalized_relationships.append({
            "relationship_id": relationship_id,
            "subject": {
                "entity_type": str(matrix_record.get("entity_type") or "entity"),
                "entity_id": str(matrix_record.get("entity") or matrix_record.get("claim_id")),
            },
            "predicate": relation,
            "native_relation": native_relation,
            "object": {"entity_type": "reference", "entity_id": str(target)},
            "supporting_claim_ids": sorted(set(support_ids)),
            "source_snapshot_ids": [evidence_snapshot, matrix_snapshot],
            "review_state": relationship_review_state,
            "notes": json.dumps({
                "native_conclusion_state": matrix_record.get("conclusion_state"),
                "conclusion_reason": matrix_record.get("conclusion_reason"),
                "primary_evidence": matrix_record.get("primary_evidence"),
                "independent_contrast": matrix_record.get("independent_contrast"),
                "conflicts": matrix_record.get("conflicts"),
            }, ensure_ascii=False, sort_keys=True, default=str),
        })

    for native in matrix_native:
        primary_id = str(native["claim_id"])
        for relation_record in list_value(native.get("relationships")):
            native_relation = str(relation_record.get("relation", "")).lower()
            predicate = PREDICATE_MAP.get(native_relation)
            target = str(relation_record.get("target") or "")
            if not predicate or not target:
                quarantined.append({
                    "source_claim_id": primary_id,
                    "native_relation": native_relation,
                    "target": target,
                    "reason": "Unsupported or incomplete native relationship.",
                    "source_native_record": relation_record,
                })
                continue
            support = [primary_id]
            if relation_record.get("evidence_claim"):
                support.append(str(relation_record["evidence_claim"]))
            append_relationship(native, predicate, target, support, native_relation)

        for target in list_value(native.get("independent_contrast")):
            append_relationship(native, "CONTRASTS_WITH", str(target),
                [primary_id, str(target)], "independent_contrast")
        for target in list_value(native.get("conflicts")):
            append_relationship(native, "CONTRADICTS", str(target),
                [primary_id, str(target)], "conflicts")

    source_list = sorted(source_records.values(), key=lambda x: x["source_id"])
    dataset_list = sorted(normalized_datasets, key=lambda x: x["dataset_id"])
    snapshot_records.sort(key=lambda x: x["snapshot_id"])
    normalized_claims.sort(key=lambda x: x["claim_id"])
    normalized_relationships.sort(key=lambda x: x["relationship_id"])

    validators = {
        "sources": schema_validator("source.schema.json"),
        "datasets": schema_validator("dataset.schema.json"),
        "snapshots": schema_validator("snapshot.schema.json"),
        "claims": schema_validator("claim.schema.json"),
        "relationships": schema_validator("relationship.schema.json"),
    }
    validate_records(source_list, validators["sources"], "sources")
    validate_records(dataset_list, validators["datasets"], "datasets")
    validate_records(snapshot_records, validators["snapshots"], "snapshots")
    validate_records(normalized_claims, validators["claims"], "claims")
    validate_records(normalized_relationships, validators["relationships"], "relationships")

    source_ids = {x["source_id"] for x in source_list}
    dataset_ids = {x["dataset_id"] for x in dataset_list}
    snapshot_ids = {x["snapshot_id"] for x in snapshot_records}
    claim_ids = {x["claim_id"] for x in normalized_claims}
    errors = []
    for item in dataset_list:
        if item["source_id"] not in source_ids:
            errors.append(f"dataset {item['dataset_id']} has missing source {item['source_id']}")
        if not set(item.get("snapshot_ids", [])) <= snapshot_ids:
            errors.append(f"dataset {item['dataset_id']} has a dangling snapshot reference")
    for item in normalized_claims:
        if item["source_id"] not in source_ids or item["dataset_id"] not in dataset_ids:
            errors.append(f"claim {item['claim_id']} has a dangling source/dataset reference")
        if item["snapshot_id"] not in snapshot_ids:
            errors.append(f"claim {item['claim_id']} has a dangling snapshot reference")
    for item in normalized_relationships:
        if not set(item["supporting_claim_ids"]) <= claim_ids:
            errors.append(f"relationship {item['relationship_id']} has dangling claim references")
        if not set(item["source_snapshot_ids"]) <= snapshot_ids:
            errors.append(f"relationship {item['relationship_id']} has dangling snapshot references")
    if errors:
        raise ValueError("Referential integrity failed:\n" + "\n".join(errors[:50]))

    report = {
        "normalizer_version": "1.0.0",
        "source_snapshot_commit": checkpoint,
        "source_registry_records": len(registry_sources),
        "provisional_source_records": sum(1 for x in source_reference_crosswalk if x.get("provisional_source_id")),
        "source_reference_crosswalk": {
            "exact_matches": sum(x["status"] == "exact_match" for x in source_reference_crosswalk),
            "unresolved_native_aliases": sum(x["status"] == "unresolved_native_alias" for x in source_reference_crosswalk),
            "missing_source_ref": sum(x["status"] == "missing_source_ref" for x in source_reference_crosswalk),
        },
        "source_files": {
            key: {
                "path": path.relative_to(repo).as_posix(),
                "sha256": file_sha256(path),
                "size_bytes": path.stat().st_size,
            } for key, path in input_files.items()
        },
        "counts": {
            "native_dataset_catalogue_entries": len(datasets_native),
            "source_records": len(source_list),
            "dataset_records": len(dataset_list),
            "snapshot_records": len(snapshot_records),
            "native_evidence_claims": len(evidence),
            "claim_records": len(normalized_claims),
            "native_matrix_records": len(matrix_native),
            "relationship_records": len(normalized_relationships),
            "quarantined_relationship_records": len(quarantined),
        },
        "license_policy": "Dataset licenses are mapped conservatively. PER_RECORD/REVIEW_REQUIRED/unknown are not promoted. Internal research artifacts remain review_required.",
        "promotion_policy": "ACCEPTED_FOR_INGESTION is mapped to REVIEW_REQUIRED; no record becomes ACCEPTED_FOR_QUERY automatically.",
        "validation": {
            "json_schema": "passed",
            "referential_integrity": "passed",
            "unresolved_native_relationships": len(quarantined),
        },
        "runtime_activation": False,
    }

    if args.check_only:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0

    if output.exists() and not args.force:
        raise FileExistsError(f"{output} already exists; use --force only after reviewing the current output")
    output.parent.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix=".centaurus-normalize-", dir=output.parent))
    try:
        write_jsonl(stage / "sources.jsonl", source_list)
        (stage / "source-reference-crosswalk.json").write_text(
            json.dumps(source_reference_crosswalk, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        write_jsonl(stage / "datasets.jsonl", dataset_list)
        write_jsonl(stage / "snapshots.jsonl", snapshot_records)
        write_jsonl(stage / "claims.jsonl", normalized_claims)
        write_jsonl(stage / "relationships.jsonl", normalized_relationships)
        write_jsonl(stage / "quarantined_relationships.jsonl", quarantined)
        (stage / "normalization-report.json").write_text(
            json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True, default=str) + "\n",
            encoding="utf-8",
        )
        if output.exists():
            shutil.rmtree(output)
        os.replace(stage, output)
    except Exception:
        shutil.rmtree(stage, ignore_errors=True)
        raise

    print(json.dumps(report, indent=2, ensure_ascii=False))
    print(f"Normalized records written to: {output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, yaml.YAMLError) as exc:
        print(f"Centaurus normalization failed: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
