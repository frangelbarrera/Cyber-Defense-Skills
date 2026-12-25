#!/usr/bin/env python3
"""Normalize Andromeda Frontier, malware profiles and dossier artifacts offline.

No network requests are made. Native IDs and content are retained. External
source licenses are not inherited, and research assertions are not promoted.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml
from normalize_andromeda_evolution import (
    ROOT,
    domain_scopes,
    file_sha256,
    read_jsonl,
    read_yaml,
    schema_validator,
    stable_id,
    text_value,
    validate_records,
    write_jsonl,
)

RAW = ROOT / "intelligence-corpus/raw/andromeda"
FRONTIER = RAW / "research/andromeda-frontier"
DOSSIER = RAW / "research/andromeda-dossier/2026-11-16"
PROFILES = RAW / "knowledge/malware-pathology"
DEFAULT_OUTPUT = ROOT / "intelligence-corpus/normalized/andromeda"
SOURCE_REGISTRY_ID = "SRC-ANDROMEDA-RESEARCH-WORKSPACE"

def snapshot_time(repo: Path, commit: str) -> str:
    result = subprocess.run(  # noqa: S603  # intentional subprocess call to a vetted external tool over local files in an offline analysis script
        ["git", "-C", str(repo), "show", "-s", "--format=%cI", commit],  # noqa: S607  # deliberate PATH-resolved executable in an offline analysis script
        check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
    )
    if result.returncode or not result.stdout.strip():
        raise RuntimeError("Cannot resolve pinned Andromeda commit timestamp; fetch the branch first.")
    return result.stdout.strip()

def access_method(value: Any) -> str:
    token = str(value or "").lower()
    if "api" in token or "http" in token:
        return "api"
    if "git" in token or "repository" in token:
        return "git"
    if "download" in token or "bulk" in token or "feed" in token:
        return "public_download"
    if "manual" in token or "portal" in token or "browser" in token:
        return "manual"
    if "license" in token:
        return "licensed_delivery"
    return "unknown"

def license_disposition(value: Any) -> str:
    token = str(value or "").lower()
    if "prohibit" in token:
        return "prohibited"
    if "metadata_attribution" in token or "attribution_required" in token:
        return "attribution_required"
    if "metadata_only" in token:
        return "restricted"
    if "confirmed" in token and ("permitted" in token or "allowed" in token):
        return "approved"
    return "review_required"

def source_type(entry: dict[str, Any]) -> str:
    text = " ".join(str(x).lower() for x in entry.get("data_types", [])) + " " + str(entry.get("domain", "")).lower()
    if any(x in text for x in ("vulnerability", "cve", "advisory")):
        return "vulnerability_database"
    if any(x in text for x in ("threat", "malware", "indicator")):
        return "threat_intelligence"
    if any(x in text for x in ("telemetry", "pcap", "zeek", "suricata")):
        return "telemetry"
    if any(x in text for x in ("framework", "technique", "control")):
        return "framework"
    return "other"

def native_review(value: Any) -> str:
    review_word = str(value or "").upper()
    if review_word in {"SOURCE_VERIFIED", "TECHNICALLY_VERIFIED"}:
        return "SOURCE_VERIFIED"
    if review_word == "MEASURED":
        return "MEASURED"
    if review_word == "CORROBORATED":
        return "CORROBORATED"
    if review_word == "REJECTED":
        return "REJECTED"
    return "REVIEW_REQUIRED"

def safe_id(prefix: str, native: Any, limit: int = 140) -> str:
    return stable_id(prefix, native, limit)

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--force", action="store_true")
    args = parser.parse_args()
    repo = args.repo.resolve()
    output = args.output if args.output.is_absolute() else repo / args.output
    ledger = json.loads((repo / "intelligence-corpus/migrations/ledger.json").read_text(encoding="utf-8"))
    checkpoint = ledger["source_checkpoints"]["andromeda"]["commit"]
    acquired_at = snapshot_time(repo, checkpoint)

    catalogue_path = repo / FRONTIER.relative_to(ROOT) / "master_catalogue.yaml"
    evidence_path = repo / FRONTIER.relative_to(ROOT) / "evidence_ledger.jsonl"
    overlap_path = repo / FRONTIER.relative_to(ROOT) / "overlap_matrix.yaml"
    catalogue = read_yaml(catalogue_path)
    entries = catalogue.get("entries")
    evidence = read_jsonl(evidence_path)
    overlap = read_yaml(overlap_path).get("comparisons")
    if not isinstance(entries, list) or not isinstance(overlap, list):
        raise ValueError("Frontier catalogue.entries and overlap_matrix.comparisons must be arrays")
    by_native_id: dict[str, dict[str, Any]] = {}
    for entry in entries:
        native_id = str(entry.get("id", "")).strip()
        if not native_id or native_id in by_native_id:
            raise ValueError(f"Missing or duplicate Frontier source id: {native_id!r}")
        by_native_id[native_id] = entry

    source_records = [{
        "source_id": SOURCE_REGISTRY_ID,
        "name": "Andromeda research workspace",
        "publisher": {"publisher_id": "CYBER-DEFENSE-SKILLS-REPO", "name": "Cyber Defense Skills repository"},
        "source_type": "research", "domain_scopes": ["cross_domain"], "authority": "research",
        "homepage": "https://cyber-defense-skills.invalid/CYBER-DEFENSE-SKILLS",
        "access_method": "git",
        "license": {"spdx_id": None, "disposition": "unknown",
                    "notes": "Repository research artifacts contain heterogeneous source content; no blanket license is inferred."},
        "review": {"status": "source_verified", "notes": f"Captured at Andromeda commit {checkpoint}."},
    }]
    datasets: list[dict[str, Any]] = []
    snapshots: list[dict[str, Any]] = []
    claims: list[dict[str, Any]] = []
    source_id_map: dict[str, str] = {}
    dataset_id_map: dict[str, str] = {}

    artifact_specs = [
        ("frontier-catalogue", catalogue_path, len(entries), "yaml"),
        ("frontier-evidence", evidence_path, len(evidence), "jsonl"),
        ("frontier-overlap", overlap_path, len(overlap), "yaml"),
    ]
    for key, path, count, fmt in artifact_specs:
        dsid = safe_id("DS", f"ANDROMEDA-{key.upper()}", 104)
        ssid = safe_id("SS", f"ANDROMEDA-{key.upper()}", 124)
        datasets.append({
            "dataset_id": dsid, "source_id": SOURCE_REGISTRY_ID,
            "native_dataset_id": f"andromeda-frontier:{key}",
            "name": f"Andromeda Frontier {key.replace('-', ' ')}",
            "description": "Immutable Frontier research artifact; not a publisher dataset.",
            "native_format": fmt, "dataset_version": checkpoint,
            "publisher_revision": checkpoint, "domain_scopes": ["cross_domain"],
            "license_disposition": "review_required", "record_count": count,
            "count_method": "Exact parsed record count from captured research artifact.",
            "status": "review_required", "snapshot_ids": [ssid],
            "notes": "Internal research artifact; source content rights are reviewed per upstream source.",
        })
        snapshots.append({
            "snapshot_id": ssid, "dataset_id": dsid, "source_id": SOURCE_REGISTRY_ID,
            "acquired_at": acquired_at, "publisher_revision": checkpoint,
            "publisher_version": str(catalogue.get("version", "1")),
            "sha256": file_sha256(path), "size_bytes": path.stat().st_size,
            "artifact_ref": path.relative_to(repo).as_posix(), "format": fmt,
            "retrieved_by": "centaurus-offline-normalizer",
            "verification_state": "hash_verified", "license_disposition": "review_required",
            "completeness": "complete", "record_count": count,
            "measurement_method": "Parsed record count and SHA-256 of captured Git blob.",
            "notes": "Snapshot of internal research artifact; not evidence that upstream corpus was downloaded.",
        })

    evidence_snapshot = safe_id("SS", "ANDROMEDA-FRONTIER-EVIDENCE", 124)
    for entry in entries:
        native_id = str(entry["id"])
        sid = safe_id("SRC", native_id, 84)
        did = safe_id("DS", native_id, 104)
        source_id_map[native_id] = sid
        dataset_id_map[native_id] = did
        publisher = text_value(entry.get("publisher") or "Unknown publisher")
        url = entry.get("canonical_url")
        domain = domain_scopes(entry.get("domain"))
        license_state = license_disposition(entry.get("license"))
        source_records.append({
            "source_id": sid, "name": text_value(entry.get("name") or native_id),
            "publisher": {"publisher_id": safe_id("PUB", publisher, 80), "name": publisher,
                          **({"url": url} if isinstance(url, str) and url.startswith(("https://", "http://")) else {})},
            "source_type": source_type(entry), "domain_scopes": domain,
            "authority": "unknown",
            **({"homepage": url} if isinstance(url, str) and url.startswith(("https://", "http://")) else {}),
            "access_method": access_method(entry.get("access")),
            "license": {"spdx_id": None, "disposition": license_state,
                        "notes": f"Native license field: {entry.get('license', 'UNKNOWN')}; no broader license inferred."},
            "review": {"status": "review_required" if license_state in {"review_required", "restricted", "prohibited"} else "source_verified",
                       "notes": f"Frontier candidate {native_id}; native status {entry.get('status', 'UNKNOWN')}; research candidate only."},
        })
        datasets.append({
            "dataset_id": did, "source_id": sid, "native_dataset_id": native_id,
            "name": text_value(entry.get("name") or native_id),
            "description": text_value(entry.get("integration") or entry.get("measured") or ""),
            "native_format": "other", "dataset_version": None, "publisher_revision": None,
            "domain_scopes": domain,
            **({"canonical_uri": url} if isinstance(url, str) and url.startswith(("https://", "http://")) else {}),
            "license_disposition": license_state, "expected_cadence": text_value(entry.get("incremental_update")) or None,
            "record_count": None, "count_method": None,
            "status": "review_required", "snapshot_ids": [],
            "notes": json.dumps({"native_entry": entry, "promotion": "not promoted; research candidate only"}, ensure_ascii=False, sort_keys=True),
        })

    seen_claims: set[str] = set()
    for native in evidence:
        native_claim_id = str(native.get("claim_id", "")).strip()
        candidate = str(native.get("source_id", "")).strip()
        if not native_claim_id or native_claim_id in seen_claims:
            raise ValueError(f"Missing or duplicate Frontier claim id: {native_claim_id!r}")
        seen_claims.add(native_claim_id)
        if candidate not in source_id_map:
            raise ValueError(f"Frontier claim {native_claim_id} references unknown candidate {candidate}")
        url = native.get("evidence_url")
        claims.append({
            "claim_id": safe_id("CL", native_claim_id, 144),
            "native_record_id": native_claim_id,
            "subject": {"entity_type": "source_candidate", "entity_id": candidate},
            "predicate": "SOURCE_CANDIDATE_EVIDENCE",
            "object": text_value(native.get("claim") or ""),
            "semantic_type": {"measured": "OBSERVED", "publisher_reported": "OBSERVED", "calculated": "DERIVED", "estimate": "INFERRED", "unknown": "UNKNOWN"}.get(str(native.get("measurement_type", "")).lower(), "UNKNOWN"),
            "source_id": SOURCE_REGISTRY_ID,
            "dataset_id": safe_id("DS", "ANDROMEDA-FRONTIER-EVIDENCE", 104),
            "snapshot_id": evidence_snapshot,
            "evidence_refs": [str(url or native.get("report_ref") or f"{evidence_path.relative_to(repo).as_posix()}#{native_claim_id}")],
            "domain_scopes": domain_scopes(by_native_id[candidate].get("domain")),
            "review_state": native_review(native.get("status")),
            "qualifiers": {"source_native": native, "normalization_note": "Research claim about a source candidate; not a claim that the upstream corpus has been acquired."},
        })

    overlap_assessments = []
    overlap_by_candidate = {str(x.get("candidate")): x for x in overlap}
    if len(overlap_by_candidate) != len(overlap):
        raise ValueError("Duplicate candidate in Frontier overlap matrix")
    for candidate, assessment in overlap_by_candidate.items():
        if candidate not in by_native_id:
            raise ValueError(f"Overlap matrix references unknown Frontier candidate {candidate}")
        overlap_assessments.append({
            "candidate_source_id": source_id_map[candidate],
            "candidate_native_id": candidate,
            "classification": assessment.get("classification", "UNKNOWN"),
            "existing_match_text": assessment.get("existing_match", ""),
            "basis": assessment.get("basis", ""),
            "review_state": "REVIEW_REQUIRED",
            "native_record": assessment,
            "policy": "No canonical entity edge created from free-text overlap assessment; target identity requires explicit resolution.",
        })

    profile_records = []
    profile_source_id = "SRC-ANDROMEDA-MALWARE-PROFILES"
    source_records.append({
        "source_id": profile_source_id, "name": "Andromeda curated malware behavior profiles",
        "publisher": {"publisher_id": "CYBER-DEFENSE-SKILLS-REPO", "name": "Cyber Defense Skills repository"},
        "source_type": "threat_intelligence", "domain_scopes": ["ot_ics", "cross_domain"],
        "authority": "research", "access_method": "git",
        "license": {"spdx_id": None, "disposition": "review_required",
                    "notes": "Curated profile files include third-party references; rights are per source."},
        "review": {"status": "review_required", "notes": "Defensive behavior profiles; no malware binaries or execution procedures imported."},
    })
    profile_paths = sorted((repo / PROFILES.relative_to(ROOT)).glob("*.yaml"))
    for path in profile_paths:
        native = read_yaml(path)
        native_id = str(native.get("id", path.stem))
        did = safe_id("DS", native_id, 104)
        ssid = safe_id("SS", f"PROFILE-{native_id}", 124)
        profile_records.append({
            "native_profile_id": native_id, "name": native.get("name"),
            "aliases": native.get("aliases", []), "target": native.get("target"),
            "summary": native.get("summary"), "behaviors": native.get("behaviors", []),
            "detection_ideas": native.get("detection_ideas", []),
            "techniques": sorted({str(t) for b in native.get("behaviors", []) for t in b.get("techniques", [])}),
            "references": native.get("references", []),
            "source_file": path.relative_to(repo).as_posix(),
            "source_sha256": file_sha256(path),
            "review_state": "REVIEW_REQUIRED",
        })
        datasets.append({
            "dataset_id": did, "source_id": profile_source_id, "native_dataset_id": native_id,
            "name": text_value(native.get("name") or native_id),
            "description": text_value(native.get("summary") or ""),
            "native_format": "yaml", "dataset_version": None, "publisher_revision": checkpoint,
            "domain_scopes": ["ot_ics"], "license_disposition": "review_required",
            "record_count": len(native.get("behaviors", [])),
            "count_method": "Count of behavior records in the captured defensive profile.",
            "status": "review_required", "snapshot_ids": [ssid],
            "notes": "Behavioral profile only; original profile retained and not promoted to execution authority.",
        })
        snapshots.append({
            "snapshot_id": ssid, "dataset_id": did, "source_id": profile_source_id,
            "acquired_at": acquired_at, "publisher_revision": checkpoint,
            "publisher_version": None, "sha256": file_sha256(path), "size_bytes": path.stat().st_size,
            "artifact_ref": path.relative_to(repo).as_posix(), "format": "yaml",
            "retrieved_by": "centaurus-offline-normalizer", "verification_state": "hash_verified",
            "license_disposition": "review_required", "completeness": "complete",
            "record_count": len(native.get("behaviors", [])),
            "measurement_method": "Parsed behavior count and SHA-256 of captured YAML file.",
            "notes": "Internal defensive profile; cited source licenses remain independently reviewed.",
        })

    dossier_source_id = "SRC-ANDROMEDA-DOSSIER"
    source_records.append({
        "source_id": dossier_source_id, "name": "Andromeda cross-domain research dossier",
        "publisher": {"publisher_id": "CYBER-DEFENSE-SKILLS-REPO", "name": "Cyber Defense Skills repository"},
        "source_type": "research", "domain_scopes": ["cross_domain"], "authority": "research",
        "access_method": "git",
        "license": {"spdx_id": None, "disposition": "review_required",
                    "notes": "Research dossier references external publishers; no blanket redistribution right is inferred."},
        "review": {"status": "review_required", "notes": "Dossier manifest is partial-but-deliverable; unexecuted domains remain explicitly unexecuted."},
    })
    dossier_manifest_path = repo / DOSSIER.relative_to(ROOT) / "MANIFEST.json"
    dossier_manifest = json.loads(dossier_manifest_path.read_text(encoding="utf-8"))
    dossier_paths = sorted((repo / DOSSIER.relative_to(ROOT) / "reports").glob("*.md"))
    dossier_records = []
    for path in dossier_paths:
        native_id = path.stem
        did = safe_id("DS", f"DOSSIER-{native_id}", 104)
        ssid = safe_id("SS", f"DOSSIER-{native_id}", 124)
        dossier_records.append({
            "native_report_id": native_id, "title": native_id,
            "source_file": path.relative_to(repo).as_posix(),
            "source_sha256": file_sha256(path), "size_bytes": path.stat().st_size,
            "manifest_status": dossier_manifest.get("status"),
            "unexecuted_domains": dossier_manifest.get("unexecuted_domains", []),
            "review_state": "REVIEW_REQUIRED",
        })
        datasets.append({
            "dataset_id": did, "source_id": dossier_source_id,
            "native_dataset_id": native_id, "name": native_id,
            "description": "Research dossier report; read original report for full scope and limitations.",
            "native_format": "text", "dataset_version": checkpoint,
            "publisher_revision": checkpoint, "domain_scopes": ["cross_domain"],
            "license_disposition": "review_required", "record_count": None,
            "count_method": None, "status": "review_required", "snapshot_ids": [ssid],
            "notes": "Manifest status is partial-but-deliverable; no claim of exhaustive domain coverage.",
        })
        snapshots.append({
            "snapshot_id": ssid, "dataset_id": did, "source_id": dossier_source_id,
            "acquired_at": acquired_at, "publisher_revision": checkpoint,
            "publisher_version": None, "sha256": file_sha256(path), "size_bytes": path.stat().st_size,
            "artifact_ref": path.relative_to(repo).as_posix(), "format": "md",
            "retrieved_by": "centaurus-offline-normalizer", "verification_state": "hash_verified",
            "license_disposition": "review_required", "completeness": "complete",
            "record_count": None,
            "measurement_method": "File byte length and SHA-256; report content not converted into unsupported atomic claims.",
            "notes": "Individual report captured completely; parent dossier declares partial-but-deliverable status.",
        })

    validators = {
        "sources": schema_validator("source.schema.json"),
        "datasets": schema_validator("dataset.schema.json"),
        "snapshots": schema_validator("snapshot.schema.json"),
        "claims": schema_validator("claim.schema.json"),
    }
    source_records.sort(key=lambda x: str(x["source_id"]))
    datasets.sort(key=lambda x: x["dataset_id"])
    snapshots.sort(key=lambda x: x["snapshot_id"])
    claims.sort(key=lambda x: x["claim_id"])
    validate_records(source_records, validators["sources"], "sources")
    validate_records(datasets, validators["datasets"], "datasets")
    validate_records(snapshots, validators["snapshots"], "snapshots")
    validate_records(claims, validators["claims"], "claims")

    source_ids = {x["source_id"] for x in source_records}
    snapshot_ids = {x["snapshot_id"] for x in snapshots}
    dataset_ids = {x["dataset_id"] for x in datasets}
    for item in datasets:
        if item["source_id"] not in source_ids or not set(item.get("snapshot_ids", [])) <= snapshot_ids:
            raise ValueError(f"Dangling source/snapshot reference in dataset {item['dataset_id']}")
    for item in claims:
        if item["source_id"] not in source_ids or item["dataset_id"] not in dataset_ids or item["snapshot_id"] not in snapshot_ids:
            raise ValueError(f"Dangling source/dataset/snapshot reference in claim {item['claim_id']}")

    report = {
        "normalizer_version": "1.0.0", "source_snapshot_commit": checkpoint,
        "counts": {
            "frontier_source_candidates": len(entries), "frontier_evidence_claims": len(claims),
            "frontier_overlap_assessments": len(overlap_assessments),
            "malware_profiles": len(profile_records), "dossier_reports": len(dossier_records),
            "sources": len(source_records), "datasets": len(datasets),
            "snapshots": len(snapshots), "claims": len(claims),
        },
        "integrity": "all schema and reference checks passed when this report is produced",
        "promotion": "no automatic ACCEPTED_FOR_QUERY promotion",
        "runtime_activation": False,
        "license_policy": "review_required unless the captured native terms explicitly support a narrower disposition",
        "dossier_status": dossier_manifest.get("status"),
        "unexecuted_domains": dossier_manifest.get("unexecuted_domains", []),
    }
    if args.check_only:
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0
    if output.exists() and any(output.iterdir()) and not args.force:
        raise FileExistsError(f"{output} already contains output; pass --force after reviewing it")
    output.mkdir(parents=True, exist_ok=True)
    write_jsonl(output / "sources.jsonl", source_records)
    write_jsonl(output / "datasets.jsonl", datasets)
    write_jsonl(output / "snapshots.jsonl", snapshots)
    write_jsonl(output / "claims.jsonl", claims)
    write_jsonl(output / "overlap_assessments.jsonl", overlap_assessments)
    write_jsonl(output / "malware_profiles.jsonl", profile_records)
    write_jsonl(output / "dossier_reports.jsonl", dossier_records)
    (output / "normalization-report.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError, KeyError, yaml.YAMLError) as exc:
        print(f"Andromeda normalization failed: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
