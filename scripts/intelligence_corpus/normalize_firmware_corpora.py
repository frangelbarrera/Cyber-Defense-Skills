#!/usr/bin/env python3
"""Normalize the Andromeda Evolution firmware-corpus reference layer offline."""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[2]
RAW = ROOT / "intelligence-corpus/raw/andromeda-evolution/knowledge/firmware_corpora/firmware_corpora.v1.yaml"
LEDGER = ROOT / "intelligence-corpus/migrations/ledger.json"
SCHEMA = ROOT / "intelligence-corpus/schemas/firmware-corpus.schema.json"
OUT = ROOT / "intelligence-corpus/normalized/firmware-corpora"
SOURCE_PATH = "knowledge/firmware_corpora/firmware_corpora.v1.yaml"
VERSION = "1.0.0"


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, text=True, stdout=subprocess.PIPE).stdout.strip()  # noqa: S603, S607  # intentional subprocess call to a vetted external tool over local files in an offline analysis script


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def stable_id(native_id: str) -> str:
    token = "".join(ch if ch.isalnum() else "-" for ch in native_id.upper()).strip("-")
    return f"FW-{token}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", type=Path, default=ROOT)
    ap.add_argument("--output", type=Path, default=OUT)
    ap.add_argument("--check-only", action="store_true")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()
    repo = args.repo.resolve()
    raw = repo / RAW.relative_to(ROOT)
    output = args.output if args.output.is_absolute() else repo / args.output
    ledger = json.loads((repo / LEDGER.relative_to(ROOT)).read_text(encoding="utf-8"))
    checkpoint = ledger["source_checkpoints"]["andromeda-evolution"]
    commit = checkpoint["commit"]
    tree = checkpoint["tree"]
    blob = git(repo, "rev-parse", f"{commit}:{SOURCE_PATH}")
    imported = [x for x in ledger["imported_files"] if x["source_branch"] == "andromeda-evolution" and x["source_path"] == SOURCE_PATH]
    if not imported or imported[-1]["source_blob_sha"] != blob:
        raise ValueError("Firmware corpus raw file is not represented by the migration ledger")
    doc = yaml.safe_load(raw.read_text(encoding="utf-8"))
    records = doc.get("records") if isinstance(doc, dict) else None
    if not isinstance(records, list) or not records:
        raise ValueError("Firmware corpus document must contain a non-empty records list")
    normalized = []
    seen = set()
    for native in records:
        native_clean = json.loads(json.dumps(native, default=str))
        native_id = str(native_clean.get("id", "")).strip()
        if not native_id or native_id in seen:
            raise ValueError(f"Missing or duplicate firmware record id: {native_id!r}")
        seen.add(native_id)
        source = dict(native_clean.get("source") or {})
        license_text = str(native_clean.get("license") or "")
        disposition = "review_required" if license_text else "unknown"
        facts = {k: native_clean[k] for k in ("size", "tools", "measured") if k in native_clean}
        normalized.append({
            "record_id": stable_id(native_id),
            "record_kind": native_clean.get("kind"),
            "name": native_clean.get("name"),
            "source": source,
            "scope": str(native_clean.get("scope") or "unknown"),
            "license_disposition": disposition,
            "facts": facts,
            "native_record": native_clean,
            "review_state": "REVIEW_REQUIRED",
            "provenance": {"source_branch": "andromeda-evolution", "source_commit": commit, "source_tree": tree, "source_path": SOURCE_PATH, "source_blob_sha": blob, "normalizer_version": VERSION},
        })
    validator = Draft202012Validator(json.loads(SCHEMA.read_text(encoding="utf-8")), format_checker=FormatChecker())
    errors: list[str] = []
    for i, record in enumerate(normalized):
        errors.extend(f"records[{i}].{'.'.join(map(str, e.absolute_path))}: {e.message}" for e in validator.iter_errors(record))
    if errors:
        raise ValueError("Schema validation failed:\n" + "\n".join(errors[:50]))
    report = {"normalizer": "centaurus-firmware-corpora", "version": VERSION, "source_commit": commit, "source_tree": tree, "source_path": SOURCE_PATH, "source_sha256": sha256(raw), "record_count": len(normalized), "record_kinds": {kind: sum(x["record_kind"] == kind for x in normalized) for kind in sorted({x["record_kind"] for x in normalized})}, "license_policy": "Research/vendor-published terms remain REVIEW_REQUIRED; no firmware images or tools are acquired or executed.", "runtime_activation": False}
    if args.check_only:
        print(json.dumps(report, indent=2))
        return 0
    if output.exists() and any(output.iterdir()) and not args.force:
        raise FileExistsError(f"Output exists; use --force: {output}")
    output.mkdir(parents=True, exist_ok=True)
    (output / "records.jsonl").write_text("".join(json.dumps(x, sort_keys=True, ensure_ascii=False, separators=(",", ":")) + "\n" for x in normalized), encoding="utf-8")
    report["output_sha256"] = {"records.jsonl": sha256(output / "records.jsonl")}
    (output / "normalization-report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))
    print(f"Normalized firmware corpus pack written to: {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
