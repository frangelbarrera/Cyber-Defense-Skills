"""Compare the local ICS technique catalog with a pinned MITRE ATT&CK STIX release.

This tool is read-only with respect to the repository knowledge base. It reports
drift and can optionally save the exact upstream snapshot; it never rewrites
curated technique records automatically.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen

from engine.kb import KnowledgeBase

ROOT = Path(__file__).resolve().parents[1]
_VERSION = re.compile(r"^[0-9]+\.[0-9]+$")
_ATTACK_ID = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")
_MAX_BYTES = 15 * 1024 * 1024
_TIMEOUT = 30


def bundle_url(version: str) -> str:
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise ValueError("version must use the numeric form MAJOR.MINOR, e.g. 20.0")
    return (
        "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"
        f"master/ics-attack/ics-attack-{version}.json"
    )


def fetch_bundle(version: str, timeout: int = _TIMEOUT) -> bytes:
    request = Request(bundle_url(version), headers={"User-Agent": "cyber-defense-skills-knowledge-review/1.0"})  # noqa: S310 - hardcoded MITRE ATT&CK STIX URL (https://raw.githubusercontent.com/mitre-attack/...)
    with urlopen(request, timeout=timeout) as response:  # noqa: S310 - same hardcoded MITRE URL; bounded read with _MAX_BYTES guard
        if getattr(response, "status", 200) != 200:
            raise RuntimeError(f"MITRE STIX download returned HTTP {response.status}")
        raw = response.read(_MAX_BYTES + 1)
    if len(raw) > _MAX_BYTES:
        raise ValueError(f"MITRE STIX bundle exceeds {_MAX_BYTES} bytes")
    return raw


def extract_technique_ids(bundle: Any) -> tuple[set[str], set[str]]:
    if not isinstance(bundle, dict) or not isinstance(bundle.get("objects"), list):
        raise ValueError("STIX bundle must contain an objects array")
    active: set[str] = set()
    retired: set[str] = set()
    for item in bundle["objects"]:
        if not isinstance(item, dict) or item.get("type") != "attack-pattern":
            continue
        identifiers = {
            ref.get("external_id")
            for ref in item.get("external_references", [])
            if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack"
        }
        for identifier in identifiers:
            if not isinstance(identifier, str) or not _ATTACK_ID.fullmatch(identifier):
                continue
            if item.get("revoked") is True or item.get("x_mitre_deprecated") is True:
                retired.add(identifier)
            else:
                active.add(identifier)
    overlap = active & retired
    if overlap:
        raise ValueError(f"STIX bundle marks technique IDs both active and retired: {sorted(overlap)}")
    return active, retired


def build_report(bundle: Any, local_ids: set[str], version: str, raw: bytes) -> dict[str, Any]:
    active, retired = extract_technique_ids(bundle)
    return {
        "source": "MITRE ATT&CK for ICS STIX 2.1",
        "version": version,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "local_count": len(local_ids),
        "upstream_active_count": len(active),
        "upstream_retired_count": len(retired),
        "missing_locally": sorted(active - local_ids),
        "local_not_active_upstream": sorted(local_ids - active),
        "local_marked_retired_upstream": sorted(local_ids & retired),
        "automatic_updates": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", default="20.0", help="Pinned MITRE ATT&CK release (default: 20.0)")
    parser.add_argument("--knowledge-dir", type=Path, default=ROOT / "knowledge")
    parser.add_argument("--snapshot-dir", type=Path, default=None,
                        help="Optional directory for retaining the exact downloaded STIX bundle")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)

    raw = fetch_bundle(args.version)
    try:
        bundle = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Downloaded MITRE STIX data is not valid UTF-8 JSON: {exc}") from exc
    kb = KnowledgeBase.load(args.knowledge_dir)
    report = build_report(bundle, set(kb.techniques), args.version, raw)

    if args.snapshot_dir is not None:
        args.snapshot_dir.mkdir(parents=True, exist_ok=True)
        filename = f"ics-attack-{args.version}-{report['sha256'][:12]}.json"
        (args.snapshot_dir / filename).write_bytes(raw)
        report["snapshot"] = str(args.snapshot_dir / filename)

    if args.format == "json":
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"MITRE ATT&CK ICS {args.version} — SHA-256 {report['sha256']}")
        print(f"Local: {report['local_count']} | upstream active: {report['upstream_active_count']} | retired: {report['upstream_retired_count']}")
        print(f"Missing locally: {len(report['missing_locally'])}")
        print(f"Local not active upstream: {len(report['local_not_active_upstream'])}")
        print(f"Locally present but retired upstream: {len(report['local_marked_retired_upstream'])}")
        for label in ("missing_locally", "local_not_active_upstream", "local_marked_retired_upstream"):
            if report[label]:
                print(f"{label}: {', '.join(report[label])}")
        print("No knowledge files were modified.")
        if "snapshot" in report:
            print(f"Snapshot: {report['snapshot']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
