"""Phase P1 offline adapters for OSV, SBOM and Wazuh exports.

These adapters acquire exactly one bounded local regular-file snapshot, reject
ambiguous JSON, preserve source provenance, and never contact a provider. SBOM
packages become universal assets; OSV records remain vulnerability intelligence
and are deliberately not asserted as deployed-asset findings.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from engine.agent.safe_file import read_regular_file_bytes
from engine.agent.telemetry import _MAX_BYTES, _reject_deep_nesting
from engine.assets.core import UniversalAssetCollection

P1_PARSER_ID = "htm.p1-offline-adapters"
P1_PARSER_VERSION = 1
MAX_RECORDS = 10_000
MAX_COMPONENTS = 10_000
MAX_DEPENDENCIES = 50_000
MAX_TEXT = 2048


class P1ImportError(ValueError):
    """Malformed, ambiguous or over-limit offline export."""


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise P1ImportError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _load_json(path: str | Path, *, label: str) -> tuple[Any, dict[str, Any]]:
    source = Path(path)
    try:
        raw = read_regular_file_bytes(source, max_bytes=_MAX_BYTES, label=label)
    except ValueError as exc:
        raise P1ImportError(str(exc)) from exc
    try:
        text = raw.decode("utf-8")
        _reject_deep_nesting(text)
        payload = json.loads(text, object_pairs_hook=_reject_duplicates, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        if isinstance(exc, P1ImportError):
            raise
        raise P1ImportError(f"{label}: invalid bounded JSON: {exc}") from exc
    return payload, {
        "source_file": source.name,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
        "parser": {"id": P1_PARSER_ID, "version": P1_PARSER_VERSION},
    }


def _reject_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON constant {value!r} is not allowed")


def _bounded_text(value: Any, context: str, *, required: bool = False) -> str | None:
    if value is None:
        if required:
            raise P1ImportError(f"{context}: required string")
        return None
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT:
        raise P1ImportError(f"{context}: must be a non-empty string of at most {MAX_TEXT} characters")
    return value.strip()


def _claim(subject: str, value: Any, *, source_format: str, index: int) -> dict[str, Any]:
    return {
        "claim_id": f"observed:{source_format}:{index}",
        "subject": subject,
        "observation_type": "evidence_export",
        "source_format": source_format,
        "value": value,
    }


def _envelope(
    format_id: str,
    provenance: dict[str, Any],
    observed: list[dict[str, Any]],
    unknown: list[dict[str, Any]],
    limits: dict[str, Any],
    *,
    max_claims: int,
    max_output_bytes: int | None,
) -> dict[str, Any]:
    if isinstance(max_claims, bool) or not isinstance(max_claims, int) or max_claims < 1:
        raise P1ImportError("max_claims must be a positive integer")
    if max_output_bytes is not None and (
        isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int)
        or max_output_bytes < 1
    ):
        raise P1ImportError("max_output_bytes must be a positive integer or None")
    all_claims = observed + unknown
    emitted = all_claims[:max_claims]
    emitted_observed = [claim for claim in emitted if claim in observed]
    emitted_unknown = [claim for claim in emitted if claim in unknown]
    result: dict[str, Any] = {
        "status": "ingested",
        "format": format_id,
        "parser": provenance["parser"],
        "provenance": provenance,
        "claims": {"observed": emitted_observed, "matched": [], "inferred": [], "unknown": emitted_unknown},
        "counts": {"observed": len(observed), "matched": 0, "inferred": 0, "unknown": len(unknown), "emitted": len(emitted)},
        "truncated": len(emitted) < len(all_claims),
        "max_claims": max_claims,
        "evidence_semantics": "All observations are copied from an operator-supplied export. They are not live observations and do not confirm deployment or vulnerability applicability.",
        "limits": limits,
    }
    result["transport"] = {
        "max_output_bytes": max_output_bytes,
        "serialized_bytes": 0,
        "claims_dropped_for_transport": 0,
    }
    if max_output_bytes is not None:
        while True:
            size = len(json.dumps(result, ensure_ascii=False).encode("utf-8"))
            if result["transport"]["serialized_bytes"] == size:
                break
            result["transport"]["serialized_bytes"] = size
        while result["transport"]["serialized_bytes"] > max_output_bytes:
            if result["claims"]["observed"]:
                result["claims"]["observed"].pop()
            elif result["claims"]["unknown"]:
                result["claims"]["unknown"].pop()
            else:
                raise P1ImportError("max_output_bytes is below the fixed P1 result overhead")
            result["transport"]["claims_dropped_for_transport"] += 1
            result["transport"]["truncated"] = True
            result["truncated"] = True
            result["counts"]["emitted"] -= 1
            while True:
                size = len(json.dumps(result, ensure_ascii=False).encode("utf-8"))
                if result["transport"]["serialized_bytes"] == size:
                    break
                result["transport"]["serialized_bytes"] = size
    return result


def import_osv(path: str | Path, *, max_claims: int = 200, max_output_bytes: int | None = None) -> dict[str, Any]:
    """Import one OSV vulnerability JSON or a bounded OSV batch."""
    payload, provenance = _load_json(path, label="OSV export")
    records = payload.get("vulns") if isinstance(payload, dict) and "vulns" in payload else [payload]
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise P1ImportError(f"OSV export must contain at most {MAX_RECORDS} vulnerability records")
    observed: list[dict[str, Any]] = []
    for index, item in enumerate(records):
        if not isinstance(item, dict):
            raise P1ImportError(f"OSV vulnerability {index} must be an object")
        vuln_id = _bounded_text(item.get("id"), f"OSV[{index}].id", required=True)
        assert vuln_id is not None
        affected = item.get("affected", [])
        if not isinstance(affected, list) or len(affected) > MAX_COMPONENTS:
            raise P1ImportError(f"OSV[{index}].affected must be a bounded array")
        normalized_affected = []
        for affected_index, entry in enumerate(affected):
            if not isinstance(entry, dict):
                raise P1ImportError(f"OSV[{index}].affected[{affected_index}] must be an object")
            package = entry.get("package")
            if not isinstance(package, dict):
                raise P1ImportError(f"OSV[{index}].affected[{affected_index}].package must be an object")
            ecosystem = _bounded_text(package.get("ecosystem"), "OSV package ecosystem", required=True)
            name = _bounded_text(package.get("name"), "OSV package name", required=True)
            ranges = entry.get("ranges", [])
            if not isinstance(ranges, list) or len(ranges) > 64:
                raise P1ImportError("OSV affected ranges must be a bounded array")
            normalized_affected.append({"ecosystem": ecosystem, "package": name, "ranges": ranges, "versions": entry.get("versions", [])})
        observed.append(_claim(vuln_id, {"id": vuln_id, "summary": item.get("summary"), "affected": normalized_affected, "aliases": item.get("aliases", []), "references": item.get("references", [])}, source_format="osv", index=index))
    provenance["declared"] = {"record_count": len(observed), "applicability": "not_evaluated"}
    unknown = [_claim("file", {"status": "not_assessed", "reason": "OSV describes vulnerability intelligence; package presence and deployment were not established."}, source_format="osv-unknown", index=0)]
    return _envelope("osv", provenance, observed, unknown, {"max_records": MAX_RECORDS, "max_bytes": _MAX_BYTES}, max_claims=max_claims, max_output_bytes=max_output_bytes)


def _identity(fields: Mapping[str, Any], source_ref: str) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for field in ("vendor", "product", "model", "catalog_number", "hardware_revision", "software_version", "firmware", "hostname"):
        value = fields.get(field)
        result[field] = {"value": value, "status": "declared", "provenance": {"basis": "read_only_export", "source_ref": source_ref}} if isinstance(value, str) and value else {"value": "", "status": "unknown"}
    return result


def import_sbom(path: str | Path, *, max_claims: int = 200, max_output_bytes: int | None = None) -> dict[str, Any]:
    """Import CycloneDX JSON or SPDX JSON and validate its universal asset graph."""
    payload, provenance = _load_json(path, label="SBOM export")
    if not isinstance(payload, dict):
        raise P1ImportError("SBOM document must be an object")
    source_ref = provenance["source_file"]
    assets: list[dict[str, Any]] = []
    relationships: dict[str, list[dict[str, str]]] = {}
    if isinstance(payload.get("components"), list):
        components = payload["components"]
        if len(components) > MAX_COMPONENTS:
            raise P1ImportError("CycloneDX components exceed the bounded limit")
        for index, component in enumerate(components):
            if not isinstance(component, dict):
                raise P1ImportError(f"CycloneDX component {index} must be an object")
            ref = _bounded_text(component.get("bom-ref") or component.get("purl") or component.get("name"), f"component[{index}]", required=True)
            assert ref is not None
            name = _bounded_text(component.get("name"), f"component[{index}].name", required=True)
            version = _bounded_text(component.get("version"), f"component[{index}].version")
            publisher = _bounded_text(component.get("publisher"), f"component[{index}].publisher")
            purl = component.get("purl")
            identifiers = [{"type": "purl", "value": purl, "exactness": "exact", "source_ref": source_ref}] if isinstance(purl, str) and purl.startswith("pkg:") else []
            asset_id = f"component:{ref}"
            assets.append({"asset_id": asset_id, "kind": "software_package", "identity": _identity({"vendor": publisher, "product": name, "software_version": version}, source_ref), "identifiers": identifiers, "name": name, "extra": {"ecosystem": str(component.get("type", "library")), "evidence_class": "sbom_export"}})
            relationships[ref] = []
        for dependency in payload.get("dependencies", []) or []:
            if not isinstance(dependency, dict):
                raise P1ImportError("CycloneDX dependency must be an object")
            ref = dependency.get("ref")
            if not isinstance(ref, str):
                raise P1ImportError("CycloneDX dependency ref must be a string")
            relationships.setdefault(ref, [])
            for target in dependency.get("dependsOn", []) or []:
                if not isinstance(target, str):
                    raise P1ImportError("CycloneDX dependency target must be a string")
                relationships[ref].append({"target_asset_id": f"component:{target}", "type": "depends_on"})
                if sum(len(items) for items in relationships.values()) > MAX_DEPENDENCIES:
                    raise P1ImportError("CycloneDX dependencies exceed the bounded limit")
    elif isinstance(payload.get("packages"), list):
        packages = payload["packages"]
        if len(packages) > MAX_COMPONENTS:
            raise P1ImportError("SPDX packages exceed the bounded limit")
        for index, package in enumerate(packages):
            if not isinstance(package, dict):
                raise P1ImportError(f"SPDX package {index} must be an object")
            spdx_id = _bounded_text(package.get("SPDXID"), f"SPDX package[{index}].SPDXID", required=True)
            name = _bounded_text(package.get("name"), f"SPDX package[{index}].name", required=True)
            version = _bounded_text(package.get("versionInfo"), f"SPDX package[{index}].versionInfo")
            purl = package.get("externalRefs", [{}])[0].get("referenceLocator") if isinstance(package.get("externalRefs"), list) and package.get("externalRefs") else None
            identifiers = [{"type": "purl", "value": purl, "exactness": "exact", "source_ref": source_ref}] if isinstance(purl, str) and purl.startswith("pkg:") else [{"type": "other", "value": spdx_id, "exactness": "exact", "source_ref": source_ref}]
            assets.append({"asset_id": f"package:{spdx_id}", "kind": "software_package", "identity": _identity({"product": name, "software_version": version}, source_ref), "identifiers": identifiers, "name": name, "extra": {"evidence_class": "sbom_export"}})
    else:
        raise P1ImportError("SBOM format not recognized: expected CycloneDX components or SPDX packages")
    by_id = {asset["asset_id"] for asset in assets}
    for asset in assets:
        ref = asset["asset_id"].split(":", 1)[1]
        asset["relationships"] = [rel for rel in relationships.get(ref, []) if rel["target_asset_id"] in by_id]
    document = UniversalAssetCollection.from_document({"schema": "htm.universal-assets/1", "source_label": source_ref, "assets": assets}).to_dict()
    provenance["declared"] = {"asset_count": len(assets), "deployment": "not_established"}
    observed = [_claim(asset["asset_id"], asset, source_format="sbom", index=index) for index, asset in enumerate(document["assets"])]
    unknown = [_claim("deployment", {"status": "unknown", "reason": "SBOM presence does not prove installation, execution or reachability."}, source_format="sbom-unknown", index=0)]
    result = _envelope("sbom", provenance, observed, unknown, {"max_components": MAX_COMPONENTS, "max_dependencies": MAX_DEPENDENCIES, "max_bytes": _MAX_BYTES}, max_claims=max_claims, max_output_bytes=max_output_bytes)
    result["universal_assets"] = document
    return result


def import_wazuh(path: str | Path, *, max_claims: int = 200, max_output_bytes: int | None = None) -> dict[str, Any]:
    """Import a Wazuh JSON/JSONL export as bounded read-only evidence."""
    payload, provenance = _load_json(path, label="Wazuh export")
    records = payload.get("data") if isinstance(payload, dict) and isinstance(payload.get("data"), list) else payload if isinstance(payload, list) else [payload]
    if not isinstance(records, list) or len(records) > MAX_RECORDS:
        raise P1ImportError(f"Wazuh export must contain at most {MAX_RECORDS} records")
    observed = []
    for index, record in enumerate(records):
        if not isinstance(record, dict):
            raise P1ImportError(f"Wazuh record {index} must be an object")
        safe = {key: value for key, value in record.items() if not any(token in key.casefold() for token in ("password", "secret", "token", "private_key"))}
        observed.append(_claim(str(record.get("id") or record.get("agent", {}).get("id") or f"record-{index}"), safe, source_format="wazuh", index=index))
    provenance["declared"] = {"record_count": len(observed), "mode": "read_only_export", "active_response": False, "command_monitoring": False}
    unknown = [_claim("file", {"status": "not_assessed", "reason": "Wazuh export evidence was imported without active response, command monitoring or live agent access."}, source_format="wazuh-unknown", index=0)]
    return _envelope("wazuh", provenance, observed, unknown, {"max_records": MAX_RECORDS, "max_bytes": _MAX_BYTES}, max_claims=max_claims, max_output_bytes=max_output_bytes)
