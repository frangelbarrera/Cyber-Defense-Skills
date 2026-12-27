"""Defensive MCP tools for authorized evidence and bounded active discovery.

The optional MCP server exposes no shell, arbitrary network, device-write,
or arbitrary scenario-execution tool. Active discovery remains bounded by
local policy, per-call scope and explicit operator approval. Workspace file
inputs are confined to the configured root.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import re
import stat
import urllib.parse
from pathlib import Path
from typing import Any, Literal

from engine.agent.adapters import TwinScenarioAdapter
from engine.agent.detection import correlate_alerts, load_detection_rules
from engine.agent.planner import plan_read_only_assessment
from engine.agent.runtime import ScenarioRunner
from engine.agent.scenario import ScenarioError, load_scenario
from engine.cve_intelligence import assess_cve_intelligence
from engine.defensive_workflows import WorkflowEngine, WorkflowValidationError
from engine.endpoint_inventory import (
    EndpointInventoryError,
    load_endpoint_inventory_file,
    normalize_endpoint_inventory,
)
from engine.execution.net_guard import network_guard
from engine.execution.safety import SafetyGate
from engine.ingest.evidence import (
    SUPPORTED_FORMATS,
    ingest_evidence_file,
)
from engine.ingest.evidence import (
    list_evidence_capabilities as _list_evidence_capabilities,
)
from engine.kb import KnowledgeBase
from engine.operations.indicators import (
    analyze_hash as _analyze_hash,
)
from engine.operations.indicators import (
    analyze_url as _analyze_url,
)
from engine.operations.runner import OperationError as LiveOperationError
from engine.operations.runner import run_reviewed_local_operation
from engine.process_behavior import evaluate_process_behavior
from engine.redaction import redact_structure
from engine.remediation_proposals import (
    ProposalError,
    ProposalMachine,
    RemediationProposal,
)
from engine.security_assessment import (
    assess_tcp_discovery as _assess_tcp_discovery,
)
from engine.security_assessment import (
    list_assessment_capabilities as _list_assessment_capabilities,
)
from engine.strict_yaml import load_yaml_text
from integrations.android_adapter import (
    AndroidAdapterError,
)
from integrations.android_adapter import (
    adb_available as _android_adb_available,
)
from integrations.android_adapter import (
    authorization_parameters_digest as _android_parameters_digest,
)
from integrations.android_adapter import (
    collect_android_facts as _collect_android_facts,
)
from integrations.android_adapter import (
    scope_binding_digest as _android_scope_digest,
)
from integrations.android_adapter import (
    validate_android_request as _validate_android_request,
)
from integrations.connector_adapters import (
    ConnectorAdapterError,
)
from integrations.connector_adapters import (
    connector_contracts as _connector_contracts,
)
from integrations.connector_adapters import (
    inspect_connector_export as _inspect_connector_export,
)
from integrations.connector_catalog import list_connector_capabilities as _list_connector_capabilities
from integrations.discovery import (
    DiscoveryError,
)
from integrations.discovery import (
    discover_endpoints as _discover_endpoints,
)
from integrations.endpoint_adapter import collect_local_endpoint_facts as _collect_local_endpoint_facts
from integrations.file_inspect import inspect_file as _inspect_file_payload
from integrations.live_read import (
    LiveReadError,
)
from integrations.live_read import (
    _dsn_endpoint as _live_dsn_endpoint,
)
from integrations.live_read import (
    _sql_guard as _live_sql_guard,
)
from integrations.live_read import (
    http_get as _live_http_get,
)
from integrations.live_read import (
    http_head as _live_http_head,
)
from integrations.live_read import (
    read_path as _live_read_path,
)
from integrations.live_read import (
    sql_read as _live_sql_read,
)
from integrations.live_tool_catalog import (
    list_live_tool_catalog as _list_live_tool_catalog,
)
from integrations.live_tool_catalog import (
    plan_live_operation as _plan_live_operation,
)
from integrations.operator_audit import OperatorAuditLog
from integrations.operator_authorization import (
    AuthorizationError,
)
from integrations.operator_authorization import (
    payload_digest as _authorization_payload_digest,
)
from integrations.operator_authorization import (
    verify_and_consume as _verify_and_consume_authorization,
)
from integrations.operator_policy import load_policy as _load_operator_policy_document
from integrations.operator_scope import (
    ScopeContract,
    ScopeError,
    ensure_active_check,
    ensure_active_discovery_approval,
    ensure_mode,
)
from integrations.operator_scope import (
    error_envelope as _operator_error_envelope,
)
from integrations.operator_secrets import SecretStore, SecretStoreError
from integrations.operator_workflow import OperatorWorkflow, WorkflowError
from integrations.skill_catalog import load_skill_catalog
from integrations.virus_total import VirusTotalHashConnector
from twin.adapters.yaml_loader import load_twin

_MAX_OUTPUT_BYTES = 128 * 1024
_MAX_KNOWLEDGE_RECORD_BYTES = 32 * 1024
_MAX_TWINS = 100
_MAX_INPUT_BYTES = 20 * 1024 * 1024
_MAX_KNOWLEDGE_QUERY_BYTES = 200
_MAX_KNOWLEDGE_RESULTS = 50
# Calibrated for the strictest packaged twins: the #133 endpoint-service
# declarations add legitimate observed service claims, so the per-class cap
# must not silently evict core assessment evidence (process signal series)
# from a default report. The absolute response bound is still the byte
# budget; the per-class cap only shapes the report.
_MAX_CLAIMS_PER_CLASS = 64
_MAX_CVE_EVALUATIONS = 100_000
_MAX_PRODUCT_FAMILY_INDEX_BYTES = 512 * 1024
_MAX_PROCESS_SIGNAL_FILE_BYTES = 64 * 1024
_MAX_PROCESS_SIGNAL_SERIES = 16
_MAX_PROCESS_SAMPLE_VALUES = 1024
_PROCESS_SERIES_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_PROTOCOL_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_ALLOWED_ACTIONS = frozenset({"observe", "check"})
_KNOWLEDGE_CATALOGS = {
    "protocols": ("protocols", "id"),
    "techniques": ("attack-techniques", "id"),
    "playbooks": ("playbooks", "id"),
    "malware_profiles": ("malware-pathology", "id"),
    "vulnerabilities": ("vulns", "id"),
    "cve_intelligence": ("intelligence/vulnerabilities", "cve_id"),
    "process_behaviors": ("process-behaviors", "id"),
}
# The product-family registry is a single curated file, not a directory of
# records, so the products catalog is served by dedicated Workspace methods.
_PRODUCT_CATALOG = "products"
_PRODUCT_APPLICABILITY_NOTE = (
    "documented registry record: curated knowledge, not a network "
    "observation and not a confirmed vulnerability; without an exact "
    "product model, hardware revision and firmware/software version the "
    "applicability is unknown, never vulnerable"
)
_OPERATOR_AUDIT_LIMIT = 100
_APPROVED_DISCOVERY_TOKEN = object()


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON object key: {key}")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ValueError(f"non-finite JSON number is not permitted: {value}")


def _known_identity_value(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and value.strip().casefold() not in {"unknown", "n/a", "not specified"}
    )


def _https_sources(*collections: Any) -> list[str]:
    """Return stable, unique HTTPS references from known record fields."""
    urls: list[str] = []
    seen: set[str] = set()
    for collection in collections:
        if not isinstance(collection, (list, tuple)):
            continue
        for item in collection:
            candidate = item.get("url") if isinstance(item, dict) else item
            if isinstance(candidate, str) and candidate.startswith("https://") and candidate not in seen:
                seen.add(candidate)
                urls.append(candidate)
    return urls


def _load_product_family_index(
    workspace_root: Path, kb: KnowledgeBase
) -> tuple[dict[str, dict[str, Any]], str]:
    """Load the bounded, source-backed product-family index inside the workspace."""
    root = workspace_root.resolve(strict=True)
    path = (root / "knowledge" / "intelligence" / "products.yaml").resolve(strict=True)
    if not path.is_relative_to(root):
        raise ValueError("product-family index must resolve inside the workspace")
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise ValueError("product-family index must be a regular file")
        if info.st_size > _MAX_PRODUCT_FAMILY_INDEX_BYTES:
            raise ValueError("product-family index exceeds its byte limit")
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError("product-family index cannot be read") from exc
    if len(raw) > _MAX_PRODUCT_FAMILY_INDEX_BYTES:
        raise ValueError("product-family index exceeds its byte limit")
    try:
        payload = load_yaml_text(raw.decode("utf-8"), source="intelligence/products.yaml")
    except (UnicodeError, ValueError) as exc:
        raise ValueError(f"product-family index is invalid: {exc}") from exc
    if not isinstance(payload, dict) or payload.get("schema_version") != 1:
        raise ValueError("product-family index schema_version must be 1")
    records = payload.get("families")
    if not isinstance(records, list):
        raise ValueError("product-family index families must be a list")
    indexed: dict[str, dict[str, Any]] = {}
    for position, record in enumerate(records):
        if not isinstance(record, dict):
            raise ValueError(f"product-family record {position} must be a mapping")
        record_id = record.get("id")
        vendor = record.get("vendor")
        products = record.get("products")
        if not isinstance(record_id, str) or not record_id.strip() or len(record_id) > 128:
            raise ValueError(f"product-family record {position} has an invalid id")
        if record_id in indexed:
            raise ValueError(f"duplicate product-family id: {record_id}")
        if not isinstance(vendor, str) or not vendor.strip():
            raise ValueError(f"product-family {record_id} has an invalid vendor")
        if (
            not isinstance(products, list)
            or not products
            or any(not isinstance(item, str) or not item.strip() for item in products)
        ):
            raise ValueError(f"product-family {record_id} has no valid exact product labels")
        indexed[record_id] = record
    reviewed_at = payload.get("reviewed_at")
    return indexed, reviewed_at if isinstance(reviewed_at, str) else ""


_OPERATIONAL_SOURCE_IDS = ("NVD", "CISA-KEV", "FIRST-EPSS")


def _registered_sources_view(source_registry: Any) -> dict[str, Any]:
    """Describe the operational CVE sources and the vendor-registry aggregate.

    URLs and access methods come from the committed source registry; this is
    a descriptive view, not an authorization, and no entry here downloads,
    connects or synchronizes anything.
    """
    getter = source_registry.get if hasattr(source_registry, "get") else None
    entries: list[dict[str, Any]] = []
    for source_id in _OPERATIONAL_SOURCE_IDS:
        record = getter(source_id) if getter is not None else None
        if not isinstance(record, dict):
            continue
        method = "local_read"
        contract = record.get("contract")
        if isinstance(contract, dict):
            access = contract.get("access")
            if isinstance(access, dict):
                operations = access.get("operations")
                if (
                    isinstance(operations, list)
                    and operations
                    and isinstance(operations[0], dict)
                ):
                    method = str(operations[0].get("method", "local_read"))[:64]
        entries.append({
            "id": source_id,
            "organization": record.get("organization"),
            "type": record.get("type"),
            "url": record.get("url"),
            "method": method,
        })
    vendor_count = sum(
        1
        for record in (
            list(source_registry.values())
            if hasattr(source_registry, "values") else []
        )
        if isinstance(record, dict) and str(record.get("type", "")).startswith("vendor_")
    )
    return {
        "authority": "descriptive_only_not_an_authorization",
        "operational_cve_sources": entries,
        "vendor_source_records": vendor_count,
        "total_registered": len(source_registry) if hasattr(source_registry, "__len__") else 0,
        "registry_path": "knowledge/intelligence/sources.yaml",
        "note": (
            "NVD, CISA KEV and FIRST EPSS are the operational CVE metadata "
            "sources, listed with their URL and access method; vendor "
            "product-security pages are registered for source-reference "
            "validation only and are not queried at runtime"
        ),
    }


def _build_assessment_claim_report(
    *,
    workspace_root: Path,
    twin: Any,
    twin_file: Path,
    telemetry_file: Path | None,
    telemetry_format: str,
    process_signals_file: Path | None,
    process_signal_series: list[dict[str, Any]],
    adapter: TwinScenarioAdapter,
    kb: KnowledgeBase,
) -> dict[str, Any]:
    """Build typed claims for one deterministic, read-only twin assessment.

    Observed values are copied literally from a twin manifest or normalized
    operator-supplied file. Evidence origin always distinguishes a modeled
    twin declaration from imported offline evidence. Matched claims are
    deterministic joins to a curated record and point back to an observed
    claim. Unknown records gaps or work not performed; it is never a clean result.
    """
    by_class: dict[str, list[dict[str, Any]]] = {
        "observed": [],
        "matched": [],
        "inferred": [],
        "unknown": [],
    }
    totals = {name: 0 for name in by_class}

    def add(claim: dict[str, Any]) -> bool:
        claim_class = claim["claim_class"]
        totals[claim_class] += 1
        if len(by_class[claim_class]) >= _MAX_CLAIMS_PER_CLASS:
            return False
        by_class[claim_class].append(claim)
        return True

    twin_source = {
        "source_path": twin_file.relative_to(workspace_root).as_posix(),
        "source_kind": "simulation_twin_manifest",
        "twin_id": twin.meta.id,
    }
    identity_claim_ids: dict[str, str] = {}
    observed_ids: set[str] = set()

    for asset_id, asset in sorted(twin.assets.items()):
        identity = {
            "vendor": str(getattr(asset, "vendor", "UNKNOWN")),
            "product": str(getattr(asset, "product", "UNKNOWN")),
            "model": str(getattr(asset, "model", "UNKNOWN")),
            "catalog_number": str(getattr(asset, "catalog_number", "UNKNOWN")),
            "hardware_revision": str(getattr(asset, "hardware_revision", "UNKNOWN")),
            "firmware": str(getattr(asset, "firmware", "UNKNOWN")),
            "software_version": str(getattr(asset, "software_version", "UNKNOWN")),
        }
        identity_id = f"OBS:TWIN:{asset_id}:IDENTITY"
        if add({
            "claim_id": identity_id,
            "claim_class": "observed",
            "claim_type": "asset_identity",
            "subject": {"asset_id": asset_id},
            "value": identity,
            "evidence_origin": "twin_declared",
            "evidence_class": "declared_simulation_model_not_observed_device_state",
            "provenance": {**twin_source, "asset_id": asset_id},
        }):
            identity_claim_ids[asset_id] = identity_id
            observed_ids.add(identity_id)

        missing: list[str] = []
        if not _known_identity_value(identity["vendor"]):
            missing.append("vendor")
        if not _known_identity_value(identity["product"]):
            missing.append("product")
        if not (
            _known_identity_value(identity["model"])
            or _known_identity_value(identity["catalog_number"])
        ):
            missing.append("model_or_catalog_number")
        if not (
            _known_identity_value(identity["firmware"])
            or _known_identity_value(identity["software_version"])
        ):
            missing.append("firmware_or_software_version")
        if missing and asset_id in identity_claim_ids:
            add({
                "claim_id": f"UNK:TWIN:{asset_id}:IDENTITY",
                "claim_class": "unknown",
                "claim_type": "asset_identity_completeness",
                "subject": {"asset_id": asset_id},
                "value": {"status": "incomplete", "missing_fields": missing},
                "reason": (
                    "The declared inventory does not contain every discriminator "
                    "needed for exact product/version applicability. No value was inferred."
                ),
                "derived_from": [identity_claim_ids[asset_id]],
                "provenance": {**twin_source, "asset_id": asset_id},
            })

        # Explicit operating context is a model declaration, not a live OS check.
        context_attributes = getattr(asset, "attributes", {}) or {}
        if "os" in context_attributes or "legacy_os" in context_attributes:
            zone = twin.zones.get(asset.zone)
            operating_system = context_attributes.get("os", "UNKNOWN")
            if not isinstance(operating_system, str) or not operating_system.strip():
                operating_system = "UNKNOWN"
            legacy_os = context_attributes.get("legacy_os", "UNKNOWN")
            if type(legacy_os) is not bool:
                legacy_os = "UNKNOWN"
            context_id = f"OBS:TWIN:{asset_id}:CONTEXT"
            if add({
                "claim_id": context_id,
                "claim_class": "observed",
                "claim_type": "asset_context",
                "subject": {"asset_id": asset_id},
                "value": {
                    "asset_name": asset.name,
                    "asset_type": asset.type,
                    "role": getattr(asset, "role", "unknown"),
                    "zone_id": asset.zone,
                    "zone_kind": zone.kind if zone is not None else "UNKNOWN",
                    "operating_system": operating_system,
                    "legacy_os": legacy_os,
                },
                "evidence_origin": "twin_declared",
                "evidence_class": "declared_simulation_model_not_observed_device_state",
                "provenance": {**twin_source, "asset_id": asset_id},
            }):
                observed_ids.add(context_id)

        for index, service in enumerate(asset.services):
            service_id = f"OBS:TWIN:{asset_id}:SERVICE:{index}"
            if not add({
                "claim_id": service_id,
                "claim_class": "observed",
                "claim_type": "declared_service",
                "subject": {"asset_id": asset_id},
                "value": {
                    "protocol": service.protocol,
                    "port": service.port,
                    "authentication": service.auth,
                    "direction": service.direction,
                },
                "evidence_origin": "twin_declared",
                "evidence_class": "declared_simulation_model_not_observed_device_state",
                "provenance": {**twin_source, "asset_id": asset_id, "service_index": index},
            }):
                continue
            observed_ids.add(service_id)

            protocol_entry = kb.protocol_for(service.protocol)
            if protocol_entry is None:
                add({
                    "claim_id": f"UNK:PROTOCOL:{asset_id}:{index}",
                    "claim_class": "unknown",
                    "claim_type": "protocol_knowledge",
                    "subject": {"asset_id": asset_id, "protocol": service.protocol},
                    "value": {"status": "unmatched"},
                    "reason": "No curated protocol record matches this exact normalized protocol id.",
                    "derived_from": [service_id],
                    "evidence_class": "curated_knowledge_match_not_available",
                })
            else:
                add({
                    "claim_id": f"MATCH:PROTOCOL:{asset_id}:{index}:{protocol_entry.id}",
                    "claim_class": "matched",
                    "claim_type": "protocol_knowledge",
                    "subject": {"asset_id": asset_id},
                    "value": {
                        "protocol": service.protocol,
                        "match_basis": "exact_normalized_protocol_identifier",
                        "match_status": "catalog_record_match",
                    },
                    "knowledge_record_id": protocol_entry.id,
                    "knowledge_catalog": "protocols",
                    "source_urls": _https_sources(protocol_entry.references),
                    "evidence_class": "curated_knowledge_not_observed_environment",
                    "derived_from": [service_id],
                })

    # Connections are topology declarations in the simulation twin. Resolve
    # both endpoints to zones so a cross-zone edge is visible without
    # describing it as an observed network flow.
    def endpoint_zone(endpoint: str) -> tuple[str, str]:
        if endpoint in twin.assets:
            zone_id = twin.assets[endpoint].zone
        elif endpoint in twin.zones:
            zone_id = endpoint
        else:
            return "UNKNOWN", "UNKNOWN"
        zone = twin.zones.get(zone_id)
        return zone_id, zone.kind if zone is not None else "UNKNOWN"

    for index, connection in enumerate(twin.connections):
        source_zone_id, source_zone_kind = endpoint_zone(connection.src)
        destination_zone_id, destination_zone_kind = endpoint_zone(connection.dst)
        crosses_zone_boundary = (
            source_zone_id != "UNKNOWN"
            and destination_zone_id != "UNKNOWN"
            and source_zone_id != destination_zone_id
        )
        connection_id = f"OBS:TWIN:{twin.meta.id}:CONNECTION:{index}"
        if add({
            "claim_id": connection_id,
            "claim_class": "observed",
            "claim_type": "declared_connection",
            "subject": {
                "source": connection.src,
                "destination": connection.dst,
            },
            "value": {
                "source": connection.src,
                "destination": connection.dst,
                "protocol": connection.protocol,
                "port": connection.port,
                "allowed": connection.allowed,
                "bidirectional": connection.bidirectional,
                "source_zone_id": source_zone_id,
                "source_zone_kind": source_zone_kind,
                "destination_zone_id": destination_zone_id,
                "destination_zone_kind": destination_zone_kind,
                "crosses_zone_boundary": crosses_zone_boundary,
            },
            "evidence_origin": "twin_declared",
            "evidence_class": "declared_simulation_model_not_observed_device_state",
            "provenance": {**twin_source, "connection_index": index},
        }):
            observed_ids.add(connection_id)

    # A denied connection row is a declared isolation expectation: an
    # expected-deny rule for one zone pair at one protocol's granularity.
    # An allowed connection whose resolved endpoint zones and protocol
    # match such a rule contradicts the declared segmentation policy. The
    # violation is derived from two model rows; it is never presented as an
    # observed network flow, session or device event.
    denied_expectations = []
    for index, connection in enumerate(twin.connections):
        if connection.allowed:
            continue
        expected_source, _source_kind = endpoint_zone(connection.src)
        expected_destination, _destination_kind = endpoint_zone(connection.dst)
        if expected_source == "UNKNOWN" or expected_destination == "UNKNOWN":
            continue
        denied_expectations.append(
            (index, expected_source, expected_destination, connection.protocol)
        )

    violation_sequence = 0
    for index, connection in enumerate(twin.connections):
        if not connection.allowed:
            continue
        source_zone_id, source_zone_kind = endpoint_zone(connection.src)
        destination_zone_id, destination_zone_kind = endpoint_zone(connection.dst)
        if (
            source_zone_id == "UNKNOWN"
            or destination_zone_id == "UNKNOWN"
            or source_zone_id == destination_zone_id
        ):
            continue
        for deny_index, expected_source, expected_destination, expected_protocol in (
            denied_expectations
        ):
            if (source_zone_id, destination_zone_id, connection.protocol) != (
                expected_source,
                expected_destination,
                expected_protocol,
            ):
                continue
            violation_sequence += 1
            add({
                "claim_id": f"INF:TWIN:{twin.meta.id}:ZONE_ISOLATION:{violation_sequence}",
                "claim_class": "inferred",
                "claim_type": "zone_isolation_violation",
                "subject": {
                    "source_zone_id": expected_source,
                    "destination_zone_id": expected_destination,
                },
                "value": {
                    "status": "violated",
                    "isolation_expectation": {
                        "source_zone_id": expected_source,
                        "destination_zone_id": expected_destination,
                        "protocol": expected_protocol,
                        "allowed": False,
                    },
                    "violating_connection": {
                        "source": connection.src,
                        "destination": connection.dst,
                        "source_zone_id": source_zone_id,
                        "source_zone_kind": source_zone_kind,
                        "destination_zone_id": destination_zone_id,
                        "destination_zone_kind": destination_zone_kind,
                        "protocol": connection.protocol,
                        "port": connection.port,
                        "allowed": True,
                        "crosses_zone_boundary": True,
                    },
                },
                "evidence_origin": "twin_declared",
                "evidence_class": "declared_simulation_model_not_observed_device_state",
                "reason": (
                    "An allowed connection declaration matches a declared "
                    "expected-deny rule for the same zone pair and protocol. "
                    "The contradiction is a boundary violation of the modeled "
                    "segmentation policy, not an observed network flow, "
                    "session or device event."
                ),
                "derived_from": [
                    f"OBS:TWIN:{twin.meta.id}:CONNECTION:{deny_index}",
                    f"OBS:TWIN:{twin.meta.id}:CONNECTION:{index}",
                ],
                "provenance": {**twin_source, "connection_index": index},
            })
            break

    product_families, product_families_reviewed_at = _load_product_family_index(
        workspace_root, kb
    )
    for asset_id, asset in sorted(twin.assets.items()):
        cve_identity_id = identity_claim_ids.get(asset_id)
        if not cve_identity_id:
            continue
        vendor_label = str(getattr(asset, "vendor", "UNKNOWN")).strip()
        # #151: the family dimension matches every declared identity label -
        # the product field AND the model field (a twin may declare the
        # vendor family in `product` and the concrete controller in `model`,
        # e.g. "Logix controller families" / "ControlLogix 5580").
        declared_labels: list[tuple[str, str]] = []
        for field_name in ("product", "model"):
            label = str(getattr(asset, field_name, "UNKNOWN") or "UNKNOWN").strip()
            if label and _known_identity_value(label):
                declared_labels.append((field_name, label))

        # Match tiers: an exact curated label outranks a version-suffix
        # extension, so "ControlLogix 5580" resolves to the specific catalog
        # family and never competes with a platform-level record that only
        # declares "ControlLogix".
        def _label_matches(curated: str, declared: str) -> int | None:
            curated = curated.strip()
            if not curated:
                return None
            if curated == declared:
                return 0  # exact curated label
            # Lab twins append the modeled version to the curated label
            # ("Industrial Edge Device Kit - arm64 V1.27"). A declared label
            # that extends a curated label at a word boundary resolves to
            # that family; a bare substring must not.
            if declared.startswith(curated + " "):
                return 1  # version-suffix extension of the curated label
            return None

        family_matches: list[tuple[str, dict[str, Any], list[str], str, int]] = []
        for family_id, family in sorted(product_families.items()):
            matched_field = ""
            matched_tier = -1
            for curated_label in family["products"]:
                for field_name, declared in declared_labels:
                    tier = _label_matches(curated_label, declared)
                    if tier is not None and (matched_field == "" or tier < matched_tier):
                        matched_field, matched_tier = field_name, tier
                        break
                if matched_tier == 0:
                    break
            if not matched_field:
                continue
            family_vendor = str(family.get("vendor", "UNKNOWN")).strip()
            if (
                _known_identity_value(family_vendor)
                and vendor_label.casefold() != family_vendor.casefold()
            ):
                continue
            source_ids = family.get("source_ids", [])
            source_records = [
                kb.source_registry[source_id]
                for source_id in source_ids
                if isinstance(source_id, str) and source_id in kb.source_registry
            ] if isinstance(source_ids, list) else []
            source_urls = _https_sources(source_records, family.get("sources"))
            family_matches.append((family_id, family, source_urls, matched_field, matched_tier))

        # Exact matches win: when any family matched exactly, tier-1
        # version-suffix matches cannot create ambiguity.
        exact_tiers = [item for item in family_matches if item[4] == 0]
        if exact_tiers and len(exact_tiers) < len(family_matches):
            family_matches = exact_tiers

        if len(family_matches) > 1:
            add({
                "claim_id": f"UNK:PRODUCT_FAMILY:{asset_id}:AMBIGUOUS",
                "claim_class": "unknown",
                "claim_type": "product_family_match",
                "subject": {"asset_id": asset_id},
                "value": {
                    "status": "ambiguous",
                    "candidate_record_ids": [item[0] for item in family_matches],
                },
                "reason": (
                    "The exact declared product label matches more than one curated family. "
                    "No family identity was selected."
                ),
                "derived_from": [cve_identity_id],
            })
            continue
        if not family_matches:
            # #151: the product-family dimension must always be accounted
            # for - a declared identity that matches no curated family is
            # reported as unknown instead of disappearing silently.
            add({
                "claim_id": f"UNK:PRODUCT_FAMILY:{asset_id}:UNMATCHED",
                "claim_class": "unknown",
                "claim_type": "product_family_match",
                "subject": {"asset_id": asset_id},
                "value": {
                    "status": "unmatched",
                    "declared_labels": {
                        field: label for field, label in declared_labels
                    },
                },
                "reason": (
                    "No curated product family matches the declared "
                    "product/model identity. No family identity was selected "
                    "and none is inferred."
                ),
                "derived_from": [cve_identity_id],
            })
            continue

        family_id, family, source_urls, matched_field, _tier = family_matches[0]
        if not source_urls:
            # #151: a matched family without verifiable source attribution is
            # recorded as unreferenced, never asserted as identity.
            add({
                "claim_id": f"UNK:PRODUCT_FAMILY:{asset_id}:UNREFERENCED",
                "claim_class": "unknown",
                "claim_type": "product_family_match",
                "subject": {"asset_id": asset_id},
                "value": {
                    "status": "unreferenced_family",
                    "candidate_record_ids": [family_id],
                    "declared_labels": {
                        field: label for field, label in declared_labels
                    },
                },
                "reason": (
                    "The declared identity matches a curated family that "
                    "carries no verifiable source attribution. No family "
                    "identity is asserted."
                ),
                "derived_from": [cve_identity_id],
            })
            continue
        family_vendor = str(family.get("vendor", "UNKNOWN"))
        generic_class = not _known_identity_value(family_vendor)
        add({
            "claim_id": f"MATCH:PRODUCT_FAMILY:{asset_id}:{family_id}",
            "claim_class": "matched",
            "claim_type": "product_family",
            "subject": {"asset_id": asset_id},
            "value": {
                "declared_product_label": declared_labels[0][1] if declared_labels else "",
                "matched_field": matched_field,
                # tier 0 = exact curated label; tier 1 = declared label
                # extends the curated label with a version suffix
                "match_basis": (
                    "exact_curated_product_label" if _tier == 0
                    else "curated_label_version_suffix_match"
                ),
                "vendor_scope": "generic_device_class" if generic_class else "exact_vendor_and_product",
            },
            "knowledge_record_id": family_id,
            "knowledge_catalog": "product_families",
            "source_urls": source_urls,
            "knowledge_provenance": {
                "source_path": "knowledge/intelligence/products.yaml",
                "reviewed_at": product_families_reviewed_at,
                "source_ids": list(family.get("source_ids", [])),
            },
            "evidence_class": "curated_knowledge_not_observed_environment",
            "derived_from": [cve_identity_id],
            "limitations": (
                "A generic device-class match does not establish a vendor, exact model, "
                "firmware, software-support status, vulnerability or privacy behavior."
                if generic_class else
                "A product-family match does not by itself establish an affected vulnerability or current software support status."
            ),
        })

        identity_fields = family.get("identity_fields", [])
        version_fields = [
            field for field in identity_fields
            if field in {"software_version", "firmware_version"}
        ] if isinstance(identity_fields, list) else []
        missing_version_fields = [
            field for field in version_fields
            if not _known_identity_value(
                getattr(asset, "software_version" if field == "software_version" else "firmware", "UNKNOWN")
            )
        ]
        if missing_version_fields:
            add({
                "claim_id": f"UNK:PRODUCT_FAMILY_VERSION:{asset_id}:{family_id}",
                "claim_class": "unknown",
                "claim_type": "product_version_applicability",
                "subject": {"asset_id": asset_id},
                "value": {
                    "status": "unknown",
                    "missing_fields": missing_version_fields,
                    "software_version": str(getattr(asset, "software_version", "UNKNOWN")),
                    "firmware": str(getattr(asset, "firmware", "UNKNOWN")),
                },
                "reason": (
                    "The curated product-family record identifies a device class, not an "
                    "affected/fixed software or firmware version. The supplied asset has no "
                    "version evidence; outdated-software, vulnerability and privacy conclusions remain UNKNOWN."
                ),
                "derived_from": [cve_identity_id],
                "knowledge_record_id": family_id,
                "knowledge_catalog": "product_families",
                "source_urls": source_urls,
                "evidence_class": "version_scope_not_established",
            })

    if telemetry_file is None:
        add({
            "claim_id": f"UNK:TELEMETRY:{twin.meta.id}",
            "claim_class": "unknown",
            "claim_type": "telemetry_evidence",
            "subject": {"twin_id": twin.meta.id},
            "value": {"status": "not_supplied"},
            "reason": (
                "No operator telemetry file was supplied. The absence of imported "
                "telemetry is not evidence that no event or alert occurred."
            ),
        })
    else:
        telemetry_source = {
            "source_path": telemetry_file.relative_to(workspace_root).as_posix(),
            "source_kind": "operator_supplied_offline_file",
            "parser": telemetry_format,
        }
        for line_number, event in adapter.events:
            value: dict[str, Any] = {}
            for key in (
                "event", "protocol", "source", "destination", "destination_port",
                "ts", "function_code", "is_write", "alert_signature",
                "alert_signature_id", "alert_severity", "alert_category",
            ):
                if key not in event:
                    continue
                item = event[key]
                if isinstance(item, str):
                    value[key] = item[:256]
                elif isinstance(item, (int, float, bool)) or item is None:
                    value[key] = item
            add({
                "claim_id": f"OBS:TELEMETRY:{line_number}",
                "claim_class": "observed",
                "claim_type": "telemetry_event",
                "subject": {"twin_id": twin.meta.id},
                "value": value,
                "evidence_origin": "operator_supplied_file",
                "evidence_class": "imported_offline_evidence_normalized_projection",
                "provenance": {**telemetry_source, "record_line": line_number},
                "limitations": "Normalized fields only; this is not a complete copy of the source record.",
            })

    cve_candidates = 0
    for entry in kb.cve_intelligence.values():
        products = entry.data.get("affected_products")
        row_count = len(products) if isinstance(products, list) else 1
        cve_candidates += max(1, row_count) * len(twin.assets)
    cve_budget_exceeded = cve_candidates > _MAX_CVE_EVALUATIONS
    assessments: list[Any] = []
    if not cve_budget_exceeded and kb.cve_intelligence:
        assessments, _promoted = assess_cve_intelligence(twin, kb)

    assessed_assets: set[str] = set()
    if cve_budget_exceeded:
        for asset_id in sorted(twin.assets):
            cve_identity_id = identity_claim_ids.get(asset_id)
            if cve_identity_id:
                add({
                    "claim_id": f"UNK:CVE:{asset_id}:BUDGET",
                    "claim_class": "unknown",
                    "claim_type": "cve_applicability",
                    "subject": {"asset_id": asset_id},
                    "value": {"status": "not_evaluated", "candidate_evaluations": cve_candidates},
                    "reason": "The bounded CVE matching budget was exceeded; applicability was not evaluated.",
                    "derived_from": [cve_identity_id],
                })
    else:
        for assessment in assessments:
            cve_identity_id = identity_claim_ids.get(assessment.asset_id)
            if not cve_identity_id:
                continue
            assessed_assets.add(assessment.asset_id)
            entry = kb.cve_intelligence[assessment.cve_id]
            record = entry.data
            source_urls = _https_sources(
                [item.get("url") for item in assessment.source_evidence if isinstance(item, dict)],
                record.get("references"),
            )
            status = assessment.status.upper()
            claim_class = "unknown" if status == "UNKNOWN" else "matched"
            add({
                "claim_id": f"{'UNK' if claim_class == 'unknown' else 'MATCH'}:CVE:{assessment.cve_id}:{assessment.asset_id}",
                "claim_class": claim_class,
                "claim_type": "cve_applicability",
                "subject": {"asset_id": assessment.asset_id},
                "value": {
                    "cve_id": assessment.cve_id,
                    "applicability_status": status,
                    "reason": assessment.reason,
                    "installed_version_field": assessment.version_field,
                    "installed_version": assessment.installed_version,
                    "promotion_eligible": assessment.promotion_eligible,
                    "promotion_blockers": list(assessment.promotion_blockers),
                },
                "knowledge_record_id": assessment.cve_id,
                "knowledge_catalog": "cve_intelligence",
                "source_urls": source_urls,
                "knowledge_provenance": {
                    "source_path": assessment.source_path,
                    "source_sha256": assessment.source_sha256,
                    "source_ids": list(assessment.source_ids),
                    "product_rows": list(assessment.product_rows),
                    "source_registry_path": assessment.source_registry_path,
                    "source_registry_sha256": assessment.source_registry_sha256,
                    "source_registry_reviewed_at": assessment.source_registry_reviewed_at,
                },
                "evidence_class": "curated_knowledge_not_observed_environment",
                "derived_from": [cve_identity_id],
            })
        for asset_id in sorted(twin.assets):
            if asset_id in assessed_assets:
                continue
            cve_identity_id = identity_claim_ids.get(asset_id)
            if cve_identity_id:
                add({
                    "claim_id": f"UNK:CVE:{asset_id}:NO_RECORD_MATCH",
                    "claim_class": "unknown",
                    "claim_type": "cve_applicability",
                    "subject": {"asset_id": asset_id},
                    "value": {"status": "unknown", "matched_record": None},
                    "reason": (
                        "No curated CVE product row matched this declared identity. "
                        "This does not establish that the asset is free of vulnerabilities."
                    ),
                    "derived_from": [cve_identity_id],
                })

    if process_signals_file is None:
        add({
            "claim_id": f"UNK:PROCESS:{twin.meta.id}:NO_SAMPLES",
            "claim_class": "unknown",
            "claim_type": "process_behavior_assessment",
            "subject": {"twin_id": twin.meta.id},
            "value": {
                "status": "not_evaluated",
                "available_rule_ids": sorted(kb.process_behavior_rules),
            },
            "reason": (
                "This assessment received no normalized process-signal sample series. "
                "A catalogued behavior rule is not a process observation or a behavior match."
            ),
        })
    else:
        process_source = {
            "source_path": process_signals_file.relative_to(workspace_root).as_posix(),
            "source_kind": "operator_supplied_offline_file",
            "parser": "cds.process-signals/1",
        }
        for index, series in enumerate(process_signal_series):
            rule = kb.process_behavior_rules[series["rule_id"]]
            observed_id = f"OBS:PROCESS:{series['series_id']}"
            if not add({
                "claim_id": observed_id,
                "claim_class": "observed",
                "claim_type": "process_signal_series",
                "subject": {
                    "asset_id": series["asset_id"],
                    "signal": series["signal"],
                },
                "value": {
                    "series_id": series["series_id"],
                    "rule_id": series["rule_id"],
                    "signal": series["signal"],
                    "unit": series["unit"],
                    "sample_interval_seconds": series["sample_interval_seconds"],
                    "samples": list(series["samples"]),
                },
                "evidence_origin": "operator_supplied_file",
                "evidence_class": "imported_offline_process_signal_series",
                "provenance": {
                    **process_source,
                    "series_index": index,
                    "series_id": series["series_id"],
                },
                "limitations": (
                    "The declared sampling interval is checked against the rule; "
                    "the file contains no timestamps, so actual acquisition cadence is not independently verified."
                ),
            }):
                continue
            observed_ids.add(observed_id)
            evaluation = evaluate_process_behavior(rule, series["samples"])
            status = evaluation["status"]
            claim_class = "unknown" if status == "inconclusive" else "matched"
            evidence_class = {
                "behavior_match": "behavior_match",
                "not_matched": "rule_evaluated_no_match_for_supplied_window",
                "inconclusive": "inconclusive_process_behavior_evaluation",
            }[status]
            add({
                "claim_id": (
                    f"UNK:PROCESS:{series['series_id']}"
                    if claim_class == "unknown"
                    else f"MATCH:PROCESS:{series['series_id']}:{rule.id}"
                ),
                "claim_class": claim_class,
                "claim_type": "process_behavior_assessment",
                "subject": {
                    "asset_id": series["asset_id"],
                    "signal": rule.signal,
                },
                "value": {
                    "status": status,
                    "peak_to_peak": evaluation["peak_to_peak"],
                    "threshold": evaluation["threshold"],
                    "threshold_metric": evaluation["threshold_metric"],
                    "samples_received": evaluation["samples_received"],
                    "samples_evaluated": evaluation.get("samples_evaluated"),
                    "severity": evaluation["severity"],
                    "rationale": evaluation["rationale"],
                    "rule_basis": evaluation["rule_basis"],
                    "basis_statement": evaluation["basis_statement"],
                    "sample_interval_seconds": evaluation["sample_interval_seconds"],
                },
                "knowledge_record_id": rule.id,
                "knowledge_catalog": "process_behaviors",
                "source_urls": _https_sources(rule.references),
                "knowledge_provenance": {
                    "basis": rule.basis,
                    "basis_statement": rule.basis_statement,
                    "references": list(rule.references),
                },
                "evidence_class": evidence_class,
                "derived_from": [observed_id],
                "limitations": (
                    "A behavior match is not a CVE, exploit, physical fault diagnosis, "
                    "engineering limit or safety determination."
                    if status == "behavior_match"
                    else "A not_matched result applies only to this supplied window and does not establish normality."
                    if status == "not_matched"
                    else "Insufficient samples do not establish normal behavior or absence of an anomaly."
                ),
            })

    # Every knowledge match, derived finding or uncertainty from input facts
    # must point to an observed claim that survived the deterministic cap.
    for claim in (*by_class["matched"], *by_class["inferred"], *by_class["unknown"]):
        if any(ref not in observed_ids for ref in claim.get("derived_from", [])):
            raise RuntimeError("claim report contains a derived_from reference to an omitted observation")

    emitted_counts = {name: len(items) for name, items in by_class.items()}
    claims = [
        claim
        for claim_class in ("observed", "matched", "inferred", "unknown")
        for claim in by_class[claim_class]
    ]
    total_emitted = sum(emitted_counts.values())
    total_candidates = sum(totals.values())
    return {
        "schema": "cds.mcp.claims/1",
        "class_vocabulary": {
            "observed": (
                "A literal value from a twin declaration or normalized operator file; "
                "evidence_origin distinguishes modeled declarations from imported evidence."
            ),
            "matched": (
                "An exact deterministic match to a curated knowledge record, including "
                "a declarative behavior rule evaluated against supplied offline samples; "
                "it is not by itself proof of an incident or a promoted vulnerability finding."
            ),
            "inferred": (
                "A deterministic conclusion derived from declared model rows, such as "
                "an allowed connection contradicting an expected-deny rule; it is a "
                "model contradiction, not an observed network event."
            ),
            "unknown": (
                "Missing, incomplete, unmatched or unevaluated evidence; never a clean result."
            ),
        },
        "counts": {
            "candidates": totals,
            "emitted": emitted_counts,
            "total_candidates": total_candidates,
            "total_emitted": total_emitted,
            "max_per_class": _MAX_CLAIMS_PER_CLASS,
        },
        "truncated": total_emitted < total_candidates,
        "truncation_note": (
            "Claims are capped deterministically per class; use a narrower twin scope for a fuller report."
            if total_emitted < total_candidates else ""
        ),
        "cve_evaluation": "skipped_budget" if cve_budget_exceeded else "completed",
        "claims": claims,
    }


# --------------------------------------------------------------------------
# combined operator-evidence assessment (VERTICAL-1)
# --------------------------------------------------------------------------

# Identity fields the ingestion contract itself distinguishes (mirrors
# engine.ingest.evidence); every other inventory field is context.
_EVIDENCE_IDENTITY_FIELDS = frozenset({
    "asset_id", "vendor", "product", "model", "catalog_number",
    "software_version", "firmware", "hardware_revision",
})

_V2_OBSERVED_CLAIM_TYPES = {
    "type": "asset_type_declaration",
    "role": "asset_role_declaration",
    "process_function": "process_function_declaration",
    "criticality": "asset_criticality_declaration",
    "depends_on": "functional_dependency_declaration",
    "feedback_dependencies": "feedback_dependency_declaration",
    "communication_path": "communication_path_declaration",
    "communication_paths": "communication_path_inventory_manifest",
}

_V2_UNKNOWN_CLAIM_TYPES = {
    "type": "asset_type_completeness",
    "role": "asset_role_completeness",
    "role/type": "asset_role_type_compatibility",
    "process_function": "process_function_completeness",
    "criticality": "asset_criticality_completeness",
    "depends_on": "functional_dependency_completeness",
    "feedback_dependencies": "functional_dependency_completeness",
    "protocols": "asset_protocol_completeness",
}

_V2_UNKNOWN_STATUSES = {
    "not_declared_in_evidence": "not_declared",
    "absent_or_placeholder_in_evidence": "absent_or_placeholder",
    "unsupported_asset_type": "unsupported",
    "unsupported_asset_role": "unsupported",
    "role_type_incompatible": "incompatible",
    "relationship_endpoint_not_in_inventory": "unresolved_reference",
    "protocol_label_not_normalizable": "unrecognized",
    "declared_unknown": "declared_unknown",
    "declared_basis_unknown": "declared_unknown",
    "declared_criticality_unknown": "declared_unknown",
}

_V2_ASSET_SUBJECT_DQ_RULES = frozenset({
    "dq.unrecognized_asset_type",
    "dq.unrecognized_asset_role",
    "dq.role_type_incompatible",
    "dq.process_function_inferred",
    "dq.criticality_inferred",
    "dq.unrecognized_asset_fields",
    "dq.no_matchable_identity",
    "dq.incomplete_version",
})


def _evidence_source_completeness(envelope: dict[str, Any]) -> dict[str, Any]:
    """Describe source-side analysis, claim-count emission and transport separately.

    The ingestion envelope's truncated flag covers both claim-count and
    transport truncation. Recover the pre-transport emitted count by adding
    claims_dropped_for_transport back before classifying claim-count emission,
    so the two causes are not double-counted or conflated.
    """
    transport = envelope.get("transport")
    if not isinstance(transport, dict):
        transport = {}
    counts = envelope.get("counts")
    if not isinstance(counts, dict):
        counts = {}
    analysis_complete = envelope.get("analysis_complete", True) is True
    transport_truncated = transport.get("truncated", False) is True
    classes = ("observed", "matched", "inferred", "unknown")
    dropped_value: Any = None
    for key in (
        "claims_dropped_for_transport",
        "claims_dropped",
        "dropped_claims",
    ):
        if key in transport:
            dropped_value = transport[key]
            break
    try:
        built_total = sum(int(counts.get(name, 0)) for name in classes)
        emitted_total = int(counts.get("emitted", 0))
        if isinstance(dropped_value, dict):
            transport_dropped = sum(int(value) for value in dropped_value.values())
        elif dropped_value is None:
            raise ValueError("transport drop count not reported")
        else:
            transport_dropped = int(dropped_value)
        source_emission_truncated = (
            emitted_total + transport_dropped < built_total
        )
    except (TypeError, ValueError):
        source_emission_truncated = (
            envelope.get("truncated", False) is True and not transport_truncated
        )
    causes: list[str] = []
    if not analysis_complete:
        causes.append("analysis_budget_exceeded")
    if source_emission_truncated:
        causes.append("source_emission_truncated")
    if transport_truncated:
        causes.append("source_transport_truncated")
    return {
        "complete": not causes,
        "analysis_complete": analysis_complete,
        "source_emission_truncated": source_emission_truncated,
        "transport_truncated": transport_truncated,
        "truncation_causes": causes,
    }


def _evidence_observed_claim_type(field: str) -> str:
    if field in _EVIDENCE_IDENTITY_FIELDS:
        return "asset_identity"
    if field == "protocols":
        return "asset_protocol"
    if field == "extra_fields":
        return "inventory_extra_fields"
    return _V2_OBSERVED_CLAIM_TYPES.get(field, "inventory_context")


def _evidence_file_provenance(
    workspace_root: Path,
    evidence_file: Path,
    envelope: dict[str, Any],
    parser_label: str,
) -> dict[str, Any]:
    """Per-source provenance and completeness; source counts are named as built claims."""
    completeness = _evidence_source_completeness(envelope)
    return {
        "source_path": evidence_file.relative_to(workspace_root).as_posix(),
        "source_kind": "operator_supplied_offline_file",
        "parser": parser_label,
        "sha256": envelope["provenance"]["sha256"],
        "size_bytes": envelope["provenance"]["size_bytes"],
        "parser_id": envelope["provenance"]["parser"],
        "declared": envelope["provenance"].get("declared", {}),
        "claim_counts_built": envelope.get("counts", {}),
        "emission": envelope.get("emission", {}),
        "truncated": completeness["source_emission_truncated"],
        "analysis_complete": completeness["analysis_complete"],
        "analysis_budget": envelope.get("analysis_budget", {}),
        "transport": envelope.get("transport", {}),
        "completeness": completeness,
    }


def _project_evidence_observed(
    envelope: dict[str, Any],
    workspace_relative_path: str,
    parser_label: str,
) -> list[dict[str, Any]]:
    """Project observed claims without strengthening their assertion semantics.

    Inventory V2 declarations retain their source-provided evidence class and
    assertion status. Communication paths receive path subjects, never a
    fabricated asset_id. Claim IDs remain unchanged so derived references resolve.
    """
    projected: list[dict[str, Any]] = []
    for claim in envelope["claims"]["observed"]:
        claim_id = claim["claim_id"]
        field = str(claim.get("field", ""))
        extra_provenance: dict[str, Any] = {}
        if claim_id.startswith("observed:event:"):
            claim_type = "flow_event"
            subject: dict[str, Any] = {"record_line": claim.get("record_line")}
            value = {key: item for key, item in claim.items() if key != "claim_id"}
            extra_provenance = {"record_line": claim.get("record_line")}
        elif field == "communication_path":
            claim_type = _evidence_observed_claim_type(field)
            path_id = claim.get("path_id")
            subject = {"path_id": path_id} if path_id is not None else {"scope": "inventory"}
            value = {
                key: item for key, item in claim.items()
                if key not in ("claim_id", "path_id", "asset_id")
            }
            extra_provenance = {
                "record_index": claim.get("record_index"),
                "path_id": path_id,
            }
        elif field == "communication_paths":
            claim_type = _evidence_observed_claim_type(field)
            subject = {"file_field": "communication_paths"}
            value = {key: item for key, item in claim.items() if key != "claim_id"}
        else:
            claim_type = _evidence_observed_claim_type(field)
            subject = {"asset_id": claim.get("asset_id")}
            value = {
                key: item for key, item in claim.items()
                if key not in ("claim_id", "asset_id")
            }
            extra_provenance = {
                "record_index": claim.get("record_index"),
                "asset_id": claim.get("asset_id"),
            }
        projected.append({
            "claim_id": claim_id,
            "claim_class": "observed",
            "claim_type": claim_type,
            "subject": subject,
            "value": value,
            "evidence_origin": claim.get("evidence_origin", "operator_supplied_file"),
            "evidence_class": claim.get(
                "evidence_class", "imported_offline_evidence_normalized_projection"
            ),
            "provenance": {
                "source_path": workspace_relative_path,
                "source_kind": "operator_supplied_offline_file",
                "parser": parser_label,
                "sha256": envelope["provenance"]["sha256"],
                **extra_provenance,
            },
        })
    return projected


def _project_evidence_matched(envelope: dict[str, Any]) -> list[dict[str, Any]]:
    """Project curated matches; record identity and source URLs stay attached."""
    projected: list[dict[str, Any]] = []
    for claim in envelope["claims"]["matched"]:
        catalog = claim.get("catalog")
        references = claim.get("references")
        derived_from = list(claim.get("derived_from", []))
        if catalog == "cve_intelligence":
            claim_type = "cve_applicability"
            subject: dict[str, Any] = {"asset_id": claim.get("asset_id")}
            value = {
                key: item for key, item in claim.items()
                if key not in (
                    "claim_id", "asset_id", "catalog", "knowledge_record",
                    "references", "derived_from", "evidence_class",
                )
            }
        else:
            claim_type = "protocol_knowledge"
            scope = str(claim.get("subject", ""))
            kind, _, identifier = scope.partition(":")
            if kind == "asset":
                subject = {"asset_id": identifier}
            elif kind == "path":
                subject = {"path_id": identifier}
            elif kind == "flow":
                subject = {"flow_protocol": identifier}
            else:
                subject = {"scope": scope}
            value = {
                key: item for key, item in claim.items()
                if key not in (
                    "claim_id", "subject", "catalog", "knowledge_record",
                    "references", "derived_from", "evidence_class",
                )
            }
        projected.append({
            "claim_id": claim["claim_id"],
            "claim_class": "matched",
            "claim_type": claim_type,
            "subject": subject,
            "value": value,
            "knowledge_record_id": claim.get("knowledge_record"),
            "knowledge_catalog": catalog,
            "source_urls": _https_sources(references),
            "evidence_class": "curated_knowledge_not_observed_environment",
            "derived_from": derived_from,
        })
    return projected


def _project_evidence_data_quality(envelope: dict[str, Any]) -> list[dict[str, Any]]:
    """Project deterministic data-quality findings with addressable V2 subjects."""
    projected: list[dict[str, Any]] = []
    is_v2_inventory = (
        envelope.get("limits", {}).get("inventory_schema") == "cds.asset-inventory/2"
    )
    for claim in envelope["claims"]["inferred"]:
        subject: dict[str, Any]
        if claim.get("path_id") is not None:
            subject = {"path_id": claim["path_id"]}
            if claim.get("endpoint_field") is not None:
                subject["endpoint_field"] = claim["endpoint_field"]
        elif claim.get("asset_id") is not None:
            subject = {"asset_id": claim["asset_id"]}
            if claim.get("target_id") is not None:
                subject["target_asset_id"] = claim["target_id"]
        elif (
            is_v2_inventory
            and claim.get("rule") in _V2_ASSET_SUBJECT_DQ_RULES
            and isinstance(claim.get("subject"), str)
        ):
            subject = {"asset_id": claim["subject"]}
        else:
            subject = {"subject": claim.get("subject")}
        value = {
            key: item for key, item in claim.items()
            if key not in (
                "claim_id", "subject", "derived_from", "asset_id", "path_id",
                "endpoint_field", "target_id",
            )
        }
        projected.append({
            "claim_id": claim["claim_id"],
            "claim_class": "inferred",
            "claim_type": "data_quality",
            "subject": subject,
            "value": value,
            "evidence_origin": claim.get("evidence_origin", "operator_supplied_file"),
            "evidence_class": "deterministic_data_quality_rule",
            "derived_from": list(claim.get("derived_from", [])),
        })
    return projected


def _project_evidence_unknown(
    envelope: dict[str, Any],
    parser_label: str,
) -> list[dict[str, Any]]:
    """Project UNKNOWN claims into domain-correct completeness dimensions."""
    projected: list[dict[str, Any]] = []
    is_v2_inventory = (
        envelope.get("limits", {}).get("inventory_schema") == "cds.asset-inventory/2"
    )
    for claim in envelope["claims"]["unknown"]:
        claim_id = claim["claim_id"]
        field = claim.get("field")
        reason = claim.get("reason")
        status = _V2_UNKNOWN_STATUSES.get(reason, "unknown")
        path_id = claim.get("path_id")
        asset_id = claim.get("asset_id")
        raw_scope = claim.get("subject")
        scope_kind, _, scope_identifier = (
            str(raw_scope).partition(":") if raw_scope is not None else ("", "", "")
        )

        if is_v2_inventory and claim_id.startswith("unknown:file:") and field == "communication_paths":
            claim_type = "communication_path_completeness"
            subject: dict[str, Any] = {"file_field": "communication_paths"}
            status = "not_declared"
        elif field == "protocol_posture":
            if scope_kind == "path":
                claim_type = "protocol_knowledge"
                subject = {"path_id": scope_identifier}
            elif scope_kind == "asset":
                claim_type = "asset_protocol_completeness"
                subject = {"asset_id": scope_identifier}
            elif scope_kind == "flow":
                claim_type = "protocol_knowledge"
                subject = {"flow_protocol": scope_identifier}
            else:
                claim_type = "protocol_knowledge"
                subject = {"flow_protocol": claim.get("value")}
            status = "unmatched"
        elif is_v2_inventory and path_id is not None:
            if field in ("source_asset_id", "destination_asset_id"):
                claim_type = "communication_path_endpoint_completeness"
                subject = {"path_id": path_id, "endpoint_field": field}
            else:
                claim_type = "communication_path_attribute_completeness"
                subject = {"path_id": path_id, "field": field}
        elif is_v2_inventory and field == "role/type":
            claim_type = "asset_role_type_compatibility"
            subject = {"asset_id": asset_id}
        elif is_v2_inventory and field in _V2_UNKNOWN_CLAIM_TYPES:
            claim_type = _V2_UNKNOWN_CLAIM_TYPES[field]
            subject = {"asset_id": asset_id}
        elif claim_id.startswith("unknown:file:"):
            claim_type = "inventory_metadata"
            subject = {"file_field": field}
            status = "not_declared"
        elif field == "version":
            claim_type = "product_version_applicability"
            subject = {"asset_id": asset_id}
            status = "unknown"
        else:
            claim_type = "asset_identity_completeness"
            subject = {"asset_id": asset_id}
            status = "absent"

        value = {"status": status, "field": field, "reason": reason}
        if "value" in claim:
            value["declared_value"] = claim["value"]
        projected.append({
            "claim_id": claim_id,
            "claim_class": "unknown",
            "claim_type": claim_type,
            "subject": subject,
            "value": value,
            "evidence_class": "evidence_gap_not_a_clean_result",
            "derived_from": list(claim.get("derived_from", [])),
        })
    return projected

_OS_IDENTITY_EXTRA_FIELD_KEYS = frozenset({
    "os", "os_version", "operating_system", "operating_system_version",
})
_OS_LIFECYCLE_EXTRA_FIELD_KEYS = frozenset({
    "os_lifecycle", "operating_system_lifecycle",
})
# Placeholder values mirror the ingestion vocabulary
# (engine.ingest.evidence): a declared key whose value is empty or a
# placeholder establishes nothing.
_OS_PLACEHOLDER_VALUES = frozenset({"", "unknown", "n/a", "not specified"})
# Per-asset id lists inside one scope-level claim stay bounded
# independently of the per-class emission cap, so a large inventory can
# never expand a single gap claim without limit.
_MAX_SCOPE_GAP_ASSET_IDS = 16


def _inventory_asset_records(
    inventory_envelope: dict[str, Any],
) -> list[tuple[str, dict[str, Any]]]:
    """Every inventoried asset with its preserved extra fields, in record order.

    The roster comes from the observed ``asset_id`` claims, so an asset
    without extra fields is still accounted for (with an empty mapping)
    rather than silently dropped from coverage checks.
    """
    asset_ids: dict[int, str] = {}
    extras: dict[int, dict[str, Any]] = {}
    for claim in inventory_envelope["claims"]["observed"]:
        field = claim.get("field")
        index = claim.get("record_index")
        if not isinstance(index, int):
            continue
        if field == "asset_id":
            asset_ids[index] = str(claim.get("asset_id"))
        elif field == "extra_fields" and isinstance(claim.get("value"), dict):
            extras[index] = claim["value"]
    return [
        (asset_ids[index], extras.get(index, {}))
        for index in sorted(asset_ids)
    ]


def _declares_os_evidence(extras: dict[str, Any], keys: frozenset[str]) -> bool:
    """True when one of ``keys`` carries a usable, non-placeholder value."""
    for key in keys:
        value = extras.get(key)
        if (
            isinstance(value, str)
            and value.strip().lower() not in _OS_PLACEHOLDER_VALUES
        ):
            return True
    return False


def _os_scope_gap_value(
    assets: list[tuple[str, dict[str, Any]]],
    keys: frozenset[str],
    *,
    source_complete: bool = True,
) -> dict[str, Any] | None:
    """Return per-asset OS coverage only when the inventory roster is complete.

    A truncated or budget-limited source cannot support an assessment-wide
    coverage count: emitted rows are only a subset. In that case report the
    dimension as not assessable rather than extrapolating from the visible rows.
    """
    if not source_complete:
        return {
            "status": "not_assessable_due_to_incomplete_inventory",
            "source_roster_complete": False,
            "asset_records_reviewed": len(assets),
        }
    without = [
        asset_id for asset_id, extras in assets
        if not _declares_os_evidence(extras, keys)
    ]
    if not without:
        return None
    covered = len(assets) - len(without)
    listed = without[:_MAX_SCOPE_GAP_ASSET_IDS]
    return {
        "status": "partial_coverage" if covered else "not_supplied",
        "inventoried_assets": len(assets),
        "assets_with_declared_evidence": covered,
        "assets_without_declared_evidence": len(without),
        "asset_ids_without_declared_evidence": listed,
        "asset_ids_truncated": len(listed) < len(without),
    }

def _assessment_scope_unknown_claims(
    inventory_envelope: dict[str, Any],
    flow_envelope: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """One bounded UNKNOWN per evidence dimension the inputs cannot supply.

    OS coverage is computed per asset only when the complete inventory roster
    is available. If analysis or emission was truncated, the report marks OS
    coverage not assessable instead of treating the emitted subset as complete.
    """
    claims: list[dict[str, Any]] = []
    assets = _inventory_asset_records(inventory_envelope)
    inventory_complete = _evidence_source_completeness(inventory_envelope)["complete"]
    os_identity_value = _os_scope_gap_value(
        assets, _OS_IDENTITY_EXTRA_FIELD_KEYS, source_complete=inventory_complete
    )
    if os_identity_value is not None:
        claims.append({
            "claim_id": "unknown:evidence:os_identity",
            "claim_class": "unknown",
            "claim_type": "os_identity",
            "subject": {"assessment": "evidence_assessment"},
            "value": os_identity_value,
            "reason": (
                "Operating-system identity is established only by an "
                "operator-declared os/os_version/operating_system extra "
                "field with a usable value; the ingestion schema interprets "
                "none. The claim names exactly which inventoried assets "
                "remain without declared OS identity only when the source "
                "inventory is complete. If the source was truncated, its "
                "emitted asset rows are a subset and coverage is not assessable. "
                "Identity is never inferred from the declared product, hostname "
                "or catalog knowledge."
            ),
            "evidence_class": "evidence_gap_not_a_clean_result",
            "derived_from": [],
        })
    os_lifecycle_value = _os_scope_gap_value(
        assets, _OS_LIFECYCLE_EXTRA_FIELD_KEYS, source_complete=inventory_complete
    )
    if os_lifecycle_value is not None:
        claims.append({
            "claim_id": "unknown:evidence:os_lifecycle_patch",
            "claim_class": "unknown",
            "claim_type": "os_lifecycle_patch",
            "subject": {"assessment": "evidence_assessment"},
            "value": os_lifecycle_value,
            "reason": (
                "An operating-system identity string, even one declared by "
                "the operator, does not establish lifecycle or patch state. "
                "Per-asset coverage is reported only when the complete inventory "
                "roster is available; a truncated source makes this dimension "
                "not assessable across the full inventory. Lifecycle and patch "
                "facts are never inferred from identity, product name, hostname, "
                "port or catalog knowledge."
            ),
            "evidence_class": "evidence_gap_not_a_clean_result",
            "derived_from": [],
        })
    if flow_envelope is not None:
        claims.append({
            "claim_id": "unknown:evidence:endpoint_authentication",
            "claim_class": "unknown",
            "claim_type": "endpoint_authentication",
            "subject": {"assessment": "evidence_assessment"},
            "value": {"status": "not_established"},
            "reason": (
                "The supplied flow/event export records transport, protocol "
                "and transaction facts (endpoints, ports, protocol, function "
                "codes, alert metadata). None of these establish whether either "
                "endpoint authenticated the session or whether compensating "
                "controls exist, so endpoint authentication remains unknown. "
                "Curated protocol knowledge stays a matched knowledge claim and "
                "is never an endpoint verdict."
            ),
            "evidence_class": "evidence_gap_not_a_clean_result",
            "derived_from": [],
        })
        claims.append({
            "claim_id": "unknown:evidence:write_authorization",
            "claim_class": "unknown",
            "claim_type": "write_authorization",
            "subject": {"assessment": "evidence_assessment"},
            "value": {"status": "not_established"},
            "reason": (
                "An observed transaction, including a write-function code "
                "inside an event record, documents what the record contains. "
                "It does not establish that the source is authorized to write "
                "to the destination, or that the destination accepts writes; "
                "write authorization remains unknown unless supplied by "
                "configuration or stronger evidence."
            ),
            "evidence_class": "evidence_gap_not_a_clean_result",
            "derived_from": [],
        })
    claims.append({
        "claim_id": "unknown:evidence:zone_isolation_policy",
        "claim_class": "unknown",
        "claim_type": "zone_isolation_policy",
        "subject": {"assessment": "evidence_assessment"},
        "value": {"status": "not_supplied"},
        "reason": (
            "The evidence path accepts an inventory and a flow export only; "
            "it supplies no zone-isolation policy (no declared allow or deny "
            "expectations between zones). Cross-zone flows are reported "
            "solely as deterministic joins of supplied rows, and no "
            "zone_isolation_violation finding can be derived from evidence "
            "alone."
        ),
        "evidence_class": "evidence_gap_not_a_clean_result",
        "derived_from": [],
    })
    if flow_envelope is None:
        claims.append({
            "claim_id": "unknown:evidence:flow_evidence",
            "claim_class": "unknown",
            "claim_type": "flow_evidence",
            "subject": {"assessment": "evidence_assessment"},
            "value": {"status": "not_supplied"},
            "reason": (
                "No flow/event file was supplied. The absence of supplied flow "
                "evidence is not evidence that no flow occurred."
            ),
            "evidence_class": "evidence_gap_not_a_clean_result",
            "derived_from": [],
        })
    return claims

def _cross_zone_flow_claims(
    inventory_relative_path: str,
    inventory_envelope: dict[str, Any],
    flow_relative_path: str,
    flow_envelope: dict[str, Any],
    emitted_observed_ids: set[str],
) -> list[dict[str, Any]]:
    """Join flow endpoints to inventory-declared zones (deterministic).

    The only computed finding of the evidence assessment: a flow event whose
    source and destination both resolve through the inventory's declared
    ``ip`` and ``zone`` rows to two different zones. Same-zone, self- and
    unresolvable-endpoint flows produce no claim, and no isolation policy is
    supplied by evidence, so no policy violation is ever asserted.
    """
    ip_claim_ids: dict[str, str] = {}
    ip_to_assets: dict[str, set[str]] = {}
    zone_by_asset: dict[str, tuple[str, str]] = {}
    for claim in inventory_envelope["claims"]["observed"]:
        field = claim.get("field")
        value = claim.get("value")
        if field == "ip" and isinstance(value, str):
            ip_claim_ids.setdefault(value, claim["claim_id"])
            ip_to_assets.setdefault(value, set()).add(str(claim.get("asset_id")))
        elif field == "zone" and isinstance(value, str):
            zone_by_asset[str(claim.get("asset_id"))] = (value, claim["claim_id"])

    claims: list[dict[str, Any]] = []
    for claim in flow_envelope["claims"]["observed"]:
        fields = claim.get("fields")
        if not isinstance(fields, dict):
            continue
        source_ip = fields.get("source")
        destination_ip = fields.get("destination")
        if not isinstance(source_ip, str) or not isinstance(destination_ip, str):
            continue
        source_assets = ip_to_assets.get(source_ip, set())
        destination_assets = ip_to_assets.get(destination_ip, set())
        if len(source_assets) != 1 or len(destination_assets) != 1:
            continue
        source_asset = next(iter(source_assets))
        destination_asset = next(iter(destination_assets))
        source_zone = zone_by_asset.get(source_asset)
        destination_zone = zone_by_asset.get(destination_asset)
        if source_zone is None or destination_zone is None:
            continue
        if source_zone[0] == destination_zone[0]:
            continue
        derived_from = [
            claim["claim_id"],
            ip_claim_ids[source_ip],
            source_zone[1],
            ip_claim_ids[destination_ip],
            destination_zone[1],
        ]
        if any(ref not in emitted_observed_ids for ref in derived_from):
            continue
        claims.append({
            "claim_id": f"inferred:cross_zone_flow:{claim.get('record_line')}",
            "claim_class": "inferred",
            "claim_type": "cross_zone_flow",
            "subject": {"source_ip": source_ip, "destination_ip": destination_ip},
            "value": {
                "status": "cross_zone_path_in_operator_evidence",
                "record_line": claim.get("record_line"),
                "source_asset_id": source_asset,
                "source_zone": source_zone[0],
                "destination_asset_id": destination_asset,
                "destination_zone": destination_zone[0],
                "protocol": fields.get("protocol", "UNKNOWN"),
            },
            "evidence_origin": "operator_supplied_file",
            "evidence_class": "deterministic_join_of_operator_evidence_rows",
            "reason": (
                "The flow event's source and destination resolve through the "
                "operator inventory's declared ip and zone rows to two different "
                "zones. This is a deterministic join of two supplied evidence "
                "rows: not an active probe, not a live observation by this tool, "
                "and not an isolation-policy violation, because evidence supplies "
                "no isolation policy."
            ),
            "derived_from": derived_from,
            "provenance": {
                "join": "flow_event x asset_inventory(ip, zone)",
                "source_paths": [inventory_relative_path, flow_relative_path],
            },
        })
    return claims


def _build_evidence_assessment_claim_report(
    *,
    workspace_root: Path,
    inventory_file: Path,
    inventory_result: dict[str, Any],
    flow_file: Path | None,
    flow_format: str,
    flow_result: dict[str, Any] | None,
) -> dict[str, Any]:
    """Compose inventory and flow evidence while preserving source completeness.

    Source analysis, source emission, source transport and combined-report
    truncation are reported separately. Derived claims are emitted only when
    every referenced observation is present; omitted derived claims are counted.
    """
    inventory_relative = inventory_file.relative_to(workspace_root).as_posix()
    flow_relative = (
        flow_file.relative_to(workspace_root).as_posix() if flow_file else None
    )

    by_class: dict[str, list[dict[str, Any]]] = {
        "observed": [],
        "matched": [],
        "inferred": [],
        "unknown": [],
    }
    totals = {name: 0 for name in by_class}
    eligible = {name: 0 for name in by_class}
    dropped_missing_parent = {name: 0 for name in by_class}

    def add(claim: dict[str, Any]) -> None:
        claim_class = claim["claim_class"]
        totals[claim_class] += 1
        eligible[claim_class] += 1
        if len(by_class[claim_class]) < _MAX_CLAIMS_PER_CLASS:
            by_class[claim_class].append(claim)

    for claim in _project_evidence_observed(
        inventory_result, inventory_relative, "asset-inventory-json"
    ):
        add(claim)
    if flow_result is not None:
        for claim in _project_evidence_observed(flow_result, flow_relative or "", flow_format):
            add(claim)

    emitted_observed_ids = {claim["claim_id"] for claim in by_class["observed"]}

    def add_derived(claims: list[dict[str, Any]]) -> None:
        for claim in claims:
            claim_class = claim["claim_class"]
            totals[claim_class] += 1
            missing_parents = [
                ref for ref in claim.get("derived_from", [])
                if ref not in emitted_observed_ids
            ]
            if missing_parents:
                dropped_missing_parent[claim_class] += 1
                continue
            eligible[claim_class] += 1
            if len(by_class[claim_class]) < _MAX_CLAIMS_PER_CLASS:
                by_class[claim_class].append(claim)

    add_derived(_project_evidence_matched(inventory_result))
    if flow_result is not None:
        add_derived(_project_evidence_matched(flow_result))
    add_derived(_project_evidence_data_quality(inventory_result))
    if flow_result is not None:
        add_derived(_project_evidence_data_quality(flow_result))
        add_derived(_cross_zone_flow_claims(
            inventory_relative, inventory_result,
            flow_relative or "", flow_result,
            emitted_observed_ids,
        ))
    # Assessment-scope UNKNOWNs lead the class. Their OS coverage values are
    # marked not-assessable when inventory analysis/emission is incomplete.
    add_derived(_assessment_scope_unknown_claims(inventory_result, flow_result))
    add_derived(_project_evidence_unknown(inventory_result, "asset-inventory-json"))
    if flow_result is not None:
        add_derived(_project_evidence_unknown(flow_result, flow_format))

    for claim in (*by_class["matched"], *by_class["inferred"], *by_class["unknown"]):
        if any(ref not in emitted_observed_ids for ref in claim.get("derived_from", [])):
            raise RuntimeError(
                "claim report contains a derived_from reference to an omitted observation"
            )

    emitted_counts = {name: len(items) for name, items in by_class.items()}
    total_candidates = sum(totals.values())
    total_emitted = sum(emitted_counts.values())
    combined_report_truncated = any(
        eligible[name] > emitted_counts[name] for name in by_class
    )
    claims = [
        claim
        for claim_class in ("observed", "matched", "inferred", "unknown")
        for claim in by_class[claim_class]
    ]

    inventory_source = _evidence_file_provenance(
        workspace_root, inventory_file, inventory_result, "asset-inventory-json"
    )
    flow_source = (
        _evidence_file_provenance(workspace_root, flow_file, flow_result, flow_format)
        if flow_file is not None and flow_result is not None else None
    )
    sources = {"inventory": inventory_source, "flows": flow_source}
    source_entries = [
        ("inventory", inventory_source),
        *([("flows", flow_source)] if flow_source is not None else []),
    ]
    truncation_causes: list[str] = []
    for source_name, source in source_entries:
        for cause in source["completeness"]["truncation_causes"]:
            truncation_causes.append(f"{source_name}:{cause}")
    if combined_report_truncated:
        truncation_causes.append("combined_report_per_class_cap")

    source_analysis_complete = all(
        source["completeness"]["analysis_complete"] for _, source in source_entries
    )
    source_emission_complete = all(
        not source["completeness"]["source_emission_truncated"]
        for _, source in source_entries
    )
    source_transport_complete = all(
        not source["completeness"]["transport_truncated"]
        for _, source in source_entries
    )
    dropped_total = sum(dropped_missing_parent.values())
    complete = (
        not truncation_causes
        and dropped_total == 0
        and source_analysis_complete
        and source_emission_complete
        and source_transport_complete
    )
    # "truncated" includes source-side emission/transport loss and combined
    # per-class caps. Analysis-budget incompleteness is separately explicit.
    truncated = (
        combined_report_truncated
        or not source_emission_complete
        or not source_transport_complete
    )

    return {
        "schema": "cds.mcp.claims/1",
        "class_vocabulary": {
            "observed": (
                "A literal value from a supplied operator evidence file; per-claim "
                "provenance names the file, its SHA-256 and the parser. Operator-supplied "
                "V2 declarations are not runtime-verified device observations."
            ),
            "matched": (
                "An exact deterministic match to a curated knowledge record; it is "
                "not by itself proof of an incident or a promoted vulnerability finding."
            ),
            "inferred": (
                "A deterministic conclusion derived from operator evidence rows, such "
                "as a data-quality rule or a flow join across two declared zones; "
                "evidence supplies no isolation policy, so no policy violation is asserted."
            ),
            "unknown": (
                "Missing, incomplete, unmatched or unevaluated evidence; never a clean result."
            ),
        },
        "counts": {
            "candidates": totals,
            "eligible_after_parent_check": eligible,
            "emitted": emitted_counts,
            "dropped_missing_observed_parent": dropped_missing_parent,
            "total_candidates": total_candidates,
            "total_emitted": total_emitted,
            "max_per_class": _MAX_CLAIMS_PER_CLASS,
        },
        "truncated": truncated,
        "analysis_complete": source_analysis_complete,
        "completeness": {
            "complete": complete,
            "source_analysis_complete": source_analysis_complete,
            "source_emission_complete": source_emission_complete,
            "source_transport_complete": source_transport_complete,
            "combined_report_complete": not combined_report_truncated,
            "derived_claims_dropped_missing_parent": dropped_total,
            "truncation_causes": truncation_causes,
        },
        "truncation_note": (
            "The report is incomplete: inspect completeness.truncation_causes and "
            "per-source completeness before interpreting coverage."
            if not complete else ""
        ),
        "sources": sources,
        "claims": claims,
    }


def _apply_mcp_proposal_transition(
    machine: ProposalMachine, action: str, details: dict[str, Any]
) -> None:
    """Apply only non-authoritative proposal bookkeeping exposed by MCP."""
    transitions = {
        "review": lambda: machine.review(details.get("reviewer_ref", "")),
        "request_confirmation_1": machine.request_confirmation_1,
        "request_confirmation_2": machine.request_confirmation_2,
        "cancel": lambda: machine.cancel(details.get("reason", "cancelled by operator")),
        "expire": machine.expire,
    }
    transition = transitions.get(action)
    if transition is None:
        raise ProposalError("unsupported MCP proposal transition; attestations are external")
    transition()


def _control_defensive_workflow(
    engine: WorkflowEngine, workflow_id: str, action: str
) -> dict[str, Any]:
    if action == "pause":
        engine.pause(workflow_id)
        return {"workflow_id": workflow_id, "status": "pause_requested"}
    if action == "cancel":
        engine.cancel(workflow_id)
        return {"workflow_id": workflow_id, "status": "cancel_requested"}
    if action == "checkpoint":
        record = engine.checkpoint(workflow_id)
        return record.snapshot() if record else {"workflow_id": workflow_id, "status": "not_found"}
    raise ValueError("action must be pause, cancel, or checkpoint")


class Workspace:
    """Resolve all user-supplied files beneath one explicit workspace root."""

    def __init__(self, root: str | Path) -> None:
        self.root = Path(root).expanduser().resolve()
        self._tool_audit_log: OperatorAuditLog | None = None
        self._operator_secret_store: SecretStore | None = None
        self._operator_workflow = OperatorWorkflow(self.root)
        self._virustotal_connector = VirusTotalHashConnector()
        # Only pure local adapters are exposed to declarative workflows.
        self._defensive_workflow = WorkflowEngine({
            "endpoint-inventory.validate": lambda _ctx, parameters: normalize_endpoint_inventory(
                parameters.get("inventory", {})
            ),
            "observation.plan": lambda _ctx, parameters: {
                "status": "planned",
                "observation": parameters,
                "execution": "not_performed",
            },
        })
        self._remediation_proposals: dict[str, ProposalMachine] = {}

    def resolve_file(self, value: str, *, label: str) -> Path:
        return self._resolve_file_with_identity(value, label=label)[0]

    def _resolve_file_with_identity(
        self, value: str, *, label: str
    ) -> tuple[Path, tuple[int, int]]:
        """Resolve one workspace file and capture its identity in one stat.

        Same confinement contract as ``resolve_file`` (no traversal, no
        symlink escape, regular file, input byte cap), but the single
        ``stat`` that enforces the cap also captures ``(st_dev, st_ino)``.
        The evidence tool passes that identity to the ingestion library,
        which binds its no-follow acquisition to this exact file, closing
        the swap window between resolution and the read.
        """
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{label} must be a non-empty workspace-relative path")
        candidate = Path(value).expanduser()
        if not candidate.is_absolute():
            candidate = self.root / candidate
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise ValueError(f"{label} does not exist or cannot be resolved: {value}") from exc
        if not resolved.is_relative_to(self.root):
            raise ValueError(f"{label} must resolve inside the configured workspace")
        try:
            st = resolved.stat()
        except OSError:
            st = None
        if st is None or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file")
        if st.st_size > _MAX_INPUT_BYTES:
            raise ValueError(f"{label} exceeds the {_MAX_INPUT_BYTES}-byte input limit")
        return resolved, (st.st_dev, st.st_ino)

    def _bounded(self, payload: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False)
        if len(encoded.encode("utf-8")) > _MAX_OUTPUT_BYTES:
            raise ValueError(
                f"tool output exceeds {_MAX_OUTPUT_BYTES} bytes; inspect a smaller twin or telemetry export"
            )
        return payload
    def _assessment_response(self, report: dict[str, Any], detail: str) -> dict[str, Any]:
        if detail not in ("summary", "full"):
            raise ValueError("detail must be one of: summary, full")
        if detail == "full":
            return self._bounded(report)
        claim_report = report.get("claim_report")
        claims = claim_report.get("claims", []) if isinstance(claim_report, dict) else []
        if not isinstance(claims, list):
            claims = []
        counts: dict[str, int] = {}
        unknown_examples: list[str] = []
        for claim in claims:
            if not isinstance(claim, dict):
                continue
            claim_class = claim.get("claim_class") or claim.get("semantic_type") or claim.get("class") or "unknown"
            label = str(claim_class)
            counts[label] = counts.get(label, 0) + 1
            if label.casefold() == "unknown" and len(unknown_examples) < 20:
                predicate = claim.get("predicate") or claim.get("reason") or claim.get("claim_id")
                if predicate is not None:
                    unknown_examples.append(str(predicate)[:160])
        return self._bounded({
            "detail": "summary",
            "assessment_scope": report.get("assessment_scope", {}),
            "evidence_semantics": report.get("evidence_semantics", ""),
            "claim_summary": {
                "total": len(claims),
                "by_class": counts,
                "unknown_examples": unknown_examples,
            },
            "detection_summary": report.get("detection_correlation", {}),
            "full_report_available": True,
            "full_report_hint": "Repeat with detail='full' after narrowing inputs if needed.",
        })

    def _relative_error(self, exc: Exception) -> str:
        """Rewrite absolute workspace paths in errors to workspace-relative form.

        Twin/scenario validation errors embed the resolved source path; a
        client only ever supplies workspace-relative paths, so the server must
        not disclose its absolute filesystem layout (usernames, install dir).
        """
        root = str(self.root)
        return str(exc).replace(root, "<workspace>")[:500]

    def _load_twin(self, twin_file: Path):
        try:
            return load_twin(twin_file)
        except (OSError, ValueError) as exc:
            raise ValueError(self._relative_error(exc)) from exc

    def _load_process_signal_file(
        self, value: str, twin: Any, kb: KnowledgeBase
    ) -> tuple[Path, list[dict[str, Any]]]:
        """Read one bounded, workspace-confined normalized process-signal file."""
        path, expected_identity = self._resolve_file_with_identity(
            value, label="process_signals_path"
        )
        flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            descriptor = os.open(path, flags)
        except OSError:
            raise ValueError("process signal file cannot be opened safely") from None
        try:
            info = os.fstat(descriptor)
            if not stat.S_ISREG(info.st_mode) or (info.st_dev, info.st_ino) != expected_identity:
                raise ValueError("process signal file changed after workspace resolution")
            with os.fdopen(descriptor, "rb") as stream:
                descriptor = -1
                raw = stream.read(_MAX_PROCESS_SIGNAL_FILE_BYTES + 1)
        finally:
            if descriptor >= 0:
                os.close(descriptor)
        if len(raw) > _MAX_PROCESS_SIGNAL_FILE_BYTES:
            raise ValueError(
                f"process signal file exceeds the {_MAX_PROCESS_SIGNAL_FILE_BYTES}-byte limit"
            )
        try:
            payload = json.loads(
                raw.decode("utf-8"),
                object_pairs_hook=_reject_duplicate_json_keys,
                parse_constant=_reject_json_constant,
            )
        except (UnicodeError, json.JSONDecodeError, ValueError) as exc:
            raise ValueError(f"invalid process signal JSON: {self._relative_error(exc)}") from None
        if not isinstance(payload, dict) or payload.get("schema") != "cds.process-signals/1":
            raise ValueError("process signal file schema must be cds.process-signals/1")
        if set(payload) != {"schema", "series"}:
            raise ValueError("process signal file may contain only schema and series")
        series_items = payload.get("series")
        if (
            not isinstance(series_items, list)
            or not 1 <= len(series_items) <= _MAX_PROCESS_SIGNAL_SERIES
        ):
            raise ValueError(
                f"process signal series must contain 1 to {_MAX_PROCESS_SIGNAL_SERIES} entries"
            )

        required = {
            "series_id", "asset_id", "rule_id", "signal", "unit",
            "sample_interval_seconds", "samples",
        }
        normalized: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        total_samples = 0
        for index, item in enumerate(series_items):
            label = f"series[{index}]"
            if not isinstance(item, dict) or set(item) != required:
                raise ValueError(f"{label} must contain exactly the required process-signal fields")
            series_id = item["series_id"]
            asset_id = item["asset_id"]
            rule_id = item["rule_id"]
            if not isinstance(series_id, str) or not _PROCESS_SERIES_ID.fullmatch(series_id):
                raise ValueError(f"{label}.series_id must be a bounded identifier")
            if series_id in seen_ids:
                raise ValueError(f"duplicate process series_id: {series_id}")
            seen_ids.add(series_id)
            if not isinstance(asset_id, str) or asset_id not in twin.assets:
                raise ValueError(f"{label}.asset_id must identify an asset in the selected twin")
            if not isinstance(rule_id, str) or rule_id not in kb.process_behavior_rules:
                raise ValueError(f"{label}.rule_id must identify a loaded process behavior rule")
            rule = kb.process_behavior_rules[rule_id]
            if item["signal"] != rule.signal or item["unit"] != rule.unit:
                raise ValueError(f"{label} signal and unit must match the selected behavior rule")
            interval = item["sample_interval_seconds"]
            if isinstance(interval, bool) or not isinstance(interval, (int, float)):
                raise ValueError(f"{label}.sample_interval_seconds must be a finite positive number")
            try:
                interval_value = float(interval)
            except (OverflowError, ValueError):
                raise ValueError(f"{label}.sample_interval_seconds must be a finite positive number") from None
            if not math.isfinite(interval_value) or interval_value <= 0:
                raise ValueError(f"{label}.sample_interval_seconds must be a finite positive number")
            if not math.isclose(
                interval_value, rule.sample_interval_seconds, rel_tol=0.0, abs_tol=1e-9
            ):
                raise ValueError(f"{label}.sample_interval_seconds does not match the behavior rule")
            samples = item["samples"]
            if not isinstance(samples, list):
                raise ValueError(f"{label}.samples must be a numeric array")
            total_samples += len(samples)
            if total_samples > _MAX_PROCESS_SAMPLE_VALUES:
                raise ValueError(
                    f"process signal file exceeds the {_MAX_PROCESS_SAMPLE_VALUES}-sample total limit"
                )
            normalized.append({
                "series_id": series_id,
                "asset_id": asset_id,
                "rule_id": rule_id,
                "signal": rule.signal,
                "unit": rule.unit,
                "sample_interval_seconds": interval_value,
                "samples": samples,
            })
        return path, normalized

    def _knowledge_directory(self, catalog: str) -> tuple[Path, str]:
        if catalog not in _KNOWLEDGE_CATALOGS:
            raise ValueError(
                "catalog must be one of: " + ", ".join(sorted(_KNOWLEDGE_CATALOGS))
            )
        relative_directory, id_field = _KNOWLEDGE_CATALOGS[catalog]
        workspace_root = self.root.resolve(strict=True)
        knowledge_root = (self.root / "knowledge").resolve(strict=True)
        if not knowledge_root.is_relative_to(workspace_root):
            raise ValueError("knowledge directory must resolve inside the workspace")
        directory = (knowledge_root / relative_directory).resolve(strict=True)
        if not directory.is_relative_to(knowledge_root):
            raise ValueError("knowledge catalog must resolve inside the workspace")
        return directory, id_field

    def _read_knowledge_record(self, catalog: str, path: Path) -> dict[str, Any]:
        try:
            knowledge_root = (self.root / "knowledge").resolve(strict=True)
            resolved = path.resolve(strict=True)
        except OSError:
            raise ValueError(f"cannot read knowledge record {path.name}") from None
        if not resolved.is_relative_to(knowledge_root):
            raise ValueError("knowledge record must resolve inside the workspace")
        try:
            with resolved.open("rb") as stream:
                raw = stream.read(_MAX_KNOWLEDGE_RECORD_BYTES + 1)
        except OSError:
            raise ValueError(f"cannot read knowledge record {path.name}") from None
        if len(raw) > _MAX_KNOWLEDGE_RECORD_BYTES:
            raise ValueError("knowledge record exceeds the 32768-byte MCP record limit")
        try:
            text = raw.decode("utf-8")
            record = load_yaml_text(text, source=path.name)
        except (UnicodeError, ValueError):
            raise ValueError(f"invalid knowledge record {path.name}") from None
        if not isinstance(record, dict):
            raise ValueError("knowledge record must be a mapping")
        _, id_field = _KNOWLEDGE_CATALOGS[catalog]
        if not isinstance(record.get(id_field), str):
            raise ValueError("knowledge record has no valid identifier")
        return record

    def _catalog_paths(self, directory: Path) -> list[Path]:
        knowledge_root = (self.root / "knowledge").resolve(strict=True)
        paths = sorted((*directory.glob("*.yaml"), *directory.glob("*.yml")))
        for path in paths:
            try:
                resolved = path.resolve(strict=True)
            except OSError:
                raise ValueError(f"cannot resolve knowledge record {path.name}") from None
            if not resolved.is_relative_to(knowledge_root):
                raise ValueError("knowledge record must resolve inside the workspace")
        return paths

    def list_knowledge_records(
        self, catalog: str, query: str = "", limit: int = 25
    ) -> dict[str, Any]:
        """Search validated, allowlisted knowledge; this is not live observation."""
        if not isinstance(query, str) or len(query.encode("utf-8")) > _MAX_KNOWLEDGE_QUERY_BYTES:
            raise ValueError("query must be text no longer than 200 UTF-8 bytes")
        if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= _MAX_KNOWLEDGE_RESULTS:
            raise ValueError("limit must be an integer from 1 to 50")
        if catalog == _PRODUCT_CATALOG:
            return self._list_product_family_records(query, limit)
        directory, _ = self._knowledge_directory(catalog)
        paths = self._catalog_paths(directory)
        KnowledgeBase.load(self.root / "knowledge")

        needle = query.casefold().strip()
        results: list[dict[str, Any]] = []
        matched_count = 0
        for path in paths:
            record = self._read_knowledge_record(catalog, path)
            searchable = json.dumps(record, ensure_ascii=False, sort_keys=True).casefold()
            if needle and needle not in searchable:
                continue
            matched_count += 1
            if len(results) < limit:
                identity = record.get("id", record.get("cve_id"))
                label = next(
                    (record[key] for key in ("name", "title", "protocol", "summary")
                     if isinstance(record.get(key), str)),
                    identity,
                )
                results.append({
                    "id": identity,
                    "label": label[:256] if isinstance(label, str) else identity,
                    "source_file": path.name,
                })
        return self._bounded({
            "catalog": catalog,
            "query": query,
            "count": len(results),
            "matched_count": matched_count,
            "truncated": matched_count > limit,
            "records": results,
            "evidence_class": "curated_knowledge_not_observed_environment",
        })

    def get_knowledge_record(self, catalog: str, record_id: str) -> dict[str, Any]:
        """Retrieve one validated record by ID; callers cannot choose file paths."""
        if catalog == _PRODUCT_CATALOG:
            return self._get_product_family_record(record_id)
        directory, id_field = self._knowledge_directory(catalog)
        if not isinstance(record_id, str) or not record_id.strip() or len(record_id) > 128:
            raise ValueError("record_id must be non-empty text of at most 128 characters")
        paths = self._catalog_paths(directory)
        KnowledgeBase.load(self.root / "knowledge")
        for path in paths:
            record = self._read_knowledge_record(catalog, path)
            if record.get(id_field) == record_id:
                references = record.get("references", record.get("source_refs", []))
                return self._bounded({
                    "catalog": catalog,
                    "record_id": record_id,
                    "record": record,
                    "references": references if isinstance(references, list) else [],
                    "evidence_class": "curated_knowledge_not_observed_environment",
                })
        raise ValueError(f"record_id not found in catalog '{catalog}'")

    def list_simulation_twins(self) -> dict[str, Any]:
        directory = self.root / "twin" / "labs"
        if not directory.is_dir():
            raise ValueError("workspace has no twin/labs directory")
        resolved_directory = directory.resolve(strict=True)
        if not resolved_directory.is_relative_to(self.root):
            raise ValueError("twin/labs directory must resolve inside the configured workspace")
        candidates = sorted((*directory.glob("*.yaml"), *directory.glob("*.yml")))
        entries: list[dict[str, Any]] = []
        for path in candidates[:_MAX_TWINS]:
            try:
                safe_path = self.resolve_file(path.relative_to(self.root).as_posix(), label="twin manifest")
                twin = self._load_twin(safe_path)
                entries.append({
                    "path": path.relative_to(self.root).as_posix(),
                    "twin_id": twin.meta.id,
                    "name": twin.meta.name,
                    "simulation": twin.meta.simulation,
                    "assets": len(twin.assets),
                })
            except (OSError, ValueError) as exc:
                entries.append({
                    "path": path.relative_to(self.root).as_posix(),
                    "status": "invalid",
                    "error": self._relative_error(exc)[:500],
                })
        # #151: success payloads must not disclose the server's absolute
        # filesystem layout; entries are already workspace-relative.
        return self._bounded({
            "workspace": "workspace-root",
            "count": len(entries),
            "twins": entries,
            "truncated": len(candidates) > _MAX_TWINS,
        })

    def inspect_simulation_twin(self, twin_path: str) -> dict[str, Any]:
        path = self.resolve_file(twin_path, label="twin_path")
        twin = self._load_twin(path)
        if twin.meta.simulation is not True:
            raise ValueError("only manifests declaring simulation: true are accepted")
        assets = []
        for asset_id, asset in sorted(twin.assets.items()):
            assets.append({
                "asset_id": asset_id,
                "name": asset.name,
                "type": asset.type,
                "zone": asset.zone,
                "ip": asset.ip,
                "vendor": asset.vendor,
                "product": asset.product,
                "model": asset.model,
                "hardware_revision": asset.hardware_revision,
                "firmware": asset.firmware,
                "software_version": asset.software_version,
                "services": [
                    {
                        "protocol": service.protocol,
                        "port": service.port,
                        "auth": service.auth,
                        "direction": service.direction,
                    }
                    for service in asset.services
                ],
            })
        return self._bounded({
            "twin": twin.summary(),
            "assets": assets,
            "evidence_class": "declared_simulation_model_not_observed_device_state",
        })

    def validate_scenario(self, scenario_path: str) -> dict[str, Any]:
        path = self.resolve_file(scenario_path, label="scenario_path")
        try:
            scenario = load_scenario(path)
        except (OSError, ValueError) as exc:
            raise ValueError(self._relative_error(exc)) from exc
        unsupported = sorted({node.action for node in scenario.nodes.values()} - _ALLOWED_ACTIONS)
        if unsupported:
            raise ScenarioError(
                "MCP connector accepts read-only scenario actions only; unsupported: "
                + ", ".join(unsupported)
            )
        # #151: every tool honours the shared 128 KiB output bound.
        return self._bounded({
            "valid": True,
            "scenario_id": scenario.id,
            "version": scenario.version,
            "node_count": len(scenario.nodes),
            "max_steps": scenario.max_steps,
            "actions": sorted({node.action for node in scenario.nodes.values()}),
            "execution": "not_run_validation_only",
        })

    def list_intelligence_capabilities(self) -> dict[str, Any]:
        """Report loaded local catalogs and CVE source modes without fetching or syncing."""
        kb = KnowledgeBase.load(self.root / "knowledge")
        catalog_specs = (
            ("protocols", "protocols", "protocols", [
                "engine/orchestrator/agent.py", "engine/ingest/evidence.py",
                "engine/orchestrator/planner.py",
            ]),
            ("techniques", "techniques", "attack-techniques", [
                "engine/orchestrator/planner.py", "engine/orchestrator/agent.py",
            ]),
            ("playbooks", "playbooks", "playbooks", [
                "engine/orchestrator/planner.py",
            ]),
            ("malware_profiles", "malware_profiles", "malware-pathology", [
                "engine/orchestrator/agent.py",
            ]),
            ("vulnerabilities", "vulns", "vulns", [
                "engine/orchestrator/planner.py", "engine/orchestrator/agent.py",
            ]),
            ("cve_intelligence", "cve_intelligence", "intelligence/vulnerabilities", [
                "engine/ingest/evidence.py", "engine/cve_intelligence.py",
            ]),
            ("process_behaviors", "process_behavior_rules", "process-behaviors", [
                "integrations/mcp_server.py",
            ]),
        )
        catalogs: list[dict[str, Any]] = []
        for public_name, attribute, directory, consumers in catalog_specs:
            records = getattr(kb, attribute)
            source_files = kb.sources.get(attribute, [])
            catalogs.append({
                "catalog": public_name,
                "status": "loaded" if records else "empty",
                "records_loaded": len(records),
                "source_files_loaded": len(source_files),
                "source_path": f"knowledge/{directory}",
                "storage": "repository_local_yaml",
                "offline_available": bool(records),
                "online_refresh": False,
                "mcp_search_available": public_name in _KNOWLEDGE_CATALOGS,
                "mcp_record_retrieval_available": public_name in _KNOWLEDGE_CATALOGS,
                "runtime_consumer_paths": consumers,
                "test_files": ["tests/test_kb.py", "tests/test_mcp_server.py"],
                "evidence_class": "curated_knowledge_not_observed_environment",
            })

        try:
            product_families, products_reviewed_at = _load_product_family_index(
                self.root, kb
            )
            product_index: dict[str, Any] = {
                "status": "loaded" if product_families else "empty",
                "records_loaded": len(product_families),
                "source_path": "knowledge/intelligence/products.yaml",
                "reviewed_at": products_reviewed_at,
                "offline_available": bool(product_families),
                "online_refresh": False,
                "mcp_search_available": False,
                "assessment_match_available": True,
                "runtime_consumer_paths": ["integrations/mcp_server.py"],
                "test_files": ["tests/test_mcp_server.py"],
                "evidence_class": "curated_knowledge_not_observed_environment",
            }
        except (OSError, ValueError) as exc:
            product_index = {
                "status": "unavailable_or_invalid",
                "source_path": "knowledge/intelligence/products.yaml",
                "error": str(exc)[:300],
                "offline_available": False,
                "mcp_search_available": False,
                "assessment_match_available": False,
            }

        protocol_index: dict[str, Any]
        try:
            protocol_path = self.resolve_file(
                "knowledge/intelligence/protocols.yaml",
                label="protocol intelligence reference index",
            )
            info = protocol_path.stat()
            if not stat.S_ISREG(info.st_mode) or info.st_size > 2 * 1024 * 1024:
                raise ValueError("protocol reference index must be a bounded regular file")
            raw = protocol_path.read_bytes()
            if len(raw) > 2 * 1024 * 1024:
                raise ValueError("protocol reference index exceeds its byte limit")
            payload = load_yaml_text(raw.decode("utf-8"), source="protocols.yaml")
            records = payload.get("protocols") if isinstance(payload, dict) else None
            if not isinstance(records, list):
                raise ValueError("protocol reference index has no protocols list")
            protocol_index = {
                "status": "reference_only_not_runtime_loaded",
                "records_catalogued": len(records),
                "source_path": "knowledge/intelligence/protocols.yaml",
                "sha256": hashlib.sha256(raw).hexdigest(),
                "reviewed_at": payload.get("reviewed_at"),
                "offline_available": True,
                "runtime_loaded": False,
                "mcp_catalog_search_available": False,
                "limitations": [
                    "This selected reference index is not the loaded protocol KnowledgeBase.",
                    "Its records are not automatically consumed as observed asset facts.",
                ],
            }
        except (OSError, UnicodeError, ValueError) as exc:
            protocol_index = {
                "status": "unavailable_or_invalid",
                "source_path": "knowledge/intelligence/protocols.yaml",
                "error": str(exc)[:300],
                "runtime_loaded": False,
            }

        source_registry = {
            "status": "loaded" if kb.source_registry else "not_present",
            "records_loaded": len(kb.source_registry),
            "source_path": kb.source_registry_path or "knowledge/intelligence/sources.yaml",
            "sha256": kb.source_registry_sha256 or None,
            "reviewed_at": kb.source_registry_reviewed_at or None,
            "used_for_source_reference_validation": bool(kb.source_registry),
            "registered_sources": _registered_sources_view(kb.source_registry),
        }

        # These are status reads only. Neither function downloads the NVD feed,
        # queries a remote source, nor initiates a local synchronization.
        from intel.nvd_index.search import LOCAL_INDEX_FRESHNESS_HOURS, intel_sync_status
        from intel.nvd_index.source import cve_source_status

        try:
            active_cve_source = cve_source_status()
        except Exception as exc:
            active_cve_source = {
                "mode": "unknown",
                "status_error": str(exc)[:200],
            }
        try:
            local_nvd_status = intel_sync_status()
        except Exception as exc:
            local_nvd_status = {
                "error": "STATUS_UNAVAILABLE",
                "status_error": str(exc)[:200],
            }
        # The registry is a discovery view: it must not announce refresh/sync
        # commands, so the producer's optional "command" hint is dropped here.
        # Synchronization remains a separate explicit operation (NVD_INDEX.md).
        local_index_status_view = {
            key: value for key, value in local_nvd_status.items()
            if key != "command"
        }
        local_error = local_nvd_status.get("error")
        if local_error == "INDEX_MISSING":
            local_index_state = "missing"
        elif local_error == "INDEX_STALE":
            local_index_state = "stale"
        elif local_error:
            local_index_state = "unavailable"
        else:
            local_age_hours = local_nvd_status.get("age_hours")
            if (
                not isinstance(local_age_hours, (int, float))
                or local_age_hours > LOCAL_INDEX_FRESHNESS_HOURS
            ):
                local_index_state = "stale"
            else:
                local_index_state = "available"
        nvd_capability = {
            "status": "implemented",
            "scope": "CVE metadata only",
            "active_mode": active_cve_source.get("mode", "unknown"),
            "remote_queries_implemented": True,
            "local_index_query_implemented": True,
            "local_index_state": local_index_state,
            "local_index_freshness_hours": LOCAL_INDEX_FRESHNESS_HOURS,
            "local_index_status": local_index_status_view,
            "enrichment_sources": ["NVD", "CISA KEV", "FIRST EPSS"],
            "query_tools": ["lookup_cve", "search_cves"],
            "status_apis": ["intel_sync_status", "cve_source_status"],
            "sync_is_separate_operation": True,
            "registry_query_network_access": False,
            "registry_query_side_effects": False,
            "limitations": [
                "NVD/KEV/EPSS support is vulnerability metadata enrichment, not a general threat-intelligence federation.",
                "Remote lookups require connectivity; local lookups require an installed, sufficiently fresh SQLite index.",
                "This status query never performs a remote lookup or starts synchronization.",
            ],
        }

        return self._bounded({
            "schema": "cds.intelligence-capability-registry/1",
            "authority": "descriptive_only_not_an_authorization",
            "catalogs": catalogs,
            "specialized_indexes": {
                "product_families": product_index,
                "protocol_reference_index": protocol_index,
                "source_registry": source_registry,
                "nvd_kev_epss": nvd_capability,
            },
        })

    def list_evidence_capabilities(self) -> dict[str, Any]:
        """Return the descriptive evidence-adapter registry; it grants no permissions."""
        return self._bounded(_list_evidence_capabilities())

    # ------------------------------------------------------------------
    # Operator surface: scope-declared (client-supplied, server-enforced),
    # redacted, locally audited tools.
    # ------------------------------------------------------------------

    def record_tool_audit(
        self,
        tool: str,
        *,
        scope: ScopeContract | None = None,
        outcome: str = "ok",
        error_code: str | None = None,
        counters: dict[str, Any] | None = None,
    ) -> None:
        """Append one best-effort audit line; audit failures never break a tool.

        A failed append is counted on the log so ``audit_tail`` can surface
        the loss instead of silently pretending the trail is complete.
        """
        try:
            if self._tool_audit_log is None:
                self._tool_audit_log = OperatorAuditLog(self.root)
            written = self._tool_audit_log.record(
                tool=tool,
                scope_view=scope.audit_view() if isinstance(scope, ScopeContract) else None,
                outcome=outcome,
                error_code=error_code,
                counters=counters,
            )
            if not written:
                self._tool_audit_log.failed_writes += 1
        except Exception:  # noqa: S110 - audit failure must never mask the tool result
            if self._tool_audit_log is not None:
                self._tool_audit_log.failed_writes += 1
            return

    def require_tool_audit(
        self,
        tool: str,
        *,
        scope: ScopeContract | None = None,
    ) -> None:
        """Fail closed before live work when the audit preflight cannot write."""
        try:
            if self._tool_audit_log is None:
                self._tool_audit_log = OperatorAuditLog(self.root)
            written = self._tool_audit_log.record(
                tool=tool,
                scope_view=scope.audit_view() if isinstance(scope, ScopeContract) else None,
                outcome="preflight",
            )
        except Exception as exc:
            raise ScopeError(
                "AUDIT_UNAVAILABLE",
                "the local audit log is unavailable; no live operation was made",
                {"reason": str(exc)[:200]},
            ) from None
        if not written:
            raise ScopeError(
                "AUDIT_UNAVAILABLE",
                "the local audit log rejected the preflight entry; no live operation was made",
            )

    def _operator_policy(self) -> dict[str, Any] | None:
        """Load the operator-written policy; None when absent.

        The file is written ONLY through the operator_policy CLI; tools read
        it on every call so a CLI change takes effect immediately. A
        malformed policy fails closed with a typed error instead of being
        ignored.
        """
        try:
            return _load_operator_policy_document(self.root)
        except ValueError as exc:
            raise ScopeError(
                getattr(exc, "code", "POLICY_INVALID"),
                str(exc),
                getattr(exc, "details", {}),
            ) from None

    def _parse_scope(
        self, scope_payload: Any, policy: dict[str, Any] | None = None
    ) -> ScopeContract:
        return ScopeContract.from_payload(scope_payload, policy=policy)

    def secret_store(self) -> SecretStore:
        """The workspace's cached credential store (one unlock per process).

        The operator unlocks it once — via the terminal prompt or the CLI —
        and every later in-process resolution reuses that unlock. A process
        without a terminal stays locked and the tools fail closed with a
        typed CREDENTIAL_STORE_LOCKED error.
        """
        if self._operator_secret_store is None:
            self._operator_secret_store = SecretStore(self.root)
        return self._operator_secret_store

    def _secret_resolver(self):
        """In-process credential resolution; the secret never leaves this method."""

        def resolve(ref: str):
            store = self.secret_store()
            store.prompt_unlock()
            return store.resolve(ref)

        return resolve

    def operator_evaluate_operation_policy(
        self, request: Any, approval_attestation: Any = None
    ) -> dict[str, Any]:
        """Evaluate operation metadata only; never connect, forward or execute."""
        from integrations.logical_gateway import LogicalGateway

        gateway = LogicalGateway(self.root, audit=OperatorAuditLog(self.root))
        return self._bounded(gateway.evaluate(request, approval_attestation=approval_attestation))

    def operator_audit_tail(self, scope_payload: Any, n: int = 20) -> dict[str, Any]:
        tool = "audit_tail"
        try:
            scope = self._parse_scope(scope_payload)
            if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= _OPERATOR_AUDIT_LIMIT:
                raise ScopeError(
                    "AUDIT_LIMIT_INVALID",
                    f"n must be an integer from 1 to {_OPERATOR_AUDIT_LIMIT}",
                )
            # The call is recorded BEFORE the read so the audit trail is
            # always non-empty for a validated call and the current call's
            # entry appears from the next tail on.
            self.record_tool_audit(
                tool, scope=scope, counters={"requested": n}
            )
            result = OperatorAuditLog(self.root).tail(n)
        except ScopeError as exc:
            self.record_tool_audit(tool, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), exc.details)
        except Exception as exc:
            self.record_tool_audit(tool, outcome="error", error_code="AUDIT_READ_FAILED")
            return _operator_error_envelope("AUDIT_READ_FAILED", str(exc)[:300])
        result["tool"] = tool
        return self._bounded(result)

    def operator_credentials_list(self, scope_payload: Any) -> dict[str, Any]:
        tool = "credentials_list"
        try:
            scope = self._parse_scope(scope_payload)
            store = self.secret_store()
            if not store.exists():
                raise SecretStoreError(
                    "SECRET_STORE_MISSING",
                    "no credential store exists; initialize it with the CLI "
                    "(python -m integrations.operator_secrets init)",
                )
            store.prompt_unlock()
            refs = store.list_refs()
        except ScopeError as exc:
            self.record_tool_audit(tool, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), exc.details)
        except SecretStoreError as exc:
            self.record_tool_audit(tool, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), exc.details)
        except Exception as exc:
            self.record_tool_audit(tool, outcome="error", error_code="CREDENTIAL_LIST_FAILED")
            return _operator_error_envelope("CREDENTIAL_LIST_FAILED", str(exc)[:300])
        self.record_tool_audit(tool, scope=scope, counters={"credentials_listed": len(refs)})
        return self._bounded({
            "status": "ok",
            "kind": "credentials-list",
            "count": len(refs),
            "credentials": refs,
            "note": (
                "references only: secret material stays inside the local "
                "encrypted store, is resolved in-process when a tool receives "
                "a credential_ref, and is never returned to the model"
            ),
        })

    def _prepare_read_only_query(
        self, scope_payload: Any, scope: ScopeContract, policy: dict[str, Any] | None,
        kind: str, url: str, sql: str, credential_ref: str, dialect: str, tool: str,
    ) -> tuple[str, str, dict[str, Any]] | None:
        requires_network = kind == "http-get" or (kind == "sql" and dialect != "sqlite")
        if requires_network and policy is None:
            raise ScopeError(
                "SCOPE_POLICY_REQUIRED", "no operator policy is installed "
                "(var/policy/operator-scope.json); live network reads fail closed until the operator writes one through its CLI. No connection was made.",
            )
        if policy is None and scope.allowed_paths:
            raise ScopeError(
                "SCOPE_POLICY_REQUIRED", "extra filesystem roots (scope allowed_paths) require an operator policy; "
                "workspace-relative paths need none. No byte was read outside the workspace.",
            )
        snapshot = None
        if requires_network:
            snapshot = self._authorize_network_query(
                scope_payload, scope, policy, kind, url, sql, credential_ref, dialect, tool
            )
        return snapshot

    def _http_read_binding(
        self, scope: ScopeContract, url: str, credential_ref: str, tool: str
    ) -> tuple[str, int, dict[str, Any]]:
        parsed = urllib.parse.urlsplit(url.strip() if isinstance(url, str) else "")
        if not isinstance(url, str) or not url.strip() or len(url) > 2048:
            raise LiveReadError("LIVE_URL_INVALID", "url must be non-empty text of at most 2048 characters")
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise LiveReadError("LIVE_URL_INVALID", "url must be an http(s) URL with a host")
        try:
            port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
        except ValueError:
            raise LiveReadError("LIVE_URL_INVALID", "url carries an invalid port") from None
        host = parsed.hostname.strip().casefold().rstrip(".")
        self._ensure_query_target(scope, host, port, tool)
        return host, port, {"url": url.strip(), "credential_ref": credential_ref}

    def _sql_read_binding(
        self, scope: ScopeContract, sql: str, credential_ref: str, dialect: str, tool: str
    ) -> tuple[str, int, dict[str, Any], tuple[str, str, dict[str, Any]]]:
        _live_sql_guard(sql)
        if dialect not in ("postgres", "mysql"):
            raise LiveReadError("LIVE_SQL_DIALECT_INVALID", "remote SQL dialect must be postgres or mysql")
        snapshot = self._secret_resolver()(credential_ref)
        kind_name, dsn, _meta = snapshot
        if kind_name != "connection_string":
            raise LiveReadError("LIVE_CREDENTIAL_KIND_INVALID", "a remote SQL read requires a connection_string credential")
        host, port = _live_dsn_endpoint(dsn, default_port=3306 if dialect == "mysql" else 5432)
        self._ensure_query_target(scope, host, port, tool)
        return host, port, {"dialect": dialect, "sql": sql, "credential_ref": credential_ref}, snapshot

    @staticmethod
    def _ensure_query_target(scope: ScopeContract, host: str, port: int, tool: str) -> None:
        if not scope.host_in_scope(host):
            raise LiveReadError("SCOPE_TARGET_OUT_OF_SCOPE", "host is outside the scope; no connection was made", {"host": host})
        if not scope.port_allowed(port):
            raise LiveReadError("SCOPE_PORT_NOT_ALLOWED", "port is outside the scope; no connection was made", {"port": port})
        ensure_active_check(scope, host, tool)

    def _authorize_network_query(
        self, scope_payload: Any, scope: ScopeContract, policy: dict[str, Any] | None,
        kind: str, url: str, sql: str, credential_ref: str, dialect: str, tool: str,
    ) -> tuple[str, str, dict[str, Any]] | None:
        ensure_mode(scope, "read-only", tool)
        self.require_tool_audit(tool, scope=scope)
        scope_binding = dict(scope_payload)
        scope_binding.pop("authorization_id", None)
        if kind == "http-get":
            host, port, request_binding = self._http_read_binding(scope, url, credential_ref, tool)
            snapshot = None
            operation, method = "http-get", "GET"
        else:
            host, port, request_binding, snapshot = self._sql_read_binding(
                scope, sql, credential_ref, dialect, tool
            )
            operation, method = "sql-read", "SQL-READ"
        authorization_id = scope_payload.get("authorization_id") if isinstance(scope_payload, dict) else None
        if not isinstance(authorization_id, str) or not authorization_id:
            raise AuthorizationError("AUTHORIZATION_REQUIRED", "a signed one-use authorization_id is required for live network reads")
        expected = {
            "policy_digest": _authorization_payload_digest(policy),
            "scope_digest": _authorization_payload_digest(scope_binding),
            "adapter": "network", "operation": operation, "target": host,
            "port": port, "method": method,
            "request_digest": _authorization_payload_digest(request_binding),
        }
        _verify_and_consume_authorization(self.root, authorization_id, expected)
        return snapshot

    def _execute_read_only_query(
        self, scope: ScopeContract, kind: str, url: str, sql: str, path: str,
        credential_ref: str, dialect: str,
        snapshot: tuple[str, str, dict[str, Any]] | None,
    ) -> dict[str, Any]:
        if kind == "http-get":
            return _live_http_get(scope, url, credential_ref, self._secret_resolver())
        if kind == "sql":
            resolver = self._secret_resolver()
            if snapshot is not None:
                snapshot_ref = credential_ref
                def resolve_cached(ref: str) -> tuple[str, str, dict[str, Any]]:
                    if ref == snapshot_ref:
                        return snapshot
                    return resolver(ref)
                resolver = resolve_cached
            return _live_sql_read(scope, dialect, sql, credential_ref, resolver, self.root, path=path)
        if kind == "file":
            return _live_read_path(scope, self.root, path)
        raise ScopeError("QUERY_KIND_INVALID", "kind must be one of: http-get, sql, file")

    def operator_read_only_query(
        self, scope_payload: Any, kind: str, url: str = "", sql: str = "",
        path: str = "", credential_ref: str = "", dialect: str = "",
    ) -> dict[str, Any]:
        tool = f"read_only_query({kind})" if isinstance(kind, str) else "read_only_query"
        scope: ScopeContract | None = None
        try:
            policy = self._operator_policy()
            scope = self._parse_scope(scope_payload, policy=policy)
            snapshot = self._prepare_read_only_query(
                scope_payload, scope, policy, kind, url, sql, credential_ref, dialect, tool
            )
            result = self._execute_read_only_query(
                scope, kind, url, sql, path, credential_ref, dialect, snapshot
            )
        except ScopeError as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), exc.details)
        except (LiveReadError, SecretStoreError, AuthorizationError) as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), getattr(exc, "details", {}))
        except Exception as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code="LIVE_QUERY_FAILED")
            return _operator_error_envelope("LIVE_QUERY_FAILED", str(exc)[:300])
        counter_value = result.get("size_bytes") or result.get("row_count") or result.get("entry_count") or 0
        self.record_tool_audit(tool, scope=scope, counters={"returned_units": int(counter_value)})
        return self._bounded(redact_structure(result))

    def operator_http_head(self, scope_payload: Any, url: str, authorization_id: str) -> dict[str, Any]:
        """Execute one signed, exact-host/port HTTP HEAD request without redirects."""
        tool = "http_head"
        scope: ScopeContract | None = None
        try:
            policy = self._operator_policy()
            scope = self._parse_scope(scope_payload, policy=policy)
            if policy is None:
                raise ScopeError("SCOPE_POLICY_REQUIRED", "HTTP HEAD requires a local operator policy; no connection was made")
            if not isinstance(url, str) or not url.strip() or len(url) > 2048:
                raise LiveReadError("LIVE_URL_INVALID", "url must be a non-empty string of at most 2048 characters")
            url = url.strip()
            import urllib.parse
            parsed = urllib.parse.urlsplit(url)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                raise LiveReadError("LIVE_URL_INVALID", "url must be an http(s) URL with a host")
            try:
                port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
            except ValueError:
                raise LiveReadError("LIVE_URL_INVALID", "url carries an invalid port") from None
            host = parsed.hostname.strip().casefold().rstrip(".")
            if not scope.host_in_scope(host):
                raise LiveReadError("SCOPE_TARGET_OUT_OF_SCOPE", "host is outside the scope; no connection was made", {"host": host})
            ensure_active_discovery_approval(scope, host, tool)
            if not scope.port_allowed(port):
                raise LiveReadError("SCOPE_PORT_NOT_ALLOWED", "port is outside the scope; no connection was made", {"port": port})
            scope_binding = dict(scope_payload)
            scope_binding.pop("authorization_id", None)
            expected = {
                "policy_digest": _authorization_payload_digest(policy),
                "scope_digest": _authorization_payload_digest(scope_binding),
                "adapter": "network", "operation": "http-head", "target": host,
                "port": port, "method": "HEAD",
                "request_digest": _authorization_payload_digest({"url": url.strip()}),
            }
            self.require_tool_audit(tool, scope=scope)
            if not isinstance(authorization_id, str) or not authorization_id:
                raise AuthorizationError("AUTHORIZATION_REQUIRED", "a signed one-use authorization_id is required")
            _verify_and_consume_authorization(self.root, authorization_id, expected)
            result = _live_http_head(scope, url)
        except (ScopeError, LiveReadError, AuthorizationError) as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), getattr(exc, "details", {}))
        except Exception as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code="HTTP_HEAD_FAILED")
            return _operator_error_envelope("HTTP_HEAD_FAILED", str(exc)[:300])
        self.record_tool_audit(tool, scope=scope, counters={"http_status": result.get("http_status", 0), "body_read": False})
        return self._bounded(redact_structure(result))

    def _reputation_authorizer(
        self, scope_payload: Any, scope: ScopeContract, policy: dict[str, Any] | None,
        tool: str,
    ):
        def authorize(request_url: str, host: str, port: int, sha256_hex: str) -> None:
            authorization_id = scope_payload.get("authorization_id") if isinstance(scope_payload, dict) else None
            if not isinstance(authorization_id, str) or not authorization_id:
                raise AuthorizationError(
                    "AUTHORIZATION_REQUIRED",
                    "a signed one-use authorization_id is required for external reputation lookup",
                )
            scope_binding = dict(scope_payload)
            scope_binding.pop("authorization_id", None)
            expected = {
                "policy_digest": _authorization_payload_digest(policy),
                "scope_digest": _authorization_payload_digest(scope_binding),
                "adapter": "network", "operation": "hash-reputation",
                "target": host, "port": port, "method": "GET",
                "request_digest": _authorization_payload_digest({"url": request_url, "sha256": sha256_hex}),
            }
            self.require_tool_audit(tool, scope=scope)
            _verify_and_consume_authorization(self.root, authorization_id, expected)
        return authorize

    def _inspect_source_registry(self) -> dict[str, Any]:
        try:
            kb = KnowledgeBase.load(self.root / "knowledge")
            return kb.source_registry or {}
        except (OSError, ValueError):
            return {}

    def operator_inspect_file(
        self, scope_payload: Any, path: str, allow_reputation_lookup: bool = False
    ) -> dict[str, Any]:
        tool = "inspect_file"
        scope: ScopeContract | None = None
        try:
            policy = self._operator_policy()
            scope = self._parse_scope(scope_payload, policy=policy)
            if not isinstance(allow_reputation_lookup, bool):
                raise ScopeError("SCOPE_INVALID", "allow_reputation_lookup must be a boolean")
            if allow_reputation_lookup and not scope.allows_mode("read-only"):
                raise ScopeError(
                    "SCOPE_MODE_FORBIDDEN",
                    "a reputation lookup is a network read and requires scope mode 'read-only'",
                )
            if allow_reputation_lookup and policy is None:
                raise ScopeError(
                    "SCOPE_POLICY_REQUIRED",
                    "no operator policy is installed (var/policy/operator-scope.json); the reputation lookup "
                    "is a network read and fails closed until the operator writes one through its CLI. No connection was made.",
                )
            if policy is None and scope.allowed_paths:
                raise ScopeError(
                    "SCOPE_POLICY_REQUIRED",
                    "extra filesystem roots (scope allowed_paths) require an operator policy; workspace-relative paths need none. No byte was read outside the workspace.",
                )
            registry = self._inspect_source_registry()
            authorizer = self._reputation_authorizer(scope_payload, scope, policy, tool)
            result = _inspect_file_payload(
                scope, self.root, path, allow_reputation_lookup, registry,
                authorize_reputation_lookup=authorizer,
            )
        except ScopeError as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), exc.details)
        except (LiveReadError, SecretStoreError, AuthorizationError) as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), getattr(exc, "details", {}))
        except Exception as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code="FILE_INSPECT_FAILED")
            return _operator_error_envelope("FILE_INSPECT_FAILED", str(exc)[:300])
        self.record_tool_audit(tool, scope=scope, counters={"size_bytes": result.get("size_bytes", 0)})
        return self._bounded(redact_structure(result))

    def operator_plan_workflow(self, workflow_id: str, scope_payload: Any) -> dict[str, Any]:
        """Create target-specific questions without contacting any target."""
        try:
            scope = self._parse_scope(scope_payload, policy=self._operator_policy())
            workflow_scope = {"scope_id": scope.scope_id, "mode": scope.mode,
                "targets": list(scope.targets), "allowed_ports": list(scope.allowed_ports),
                "max_seconds": scope.max_seconds, "max_concurrency": scope.max_concurrency,
                "asset_domains": list(scope.asset_domains)}
            result = self._operator_workflow.plan(workflow_id, workflow_scope)
            self.record_tool_audit("plan_operator_workflow", scope=scope, counters={"candidates": len(result["candidates"]), "accessed": False})
            return self._bounded(result)
        except (ScopeError, WorkflowError, ValueError) as exc:
            return _operator_error_envelope(getattr(exc, "code", "WORKFLOW_INVALID"), str(exc))

    def operator_get_workflow(self, workflow_id: str) -> dict[str, Any]:
        try:
            return self._bounded(self._operator_workflow.get(workflow_id))
        except WorkflowError as exc:
            return _operator_error_envelope(exc.code, exc.message)

    def operator_decide_workflow(self, workflow_id: str, candidate_id: str, decision: str, reason: str = "") -> dict[str, Any]:
        try:
            return self._bounded(self._operator_workflow.decide(workflow_id, candidate_id, decision, reason))
        except WorkflowError as exc:
            return _operator_error_envelope(exc.code, exc.message)

    def operator_execute_approved(self, workflow_id: str, candidate_id: str, scope_payload: Any) -> dict[str, Any]:
        """Consume signed operator authorization and one workflow approval before TCP discovery."""
        try:
            policy = self._operator_policy()
            scope = self._parse_scope(scope_payload, policy=policy)
            workflow_scope = {"scope_id": scope.scope_id, "mode": scope.mode,
                "targets": list(scope.targets), "allowed_ports": list(scope.allowed_ports),
                "max_seconds": scope.max_seconds, "max_concurrency": scope.max_concurrency,
                "asset_domains": list(scope.asset_domains)}
            candidate = self._operator_workflow.execute(workflow_id, candidate_id, workflow_scope)
            approval_id = scope_payload.get("authorization_id") if isinstance(scope_payload, dict) else None
            if not isinstance(approval_id, str) or not approval_id:
                raise AuthorizationError(
                    "AUTHORIZATION_REQUIRED",
                    "a short-lived signed authorization_id is required for live workflow execution",
                )
            if policy is None:
                raise ScopeError(
                    "SCOPE_POLICY_REQUIRED",
                    "signed live workflow execution requires a local operator policy",
                )
            expected_authorization = {
                "policy_digest": _authorization_payload_digest(policy),
                "scope_digest": candidate["scope_digest"],
                "adapter": "network",
                "operation": "discover_endpoints",
                "target": candidate["target"],
                "port": candidate["port"],
                "transport": "tcp-connect",
            }
            _verify_and_consume_authorization(self.root, approval_id, expected_authorization)
            self._operator_workflow.claim(workflow_id, candidate_id)
            execution_scope = dict(scope_payload)
            execution_scope["targets"] = [candidate["target"]]
            execution_scope["allowed_ports"] = [candidate["port"]]
            execution_scope["active_check"] = True
            execution_scope["active_check_targets"] = [candidate["target"]]
            result = self.operator_discover_endpoints(
                execution_scope, _workflow_token=_APPROVED_DISCOVERY_TOKEN
            )
            if result.get("status") == "ok":
                self._operator_workflow.complete(workflow_id, candidate_id)
            return result
        except (ScopeError, WorkflowError, AuthorizationError, ValueError) as exc:
            return _operator_error_envelope(getattr(exc, "code", "WORKFLOW_EXECUTION_FAILED"), str(exc))

    def list_connector_capabilities(self) -> dict[str, Any]:
        """Return technology connector maturity; this grants no access."""
        result = _list_connector_capabilities()
        contracts = _connector_contracts()
        for item in result.get("connectors", []):
            if isinstance(item, dict) and item.get("id") in contracts:
                item["contract"] = contracts[item["id"]]
        return self._bounded(result)

    def list_live_tool_catalog(self, query: str = "", limit: int = 100) -> dict[str, Any]:
        """Return live-tool metadata and installed-binary availability only."""
        return self._bounded(_list_live_tool_catalog(query=query, limit=limit))

    def plan_live_operation(
        self, tool_id: str, scope: dict[str, Any], target: dict[str, Any]
    ) -> dict[str, Any]:
        """Build an exact live-operation approval payload without executing it."""
        result = _plan_live_operation(tool_id, scope=scope, target=target)
        if tool_id == "virustotal-hash" and result.get("status") == "approval_required":
            policy = self._operator_policy()
            if policy is None:
                result = {
                    "schema": "cds.live-operation-plan/1",
                    "status": "blocked",
                    "reason": "scope_policy_required",
                    "execution": "not_performed",
                }
            else:
                result["authorization_payload"]["policy_digest"] = _authorization_payload_digest(policy)
                result["authorization_payload"]["scope_digest"] = _authorization_payload_digest(scope)
                result["scope_digest"] = _authorization_payload_digest(scope)
        self.record_tool_audit(
            "plan_live_operation",
            counters={
                "tool_id": tool_id[:64] if isinstance(tool_id, str) else "invalid",
                "execution": "not_performed",
            },
        )
        return self._bounded(result)

    def lookup_virustotal_hash(
        self, scope: dict[str, Any], target: dict[str, Any], approval_id: str
    ) -> dict[str, Any]:
        """Perform one signed, read-only VirusTotal hash lookup; never upload."""
        tool = "lookup_virustotal_hash"
        parsed_scope: ScopeContract | None = None
        try:
            policy = self._operator_policy()
            parsed_scope = self._parse_scope(scope, policy=policy)
            if not isinstance(target, dict) or set(target) != {"hash"}:
                raise ScopeError("VIRUSTOTAL_TARGET_INVALID", "target must contain only hash")
            indicator = target["hash"]
            if not isinstance(indicator, str) or not re.fullmatch(
                r"(?i)(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})", indicator.strip()
            ):
                raise ScopeError("VIRUSTOTAL_HASH_INVALID", "hash must be MD5, SHA-1 or SHA-256")
            normalized_target = {"hash": indicator.strip().lower()}
            if policy is None:
                raise ScopeError("SCOPE_POLICY_REQUIRED", "VirusTotal lookup requires a local operator policy")
            expected = {
                "policy_digest": _authorization_payload_digest(policy),
                "scope_digest": _authorization_payload_digest(scope),
                "adapter": "virustotal-hash",
                "operation": "execute_reviewed_adapter",
                "target": normalized_target,
            }
            _verify_and_consume_authorization(self.root, approval_id, expected)
            result = self._virustotal_connector.lookup_hash(normalized_target["hash"]).as_dict()
            result["execution"] = "performed_read_only"
            self.record_tool_audit(tool, scope=parsed_scope, counters={"uploads": 0, "read_only": True})
            return self._bounded(result)
        except (ScopeError, AuthorizationError, ValueError) as exc:
            code = getattr(exc, "code", "VIRUSTOTAL_LOOKUP_FAILED")
            self.record_tool_audit(tool, scope=parsed_scope, outcome="error", error_code=code)
            return _operator_error_envelope(code, str(exc), getattr(exc, "details", {}))

    def validate_endpoint_inventory(self, inventory: Any) -> dict[str, Any]:
        """Validate inline inventory data and preserve its canonical digest."""
        try:
            normalized = normalize_endpoint_inventory(inventory)
            result = {
                "schema": "cds.endpoint-inventory-result/1",
                "inventory": normalized,
                "source": {"kind": "inline"},
                "execution": "not_performed",
                "network_access": False,
            }
            self.record_tool_audit(
                "validate_endpoint_inventory",
                counters={"endpoint_count": len(normalized["endpoints"]), "network_access": False},
            )
            return self._bounded(result)
        except EndpointInventoryError as exc:
            self.record_tool_audit(
                "validate_endpoint_inventory", outcome="error", error_code="ENDPOINT_INVENTORY_INVALID",
            )
            return _operator_error_envelope("ENDPOINT_INVENTORY_INVALID", str(exc))

    def load_endpoint_inventory(self, inventory_path: str) -> dict[str, Any]:
        """Load a workspace-confined inventory without mutating its signed digest."""
        try:
            path = self.resolve_file(inventory_path, label="inventory_path")
            normalized = load_endpoint_inventory_file(path)
            result = {
                "schema": "cds.endpoint-inventory-result/1",
                "inventory": normalized,
                "source": {
                    "kind": "workspace_file",
                    "workspace_relative_path": path.relative_to(self.root).as_posix(),
                },
                "execution": "not_performed",
                "network_access": False,
            }
            self.record_tool_audit(
                "load_endpoint_inventory",
                counters={
                    "endpoint_count": len(normalized["endpoints"]),
                    "network_access": False,
                    "source_kind": "workspace_file",
                },
            )
            return self._bounded(result)
        except (EndpointInventoryError, ValueError) as exc:
            self.record_tool_audit(
                "load_endpoint_inventory", outcome="error", error_code="ENDPOINT_INVENTORY_INVALID",
            )
            return _operator_error_envelope("ENDPOINT_INVENTORY_INVALID", str(exc)[:300])

    def plan_defensive_workflow(self, workflow: dict[str, Any]) -> dict[str, Any]:
        """Validate a bounded DAG and return its canonical plan only."""
        try:
            definition = self._defensive_workflow.plan(workflow)
            result = {
                "schema": "cds.defensive-workflow-plan/1",
                "status": "planned",
                "workflow": definition.to_mapping(),
                "execution": "not_performed",
                "network_access": False,
            }
            self.record_tool_audit(
                "plan_defensive_workflow", counters={"node_count": len(definition.nodes)},
            )
            return self._bounded(result)
        except WorkflowValidationError as exc:
            self.record_tool_audit(
                "plan_defensive_workflow", outcome="error", error_code="DEFENSIVE_WORKFLOW_INVALID",
            )
            return _operator_error_envelope("DEFENSIVE_WORKFLOW_INVALID", str(exc))

    def run_defensive_workflow(self, workflow: dict[str, Any], resume: bool = True) -> dict[str, Any]:
        try:
            record = self._defensive_workflow.run(workflow, resume=resume)
            failed = record.status.value == "failed"
            self.record_tool_audit(
                "run_defensive_workflow",
                outcome="error" if failed else "ok",
                error_code="DEFENSIVE_WORKFLOW_FAILED" if failed else None,
                counters={"workflow_id": record.workflow_id[:128], "status": record.status.value},
            )
            return self._bounded({
                "schema": "cds.defensive-workflow-result/1",
                **record.snapshot(),
                "network_access": False,
            })
        except Exception as exc:
            self.record_tool_audit(
                "run_defensive_workflow", outcome="error", error_code="DEFENSIVE_WORKFLOW_FAILED",
            )
            return _operator_error_envelope("DEFENSIVE_WORKFLOW_FAILED", str(exc)[:300])

    def control_defensive_workflow(
        self, workflow_id: str, action: Literal["pause", "cancel", "checkpoint"]
    ) -> dict[str, Any]:
        try:
            if not isinstance(workflow_id, str) or not workflow_id.strip():
                raise ValueError("workflow_id must be non-empty text")
            result = _control_defensive_workflow(self._defensive_workflow, workflow_id, action)
            self.record_tool_audit(
                "control_defensive_workflow",
                counters={"workflow_id": workflow_id[:128], "action": action},
            )
            return self._bounded({"schema": "cds.defensive-workflow-control/1", **result})
        except (ValueError, WorkflowValidationError) as exc:
            self.record_tool_audit(
                "control_defensive_workflow",
                outcome="error",
                error_code="DEFENSIVE_WORKFLOW_CONTROL_FAILED",
            )
            return _operator_error_envelope("DEFENSIVE_WORKFLOW_CONTROL_FAILED", str(exc)[:300])

    def create_remediation_proposal(self, proposal: dict[str, Any]) -> dict[str, Any]:
        try:
            parsed = RemediationProposal.from_mapping(proposal)
            if parsed.proposal_id in self._remediation_proposals:
                raise ProposalError("proposal_id already exists")
            machine = ProposalMachine(parsed)
            self._remediation_proposals[parsed.proposal_id] = machine
            self.record_tool_audit(
                "create_remediation_proposal",
                counters={"proposal_id": parsed.proposal_id, "proposal_hash": parsed.proposal_hash},
            )
            return self._bounded({
                "schema": "cds.remediation-proposal-result/1",
                **machine.record.snapshot(),
                "execution": "not_performed",
            })
        except ProposalError as exc:
            self.record_tool_audit(
                "create_remediation_proposal", outcome="error", error_code="REMEDIATION_PROPOSAL_INVALID",
            )
            return _operator_error_envelope("REMEDIATION_PROPOSAL_INVALID", str(exc))

    def transition_remediation_proposal(
        self,
        proposal_id: str,
        action: Literal[
            "review", "request_confirmation_1", "request_confirmation_2", "cancel", "expire"
        ],
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            machine = self._remediation_proposals.get(proposal_id)
            if machine is None:
                raise ProposalError("proposal_id not found")
            _apply_mcp_proposal_transition(machine, action, details or {})
            self.record_tool_audit(
                "transition_remediation_proposal",
                counters={
                    "proposal_id": proposal_id[:128],
                    "action": action,
                    "state": machine.state.value,
                    "execution": "not_performed",
                },
            )
            return self._bounded({
                "schema": "cds.remediation-proposal-result/1",
                **machine.record.snapshot(),
                "execution": "not_performed",
            })
        except ProposalError as exc:
            self.record_tool_audit(
                "transition_remediation_proposal",
                outcome="error",
                error_code="REMEDIATION_PROPOSAL_TRANSITION_FAILED",
            )
            return _operator_error_envelope("REMEDIATION_PROPOSAL_TRANSITION_FAILED", str(exc))

    def analyze_hash_indicator(
        self, indicator: str, algorithms: list[str] | None = None
    ) -> dict[str, Any]:
        """Analyze a hash offline; reputation enrichment is a separate connector."""
        result = _analyze_hash(indicator, algorithms)
        self.record_tool_audit(
            "analyze_hash_indicator",
            counters={"network_access": False, "sample_executed": False},
        )
        return self._bounded(result)

    def analyze_url_indicator(self, url: str) -> dict[str, Any]:
        """Analyze URL structure offline; no DNS, HTTP or redirects occur."""
        result = _analyze_url(url)
        self.record_tool_audit(
            "analyze_url_indicator",
            counters={"network_access": False, "redirects_followed": False},
        )
        return self._bounded(result)

    def execute_live_operation(
        self,
        tool_id: str,
        scope: dict[str, Any],
        target: dict[str, Any],
        approval_id: str,
    ) -> dict[str, Any]:
        """Execute one reviewed local adapter after exact signed approval."""
        if not isinstance(scope, dict) or not isinstance(target, dict):
            return _operator_error_envelope(
                "LIVE_OPERATION_INPUT_INVALID", "scope and target must be objects"
            )
        if tool_id == "virustotal-hash":
            return self.lookup_virustotal_hash(scope, target, approval_id)
        expected = {
            "policy_digest": hashlib.sha256(repr(scope).encode("utf-8")).hexdigest(),
            "scope_digest": hashlib.sha256(repr(scope).encode("utf-8")).hexdigest(),
            "adapter": tool_id,
            "operation": "execute_reviewed_adapter",
            "target": target,
        }
        try:
            _verify_and_consume_authorization(self.root, approval_id, expected)
            result = run_reviewed_local_operation(tool_id, target)
            self.record_tool_audit(
                "execute_live_operation",
                outcome="ok" if result.get("status") == "ok" else "error",
                error_code=None if result.get("status") == "ok" else "LIVE_TOOL_ERROR",
                counters={"tool_id": tool_id[:64], "execution": "performed"},
            )
            return self._bounded(result)
        except (LiveOperationError, AuthorizationError, ValueError) as exc:
            code = getattr(exc, "code", "LIVE_OPERATION_FAILED")
            self.record_tool_audit("execute_live_operation", outcome="error", error_code=code)
            return _operator_error_envelope(code, str(exc))

    def operator_inspect_connector_export(
        self, connector_id: str, export_path: str, operation: str = ""
    ) -> dict[str, Any]:
        """Analyze one bounded operator-supplied connector export offline."""
        try:
            result = _inspect_connector_export(self.root, connector_id, export_path, operation)
            self.record_tool_audit(
                "inspect_connector_export",
                counters={"connector_id": connector_id[:64], "live_connection": False},
            )
            return self._bounded(result)
        except ConnectorAdapterError as exc:
            self.record_tool_audit(
                "inspect_connector_export", outcome="error", error_code=exc.code,
            )
            return _operator_error_envelope(exc.code, str(exc), exc.details)

    def operator_collect_local_endpoint_facts(self) -> dict[str, Any]:
        """Collect bounded facts from the local MCP endpoint without shell or network access."""
        result = _collect_local_endpoint_facts()
        self.record_tool_audit(
            "collect_local_endpoint_facts",
            counters={"live_connection": False, "device_write": False},
        )
        return self._bounded(result)

    def operator_prepare_android_operation(
        self,
        scope_payload: Any,
        device_id: str,
        operation: str,
        max_bytes: int = 65536,
        max_lines: int = 200,
    ) -> dict[str, Any]:
        """Prepare one exact Android operation without contacting the device."""
        tool = "prepare_android_operation"
        scope: ScopeContract | None = None
        try:
            policy = self._operator_policy()
            scope = self._parse_scope(scope_payload, policy=policy)
            if policy is None:
                raise ScopeError(
                    "SCOPE_POLICY_REQUIRED",
                    "Android operations require a local operator policy; no device was contacted",
                )
            ensure_mode(scope, "passive", tool)
            normalized_device = str(device_id).strip()
            if normalized_device.casefold() not in scope.targets:
                raise ScopeError(
                    "SCOPE_DEVICE_NOT_IN_SCOPE",
                    "device_id must be an exact target in the structured scope",
                )
            if not scope.active_check or not scope.active_check_allows(normalized_device):
                raise ScopeError(
                    "SCOPE_DEVICE_APPROVAL_REQUIRED",
                    "Android operations require active_check and the exact device in active_check_targets",
                )
            max_bytes, max_lines = _validate_android_request(operation, max_bytes, max_lines)
            approval_payload = {
                "policy_digest": _authorization_payload_digest(policy),
                "scope_digest": _android_scope_digest(scope),
                "adapter": "android-adb",
                "operation": operation,
                "target": normalized_device,
                "transport": "adb",
                "parameters_digest": _android_parameters_digest(operation, max_bytes, max_lines),
            }
            result = {
                "status": "planned",
                "connector_id": "android-adb",
                "operation": operation,
                "target": normalized_device,
                "transport": "adb-read-only",
                "device_contacted": False,
                "device_write": False,
                "approval_required": True,
                "approval_payload": approval_payload,
                "question": f"¿Autorizas ejecutar solo '{operation}' en el dispositivo Android exacto '{normalized_device}'?",
                "limitations": [
                    "Create the signed approval outside the MCP conversation with cyber-defense-skills-authorize.",
                    "The approval binds the exact scope, device, operation and output limits.",
                ],
            }
            self.record_tool_audit(tool, scope=scope, counters={"device_contacted": False, "operation": operation})
            return self._bounded(redact_structure(result))
        except (ScopeError, AndroidAdapterError) as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), exc.details)
        except Exception as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code="ANDROID_PLAN_FAILED")
            return _operator_error_envelope("ANDROID_PLAN_FAILED", str(exc)[:300])

    def operator_execute_android_operation(
        self,
        scope_payload: Any,
        device_id: str,
        operation: str,
        authorization_id: str,
        max_bytes: int = 65536,
        max_lines: int = 200,
    ) -> dict[str, Any]:
        """Consume one signed approval and execute one fixed Android read-only operation."""
        tool = "execute_android_operation"
        scope: ScopeContract | None = None
        try:
            policy = self._operator_policy()
            scope = self._parse_scope(scope_payload, policy=policy)
            if policy is None:
                raise ScopeError("SCOPE_POLICY_REQUIRED", "Android operations require a local operator policy")
            ensure_mode(scope, "passive", tool)
            normalized_device = str(device_id).strip()
            if normalized_device.casefold() not in scope.targets:
                raise ScopeError("SCOPE_DEVICE_NOT_IN_SCOPE", "device_id is not an exact scoped target")
            if not scope.active_check or not scope.active_check_allows(normalized_device):
                raise ScopeError("SCOPE_DEVICE_APPROVAL_REQUIRED", "active_check must list this exact device")
            if not isinstance(authorization_id, str) or not authorization_id:
                raise AuthorizationError("AUTHORIZATION_REQUIRED", "a signed authorization_id is required")
            if not _android_adb_available():
                raise AndroidAdapterError("ANDROID_ADB_UNAVAILABLE", "adb is not installed; no device connection was attempted")
            max_bytes, max_lines = _validate_android_request(operation, max_bytes, max_lines)
            expected_authorization = {
                "policy_digest": _authorization_payload_digest(policy),
                "scope_digest": _android_scope_digest(scope),
                "adapter": "android-adb",
                "operation": operation,
                "target": normalized_device,
                "transport": "adb",
                "parameters_digest": _android_parameters_digest(operation, max_bytes, max_lines),
            }
            _verify_and_consume_authorization(self.root, authorization_id, expected_authorization)
            result = _collect_android_facts(
                normalized_device,
                operation,
                max_bytes=max_bytes,
                max_lines=max_lines,
            )
            self.record_tool_audit(
                tool,
                scope=scope,
                counters={
                    "device_contacted": True,
                    "device_write": False,
                    "operation": operation,
                    "records": result.get("record_count", 0),
                },
            )
            return self._bounded(redact_structure(result))
        except (ScopeError, AndroidAdapterError, AuthorizationError) as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), getattr(exc, "details", {}))
        except Exception as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code="ANDROID_EXECUTION_FAILED")
            return _operator_error_envelope("ANDROID_EXECUTION_FAILED", str(exc)[:300])

    def operator_discover_endpoints(
        self, scope_payload: Any, *, _workflow_token: object | None = None
    ) -> dict[str, Any]:
        tool = "discover_endpoints"
        scope: ScopeContract | None = None
        try:
            if _workflow_token is not _APPROVED_DISCOVERY_TOKEN:
                raise AuthorizationError(
                    "SIGNED_WORKFLOW_REQUIRED",
                    "live endpoint discovery requires a signed authorization and single-use workflow approval; no connection was made",
                )
            policy = self._operator_policy()
            scope = self._parse_scope(scope_payload, policy=policy)
            if policy is None:
                raise ScopeError(
                    "SCOPE_POLICY_REQUIRED",
                    "endpoint discovery requires a local operator policy; no connection was made",
                )
            self.require_tool_audit(tool, scope=scope)
            result = _discover_endpoints(scope)
            result["security_assessment"] = _assess_tcp_discovery(result)
        except (ScopeError, DiscoveryError, AuthorizationError) as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), getattr(exc, "details", {}))
        except Exception as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code="DISCOVERY_FAILED")
            return _operator_error_envelope("DISCOVERY_FAILED", str(exc)[:300])
        self.record_tool_audit(
            tool, scope=scope,
            counters={
                "endpoints_returned": len(result.get("results", [])),
                "assessment_findings": len(result["security_assessment"]["findings"]),
            },
        )
        return self._bounded(redact_structure(result))

    def operator_collect_host_facts(
        self, scope_payload: Any, host: str, credential_ref: str = "", command: str = ""
    ) -> dict[str, Any]:
        tool = "collect_host_facts"
        scope: ScopeContract | None = None
        try:
            scope = self._parse_scope(scope_payload, policy=self._operator_policy())
            if command:
                raise ScopeError(
                    "HOST_FACTS_COMMAND_FORBIDDEN",
                    "collect_host_facts never accepts a model-supplied command",
                )
            if not isinstance(host, str) or not host.strip() or not scope.host_in_scope(host):
                raise ScopeError("SCOPE_TARGET_NOT_ALLOWED", "host is outside the supplied scope")
            # OpenSSH invokes a remote shell for command execution. Without a
            # verified no-shell SSH client, refusing before connect is safer
            # than pretending the fixed command boundary is enforced.
            raise LiveReadError(
                "HOST_FACTS_NOT_IMPLEMENTED",
                "no safe no-shell SSH client is installed; no connection was made",
            )
        except (ScopeError, LiveReadError) as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code=exc.code)
            return _operator_error_envelope(exc.code, str(exc), getattr(exc, "details", {}))
        except Exception as exc:
            self.record_tool_audit(tool, scope=scope, outcome="error", error_code="HOST_FACTS_FAILED")
            return _operator_error_envelope("HOST_FACTS_FAILED", str(exc)[:300])

    def _list_product_family_records(self, query: str, limit: int) -> dict[str, Any]:
        kb = KnowledgeBase.load(self.root / "knowledge")
        index, reviewed_at = _load_product_family_index(self.root, kb)
        needle = query.casefold().strip()
        results: list[dict[str, Any]] = []
        matched_count = 0
        for record_id, record in sorted(index.items()):
            searchable = json.dumps(record, ensure_ascii=False, sort_keys=True).casefold()
            if needle and needle not in searchable:
                continue
            matched_count += 1
            if len(results) < limit:
                advisories = record.get("advisories")
                results.append({
                    "id": record_id,
                    "vendor": record.get("vendor"),
                    "products": record.get("products", []),
                    "status": record.get("status"),
                    "automatic_testing": record.get("automatic_testing"),
                    "advisories_count": len(advisories) if isinstance(advisories, list) else 0,
                    "source_ids": record.get("source_ids", []),
                })
        return self._bounded({
            "catalog": _PRODUCT_CATALOG,
            "query": query,
            "count": len(results),
            "matched_count": matched_count,
            "truncated": matched_count > limit,
            "records": results,
            "evidence_class": "curated_knowledge_not_observed_environment",
            "applicability_note": _PRODUCT_APPLICABILITY_NOTE,
            "reviewed_at": reviewed_at or None,
        })

    def _get_product_family_record(self, record_id: str) -> dict[str, Any]:
        if not isinstance(record_id, str) or not record_id.strip() or len(record_id) > 128:
            raise ValueError("record_id must be non-empty text of at most 128 characters")
        kb = KnowledgeBase.load(self.root / "knowledge")
        index, reviewed_at = _load_product_family_index(self.root, kb)
        record = index.get(record_id)
        if record is None:
            raise ValueError("record_id not found in catalog 'products'")
        bounded_record = dict(record)
        notes = bounded_record.get("notes")
        if isinstance(notes, str) and len(notes) > 4000:
            bounded_record["notes"] = notes[:4000] + " …[truncated]"
        references = bounded_record.get("sources")
        return self._bounded({
            "catalog": _PRODUCT_CATALOG,
            "record_id": record_id,
            "record": bounded_record,
            "references": references if isinstance(references, list) else [],
            "reviewed_at": reviewed_at or None,
            "evidence_class": "curated_knowledge_not_observed_environment",
            "applicability_note": _PRODUCT_APPLICABILITY_NOTE,
        })

    def ingest_evidence_file(
        self,
        evidence_path: str,
        evidence_format: Literal[
            "asset-inventory-json", "suricata-eve", "zeek-json",
            "syslog-text", "windows-evtx-json", "database-dump-sql",
            "database-select-export", "nmap-xml",
        ] = "asset-inventory-json",
        max_claims: int = 200,
        claim_class: Literal[
            "all", "observed", "matched", "inferred", "unknown"
        ] = "all",
        claim_offset: int = 0,
    ) -> dict[str, Any]:
        """Passively ingest one operator-supplied evidence file.

        The file must be a regular file inside the configured workspace.
        Parsing is offline and fail-closed; observed, matched, inferred and
        unknown claims are reported separately, and matched claims are always
        labeled as curated knowledge, never as environment observation.
        Emission truncation never lets one claim class hide the others:
        every non-empty class keeps representatives while ``max_claims``
        covers at least one claim per class (below that, the fixed class
        order takes the whole budget and ``truncated`` reports it), and
        ``claim_class``/``claim_offset`` page through a single class when
        the first response was truncated.
        """
        if evidence_format not in SUPPORTED_FORMATS:
            raise ValueError(
                "evidence_format must be one of: " + ", ".join(SUPPORTED_FORMATS)
            )
        if isinstance(max_claims, bool) or not isinstance(max_claims, int) or not 1 <= max_claims <= 500:
            raise ValueError("max_claims must be an integer from 1 to 500")
        if claim_class not in ("all", "observed", "matched", "inferred", "unknown"):
            raise ValueError(
                "claim_class must be one of: all, observed, matched, inferred, unknown"
            )
        if isinstance(claim_offset, bool) or not isinstance(claim_offset, int) or claim_offset < 0:
            raise ValueError("claim_offset must be a non-negative integer")
        evidence_file, file_identity = self._resolve_file_with_identity(
            evidence_path, label="evidence_path"
        )
        relative_path = evidence_file.relative_to(self.root).as_posix()
        # The workspace-relative path is appended to the provenance after
        # ingestion; reserving exactly its serialized size keeps the
        # transport fit from leaving the final response over the shared
        # output bound by a few bytes.
        path_overhead = len((
            ', "workspace_relative_path": '
            + json.dumps(relative_path, ensure_ascii=False)
        ).encode("utf-8"))
        if path_overhead >= _MAX_OUTPUT_BYTES:
            raise ValueError("workspace-relative path exceeds the MCP output budget")
        try:
            kb = KnowledgeBase.load(self.root / "knowledge")
        except (OSError, ValueError) as exc:
            raise ValueError(self._relative_error(exc)) from exc
        # Defense in depth: ingestion is a local-file operation; the tool
        # boundary additionally runs it inside the egress guard.
        with network_guard():
            result = ingest_evidence_file(
                evidence_file,
                evidence_format,
                kb,
                max_claims=max_claims,
                claim_class=claim_class,
                claim_offset=claim_offset,
                # The result is fitted to the shared output bound by the
                # ingestion pipeline itself (transport budget), so a large
                # preserved extra field degrades gracefully instead of
                # making the whole tool call fail.
                max_output_bytes=_MAX_OUTPUT_BYTES - path_overhead,
                # Bind the no-follow acquisition to the exact file this
                # workspace resolved and confinement-checked, so a path
                # swapped after resolution cannot redirect the read.
                expected_file_identity=file_identity,
            )
        result["provenance"]["workspace_relative_path"] = relative_path
        # Output minimization at the tool boundary: every string that returns
        # to the model passes the redactor, so secret-shaped material in an
        # observed claim is reported as [REDACTED] while the provenance
        # digest still covers the original bytes. Redaction changes string
        # lengths, so the transport size the envelope settled is re-measured
        # here — WITHOUT the appended workspace-relative path, whose size the
        # caller reserved up front — to keep the documented invariant exact.
        result = redact_structure(result)
        if isinstance(result, dict) and isinstance(result.get("transport"), dict):
            path_entry = result["provenance"].pop("workspace_relative_path", None)
            try:
                result["transport"]["serialized_bytes"] = len(
                    json.dumps(result, ensure_ascii=False, allow_nan=False).encode("utf-8")
                )
            except (TypeError, ValueError):
                pass
            finally:
                if path_entry is not None:
                    result["provenance"]["workspace_relative_path"] = path_entry
        return self._bounded(result)

    def run_read_only_assessment(
        self,
        twin_path: str,
        telemetry_path: str = "",
        telemetry_format: Literal["normalized-jsonl", "suricata-eve", "zeek-json"] = "normalized-jsonl",
        protocol: str = "modbus-tcp",
        detection_rules_path: str = "",
        process_signals_path: str = "",
        detail: Literal["summary", "full"] = "full",
    ) -> dict[str, Any]:
        if not isinstance(protocol, str) or not _PROTOCOL_ID.fullmatch(protocol):
            raise ValueError("protocol must be a normalized id (lowercase letters, digits and hyphens)")
        twin_file = self.resolve_file(twin_path, label="twin_path")
        twin = self._load_twin(twin_file)
        # Defense in depth at the tool boundary (plan Phase 1): the strict
        # loader already mandates simulation: true, but this handler must not
        # rely on every upstream loader behavior. No report is produced for a
        # non-simulation manifest.
        if twin.meta.simulation is not True:
            raise ValueError(
                "run_read_only_assessment requires a manifest declaring "
                "simulation: true; refusing to produce a report"
            )
        telemetry_file = (
            self.resolve_file(telemetry_path, label="telemetry_path") if telemetry_path else None
        )
        process_signals_file: Path | None = None
        if process_signals_path and not isinstance(process_signals_path, str):
            raise ValueError("process_signals_path must be workspace-relative text")
        rules_file = (
            self.resolve_file(detection_rules_path, label="detection_rules_path")
            if detection_rules_path else None
        )
        rules = load_detection_rules(rules_file) if rules_file else None
        adapter = TwinScenarioAdapter(
            twin,
            telemetry_jsonl=telemetry_file,
            protocol=protocol,
            telemetry_format=telemetry_format,
        )
        scenario = plan_read_only_assessment(twin)
        # The read-only assessment runs inside the egress guard: the MCP
        # connector has no LLM and its handlers must never touch a network.
        with network_guard():
            result = ScenarioRunner(
                adapter,
                safety_gate=SafetyGate(twin),
            ).run(scenario)
        correlation = correlate_alerts(
            twin,
            adapter.events,
            rules,
            telemetry_loaded=telemetry_file is not None,
        )
        try:
            kb = KnowledgeBase.load(self.root / "knowledge")
        except (OSError, ValueError) as exc:
            raise ValueError(self._relative_error(exc)) from exc
        process_signal_series: list[dict[str, Any]] = []
        if process_signals_path:
            # Keep the path returned by the identity-bound read so provenance
            # cannot refer to a different file after path changes.
            process_signals_file, process_signal_series = self._load_process_signal_file(
                process_signals_path, twin, kb
            )
        claim_report = _build_assessment_claim_report(
            workspace_root=self.root,
            twin=twin,
            twin_file=twin_file,
            telemetry_file=telemetry_file,
            telemetry_format=telemetry_format,
            process_signals_file=process_signals_file,
            process_signal_series=process_signal_series,
            adapter=adapter,
            kb=kb,
        )
        report = {
            **result.to_dict(),
            "claim_report": claim_report,
            "detection_correlation": correlation,
            "assessment_scope": {
                "twin_id": twin.meta.id,
                "simulation": True,
                "planner": "deterministic",
                "actions": ["observe", "check"],
                "network_connections": False,
                "device_writes": False,
                "telemetry_source": "offline_file" if telemetry_file else "not_supplied",
                "detection_rules": "explicit_exact_match" if rules_file else "not_supplied",
                "process_signals_source": "offline_file" if process_signals_file else "not_supplied",
            },
            "evidence_semantics": (
                "Twin inventory is modeled data; telemetry and process-signal series are imported offline evidence; "
                "process behavior uses fixed rule windows without timestamp cadence verification; "
                "detection correlation is limited to exact analyst-authored rules."
            ),
        }
        return self._assessment_response(report, detail)

    def run_evidence_assessment(
        self,
        inventory_path: str,
        flow_path: str = "",
        flow_format: Literal["suricata-eve", "zeek-json"] = "suricata-eve",
        detail: Literal["summary", "full"] = "full",
    ) -> dict[str, Any]:
        """Assess an operator inventory plus an offline flow export in one report.

        Both workspace files are ingested by the existing offline pipeline
        (identity-bound, fail-closed, bounded) and composed into a single
        ``cds.mcp.claims/1`` claim report. Observed claims keep per-file
        provenance; matched claims stay exact curated matches and identify
        their record; missing version evidence stays ``unknown``, as do the
        dimensions the evidence cannot supply (OS identity and
        lifecycle/patch — stated once each as a scope-level unknown with
        explicit per-asset coverage accounting — endpoint authentication,
        write authorization, zone-isolation policy); the only
        computed finding joins flow endpoints to inventory-declared zones
        and never asserts an isolation-policy violation, because evidence
        supplies no policy. Read-only, offline, workspace-confined; no
        device, network or scan is contacted.
        """
        if flow_format not in ("suricata-eve", "zeek-json"):
            raise ValueError("flow_format must be one of: suricata-eve, zeek-json")
        inventory_file, inventory_identity = self._resolve_file_with_identity(
            inventory_path, label="inventory_path"
        )
        flow_file: Path | None = None
        flow_identity: tuple[int, int] | None = None
        if flow_path:
            flow_file, flow_identity = self._resolve_file_with_identity(
                flow_path, label="flow_path"
            )
        try:
            kb = KnowledgeBase.load(self.root / "knowledge")
        except (OSError, ValueError) as exc:
            raise ValueError(self._relative_error(exc)) from exc
        # Defense in depth at the tool boundary: ingestion is a local-file
        # operation; the handler additionally runs inside the egress guard.
        with network_guard():
            inventory_result = ingest_evidence_file(
                inventory_file,
                "asset-inventory-json",
                kb,
                expected_file_identity=inventory_identity,
            )
            flow_result: dict[str, Any] | None = None
            if flow_file is not None:
                flow_result = ingest_evidence_file(
                    flow_file,
                    flow_format,
                    kb,
                    expected_file_identity=flow_identity,
                )
        claim_report = _build_evidence_assessment_claim_report(
            workspace_root=self.root,
            inventory_file=inventory_file,
            inventory_result=inventory_result,
            flow_file=flow_file,
            flow_format=flow_format,
            flow_result=flow_result,
        )
        report = {
            "status": "assessed",
            "assessment_scope": {
                "mode": "offline_operator_evidence_join",
                "inventory_source": inventory_file.relative_to(self.root).as_posix(),
                "flow_source": (
                    flow_file.relative_to(self.root).as_posix()
                    if flow_file else "not_supplied"
                ),
                "flow_format": flow_format if flow_file else None,
                "network_connections": False,
                "device_writes": False,
                "active_collection": False,
            },
            "claim_report": claim_report,
            "evidence_semantics": (
                "Observed claims are copied from the supplied operator files and keep "
                "per-file provenance (workspace path, SHA-256, parser). Matched claims "
                "are exact deterministic joins to curated knowledge records and are "
                "never observations of an environment. The only computed finding joins "
                "flow endpoints to inventory-declared zones; no isolation policy is "
                "supplied by evidence, so no policy violation is asserted. Unknown "
                "records missing or unmatched evidence and is never a clean result; "
                "the dimensions the evidence cannot supply (OS identity, OS "
                "lifecycle/patch, endpoint authentication, write authorization, "
                "zone-isolation policy) are stated as scope-level unknowns instead "
                "of being silently omitted or inferred from product names, hostnames, "
                "function codes or curated knowledge; the OS claims name exactly "
                "which assets remain uncovered, because one asset declaring OS "
                "identity covers no other asset and establishes no lifecycle or "
                "patch state."
            ),
        }
        return self._assessment_response(report, detail)


def create_server(workspace: Workspace):
    """Build the MCP server lazily so the core package has no MCP dependency."""
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError(
            "MCP support is optional; install with: pip install 'cyber-defense-skills[mcp]'"
        ) from exc

    server = FastMCP("CYBER-DEFENSE-SKILLS defensive assessment platform")

    from intel.nvd_index.mcp import register_cve_tools

    register_cve_tools(server)

    from integrations.mcp_inventory import register_mcp_inventory_tools

    register_mcp_inventory_tools(server, workspace)

    @server.tool()
    def evaluate_operation_policy(
        request: dict[str, Any],
        approval_attestation: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Evaluate bounded operation metadata offline; never execute or forward it."""
        return workspace.operator_evaluate_operation_policy(request, approval_attestation)

    @server.tool()
    def list_simulation_twins() -> dict[str, Any]:
        """List valid simulation-twin manifests under workspace/twin/labs."""
        workspace.record_tool_audit("list_simulation_twins")
        return workspace.list_simulation_twins()

    @server.tool()
    def inspect_simulation_twin(twin_path: str) -> dict[str, Any]:
        """Inspect declared assets and services in one simulation twin."""
        workspace.record_tool_audit("inspect_simulation_twin")
        return workspace.inspect_simulation_twin(twin_path)

    @server.tool()
    def list_knowledge_records(
        catalog: Literal[
            "protocols", "techniques", "playbooks", "malware_profiles",
            "vulnerabilities", "cve_intelligence", "process_behaviors",
            "products",
        ],
        query: str = "",
        limit: int = 25,
    ) -> dict[str, Any]:
        """Search curated project knowledge; results are not network observations.

        The products catalog holds documented product-family registry records:
        they are curated knowledge, not network observations and not confirmed
        vulnerabilities; without an exact version the applicability is unknown.
        """
        workspace.record_tool_audit("list_knowledge_records")
        return workspace.list_knowledge_records(catalog, query, limit)

    @server.tool()
    def get_knowledge_record(
        catalog: Literal[
            "protocols", "techniques", "playbooks", "malware_profiles",
            "vulnerabilities", "cve_intelligence", "process_behaviors",
            "products",
        ],
        record_id: str,
    ) -> dict[str, Any]:
        """Retrieve one curated knowledge record by ID, not by filesystem path.

        Product-family records are registry documents with an unknown
        applicability note, never a vulnerable/clean verdict.
        """
        workspace.record_tool_audit("get_knowledge_record")
        return workspace.get_knowledge_record(catalog, record_id)

    @server.tool()
    def validate_scenario(scenario_path: str) -> dict[str, Any]:
        """Validate a declarative scenario without executing it; only observe/check are accepted."""
        workspace.record_tool_audit("validate_scenario")
        return workspace.validate_scenario(scenario_path)

    @server.tool()
    def list_intelligence_capabilities() -> dict[str, Any]:
        """List loaded local intelligence catalogs and CVE sources without remote queries or sync."""
        workspace.record_tool_audit("list_intelligence_capabilities")
        return workspace.list_intelligence_capabilities()

    @server.tool()
    def list_evidence_capabilities() -> dict[str, Any]:
        """List implemented, pending and prohibited evidence capabilities.

        This registry is descriptive only; it grants no authorization and
        exposes no collection, scanning, exploitation or target-write action.
        """
        workspace.record_tool_audit("list_evidence_capabilities")
        return workspace.list_evidence_capabilities()

    @server.tool()
    def list_skill_catalog(query: str = "", limit: int = 50) -> dict[str, Any]:
        """List local skill metadata without executing skills or granting authority.

        Results are bounded frontmatter records only. Skill documents and any
        scripts they reference are not executed by this discovery tool.
        """
        workspace.record_tool_audit("list_skill_catalog")
        return load_skill_catalog(workspace.root, query=query, limit=limit)

    @server.tool()
    def ingest_evidence_file(
        evidence_path: str,
        evidence_format: Literal[
            "asset-inventory-json", "suricata-eve", "zeek-json",
            "syslog-text", "windows-evtx-json", "database-dump-sql",
            "database-select-export", "nmap-xml",
        ] = "asset-inventory-json",
        max_claims: int = 200,
        claim_class: Literal[
            "all", "observed", "matched", "inferred", "unknown"
        ] = "all",
        claim_offset: int = 0,
    ) -> dict[str, Any]:
        """Passively review one workspace evidence file (inventory, flow, log, dump or export).

        Returns observed, knowledge-matched, inferred and unknown claims with
        full provenance. Read-only, offline, workspace-confined; every string
        returned is redacted first. If the result is truncated, page a single
        class with claim_class and claim_offset.
        """
        workspace.record_tool_audit("ingest_evidence_file")
        return workspace.ingest_evidence_file(
            evidence_path, evidence_format, max_claims, claim_class, claim_offset
        )

    @server.tool()
    def run_evidence_assessment(
        inventory_path: str,
        flow_path: str = "",
        flow_format: Literal["suricata-eve", "zeek-json"] = "suricata-eve",
        detail: Literal["summary", "full"] = "full",
    ) -> dict[str, Any]:
        """Combine an operator inventory and an offline flow export into one claim-typed report.

        Both workspace files are ingested by the existing offline pipeline and
        composed into a single cds.mcp.claims/1 report that keeps per-file
        provenance on every observed claim. Exact curated matches stay matched
        and identify their record; missing version evidence stays unknown, as
        do the dimensions the evidence cannot supply (OS identity and
        lifecycle/patch — each stated once as a scope-level unknown with
        explicit per-asset coverage accounting — endpoint authentication,
        write authorization, zone-isolation policy); the only computed finding
        joins flow endpoints to inventory-declared zones and never asserts an
        isolation-policy violation, because evidence supplies no policy.
        Read-only, offline, workspace-confined. Use detail='summary' for bounded
        counts and unknown examples before requesting detail='full'.
        """
        workspace.record_tool_audit("run_evidence_assessment")
        return workspace.run_evidence_assessment(inventory_path, flow_path, flow_format, detail)

    @server.tool()
    def run_read_only_assessment(
        twin_path: str,
        telemetry_path: str = "",
        telemetry_format: Literal["normalized-jsonl", "suricata-eve", "zeek-json"] = "normalized-jsonl",
        protocol: str = "modbus-tcp",
        detection_rules_path: str = "",
        process_signals_path: str = "",
        detail: Literal["summary", "full"] = "full",
    ) -> dict[str, Any]:
        """Run a read-only simulation assessment and return typed evidence claims.

        Claim classes are exactly observed, matched, inferred and unknown. Observed
        values are copied from the twin or imported offline file; evidence_origin
        distinguishes twin_declared from operator_supplied_file. Matched claims
        reference a curated knowledge record and derive from an observed claim;
        catalog rows are never emitted as observations. An optional process_signals_path
        supplies normalized offline series for declarative behavior rules. Unknown
        covers missing, unmatched or unevaluated evidence and is never a clean result.
        Use detail='summary' for bounded counts and unknown examples before detail='full'.
        """
        workspace.record_tool_audit("run_read_only_assessment")
        return workspace.run_read_only_assessment(
            twin_path, telemetry_path, telemetry_format, protocol,
            detection_rules_path, process_signals_path, detail,
        )

    @server.tool()
    def plan_operator_workflow(workflow_id: str, scope: dict[str, Any]) -> dict[str, Any]:
        """Create per-target approval questions using declarations only; no network access occurs."""
        return workspace.operator_plan_workflow(workflow_id, scope)

    @server.tool()
    def get_operator_workflow(workflow_id: str) -> dict[str, Any]:
        """Return bounded workflow questions, decisions and consumed objectives."""
        return workspace.operator_get_workflow(workflow_id)

    @server.tool()
    def decide_operator_workflow(
        workflow_id: str, candidate_id: str,
        decision: Literal["approve", "reject"], reason: str = "",
    ) -> dict[str, Any]:
        """Record one operator decision for one exact target and port."""
        return workspace.operator_decide_workflow(workflow_id, candidate_id, decision, reason)

    @server.tool()
    def execute_approved_operator_workflow(
        workflow_id: str, candidate_id: str, scope: dict[str, Any]
    ) -> dict[str, Any]:
        """Execute one approved objective only; scope changes and reuse fail closed."""
        return workspace.operator_execute_approved(workflow_id, candidate_id, scope)

    @server.tool()
    def list_connector_capabilities() -> dict[str, Any]:
        """Return descriptive connector maturity; this grants no access."""
        workspace.record_tool_audit("list_connector_capabilities")
        return workspace.list_connector_capabilities()

    @server.tool()
    def list_live_tool_catalog(query: str = "", limit: int = 100) -> dict[str, Any]:
        """List reviewed live-tool profiles and detect installed binaries without executing them.

        This is a capability catalog, not authorization. It never launches a
        process, connects to a host, uploads a sample or invokes a browser.
        """
        workspace.record_tool_audit("list_live_tool_catalog")
        return workspace.list_live_tool_catalog(query=query, limit=limit)

    @server.tool()
    def plan_live_operation(
        tool_id: str, scope: dict[str, Any], target: dict[str, Any]
    ) -> dict[str, Any]:
        """Create an exact approval payload for a live tool without executing it.

        Unimplemented adapters are returned as blocked. Implemented adapters
        still require the existing operator policy, scope and approval workflow.
        """
        return workspace.plan_live_operation(tool_id, scope, target)

    @server.tool()
    def analyze_hash_indicator(
        indicator: str, algorithms: list[str] | None = None
    ) -> dict[str, Any]:
        """Normalize a hash without downloading, executing or querying a sample."""
        return workspace.analyze_hash_indicator(indicator, algorithms)

    @server.tool()
    def analyze_url_indicator(url: str) -> dict[str, Any]:
        """Analyze URL structure without DNS, HTTP, redirects or content retrieval."""
        return workspace.analyze_url_indicator(url)

    @server.tool()
    def execute_live_operation(
        tool_id: str, scope: dict[str, Any], target: dict[str, Any], approval_id: str
    ) -> dict[str, Any]:
        """Execute one fixed local read-only adapter with an exact signed approval."""
        return workspace.execute_live_operation(tool_id, scope, target, approval_id)

    @server.tool()
    def lookup_virustotal_hash(
        scope: dict[str, Any], target: dict[str, Any], approval_id: str
    ) -> dict[str, Any]:
        """Look up one MD5/SHA-1/SHA-256 in VirusTotal; signed, read-only, no upload."""
        return workspace.lookup_virustotal_hash(scope, target, approval_id)

    @server.tool()
    def validate_endpoint_inventory(inventory: dict[str, Any]) -> dict[str, Any]:
        """Validate an endpoint inventory contract offline; never connect or execute."""
        return workspace.validate_endpoint_inventory(inventory)

    @server.tool()
    def load_endpoint_inventory(inventory_path: str) -> dict[str, Any]:
        """Load and validate one workspace-local endpoint inventory file read-only."""
        return workspace.load_endpoint_inventory(inventory_path)

    @server.tool()
    def plan_defensive_workflow(workflow: dict[str, Any]) -> dict[str, Any]:
        """Validate an acyclic defensive workflow using only allowlisted adapters."""
        return workspace.plan_defensive_workflow(workflow)

    @server.tool()
    def run_defensive_workflow(workflow: dict[str, Any], resume: bool = True) -> dict[str, Any]:
        """Run a bounded workflow through reviewed local adapters only."""
        return workspace.run_defensive_workflow(workflow, resume)

    @server.tool()
    def control_defensive_workflow(
        workflow_id: str, action: Literal["pause", "cancel", "checkpoint"]
    ) -> dict[str, Any]:
        """Pause, cancel or inspect a defensive workflow; controls are cooperative."""
        return workspace.control_defensive_workflow(workflow_id, action)

    @server.tool()
    def create_remediation_proposal(proposal: dict[str, Any]) -> dict[str, Any]:
        """Create a declarative remediation proposal; no change is executed."""
        return workspace.create_remediation_proposal(proposal)

    @server.tool()
    def transition_remediation_proposal(
        proposal_id: str,
        action: Literal[
            "review", "request_confirmation_1", "request_confirmation_2", "cancel", "expire"
        ],
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record proposal metadata; no MCP action attests or executes approval."""
        return workspace.transition_remediation_proposal(proposal_id, action, details)

    @server.tool()
    def list_security_assessment_capabilities() -> dict[str, Any]:
        """List implemented and missing assessment engines; this grants no access."""
        workspace.record_tool_audit("list_security_assessment_capabilities")
        return workspace._bounded(_list_assessment_capabilities())

    @server.tool()
    def inspect_connector_export(
        connector_id: str, export_path: str, operation: str = ""
    ) -> dict[str, Any]:
        """Analyze one bounded operator-supplied Android/iOS/LAN/OT/drone/endpoint export offline."""
        return workspace.operator_inspect_connector_export(connector_id, export_path, operation)

    @server.tool()
    def collect_local_endpoint_facts() -> dict[str, Any]:
        """Collect bounded facts from the local MCP endpoint; no shell, network or writes."""
        return workspace.operator_collect_local_endpoint_facts()

    @server.tool()
    def prepare_android_operation(
        scope: dict[str, Any],
        device_id: str,
        operation: Literal[
            "device-identity", "app-manifest", "security-settings", "diagnostic-logs"
        ],
        max_bytes: int = 65536,
        max_lines: int = 200,
    ) -> dict[str, Any]:
        """Prepare one exact Android ADB read-only operation without contacting the device.

        The returned approval_payload must be approved outside the MCP conversation
        with cyber-defense-skills-authorize. No arbitrary command, shell text or device
        write is accepted.
        """
        return workspace.operator_prepare_android_operation(
            scope, device_id, operation, max_bytes, max_lines
        )

    @server.tool()
    def execute_android_operation(
        scope: dict[str, Any],
        device_id: str,
        operation: Literal[
            "device-identity", "app-manifest", "security-settings", "diagnostic-logs"
        ],
        authorization_id: str,
        max_bytes: int = 65536,
        max_lines: int = 200,
    ) -> dict[str, Any]:
        """Execute one fixed Android ADB read-only operation with signed approval.

        The device must already be paired and authorized by its operator. This tool
        has no shell, script, install, settings-write, backup or arbitrary-command
        capability and fails closed when ADB or the device is unavailable.
        """
        return workspace.operator_execute_android_operation(
            scope, device_id, operation, authorization_id, max_bytes, max_lines
        )

    @server.tool()
    def audit_tail(scope: dict[str, Any], n: int = 20) -> dict[str, Any]:
        """Return the last N entries of the local append-only operator audit log.

        Entries carry timestamp, tool name, scope summary (id, digest, mode),
        outcome/error code and bounded counters — never request bodies or
        secret material. Every returned entry is re-redacted.
        """
        return workspace.operator_audit_tail(scope, n)

    @server.tool()
    def credentials_list(scope: dict[str, Any]) -> dict[str, Any]:
        """List local credential references (ids, kinds, metadata keys only).

        Secrets never leave the encrypted local store. Tools that need a
        credential accept a credential_ref and resolve the secret in-process;
        the model never sees it.
        """
        return workspace.operator_credentials_list(scope)

    @server.tool()
    def read_only_query(
        scope: dict[str, Any],
        kind: Literal["http-get", "sql", "file"],
        url: str = "",
        sql: str = "",
        path: str = "",
        credential_ref: str = "",
        dialect: str = "",
    ) -> dict[str, Any]:
        """One scoped, read-only live query: HTTP GET, SELECT/SHOW SQL, or file read.

        The scope argument is a structured object supplied by the operator's
        client (targets/CIDRs, allowed ports, mode, time and concurrency
        ceilings, authorized path roots). A missing or invalid scope returns a
        typed error and no work happens; model text can never widen it. In
        OT/ICS-, medical- or vehicle-like scopes every live operation needs an
        explicit active_check with the exact target list. Remote HTTP GET and
        server SQL additionally require a short-lived signed authorization_id
        in scope, bound to the exact endpoint and request; local file/SQLite
        reads do not. http-get: GET only; redirects are refused. sql: exactly one
        SELECT/SHOW statement; write statements are rejected before any
        connection. file: one file or single-level directory listing inside
        the workspace or an authorized root; no delete, no truncate, no
        execution, no recursion.
        """
        return workspace.operator_read_only_query(
            scope, kind, url=url, sql=sql, path=path,
            credential_ref=credential_ref, dialect=dialect,
        )

    @server.tool()
    def http_head(scope: dict[str, Any], url: str, authorization_id: str) -> dict[str, Any]:
        """Send one signed HEAD request to an in-scope host/port; no body or redirects are read."""
        return workspace.operator_http_head(scope, url, authorization_id)

    @server.tool()
    def inspect_file(
        scope: dict[str, Any],
        path: str,
        allow_reputation_lookup: bool = False,
    ) -> dict[str, Any]:
        """Identify one operator-named file: hashes, size and declared type.

        The file is never executed, rendered or downloaded. A hash-reputation
        lookup runs only when the operator allowed it for this call, the scope
        permits network reads, a hash-reputation source is registered, and a
        short-lived signed authorization_id in scope binds that exact digest
        request;
        otherwise the reputation result is unknown, which is never a clean
        verdict.
        """
        return workspace.operator_inspect_file(scope, path, allow_reputation_lookup)

    @server.tool()
    def discover_endpoints(scope: dict[str, Any]) -> dict[str, Any]:
        """Legacy direct endpoint tool, fail-closed; use signed workflow execution.

        Direct calls never contact a target. Live bounded TCP checks are available
        only through plan_operator_workflow, decide_operator_workflow and
        execute_approved_operator_workflow with an exact, short-lived signed
        authorization. That path sends no payload or banners and reports only
        normalized exposure observations; it does not confirm vulnerabilities.
        """
        return workspace.operator_discover_endpoints(scope)

    @server.tool()
    def collect_host_facts(
        scope: dict[str, Any], host: str, credential_ref: str = ""
    ) -> dict[str, Any]:
        """Return fixed host facts only when a verified safe SSH client exists.

        The current environment intentionally returns HOST_FACTS_NOT_IMPLEMENTED:
        OpenSSH command execution invokes a remote shell, so no connection is
        attempted. There is no model-supplied command argument on this surface.
        """
        return workspace.operator_collect_host_facts(scope, host, credential_ref)

    return server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--workspace",
        type=Path,
        default=Path(os.environ.get("CDS_MCP_WORKSPACE", Path.cwd())),
        help="workspace root; all tool file paths must resolve beneath it",
    )
    args = parser.parse_args(argv)
    server = create_server(Workspace(args.workspace))
    server.run(transport="stdio")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
