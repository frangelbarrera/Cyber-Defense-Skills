"""Passive ingestion of operator-supplied evidence files.

This module implements the Phase 3 vertical slice: a read-only, offline
pipeline that turns a locally supplied asset inventory or normalized
flow/event export into a structured result that separates

- ``observed``  claims copied from the supplied file,
- ``matched``   claims produced by applying curated knowledge with the
  deterministic applicability matcher,
- ``inferred``  claims produced by explicit data-quality rules in this
  module, each naming its rule and the claims it derives from, and
- ``unknown``   claims that record data the file did not declare.

No sockets are opened, no device is contacted, no identity is inferred from
a port or hostname, and no curated knowledge record is ever presented as an
observation of the environment. Parsing is fail-closed: any structural
problem raises ``ValueError`` and no partial result is returned. Limits are
enforced before parsing and during claim construction.

Two properties are load-bearing:

1. **Single acquisition.** The file is opened exactly once through
   ``_acquire_input``. The SHA-256 digest and the bytes handed to the
   parsers come from that one bounded read, so provenance can never
   describe a different read than the one that produced the claims.
   Inode identity and size are compared around the read and a file that
   changed while it was acquired is rejected. The final open is
   descriptor-based and no-follow (``O_NOFOLLOW``), and when the caller
   supplies the identity of the file a workspace resolved and
   confinement-checked (``expected_file_identity``), the opened
   descriptor is bound to that exact file, so a path swapped between
   resolution and acquisition cannot redirect the read.
2. **Analysis budget.** Beyond the emitted-result limit ``max_claims``,
   matching work and intermediate claim memory are bounded by explicit
   budgets (``_MAX_MATCHING_EVALUATIONS``, ``_MAX_INTERMEDIATE_CLAIMS``).
   Claim slots are reserved **before** per-asset expansion: every claim
   and every auxiliary data-quality finding is reserved as it is built,
   so a single adversarial asset under the input byte cap can never
   expand into an unbudgeted list first, and a batch whose budget runs
   out mid-asset is discarded whole with its findings. When a budget is
   exhausted the remaining work is skipped — never silently: the result
   reports ``analysis_complete: false`` plus an ``analysis_budget``
   block and a ``dq.analysis_budget_exceeded`` finding, so a truncated
   evaluation is never mistaken for a complete one.
3. **Bounded emission.** Fixed-order emission truncation alone would let
   a large inventory's observed claims consume the whole ``max_claims``
   budget and hide every knowledge match, data-quality finding and
   unknown gap. Every non-empty class therefore keeps a small
   representative slice, and a caller pages through any single class with
   ``claim_class``/``claim_offset``. Preserved extra fields are bounded
   by serialized size (hash + size + preview markers instead of raw
   values that could exceed the consumer's output limit), and the
   optional ``max_output_bytes`` transport budget drops emitted claims
   (observed first) until the serialized result fits its consumer. The
   fit is decided on the settled size that already includes the final
   ``transport.serialized_bytes`` value, so the reported byte count is
   the exact encoded length the consumer receives.

The bounded reader, depth guard, protocol label normalizer and the
flow/event normalizers are reused from ``engine.agent.telemetry`` (same
repository limits, no duplicate parser; only the bounded JSONL loop lives
here so it can consume the already-acquired buffer); knowledge matches are
computed with ``engine.applicability`` only.
"""
from __future__ import annotations

import errno
import hashlib
import io
import json
import os
import re
import stat
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Mapping

from engine.agent import telemetry as _telemetry
from engine.agent.telemetry import (
    _MAX_DEPTH,
    _protocol,
    _reject_deep_nesting,
    normalize_suricata,
    normalize_zeek,
)
from engine.applicability import (
    ApplicabilityStatus,
    evaluate_applicability,
    evaluate_cve_applicability,
)
from engine.ingest.nmap_xml import NmapXmlError, parse_nmap_xml
from engine.ingest.text_evidence import (
    MAX_TEXT_RECORDS as _TEXT_EVIDENCE_MAX_RECORDS,
)
from engine.ingest.text_evidence import (
    TextEvidenceError,
    parse_database_dump_sql,
    parse_database_select_export,
    parse_syslog_text,
    parse_windows_evtx_json,
)
from engine.kb import KnowledgeBase
from twin.models import (
    ASSET_ROLES,
    ASSET_TYPES,
    ROLE_ASSET_TYPES,
    AssetCriticality,
    ProcessFunction,
    TwinValidationError,
    _dependency_component_ids,
    _find_directed_cycle,
)

PARSER_ID = "htm.evidence-ingest"
PARSER_VERSION = 2
INVENTORY_SCHEMA_TAG = "htm.asset-inventory/1"
INVENTORY_SCHEMA_TAG_V2 = "htm.asset-inventory/2"

# The inventory contract is intentionally small. Identity fields mirror the
# canonical applicability matcher inputs; nothing else is interpreted.
_ASSET_KNOWN_FIELDS = frozenset({
    "asset_id", "hostname", "vendor", "product", "model", "hardware_revision",
    "catalog_number", "firmware", "software_version", "zone", "ip",
    "protocols", "confidence", "description",
})
_TEXTUAL_ASSET_FIELDS = (
    "hostname", "vendor", "product", "model", "hardware_revision",
    "catalog_number", "firmware", "software_version", "zone", "ip",
    "description",
)
_IDENTITY_CLAIM_FIELDS = frozenset({
    "asset_id", "vendor", "product", "model", "catalog_number",
    "software_version", "firmware", "hardware_revision",
})
_INVENTORY_TOP_LEVEL_FIELDS = frozenset({"schema", "generated_at", "collection", "assets"})
_COLLECTION_FIELDS = frozenset({"method", "source_system", "collected_at"})
_V2_BASE_ASSET_FIELDS = _ASSET_KNOWN_FIELDS - {"confidence"}
_V2_TYPED_ASSET_FIELDS = frozenset({
    "type", "role", "process_function", "criticality",
    "depends_on", "feedback_dependencies",
})
_V2_ASSET_FIELDS = _V2_BASE_ASSET_FIELDS | _V2_TYPED_ASSET_FIELDS | {"field_provenance"}
_V2_PROVENANCE_FIELDS = _V2_ASSET_FIELDS - {"field_provenance"}
_V2_PATH_FIELDS = frozenset({
    "path_id", "source_asset_id", "destination_asset_id",
    "protocol", "transport", "port", "direction", "description",
})
_V2_REQUIRED_PATH_FIELDS = frozenset({
    "path_id", "source_asset_id", "destination_asset_id", "direction",
})
_MAX_COMMUNICATION_PATHS = 50_000
_MAX_DEPENDENCIES_PER_ASSET = 128
_MAX_DEPENDENCY_EDGES = 200_000
_MAX_PROTOCOLS_PER_ASSET = 256
_MAX_FIELD_SOURCE_REF_CHARS = 512
_CONFIDENCE_LEVELS = frozenset({"high", "medium", "low"})
# Values that mean "declared but not actually known", shared with the
# applicability matcher's placeholder vocabulary.
_PLACEHOLDERS = frozenset({"", "unknown", "n/a", "not specified"})

_MAX_INVENTORY_ASSETS = 10_000
_MAX_ASSET_ID_CHARS = 128
_MAX_TEXT_VALUE_CHARS = 1024
_DEFAULT_MAX_CLAIMS = 500
# Explicit nesting bound reused from the telemetry reader so the inventory
# document is depth-guarded by exactly the same deterministic scan.
_MAX_DOCUMENT_DEPTH = _MAX_DEPTH

# Emission classes in fixed truncation order.
_EMISSION_CLASSES = ("observed", "matched", "inferred", "unknown")
# Representative reservation. Order-only emission truncation would let one
# abundant class (observed claims of a large inventory) fill ``max_claims``
# and hide every knowledge match, data-quality finding and unknown gap. Each
# non-empty class is first reserved this many representative claims so every
# class stays visible in a single response; the full contents of any class
# remain retrievable by paging with ``claim_class``/``claim_offset``.
_REPRESENTATIVE_CLAIMS_PER_CLASS = 8

# Extra-field preservation caps. Unknown asset fields are preserved verbatim
# on purpose, but a claim must never be able to carry more serialized bytes
# than a consumer's output budget (the MCP response is capped at 128 KiB
# while one input file may be 20 MiB). Values above the caps are replaced by
# explicit truncation markers carrying the exact serialized size and the
# SHA-256 of the full value plus a short preview.
_MAX_EXTRA_FIELD_KEY_CHARS = 128
_MAX_EXTRA_FIELD_ENTRIES = 64
_MAX_EXTRA_FIELD_BYTES = 2048
_MAX_EXTRA_FIELD_PREVIEW_BYTES = 256


# This registry is descriptive metadata, not an authorization or execution API.
# Only entries marked "implemented" are accepted by ingest_evidence_file.
EVIDENCE_CAPABILITY_REGISTRY_SCHEMA = "htm.evidence-capability-registry/1"
EVIDENCE_CAPABILITY_REGISTRY = (
    {
        "capability_id": "evidence.asset_inventory_json",
        "format": "asset-inventory-json",
        "status": "implemented",
        "input": {
            "kind": "operator_supplied_local_file",
            "encoding": "UTF-8 JSON",
            "supported_schemas": [INVENTORY_SCHEMA_TAG, INVENTORY_SCHEMA_TAG_V2],
            "max_bytes": _telemetry._MAX_BYTES,
            "max_records": _MAX_INVENTORY_ASSETS,
            "max_related_records": _MAX_COMMUNICATION_PATHS,
        },
        "parser": {"id": PARSER_ID, "version": PARSER_VERSION},
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "output": {
            "claim_classes": ["observed", "matched", "inferred", "unknown"],
            "paging": True,
            "provenance": True,
        },
        "implementation": "engine.ingest.evidence:ingest_inventory_file",
        "tests": ["tests/test_evidence_ingest.py", "tests/test_mcp_server.py"],
        "limitations": [
            "Consumes an operator-supplied inventory declaration; it does not discover assets.",
            "Declared criticality, role, dependencies and communication paths are not live observations.",
            "V2 communication paths do not establish traffic, reachability or firewall policy.",
        ],
    },
    {
        "capability_id": "evidence.suricata_eve_jsonl",
        "format": "suricata-eve",
        "status": "implemented",
        "input": {
            "kind": "operator_supplied_local_file",
            "encoding": "UTF-8 JSONL",
            "max_bytes": _telemetry._MAX_BYTES,
            "max_records": _telemetry._MAX_EVENTS,
        },
        "parser": {"id": PARSER_ID, "version": PARSER_VERSION},
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "output": {
            "claim_classes": ["observed", "matched", "inferred", "unknown"],
            "paging": True,
            "provenance": True,
        },
        "implementation": "engine.ingest.evidence:ingest_flow_file",
        "tests": ["tests/test_evidence_ingest.py", "tests/test_mcp_server.py"],
        "limitations": [
            "Consumes exported Suricata EVE JSONL; it does not control or start Suricata.",
            "An event export is not proof of complete sensor coverage or absence of unreported events.",
        ],
    },
    {
        "capability_id": "evidence.zeek_json",
        "format": "zeek-json",
        "status": "implemented",
        "input": {
            "kind": "operator_supplied_local_file",
            "encoding": "UTF-8 JSONL",
            "max_bytes": _telemetry._MAX_BYTES,
            "max_records": _telemetry._MAX_EVENTS,
        },
        "parser": {"id": PARSER_ID, "version": PARSER_VERSION},
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "output": {
            "claim_classes": ["observed", "matched", "inferred", "unknown"],
            "paging": True,
            "provenance": True,
        },
        "implementation": "engine.ingest.evidence:ingest_flow_file",
        "tests": ["tests/test_evidence_ingest.py", "tests/test_mcp_server.py"],
        "limitations": [
            "Consumes exported Zeek JSON records; it does not control or start Zeek.",
            "A flow/event record does not by itself prove endpoint identity, authorization or complete network visibility.",
        ],
    },
    {
        "capability_id": "evidence.syslog_text",
        "format": "syslog-text",
        "status": "implemented",
        "input": {
            "kind": "operator_supplied_local_file",
            "encoding": "UTF-8 text (RFC 3164 / RFC 5424 style lines)",
            "max_bytes": _telemetry._MAX_BYTES,
            "max_records": _TEXT_EVIDENCE_MAX_RECORDS,
        },
        "parser": {"id": PARSER_ID, "version": PARSER_VERSION},
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "output": {
            "claim_classes": ["observed", "matched", "inferred", "unknown"],
            "paging": True,
            "provenance": True,
        },
        "implementation": "engine.ingest.evidence:ingest_text_evidence_file",
        "tests": ["tests/test_operator_tools.py"],
        "limitations": [
            "Consumes operator-exported syslog text; it does not collect, tail or ship logs.",
            "A product, vendor or version-looking string in a log line never confirms CVE applicability.",
            "Secret-like findings never copy the value; observed claims carry the raw line text and every MCP response passes the secret redactor.",
        ],
    },
    {
        "capability_id": "evidence.windows_evtx_json",
        "format": "windows-evtx-json",
        "status": "implemented",
        "input": {
            "kind": "operator_supplied_local_file",
            "encoding": "UTF-8 JSON or JSONL (Windows event export already converted by the operator)",
            "max_bytes": _telemetry._MAX_BYTES,
            "max_records": _TEXT_EVIDENCE_MAX_RECORDS,
        },
        "parser": {"id": PARSER_ID, "version": PARSER_VERSION},
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "output": {
            "claim_classes": ["observed", "matched", "inferred", "unknown"],
            "paging": True,
            "provenance": True,
        },
        "implementation": "engine.ingest.evidence:ingest_text_evidence_file",
        "tests": ["tests/test_operator_tools.py"],
        "limitations": [
            "Consumes an export the operator already converted from EVTX; no native EVTX parser exists and archives are rejected.",
            "A product, vendor or version-looking string in an event field never confirms CVE applicability.",
            "Secret-like findings never copy the value; observed claims carry the raw record text and every MCP response passes the secret redactor.",
        ],
    },
    {
        "capability_id": "evidence.database_dump_sql",
        "format": "database-dump-sql",
        "status": "implemented",
        "input": {
            "kind": "operator_supplied_local_file",
            "encoding": "UTF-8 SQL text (schema and grant dump)",
            "max_bytes": _telemetry._MAX_BYTES,
            "max_records": _TEXT_EVIDENCE_MAX_RECORDS,
        },
        "parser": {"id": PARSER_ID, "version": PARSER_VERSION},
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "output": {
            "claim_classes": ["observed", "matched", "inferred", "unknown"],
            "paging": True,
            "provenance": True,
        },
        "implementation": "engine.ingest.evidence:ingest_text_evidence_file",
        "tests": ["tests/test_operator_tools.py"],
        "limitations": [
            "Statement-level classification only; this is not a full SQL grammar parser and semantics vary by engine.",
            "Grant/role findings are configuration-review findings on the exported dump, not confirmed abuse paths.",
        ],
    },
    {
        "capability_id": "evidence.database_select_export",
        "format": "database-select-export",
        "status": "implemented",
        "input": {
            "kind": "operator_supplied_local_file",
            "encoding": "UTF-8 CSV, JSON or JSONL saved read-only SELECT result",
            "max_bytes": _telemetry._MAX_BYTES,
            "max_records": _TEXT_EVIDENCE_MAX_RECORDS,
        },
        "parser": {"id": PARSER_ID, "version": PARSER_VERSION},
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "output": {
            "claim_classes": ["observed", "matched", "inferred", "unknown"],
            "paging": True,
            "provenance": True,
        },
        "implementation": "engine.ingest.evidence:ingest_text_evidence_file",
        "tests": ["tests/test_operator_tools.py"],
        "limitations": [
            "Consumes a result set the operator saved from a read-only query; it does not execute queries.",
            "CSV cells above the stdlib csv field-size limit fail closed as a typed error.",
            "Empty or placeholder cells stay unknown; a value anomaly is an evidence anomaly, not an environment fact.",
        ],
    },
    {
        "capability_id": "evidence.nmap_xml",
        "format": "nmap-xml",
        "status": "implemented",
        "input": {
            "kind": "operator_supplied_offline_file",
            "encoding": "UTF-8 Nmap XML",
            "max_bytes": _telemetry._MAX_BYTES,
            "max_hosts": 10_000,
            "max_ports": 100_000,
        },
        "parser": {"id": PARSER_ID, "version": PARSER_VERSION},
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "output": {
            "claim_classes": ["observed", "matched", "inferred", "unknown"],
            "paging": True,
            "provenance": True,
        },
        "implementation": "engine.ingest.evidence:ingest_nmap_xml_file",
        "tests": ["tests/test_nmap_xml.py", "tests/test_evidence_ingest.py", "tests/test_mcp_server.py"],
        "limitations": [
            "Imports a previously generated Nmap XML file; it does not start Nmap or contact targets.",
            "Host, port, service, version and CPE values are untrusted file observations, not verified runtime facts.",
            "Does not execute or interpret NSE scripts and does not assess CVE applicability.",
        ],
    },
    {
        "capability_id": "evidence.pcap_pcapng",
        "format": "pcap-pcapng",
        "status": "not_implemented",
        "input": {"kind": "operator_supplied_offline_file", "encoding": "PCAP/PCAPNG"},
        "parser": None,
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "limitations": [
            "An internal Bubblewrap/prlimit offline TShark runner exists in engine.ingest.pcap_sandbox, but is not integrated into the ingestion dispatcher or MCP tools.",
            "The runner rejects compressed and unknown file signatures and retains all repeated IP/port field occurrences; this is not yet a complete PCAP/PCAPNG ingest capability.",
            "The internal analyze_capture operation composes the Bubblewrap TShark runner with a deterministic offline five-tuple helper, but is not wired to the ingestion dispatcher or MCP; there is no packet-to-claim mapper, asset correlation or golden binary fixture suite.",
            "The runner now requires a pre-delegated cgroup v2 root and applies memory.max=512 MiB, memory.swap.max=0, pids.max=64 and memory.oom.group=1 before exec of Bubblewrap; memory.max bounds cgroup-charged memory, not exact per-process RSS.",
            "Real-host cgroup exhaustion, task-limit and cgroup.kill cleanup tests remain promotion requirements; the runner fails closed if delegation or any required controller/control is unavailable.",
            "The adapter remains unavailable until the sandbox boundary and parser-to-claim integration are reviewed and validated.",
            "Any future parser must be file-only, isolated and resource-bounded; live capture is separate.",
        ],
    },
    {
        "capability_id": "evidence.endpoint_and_os_exports",
        "format": "endpoint-os-logs",
        "status": "not_implemented",
        "input": {"kind": "operator_supplied_export"},
        "parser": None,
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "limitations": [
            "OS lifecycle catalogue entries do not constitute endpoint log collection or posture inspection.",
        ],
    },
    {
        "capability_id": "evidence.cloud_configuration_exports",
        "format": "cloud-configuration-export",
        "status": "not_implemented",
        "input": {"kind": "operator_supplied_export"},
        "parser": None,
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "limitations": [
            "No general AWS/Azure/GCP configuration export adapter is registered.",
        ],
    },
    {
        "capability_id": "evidence.osv_offline",
        "format": "osv",
        "status": "implemented",
        "input": {"kind": "operator_supplied_local_file", "encoding": "UTF-8 JSON"},
        "parser": {"id": "htm.p1-offline-adapters", "version": 1},
        "execution": {"offline_only": True, "network_access": False, "target_interaction": False, "target_writes": False, "product_state_writes": False},
        "output": {"claim_classes": ["observed", "unknown"], "provenance": True},
        "implementation": "engine.ingest.p1_adapters:import_osv",
        "limitations": ["OSV records are vulnerability intelligence; deployment and applicability remain unknown until correlated."],
    },
    {
        "capability_id": "evidence.sbom_offline",
        "format": "sbom",
        "status": "implemented",
        "input": {"kind": "operator_supplied_local_file", "encoding": "CycloneDX JSON or SPDX JSON"},
        "parser": {"id": "htm.p1-offline-adapters", "version": 1},
        "execution": {"offline_only": True, "network_access": False, "target_interaction": False, "target_writes": False, "product_state_writes": False},
        "output": {"claim_classes": ["observed", "unknown"], "provenance": True, "universal_assets": True},
        "implementation": "engine.ingest.p1_adapters:import_sbom",
        "limitations": ["SBOM package presence does not prove installation, execution, reachability or vulnerability applicability."],
    },
    {
        "capability_id": "evidence.wazuh_export",
        "format": "wazuh",
        "status": "implemented",
        "input": {"kind": "operator_supplied_local_file", "encoding": "bounded JSON"},
        "parser": {"id": "htm.p1-offline-adapters", "version": 1},
        "execution": {"offline_only": True, "network_access": False, "target_interaction": False, "target_writes": False, "product_state_writes": False},
        "output": {"claim_classes": ["observed", "unknown"], "provenance": True},
        "implementation": "engine.ingest.p1_adapters:import_wazuh",
        "limitations": ["Read-only export only; active response, command monitoring and live agent access are disabled."],
    },
    {
        "capability_id": "evidence.robotics_domain_pack",
        "format": "robotics-domain-evidence",
        "status": "not_implemented",
        "input": {"kind": "operator_supplied_domain_evidence"},
        "parser": None,
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "limitations": [
            "ROS 2, PX4 and ArduPilot references are not a maintained, loaded and tested robotics assessment pack.",
            "No robotics-specific evidence parser or runtime assessment profile is registered.",
        ],
    },
    {
        "capability_id": "evidence.aviation_avionics_domain_pack",
        "format": "aviation-avionics-domain-evidence",
        "status": "not_implemented",
        "input": {"kind": "operator_supplied_domain_evidence"},
        "parser": None,
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "limitations": [
            "No maintained, loaded and tested aviation/avionics evidence pack is registered.",
        ],
    },
    {
        "capability_id": "evidence.defense_domain_pack",
        "format": "defense-domain-evidence",
        "status": "not_implemented",
        "input": {"kind": "operator_supplied_domain_evidence"},
        "parser": None,
        "execution": {
            "offline_only": True,
            "network_access": False,
            "target_interaction": False,
            "target_writes": False,
            "product_state_writes": False,
        },
        "limitations": [
            "No maintained, loaded and tested defense-domain evidence pack is registered.",
        ],
    },
    {
        "capability_id": "evidence.live_passive_telemetry",
        "format": "live-passive-telemetry",
        "status": "not_implemented_requires_impact_review",
        "input": {"kind": "authorized_passive_source"},
        "parser": None,
        "execution": {
            "offline_only": False,
            "network_access": "requires_separate_review",
            "target_interaction": "requires_separate_review",
            "target_writes": False,
            "product_state_writes": False,
        },
        "limitations": [
            "Not currently implemented; any proposal needs source authorization, impact assessment, explicit disablement and bounded read-only interfaces.",
            "Offline operator-supplied evidence remains the preferred baseline.",
        ],
    },
    {
        "capability_id": "security.active_network_scanning",
        "format": "active-network-scan",
        "status": "prohibited_by_product_scope",
        "input": None,
        "parser": None,
        "execution": {
            "offline_only": False,
            "network_access": True,
            "target_interaction": True,
            "target_writes": False,
            "product_state_writes": False,
        },
        "limitations": [
            "Active discovery and probing are outside the agreed read-only product scope.",
        ],
    },
    {
        "capability_id": "security.exploitation_and_target_modification",
        "format": "exploit-or-remediation",
        "status": "prohibited_by_product_scope",
        "input": None,
        "parser": None,
        "execution": {
            "offline_only": False,
            "network_access": True,
            "target_interaction": True,
            "target_writes": True,
            "product_state_writes": False,
        },
        "limitations": [
            "Exploitation, payload execution and modification/remediation of assessed targets are prohibited.",
        ],
    },
)

SUPPORTED_FORMATS: tuple[str, ...] = tuple(
    str(entry["format"])
    for entry in EVIDENCE_CAPABILITY_REGISTRY
    if entry["status"] == "implemented"
)


def list_evidence_capabilities() -> dict[str, Any]:
    """Return a detached, JSON-safe snapshot of the descriptive adapter registry."""
    return {
        "schema": EVIDENCE_CAPABILITY_REGISTRY_SCHEMA,
        "authority": "descriptive_only_not_an_authorization",
        "capabilities": deepcopy(list(EVIDENCE_CAPABILITY_REGISTRY)),
    }
_MAX_EXTRA_FIELDS_PER_ASSET_BYTES = 16384
_MIN_EXTRA_FIELD_PREVIEW_BYTES = 64

# Analysis budget. These bound the WORK of knowledge matching and the
# TEMPORARY memory of intermediate claim objects, independently of
# ``max_claims`` (which only bounds what the result emits). The values
# cover the maximal inputs accepted by the structural limits (10 000
# assets against the current catalog size, 100 000 flow events) with
# headroom for catalog growth; adversarial inputs beyond them stop early
# and the result is flagged as incomplete instead of pretending to be a
# full evaluation. They are module constants on purpose: the MCP surface
# accepts only a path, a format and ``max_claims``, so a caller cannot
# raise them.
_MAX_MATCHING_EVALUATIONS = 100_000
_MAX_INTERMEDIATE_CLAIMS = 250_000

_QUALIFYING_STATUSES = (
    ApplicabilityStatus.AFFECTED,
    ApplicabilityStatus.POTENTIALLY_AFFECTED,
    ApplicabilityStatus.FIXED,
)


class EvidenceIngestionError(ValueError):
    """Raised for malformed or over-limit evidence input (fail closed)."""


class _AnalysisBudget:
    """Deterministic accounting of matching work and intermediate memory.

    Every counter is exact: ``matching_evaluations_used`` counts matcher
    evaluations actually performed, ``matching_evaluations_skipped``
    counts candidate evaluations the budget prevented (computable without
    performing them, because candidates are asset × record pairs and
    protocol lookups), ``intermediate_claims_built`` counts claim-shaped
    objects materialized — observed claims, matched/unknown claims,
    auxiliary data-quality findings reserved when they are appended and
    the inferred claims built from them, including the partial batch of
    an asset whose budget ran out mid-expansion (those objects were
    constructed before being discarded) — and ``claims_not_built`` counts
    claim slots that were due but refused. Refusals flip the
    corresponding completeness flag so the result can never present
    truncated work as a complete evaluation.
    """

    def __init__(self, max_matching_evaluations: int, max_intermediate_claims: int) -> None:
        self.max_matching_evaluations = max_matching_evaluations
        self.max_intermediate_claims = max_intermediate_claims
        self.matching_used = 0
        self.matching_skipped = 0
        self.matching_complete = True
        self.claims_built = 0
        self.claims_not_built = 0
        self.claims_complete = True
        self.observed_complete = True

    def try_evaluation(self) -> bool:
        """Spend one matcher evaluation; ``False`` means the budget is out."""
        if self.matching_used < self.max_matching_evaluations:
            self.matching_used += 1
            return True
        self.matching_skipped += 1
        self.matching_complete = False
        return False

    def skip_evaluations(self, count: int) -> None:
        """Record candidate evaluations that will not be performed."""
        if count > 0:
            self.matching_skipped += count
            self.matching_complete = False

    def room_for(self, count: int) -> bool:
        """Reserve claim slots atomically (all-or-nothing per batch)."""
        if self.claims_built + count <= self.max_intermediate_claims:
            self.claims_built += count
            return True
        self.claims_not_built += count
        self.claims_complete = False
        return False

    def try_claim(self) -> bool:
        """Reserve one claim slot; ``False`` means the budget is out."""
        if self.claims_built < self.max_intermediate_claims:
            self.claims_built += 1
            return True
        self.claims_not_built += 1
        self.claims_complete = False
        return False

    @property
    def exceeded(self) -> bool:
        return not (
            self.observed_complete and self.matching_complete and self.claims_complete
        )

    def block(self, records_declared: int, records_fully_claimed: int) -> dict[str, Any]:
        return {
            "matching_evaluations_budget": self.max_matching_evaluations,
            "matching_evaluations_used": self.matching_used,
            "matching_evaluations_skipped": self.matching_skipped,
            "intermediate_claims_budget": self.max_intermediate_claims,
            "intermediate_claims_built": self.claims_built,
            "claims_not_built": self.claims_not_built,
            "records_declared": records_declared,
            "records_fully_claimed": records_fully_claimed,
            "observed_complete": self.observed_complete,
            "matching_complete": self.matching_complete,
            "claims_complete": self.claims_complete,
            "exceeded": self.exceeded,
        }


def _budget_finding(budget: _AnalysisBudget, block: Mapping[str, Any]) -> dict[str, Any]:
    """The visible marker for truncated analysis; appended when exceeded."""
    return _claim(
        "inferred:dq.analysis_budget_exceeded",
        rule="dq.analysis_budget_exceeded",
        subject="file",
        statement=(
            "analysis stopped before the evidence was fully processed; this "
            "result is not a complete evaluation of the file: see the "
            "analysis_budget block for the work and claims that were skipped"
        ),
        matching_evaluations_skipped=block["matching_evaluations_skipped"],
        claims_not_built=block["claims_not_built"],
        records_declared=block["records_declared"],
        records_fully_claimed=block["records_fully_claimed"],
        derived_from=[],
    )


def _usable_text(value: Any) -> str | None:
    """Return the declared text value, or ``None`` when absent/placeholder."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if stripped.casefold() in _PLACEHOLDERS:
        return None
    return stripped


def _cut(value: str) -> dict[str, Any]:
    """Bound one declared text value; never silently drop characters."""
    if len(value) <= _MAX_TEXT_VALUE_CHARS:
        return {"value": value}
    return {"value": value[:_MAX_TEXT_VALUE_CHARS], "value_truncated": True}


def _timestamp_provenance(value: Any) -> dict[str, Any]:
    """Preserve a declared timestamp verbatim and derive timezone presence.

    The declared string is never rewritten. Parsing is only used to record
    whether an explicit UTC offset is present; an unparseable declared
    timestamp is preserved with an explicit ``parseable: false`` marker.
    """
    if value is None:
        return {"declared": None}
    if not isinstance(value, str) or not value.strip():
        raise EvidenceIngestionError(
            "declared timestamps must be non-empty strings when present"
        )
    record: dict[str, Any] = {"declared": value}
    candidate = value.strip()
    if candidate.endswith(("Z", "z")):
        candidate = candidate[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(candidate)
    except ValueError:
        record["parseable"] = False
        return record
    record["parseable"] = True
    record["has_timezone"] = parsed.utcoffset() is not None
    return record


def _provenance(path: Path, digest: str, size: int) -> dict[str, Any]:
    return {
        "source_file": path.name,
        "sha256": digest,
        "size_bytes": size,
        "parser": {"id": PARSER_ID, "version": PARSER_VERSION},
    }


def _claim(claim_id: str, **fields: Any) -> dict[str, Any]:
    claim: dict[str, Any] = {"claim_id": claim_id}
    claim.update(fields)
    return claim


def _serialize_extra_value(value: Any) -> tuple[str, bool]:
    """Serialize one extra-field value; return (text, is_strict_json).

    ``json.loads`` accepts ``NaN``/``Infinity`` tokens that strict JSON
    serialization (``allow_nan=False``) rejects; such values can never be
    preserved raw because the result envelope is serialized strictly.
    They fall back to a deterministic ``repr`` text that is hashed and
    previewed like any other bounded value.
    """
    try:
        return (
            json.dumps(value, ensure_ascii=False, allow_nan=False,
                       sort_keys=True, separators=(",", ":")),
            True,
        )
    except ValueError:
        return repr(value), False


def _bounded_extra_fields(extra: Mapping[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """Bound the preserved extra fields of one asset against output budgets.

    Returns ``(value, meta)``. ``value`` maps each preserved field name to
    either the verbatim value or an explicit truncation marker with the
    exact serialized size, the SHA-256 of the full value and a short
    preview while the per-asset byte budget allows — the value stays
    auditable against the source file (whose digest is in the provenance)
    without the claim being able to overflow a consumer's response budget.
    ``meta`` carries ``entries_omitted`` (field names beyond the per-asset
    entry cap; the names themselves stay visible in the
    ``dq.unrecognized_asset_fields`` finding up to its own cap) and the
    ``fields_bounded`` flag so consumers can filter for bounded claims.
    """
    bounded: dict[str, Any] = {}
    remaining = _MAX_EXTRA_FIELDS_PER_ASSET_BYTES
    omitted = 0
    fields_bounded = False
    for position, key in enumerate(sorted(extra)):
        if position >= _MAX_EXTRA_FIELD_ENTRIES:
            omitted += 1
            continue
        serialized, strict = _serialize_extra_value(extra[key])
        size = len(serialized.encode("utf-8"))
        if strict and size <= _MAX_EXTRA_FIELD_BYTES and size <= remaining:
            bounded[key] = extra[key]
            remaining -= size
            continue
        fields_bounded = True
        marker: dict[str, Any] = {
            "value_truncated": True,
            "serialized_bytes": size,
            "sha256": hashlib.sha256(serialized.encode("utf-8")).hexdigest(),
        }
        if not strict:
            marker["serialization"] = "repr_fallback_non_strict_json"
        preview_budget = min(_MAX_EXTRA_FIELD_PREVIEW_BYTES, remaining)
        if preview_budget >= _MIN_EXTRA_FIELD_PREVIEW_BYTES:
            cut = serialized.encode("utf-8")[:preview_budget].decode(
                "utf-8", errors="replace"
            )
            marker["preview"] = cut
            remaining -= len(cut.encode("utf-8"))
        bounded[key] = marker
    return bounded, {"entries_omitted": omitted, "fields_bounded": fields_bounded}


# --------------------------------------------------------------------------
# single bounded acquisition (digest and parsed bytes are the same read)
# --------------------------------------------------------------------------

def _validate_input_path(
    source: Path, expected_file_identity: tuple[int, int] | None
) -> None:
    if not getattr(os, "O_NOFOLLOW", 0):
        raise EvidenceIngestionError(
            "platform cannot safely open evidence files without following symbolic links"
        )
    if expected_file_identity is not None and (
        not isinstance(expected_file_identity, tuple)
        or len(expected_file_identity) != 2
        or not all(
            isinstance(part, int) and not isinstance(part, bool)
            for part in expected_file_identity
        )
    ):
        raise EvidenceIngestionError(
            "expected_file_identity must be a (st_dev, st_ino) integer pair"
        )
    if source.is_symlink():
        raise EvidenceIngestionError(
            f"evidence file must not be a symbolic link: {source.name}"
        )
    try:
        if not stat.S_ISREG(source.stat().st_mode):
            raise EvidenceIngestionError(
                f"evidence file must be a regular file: {source.name}"
            )
    except OSError as exc:
        raise EvidenceIngestionError(
            f"cannot read evidence file {source.name}: {exc}"
        ) from exc


def _acquire_input(
    path: Path,
    *,
    expected_file_identity: tuple[int, int] | None = None,
) -> tuple[str, int, str]:
    """Open the evidence file exactly once; return (sha256, size, text).

    The digest is computed over the exact bytes this function returns for
    parsing, so the provenance digest always describes the content the
    claims were built from — there is no second read and therefore no
    window in which the digest and the parsed content can diverge.

    The acquisition is descriptor-based and no-follow: the final open
    uses ``O_NOFOLLOW``, so a path swapped to a symlink between the
    preceding checks and the open is rejected (``ELOOP``) instead of
    followed, and the descriptor — not a re-resolved path — is what gets
    read and stat-checked. When the caller supplies
    ``expected_file_identity``, the ``(st_dev, st_ino)`` pair of the file
    a workspace resolved and confinement-checked, the opened
    descriptor's identity is compared against it, binding the read to
    that exact workspace-resolved file. Platforms without ``O_NOFOLLOW``
    fail closed because a race-resistant symlink check is unavailable.

    Rejections, in order: symbolic links (integrity contract), non-regular
    files checked via ``Path.stat()`` BEFORE the open (opening a POSIX fifo
    would block until a writer appears; character/block devices may never
    reach end-of-file), oversize content enforced on the bytes actually
    read (the read stops at ``max_bytes + 1``), and files whose inode
    identity, size, change time or modification time changed around the read (modified during acquisition,
    or ``st_size`` lies about the content). The byte limit is reused live
    from ``engine.agent.telemetry`` so the repository has one cap.
    """
    source = Path(path)
    _validate_input_path(source, expected_file_identity)
    flags = os.O_RDONLY
    for flag_name in ("O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, flag_name, 0)
    try:
        fd = os.open(source, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise EvidenceIngestionError(
                f"evidence file must not be a symbolic link: {source.name}"
            ) from exc
        raise EvidenceIngestionError(
            f"cannot read evidence file {source.name}: {exc}"
        ) from exc
    try:
        with os.fdopen(fd, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise EvidenceIngestionError(
                    f"evidence file must be a regular file: {source.name}"
                )
            if expected_file_identity is not None and (
                (before.st_dev, before.st_ino) != tuple(expected_file_identity)
            ):
                raise EvidenceIngestionError(
                    f"evidence file no longer matches the file resolved "
                    f"inside the workspace: {source.name}"
                )
            max_bytes = _telemetry._MAX_BYTES
            payload = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
    except OSError as exc:
        raise EvidenceIngestionError(
            f"cannot read evidence file {source.name}: {exc}"
        ) from exc
    if len(payload) > max_bytes:
        raise EvidenceIngestionError(f"evidence file exceeds {max_bytes} bytes")
    identity_before = (
        before.st_dev, before.st_ino, before.st_size,
        before.st_mtime_ns, before.st_ctime_ns,
    )
    identity_after = (
        after.st_dev, after.st_ino, after.st_size,
        after.st_mtime_ns, after.st_ctime_ns,
    )
    if identity_before != identity_after or len(payload) != after.st_size:
        raise EvidenceIngestionError(
            f"evidence file changed during acquisition: {source.name}"
        )
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise EvidenceIngestionError(
            f"evidence file is not valid UTF-8: {exc}"
        ) from exc
    # Preserve the universal-newline behavior of the previous text-mode read
    # so line numbering and blank-line handling stay identical. The digest
    # still covers the raw bytes, including any carriage returns.
    return (
        hashlib.sha256(payload).hexdigest(),
        len(payload),
        text.replace("\r\n", "\n").replace("\r", "\n"),
    )


# --------------------------------------------------------------------------
# inventory parsing (fail-closed structural validation)
# --------------------------------------------------------------------------

def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject ambiguous JSON objects instead of silently keeping the last key."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise EvidenceIngestionError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _parse_inventory_document(text: str) -> dict[str, Any]:
    _reject_deep_nesting(text)
    try:
        document = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except json.JSONDecodeError as exc:
        raise EvidenceIngestionError(f"inventory is not valid JSON: {exc.msg}") from exc
    if not isinstance(document, dict):
        raise EvidenceIngestionError("inventory must be a single JSON object")
    schema = document.get("schema")
    if schema not in (INVENTORY_SCHEMA_TAG, INVENTORY_SCHEMA_TAG_V2):
        raise EvidenceIngestionError(
            "inventory schema must be one of: "
            f"{INVENTORY_SCHEMA_TAG!r}, {INVENTORY_SCHEMA_TAG_V2!r}; got {schema!r}"
        )
    allowed_top_level = _INVENTORY_TOP_LEVEL_FIELDS
    if schema == INVENTORY_SCHEMA_TAG_V2:
        allowed_top_level = allowed_top_level | {"communication_paths"}
    unknown_top_level = sorted(
        str(key) for key in document if key not in allowed_top_level
    )
    if unknown_top_level:
        raise EvidenceIngestionError(
            "inventory declares unrecognized top-level fields (contract violation): "
            + ", ".join(unknown_top_level)
        )
    assets = document.get("assets")
    if not isinstance(assets, list) or not assets:
        raise EvidenceIngestionError("inventory must declare a non-empty assets list")
    if len(assets) > _MAX_INVENTORY_ASSETS:
        raise EvidenceIngestionError(
            f"inventory exceeds {_MAX_INVENTORY_ASSETS} assets"
        )
    if schema == INVENTORY_SCHEMA_TAG_V2 and any(
        isinstance(asset, dict) and "field_provenance" not in asset for asset in assets
    ):
        raise EvidenceIngestionError(
            "inventory schema must be version 2 with field_provenance on every asset"
        )
    if schema == INVENTORY_SCHEMA_TAG_V2 and "communication_paths" in document:
        paths = document["communication_paths"]
        if not isinstance(paths, list):
            raise EvidenceIngestionError("communication_paths must be a list when present")
        if len(paths) > _MAX_COMMUNICATION_PATHS:
            raise EvidenceIngestionError(
                f"inventory exceeds {_MAX_COMMUNICATION_PATHS} communication paths"
            )
    collection = document.get("collection")
    if collection is not None:
        if not isinstance(collection, dict):
            raise EvidenceIngestionError("collection must be an object when present")
        unknown_collection = sorted(
            str(key) for key in collection if key not in _COLLECTION_FIELDS
        )
        if unknown_collection:
            raise EvidenceIngestionError(
                "collection declares unrecognized fields: " + ", ".join(unknown_collection)
            )
    return document


def _parse_asset(record: Any, index: int) -> tuple[dict[str, Any], dict[str, Any]]:
    """Validate one asset record; return (record, extra_declared_fields)."""
    if not isinstance(record, dict):
        raise EvidenceIngestionError(f"assets[{index}] must be an object")
    asset_id = record.get("asset_id")
    if not isinstance(asset_id, str) or not asset_id.strip():
        raise EvidenceIngestionError(
            f"assets[{index}]: asset_id must be a non-empty string"
        )
    if len(asset_id) > _MAX_ASSET_ID_CHARS:
        raise EvidenceIngestionError(
            f"assets[{index}]: asset_id exceeds {_MAX_ASSET_ID_CHARS} characters"
        )
    extra_keys = sorted(set(record) - _ASSET_KNOWN_FIELDS)
    for key in extra_keys:
        if len(key) > _MAX_EXTRA_FIELD_KEY_CHARS:
            raise EvidenceIngestionError(
                f"assets[{index}] ({asset_id}): extra field name exceeds "
                f"{_MAX_EXTRA_FIELD_KEY_CHARS} characters"
            )
    extra = {key: record[key] for key in extra_keys}
    confidence = record.get("confidence")
    if confidence is not None and confidence not in _CONFIDENCE_LEVELS:
        raise EvidenceIngestionError(
            f"assets[{index}] ({asset_id}): confidence must be one of "
            + ", ".join(sorted(_CONFIDENCE_LEVELS))
        )
    protocols = record.get("protocols")
    if protocols is not None and not isinstance(protocols, list):
        raise EvidenceIngestionError(
            f"assets[{index}] ({asset_id}): protocols must be a list when present"
        )
    for field in _TEXTUAL_ASSET_FIELDS:
        value = record.get(field)
        if value is not None and not isinstance(value, str):
            raise EvidenceIngestionError(
                f"assets[{index}] ({asset_id}): {field} must be a string when present"
            )
    return record, extra


# --------------------------------------------------------------------------
# claim construction
# --------------------------------------------------------------------------

def _observed_asset_claims(
    record: Mapping[str, Any],
    extra: Mapping[str, Any],
    index: int,
    findings: list[Mapping[str, Any]],
    budget: _AnalysisBudget,
) -> list[dict[str, Any]] | None:
    """Build one asset's observed claims with per-claim budget enforcement.

    Every claim — and every auxiliary data-quality finding, which is a
    claim-shaped intermediate object — reserves its intermediate-claim
    slot **before** it is materialized, so a single adversarial asset
    (for example a ``protocols`` array far larger than the budget while
    the file stays under the input byte cap) can never expand into an
    unbudgeted list first; expansion stops exactly at the budget.
    All-or-nothing per asset is preserved: when the budget is exhausted
    mid-asset, the partial batch and its findings are discarded and
    ``None`` is returned, and the caller must stop and flag the run
    incomplete. Findings are merged into the shared list only for an
    accepted batch, so a rejected asset leaves no claims behind.

    A declared protocol label the telemetry normalizer cannot turn into
    an explicit application-protocol id is still evidence about the file:
    it is emitted verbatim as an ``observed`` claim (raw, without a
    ``normalized_protocol``) and the data-quality explanation derives
    from that claim instead of replacing it.
    """
    asset_id = record["asset_id"]
    claims: list[dict[str, Any]] = []
    local_findings: list[dict[str, Any]] = []

    def emit(claim: dict[str, Any]) -> bool:
        if not budget.try_claim():
            return False
        claims.append(claim)
        return True

    def emit_finding(finding: dict[str, Any]) -> bool:
        if not budget.try_claim():
            return False
        local_findings.append(finding)
        return True

    if not emit(_claim(
        f"observed:{index}:asset_id",
        asset_id=asset_id,
        field="asset_id",
        record_index=index,
        **_cut(asset_id),
    )):
        return None
    for field in _TEXTUAL_ASSET_FIELDS:
        value = record.get(field)
        if value is None:
            continue
        if not emit(_claim(
            f"observed:{index}:{field}",
            asset_id=asset_id,
            field=field,
            record_index=index,
            **_cut(value),
        )):
            return None
    protocols = record.get("protocols")
    if isinstance(protocols, list):
        for position, protocol in enumerate(protocols):
            # Reuse the telemetry normalizer: only explicit application-protocol
            # labels (including its explicit alias table, e.g. modbus -> modbus-tcp)
            # become knowledge-context candidates; everything else is preserved
            # verbatim in an observed claim and explained by a derived finding.
            declared_value = protocol if isinstance(protocol, str) else repr(protocol)
            claim_id = f"observed:{index}:protocols:{position}"
            normalized = _protocol(protocol)
            if normalized is None:
                if not emit(_claim(
                    claim_id,
                    asset_id=asset_id,
                    field="protocols",
                    record_index=index,
                    declared_value=declared_value,
                )):
                    return None
                if not emit_finding({
                    "rule": "dq.unnormalized_protocol_label",
                    "subject": asset_id,
                    "statement": (
                        "a declared protocol label is not an explicit application-protocol "
                        "id and is excluded from knowledge context; the declared value is "
                        "preserved verbatim in the observed claim it derives from"
                    ),
                    "declared_value": declared_value,
                    "derived_from": [claim_id],
                }):
                    return None
                continue
            if not emit(_claim(
                claim_id,
                asset_id=asset_id,
                field="protocols",
                record_index=index,
                declared_value=declared_value,
                normalized_protocol=normalized,
            )):
                return None
    confidence = record.get("confidence")
    if confidence is not None:
        if not emit(_claim(
            f"observed:{index}:confidence",
            asset_id=asset_id,
            field="confidence",
            record_index=index,
            value=confidence,
        )):
            return None
    if extra:
        bounded_value, extra_meta = _bounded_extra_fields(extra)
        claim_fields: dict[str, Any] = {
            "claim_id": f"observed:{index}:extra_fields",
            "asset_id": asset_id,
            "field": "extra_fields",
            "record_index": index,
            "value": bounded_value,
        }
        if extra_meta["fields_bounded"]:
            claim_fields["fields_bounded"] = True
        if extra_meta["entries_omitted"]:
            claim_fields["entries_omitted"] = extra_meta["entries_omitted"]
        if not emit(claim_fields):
            return None
    findings.extend(local_findings)
    return claims


def _identity_mapping(record: Mapping[str, Any]) -> dict[str, Any]:
    """Build the canonical matcher identity, mirroring evaluate_twin_asset.

    ``version`` resolves to software_version when usable, else firmware;
    no other fallback or inference is performed.
    """
    software_version = _usable_text(record.get("software_version"))
    firmware = _usable_text(record.get("firmware"))
    version_value = software_version if software_version is not None else firmware
    return {
        "vendor": record.get("vendor") or "unknown",
        "product": record.get("product") or "unknown",
        "model": record.get("model") or "unknown",
        "hardware_revision": record.get("hardware_revision") or "unknown",
        "catalog_number": record.get("catalog_number") or "unknown",
        "version": version_value if version_value is not None else "unknown",
        "software_version": record.get("software_version") or "unknown",
        "firmware": record.get("firmware") or "unknown",
    }


def _matchable(record: Mapping[str, Any]) -> bool:
    """True when the record carries enough explicit identity to evaluate.

    A vendor name alone can never identify a product (matcher contract), so
    at least one product discriminator must be usable.
    """
    identity = _identity_mapping(record)
    if _usable_text(identity["vendor"]) is None:
        return False
    return any(
        _usable_text(identity[field]) is not None
        for field in ("product", "model", "catalog_number")
    )


def _distinct_protocol_items(labels) -> list[str]:
    """Distinct protocol labels in first-declaration order (dedup by casefold)."""
    seen: set[str] = set()
    items: list[str] = []
    for label in labels:
        normalized = label.strip().casefold()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        items.append(label)
    return items


# --------------------------------------------------------------------------
# budgeted knowledge-matching stages
# --------------------------------------------------------------------------

def _match_cve_candidates(
    asset_meta: list[tuple[int, Mapping[str, Any], list[str], list[str], list[str]]],
    kb: KnowledgeBase,
    budget: _AnalysisBudget,
    matched: list[dict[str, Any]],
) -> None:
    """Evaluate every matchable asset against every curated CVE record.

    Deterministic order (asset order, then sorted record ids). Each
    (asset, record) pair costs exactly one matcher evaluation; the stage
    stops at the first budget refusal and counts every remaining candidate
    evaluation as skipped, so ``used + skipped`` always equals the total
    candidate count. Identity claims were collected during observed-claim
    construction, so no rescan of the observed list happens here.
    """
    records = sorted(kb.cve_intelligence)
    record_count = len(records)
    matchable = [
        (pos_index, meta)
        for pos_index, meta in enumerate(asset_meta)
        if _matchable(meta[1])
    ]
    for pos_index, (_pos, (index, record, identity_ids, _pc, _labels)) in enumerate(matchable):
        # evaluate_twin_asset reads identity via getattr on a typed object, so
        # the canonical mapping is presented as a namespace; values are unchanged.
        identity_object = SimpleNamespace(**_identity_mapping(record))
        for record_pos, cve_id in enumerate(records):
            if not budget.try_evaluation():
                budget.skip_evaluations(
                    (record_count - record_pos - 1)
                    + record_count * (len(matchable) - pos_index - 1)
                )
                return
            result = evaluate_cve_applicability(
                identity_object, kb.cve_intelligence[cve_id].data
            )
            if result.status not in _QUALIFYING_STATUSES:
                continue
            if not budget.room_for(1):
                budget.skip_evaluations(
                    (record_count - record_pos - 1)
                    + record_count * (len(matchable) - pos_index - 1)
                )
                return
            references = kb.cve_intelligence[cve_id].data.get("references")
            review = kb.cve_intelligence[cve_id].data.get("review", {})
            matched.append(_claim(
                f"matched:{index}:{cve_id}",
                asset_id=record["asset_id"],
                catalog="cve_intelligence",
                knowledge_record=cve_id,
                verdict=result.status.value,
                reason=result.reason,
                confidence=review.get("confidence") if isinstance(review, dict) else None,
                references=references if isinstance(references, list) else [],
                derived_from=identity_ids,
                evidence_class="curated_knowledge_not_observed_environment",
            ))


def _match_protocol_posture(
    scopes: list[tuple[str, list[str], list[str]]],
    kb: KnowledgeBase,
    budget: _AnalysisBudget,
    *,
    emit_unknown: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Attach curated protocol posture as knowledge context, never as observation.

    Each (scope, distinct label) pair costs exactly one matcher evaluation.
    Flow exports additionally report labels missing from the curated catalog
    as ``unknown`` claims; inventory ingestion preserves such labels only in
    the observed claims (unchanged v1 behavior). Stops at the first budget
    refusal; remaining pairs are counted skipped. Returns (matched, unknown).
    """
    matched: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    total_pairs = sum(len(items) for _, _, items in scopes)
    processed = 0
    for claim_scope, derived_from, items in scopes:
        for label in items:
            if not budget.try_evaluation():
                budget.skip_evaluations(total_pairs - processed - 1)
                return matched, unknown
            processed += 1
            normalized = label.strip().casefold()
            if not normalized:
                continue
            entry = kb.protocol_for(normalized)
            if entry is None:
                if emit_unknown:
                    if not budget.try_claim():
                        budget.skip_evaluations(total_pairs - processed)
                        return matched, unknown
                    unknown.append(_claim(
                        f"unknown:{claim_scope}:protocol:{normalized}",
                        subject=claim_scope,
                        field="protocol_posture",
                        value=normalized,
                        reason="protocol_not_in_curated_knowledge",
                    ))
                continue
            if not budget.try_claim():
                budget.skip_evaluations(total_pairs - processed)
                return matched, unknown
            matched.append(_claim(
                f"matched:{claim_scope}:protocol:{normalized}",
                subject=claim_scope,
                catalog="protocols",
                knowledge_record=entry.id,
                declared_posture={"authentication": entry.authentication},
                references=list(entry.references),
                derived_from=derived_from,
                evidence_class="curated_knowledge_not_observed_environment",
                note=(
                    "posture text is curated knowledge about the protocol in general; "
                    "it is not an observation of this asset or conversation"
                ),
            ))
    return matched, unknown


def _asset_extra_fields(
    record: Mapping[str, Any],
    known_fields: frozenset[str] = _ASSET_KNOWN_FIELDS,
) -> dict[str, Any]:
    return {key: record[key] for key in sorted(set(record) - known_fields)}


def _version_declared(record: Mapping[str, Any]) -> bool:
    return (
        _usable_text(record.get("software_version")) is not None
        or _usable_text(record.get("firmware")) is not None
    )


def _data_quality_claims(
    assets: list[tuple[int, Mapping[str, Any]]],
    declared: Mapping[str, Any],
    findings: list[Mapping[str, Any]],
    budget: _AnalysisBudget,
    *,
    known_asset_fields: frozenset[str] = _ASSET_KNOWN_FIELDS,
) -> list[dict[str, Any]]:
    """Apply the explicit v1 data-quality rules; every finding becomes a claim.

    Claim construction is budgeted: on refusal the stage stops and the
    caller's budget block reports the claims that were not built.
    """
    inferred: list[dict[str, Any]] = []
    seen_ids: dict[str, int] = {}
    for index, record in assets:
        asset_id = record["asset_id"]
        if asset_id in seen_ids:
            if not budget.try_claim():
                return inferred
            inferred.append(_claim(
                f"inferred:{index}:dq.duplicate_asset_id",
                rule="dq.duplicate_asset_id",
                subject=asset_id,
                statement=(
                    f"asset_id {asset_id!r} was already declared at index "
                    f"{seen_ids[asset_id]}; identity is ambiguous"
                ),
                derived_from=[f"observed:{index}:asset_id"],
            ))
        else:
            seen_ids[asset_id] = index
        extra_fields = _asset_extra_fields(record, known_asset_fields)
        if extra_fields:
            if not budget.try_claim():
                return inferred
            names = sorted(extra_fields)
            finding_fields: dict[str, Any] = {
                "claim_id": f"inferred:{index}:dq.unrecognized_asset_fields",
                "rule": "dq.unrecognized_asset_fields",
                "subject": asset_id,
                "statement": (
                    "asset declares fields outside the ingestion contract; they are "
                    "preserved in observed:extra_fields and were not interpreted"
                ),
                "fields": names[:_MAX_EXTRA_FIELD_ENTRIES],
                "derived_from": [f"observed:{index}:extra_fields"],
            }
            if len(names) > _MAX_EXTRA_FIELD_ENTRIES:
                finding_fields["fields_truncated"] = True
                finding_fields["fields_declared"] = len(names)
            inferred.append(finding_fields)
        if not _matchable(record):
            if not budget.try_claim():
                return inferred
            inferred.append(_claim(
                f"inferred:{index}:dq.no_matchable_identity",
                rule="dq.no_matchable_identity",
                subject=asset_id,
                statement=(
                    "no usable vendor plus product/model/catalog discriminator was "
                    "declared; knowledge matching was skipped for this asset"
                ),
                derived_from=[f"observed:{index}:asset_id"],
            ))
        elif not _version_declared(record):
            if not budget.try_claim():
                return inferred
            inferred.append(_claim(
                f"inferred:{index}:dq.incomplete_version",
                rule="dq.incomplete_version",
                subject=asset_id,
                statement=(
                    "identity is declared but neither software_version nor firmware "
                    "is usable; applicability cannot be confirmed"
                ),
                derived_from=[f"observed:{index}:asset_id"],
            ))
    for key in ("generated_at", "collection.collected_at"):
        declared_ts = declared.get(key, {})
        if declared_ts.get("declared") is None:
            continue
        if declared_ts.get("parseable") is False:
            if not budget.try_claim():
                return inferred
            inferred.append(_claim(
                f"inferred:dq.unparseable_declared_timestamp:{key}",
                rule="dq.unparseable_declared_timestamp",
                subject=key,
                statement="declared timestamp is preserved verbatim but could not be parsed",
                derived_from=[],
            ))
        elif declared_ts.get("has_timezone") is False:
            if not budget.try_claim():
                return inferred
            inferred.append(_claim(
                f"inferred:dq.timestamp_without_timezone:{key}",
                rule="dq.timestamp_without_timezone",
                subject=key,
                statement="declared timestamp carries no UTC offset; timezone is unknown",
                derived_from=[],
            ))
    for position, finding in enumerate(findings):
        if not budget.try_claim():
            return inferred
        inferred.append(_claim(
            # ``position`` keeps the id unique when one subject emits several
            # findings (for example several non-normalizable protocol labels
            # on the same asset); each rule already carries its ``dq.`` prefix.
            f"inferred:{finding['rule']}:{finding['subject']}:{position}",
            rule=finding["rule"],
            subject=finding["subject"],
            statement=finding["statement"],
            **{
                key: value for key, value in finding.items()
                if key not in ("rule", "subject", "statement")
            },
        ))
    return inferred


def _unknown_claims(
    assets: list[tuple[int, Mapping[str, Any]]],
    declared: Mapping[str, Any],
    budget: _AnalysisBudget,
) -> list[dict[str, Any]]:
    """Declare data the file did not provide; nothing is invented."""
    unknown: list[dict[str, Any]] = []
    for key in ("generated_at", "collection.method", "collection.source_system",
                "collection.collected_at"):
        if declared.get(key, {}).get("declared") is None:
            if not budget.try_claim():
                return unknown
            unknown.append(_claim(
                f"unknown:file:{key}",
                subject="file",
                field=key,
                reason="not_declared_in_evidence",
            ))
    for index, record in assets:
        identity = _identity_mapping(record)
        for field in ("vendor", "product", "model", "catalog_number"):
            if _usable_text(identity[field]) is None:
                if not budget.try_claim():
                    return unknown
                unknown.append(_claim(
                    f"unknown:{index}:{field}",
                    asset_id=record["asset_id"],
                    field=field,
                    reason="absent_or_placeholder_in_evidence",
                ))
        if not _version_declared(record):
            if not budget.try_claim():
                return unknown
            unknown.append(_claim(
                f"unknown:{index}:version",
                asset_id=record["asset_id"],
                field="version",
                reason="absent_or_placeholder_in_evidence",
            ))
    return unknown


# --------------------------------------------------------------------------
# format entry points
# --------------------------------------------------------------------------

# --------------------------------------------------------------------------
# Version 2 inventory validation and claim construction
# --------------------------------------------------------------------------

# RFC 3339 date-time syntax used by JSON Schema's "date-time" format.
# datetime.fromisoformat alone accepts additional ISO-8601 forms (for example
# a space instead of "T" or a timezone without the RFC 3339 colon), so syntax
# is checked before calendar/time validity is delegated to datetime.
_RFC3339_DATETIME = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]+)?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$"
)
_RFC3339_FRACTION = re.compile(r"\.([0-9]+)")


def _v2_parse_asset(
    record: Any,
    index: int,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, dict[str, Any]]]:
    """Validate one V2 asset; preserve unsupported type/role strings for UNKNOWN."""
    context = f"assets[{index}]"
    if not isinstance(record, dict):
        raise EvidenceIngestionError(f"{context} must be an object")
    base = {key: record[key] for key in _V2_BASE_ASSET_FIELDS if key in record}
    normalized, _unused = _parse_asset(base, index)
    protocols = normalized.get("protocols", [])
    if len(protocols) > _MAX_PROTOCOLS_PER_ASSET:
        raise EvidenceIngestionError(
            f"{context} ({normalized['asset_id']}): protocols exceeds {_MAX_PROTOCOLS_PER_ASSET} entries"
        )
    if any(not isinstance(item, str) or len(item) > 1024 for item in protocols):
        raise EvidenceIngestionError(
            f"{context} ({normalized['asset_id']}): protocols entries must be strings of at most 1024 characters"
        )

    for field in ("type", "role"):
        if field in record:
            value = record[field]
            if not isinstance(value, str) or not value.strip() or len(value) > 128:
                raise EvidenceIngestionError(
                    f"{context} ({normalized['asset_id']}): {field} must be a non-empty string "
                    "of at most 128 characters"
                )
            normalized[field] = value

    for field in ("depends_on", "feedback_dependencies"):
        if field in record:
            normalized[field] = _v2_string_list(
                record[field],
                f"{context} ({normalized['asset_id']}).{field}",
                maximum=_MAX_DEPENDENCIES_PER_ASSET,
            )
    if "depends_on" in normalized and normalized["asset_id"] in normalized["depends_on"]:
        raise EvidenceIngestionError(
            f"{context} ({normalized['asset_id']}): depends_on must not reference itself"
        )
    if "feedback_dependencies" in normalized:
        depends = set(normalized.get("depends_on", []))
        feedback = set(normalized["feedback_dependencies"])
        if not feedback <= depends:
            raise EvidenceIngestionError(
                f"{context} ({normalized['asset_id']}): feedback_dependencies must be a subset of depends_on"
            )

    if "process_function" in record:
        if not isinstance(record["process_function"], dict):
            raise EvidenceIngestionError(
                f"{context} ({normalized['asset_id']}).process_function must be an object"
            )
        process_data = record["process_function"]
        for text_field, maximum in (
            ("process_area", 256), ("function", 256), ("description", 1024)
        ):
            value = process_data.get(text_field)
            if isinstance(value, str) and len(value) > maximum:
                raise EvidenceIngestionError(
                    f"{context} ({normalized['asset_id']}).process_function."
                    f"{text_field} exceeds {maximum} characters"
                )
        for list_field in ("inputs", "outputs"):
            if list_field in process_data:
                process_data[list_field] = _v2_string_list(
                    process_data[list_field],
                    f"{context} ({normalized['asset_id']}).process_function.{list_field}",
                    maximum=128,
                    max_length=256,
                )
        try:
            ProcessFunction.from_dict(
                record["process_function"],
                f"{context} ({normalized['asset_id']}).process_function",
            )
        except TwinValidationError as exc:
            raise EvidenceIngestionError(str(exc)) from exc
        normalized["process_function"] = record["process_function"]
    if "criticality" in record:
        if not isinstance(record["criticality"], dict):
            raise EvidenceIngestionError(
                f"{context} ({normalized['asset_id']}).criticality must be an object"
            )
        criticality_data = record["criticality"]
        for text_field in ("rationale", "consequence_of_loss"):
            value = criticality_data.get(text_field, "")
            if not isinstance(value, str) or len(value) > 1024:
                if isinstance(value, str) and len(value) > 1024:
                    raise EvidenceIngestionError(
                        f"{context} ({normalized['asset_id']}).criticality."
                        f"{text_field} exceeds 1024 characters"
                    )
                raise EvidenceIngestionError(
                    f"{context} ({normalized['asset_id']}).criticality."
                    f"{text_field} must be a string of at most 1024 characters"
                )
        if "impact_dimensions" in criticality_data and (
            not isinstance(criticality_data["impact_dimensions"], list)
            or len(criticality_data["impact_dimensions"]) > 6
        ):
            raise EvidenceIngestionError(
                f"{context} ({normalized['asset_id']}).criticality.impact_dimensions "
                "must be a list of at most 6 entries"
            )
        try:
            AssetCriticality.from_dict(
                record["criticality"],
                f"{context} ({normalized['asset_id']}).criticality",
            )
        except TwinValidationError as exc:
            raise EvidenceIngestionError(str(exc)) from exc
        normalized["criticality"] = record["criticality"]

    # V1's asset-wide confidence is not a V2 field: preserve it as extra data.
    extra = {key: record[key] for key in sorted(set(record) - set(_V2_ASSET_FIELDS))}
    if "field_provenance" not in record:
        raise EvidenceIngestionError(f"{context}.field_provenance: required object")
    field_provenance = _v2_validate_field_provenance(
        record, _V2_PROVENANCE_FIELDS, context
    )
    normalized["field_provenance"] = field_provenance
    return normalized, extra, field_provenance


def _v2_parse_path(
    record: Any,
    index: int,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    context = f"communication_paths[{index}]"
    if not isinstance(record, dict):
        raise EvidenceIngestionError(f"{context} must be an object")
    unknown = sorted(set(record) - (_V2_PATH_FIELDS | {"field_provenance"}))
    if unknown:
        raise EvidenceIngestionError(f"{context}: unrecognized fields {unknown}")
    missing = sorted(_V2_REQUIRED_PATH_FIELDS - set(record))
    if missing:
        raise EvidenceIngestionError(f"{context}: missing required fields {missing}")
    for field in ("path_id", "source_asset_id", "destination_asset_id"):
        value = record[field]
        if (
            not isinstance(value, str) or not value.strip() or len(value) > 128
            or any(character.isspace() for character in value)
        ):
            raise EvidenceIngestionError(
                f"{context}.{field}: must be a non-empty string of at most 128 "
                "characters with no whitespace"
            )
    if record["source_asset_id"] == record["destination_asset_id"]:
        # A self-referencing communication path is not meaningful network
        # evidence; reject it here so the canonical adapter and the
        # ingestor enforce one shared rule.
        raise EvidenceIngestionError(
            f"{context}: source_asset_id and destination_asset_id must differ"
        )
    direction = record["direction"]
    if not isinstance(direction, str) or direction not in {
        "source_to_destination", "destination_to_source", "bidirectional"
    }:
        raise EvidenceIngestionError(f"{context}.direction: unsupported direction")
    for field, max_length in (("protocol", 128), ("transport", 64)):
        if field in record:
            value = record[field]
            if not isinstance(value, str) or not value.strip() or len(value) > max_length:
                raise EvidenceIngestionError(
                    f"{context}.{field}: must be a non-empty string of at most {max_length} characters"
                )
    if "port" in record:
        port = record["port"]
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise EvidenceIngestionError(f"{context}.port: must be an integer from 1 through 65535")
    if "description" in record:
        description = record["description"]
        if not isinstance(description, str) or len(description) > 1024:
            raise EvidenceIngestionError(f"{context}.description: must be a string of at most 1024 characters")
    field_provenance = _v2_validate_field_provenance(
        record, _V2_PATH_FIELDS, context
    )
    return dict(record), field_provenance


def _v2_validate_dependency_graph(
    assets: list[tuple[int, dict[str, Any], dict[str, Any], dict[str, dict[str, Any]]]],
) -> None:
    """Apply the same DAG/explicit-feedback rule as the DigitalTwin model."""
    edge_count = sum(
        len(record.get("depends_on", []))
        for _index, record, _extra, _prov in assets
    )
    if edge_count > _MAX_DEPENDENCY_EDGES:
        raise EvidenceIngestionError(
            f"declared functional dependency edges exceed the {_MAX_DEPENDENCY_EDGES}-edge budget"
        )
    ids = {record["asset_id"] for _index, record, _extra, _prov in assets}
    graph: dict[str, set[str]] = {
        record["asset_id"]: set(record.get("depends_on", [])) & ids
        for _index, record, _extra, _prov in assets
    }
    feedback: dict[str, set[str]] = {
        record["asset_id"]: set(record.get("feedback_dependencies", [])) & ids
        for _index, record, _extra, _prov in assets
    }
    prerequisite_graph = {
        asset_id: dependencies - feedback.get(asset_id, set())
        for asset_id, dependencies in graph.items()
    }
    cycle = _find_directed_cycle(prerequisite_graph)
    if cycle:
        raise EvidenceIngestionError(
            "depends_on contains an undeclared process dependency cycle: "
            + " -> ".join(cycle)
            + ". Mark intentional feedback edge(s) in feedback_dependencies; "
            "unmarked prerequisite edges must form a DAG"
        )
    component_ids = _dependency_component_ids(graph) if any(feedback.values()) else {}
    for asset_id, targets in feedback.items():
        for target in targets:
            if component_ids.get(asset_id) != component_ids.get(target):
                raise EvidenceIngestionError(
                    f"asset {asset_id!r}: feedback_dependencies entry {target!r} "
                    "does not participate in a directed process cycle"
                )


def _v2_unknown(
    target: list[dict[str, Any]],
    budget: _AnalysisBudget,
    claim_id: str,
    **fields: Any,
) -> bool:
    if not budget.try_claim():
        return False
    target.append(_claim(claim_id, **fields))
    return True


def _v2_ingest_inventory(
    document: Mapping[str, Any],
    path: Path,
    digest: str,
    size: int,
    kb: KnowledgeBase,
    declared: Mapping[str, Any],
    *,
    max_claims: int,
    claim_class: str,
    claim_offset: int,
    max_output_bytes: int | None,
) -> dict[str, Any]:
    """Ingest V2's typed declarations while preserving V1's claim/budget contract."""
    parsed_assets: list[
        tuple[int, dict[str, Any], dict[str, Any], dict[str, dict[str, Any]]]
    ] = []
    seen_asset_ids: set[str] = set()
    for index, raw in enumerate(document["assets"]):
        record, extra, field_provenance = _v2_parse_asset(raw, index)
        asset_id = record["asset_id"]
        if asset_id in seen_asset_ids:
            raise EvidenceIngestionError(
                f"duplicate asset id {asset_id!r}; V2 relationship resolution requires unique ids"
            )
        seen_asset_ids.add(asset_id)
        parsed_assets.append((index, record, extra, field_provenance))

    parsed_paths: list[tuple[int, dict[str, Any], dict[str, dict[str, Any]]]] = []
    seen_path_ids: set[str] = set()
    for index, raw in enumerate(document.get("communication_paths", [])):
        record, field_provenance = _v2_parse_path(raw, index)
        path_id = record["path_id"]
        if path_id in seen_path_ids:
            raise EvidenceIngestionError(f"duplicate communication path id {path_id!r}")
        seen_path_ids.add(path_id)
        parsed_paths.append((index, record, field_provenance))

    _v2_validate_dependency_graph(parsed_assets)
    asset_ids = {record["asset_id"] for _i, record, _e, _p in parsed_assets}

    budget = _AnalysisBudget(_MAX_MATCHING_EVALUATIONS, _MAX_INTERMEDIATE_CLAIMS)
    findings: list[Mapping[str, Any]] = []

    def add_finding(finding: dict[str, Any]) -> bool:
        # Reserve the intermediate slot before materializing a custom DQ
        # finding, just as the V1 observed-claim builder does.
        if not budget.try_claim():
            return False
        findings.append(finding)
        return True

    observed: list[dict[str, Any]] = []
    asset_meta: list[tuple[int, Mapping[str, Any], list[str], list[str], list[str]]] = []
    accepted_assets: list[tuple[int, Mapping[str, Any]]] = []
    observed_complete = True

    for index, record, extra, field_provenance in parsed_assets:
        local_findings: list[Mapping[str, Any]] = []
        base_record = {
            key: record[key] for key in _V2_BASE_ASSET_FIELDS if key in record
        }
        batch = _observed_asset_claims(
            base_record, extra, index, local_findings, budget
        )
        if batch is None:
            budget.observed_complete = False
            observed_complete = False
            break
        for claim in batch:
            field = claim.get("field")
            if field in field_provenance:
                claim["field_provenance"] = field_provenance[field]
            claim["evidence_origin"] = "operator_supplied_file"
            claim["evidence_class"] = "operator_supplied_declaration"
            claim["assertion_status"] = "declared_not_runtime_verified"

        typed_batch: list[dict[str, Any]] = []
        complete_asset = True
        for field in sorted(_V2_TYPED_ASSET_FIELDS):
            if field not in record:
                continue
            if not budget.try_claim():
                complete_asset = False
                break
            typed_batch.append(_claim(
                f"observed:{index}:{field}",
                asset_id=record["asset_id"],
                field=field,
                record_index=index,
                value=record[field],
                field_provenance=field_provenance[field],
                evidence_origin="operator_supplied_file",
                evidence_class="operator_supplied_declaration",
                assertion_status="declared_not_runtime_verified",
            ))
        if not complete_asset:
            budget.observed_complete = False
            observed_complete = False
            break
        observed.extend(batch)
        observed.extend(typed_batch)
        findings.extend(local_findings)
        accepted_assets.append((index, record))
        asset_meta.append((
            index,
            record,
            [claim["claim_id"] for claim in batch if claim.get("field") in _IDENTITY_CLAIM_FIELDS],
            [claim["claim_id"] for claim in batch if "normalized_protocol" in claim],
            _distinct_protocol_items(
                claim["normalized_protocol"] for claim in batch
                if "normalized_protocol" in claim
            ),
        ))

    path_claim_ids: dict[int, str] = {}
    accepted_path_count = 0
    if observed_complete:
        if "communication_paths" in document:
            summary_id = "observed:communication_paths:manifest"
            if not budget.try_claim():
                budget.observed_complete = False
                observed_complete = False
            else:
                observed.append(_claim(
                    summary_id,
                    field="communication_paths",
                    value={"declared": True, "count": len(parsed_paths)},
                    evidence_origin="operator_supplied_file",
                    evidence_class="operator_supplied_declaration",
                    assertion_status="declared_not_runtime_verified",
                ))
        for index, record, field_provenance in parsed_paths:
            if not observed_complete:
                break
            path_id = record["path_id"]
            claim_id = f"observed:path:{index}:{path_id}"
            if not budget.try_claim():
                budget.observed_complete = False
                observed_complete = False
                break
            value = {key: record[key] for key in _V2_PATH_FIELDS if key in record}
            observed.append(_claim(
                claim_id,
                field="communication_path",
                record_index=index,
                path_id=path_id,
                value=value,
                field_provenance=field_provenance,
                evidence_origin="operator_supplied_file",
                evidence_class="operator_supplied_declaration",
                assertion_status="declared_not_runtime_verified",
            ))
            path_claim_ids[index] = claim_id
            accepted_path_count += 1

    matched: list[dict[str, Any]] = []
    _match_cve_candidates(asset_meta, kb, budget, matched)
    proto_scopes: list[tuple[str, list[str], list[str]]] = [
        (f"asset:{record['asset_id']}", protocol_claim_ids, labels)
        for _index, record, _ids, protocol_claim_ids, labels in asset_meta
        if labels
    ]
    unknown: list[dict[str, Any]] = []
    for index, asset_record, _ids, _protocol_claim_ids, _labels in asset_meta:
        if "protocols" not in asset_record:
            _v2_unknown(
                unknown, budget, f"unknown:{index}:protocols",
                asset_id=asset_record["asset_id"], field="protocols",
                reason="not_declared_in_evidence",
            )
        else:
            for protocol_index, raw_protocol in enumerate(asset_record["protocols"]):
                if _protocol(raw_protocol) is None:
                    _v2_unknown(
                        unknown, budget,
                        f"unknown:{index}:protocols:{protocol_index}",
                        asset_id=asset_record["asset_id"], field="protocols",
                        value=raw_protocol, reason="protocol_label_not_normalizable",
                        derived_from=[f"observed:{index}:protocols:{protocol_index}"],
                    )
    for index, record, _field_provenance in parsed_paths:
        if index not in path_claim_ids or "protocol" not in record:
            continue
        raw_protocol = record["protocol"]
        normalized = _protocol(raw_protocol)
        if normalized is None:
            _v2_unknown(
                unknown, budget, f"unknown:path:{record['path_id']}:protocol",
                field="protocol", path_id=record["path_id"], value=raw_protocol,
                reason="protocol_label_not_normalizable",
                derived_from=[path_claim_ids[index]],
            )
            add_finding({
                "rule": "dq.unnormalized_path_protocol",
                "subject": record["path_id"],
                "statement": (
                    "the declared communication-path protocol is not an explicit "
                    "application-protocol id; its raw value is preserved and excluded "
                    "from curated protocol matching"
                ),
                "derived_from": [path_claim_ids[index]],
            })
        else:
            proto_scopes.append((
                f"path:{record['path_id']}", [path_claim_ids[index]], [normalized]
            ))
    proto_matched, proto_unknown = _match_protocol_posture(
        proto_scopes, kb, budget, emit_unknown=True
    )
    matched.extend(proto_matched)
    unknown.extend(proto_unknown)

    accepted_indexes = {index for index, _record in accepted_assets}
    for index, record, _extra, _field_provenance in parsed_assets:
        asset_id = record["asset_id"]
        if index not in accepted_indexes:
            continue
        asset_type = record.get("type")
        role = record.get("role")
        type_supported = asset_type in ASSET_TYPES if isinstance(asset_type, str) else False
        role_supported = role in ASSET_ROLES if isinstance(role, str) else False
        for optional_identity_field in ("hostname", "hardware_revision", "zone", "ip"):
            if _usable_text(record.get(optional_identity_field)) is None:
                reason = (
                    "not_declared_in_evidence"
                    if optional_identity_field not in record
                    else "absent_or_placeholder_in_evidence"
                )
                _v2_unknown(
                    unknown, budget, f"unknown:{index}:{optional_identity_field}",
                    asset_id=asset_id, field=optional_identity_field, reason=reason,
                )
        if "type" not in record or not type_supported:
            reason = "not_declared_in_evidence" if "type" not in record else "unsupported_asset_type"
            _v2_unknown(
                unknown, budget, f"unknown:{index}:type",
                asset_id=asset_id, field="type", value=asset_type, reason=reason,
                derived_from=[f"observed:{index}:type"] if "type" in record else [],
            )
            if "type" in record and not type_supported:
                add_finding({
                    "rule": "dq.unrecognized_asset_type",
                    "subject": asset_id,
                    "statement": "the declared asset type is not in the twin's closed asset-type vocabulary; the raw value is preserved",
                    "derived_from": [f"observed:{index}:type"],
                })
        if "role" not in record or not role_supported or role == "unknown":
            reason = "not_declared_in_evidence" if "role" not in record else (
                "declared_unknown" if role == "unknown" else "unsupported_asset_role"
            )
            _v2_unknown(
                unknown, budget, f"unknown:{index}:role",
                asset_id=asset_id, field="role", value=role, reason=reason,
                derived_from=[f"observed:{index}:role"] if "role" in record else [],
            )
            if "role" in record and not role_supported:
                add_finding({
                    "rule": "dq.unrecognized_asset_role",
                    "subject": asset_id,
                    "statement": "the declared asset role is not in the twin's closed asset-role vocabulary; the raw value is preserved",
                    "derived_from": [f"observed:{index}:role"],
                })
        if type_supported and role_supported and role != "unknown":
            compatible = ROLE_ASSET_TYPES.get(role) if isinstance(role, str) else None
            if compatible and asset_type not in compatible:
                _v2_unknown(
                    unknown, budget, f"unknown:{index}:role_type_compatibility",
                    asset_id=asset_id, field="role/type",
                    value={"role": role, "type": asset_type},
                    reason="role_type_incompatible",
                    derived_from=[f"observed:{index}:role", f"observed:{index}:type"],
                )
                add_finding({
                    "rule": "dq.role_type_incompatible",
                    "subject": asset_id,
                    "statement": (
                        f"declared role {role!r} is incompatible with declared type "
                        f"{asset_type!r}; neither value was rewritten"
                    ),
                    "derived_from": [f"observed:{index}:role", f"observed:{index}:type"],
                })

        if "process_function" not in record:
            _v2_unknown(
                unknown, budget, f"unknown:{index}:process_function",
                asset_id=asset_id, field="process_function", reason="not_declared_in_evidence",
            )
        elif record["process_function"].get("basis") == "unknown":
            _v2_unknown(
                unknown, budget, f"unknown:{index}:process_function",
                asset_id=asset_id, field="process_function",
                value=record["process_function"], reason="declared_basis_unknown",
                derived_from=[f"observed:{index}:process_function"],
            )
        elif record["process_function"].get("basis") == "inferred":
            add_finding({
                "rule": "dq.process_function_inferred",
                "subject": asset_id,
                "statement": "the source labels this process function as inferred, not a directly established process fact",
                "derived_from": [f"observed:{index}:process_function"],
            })
        if "criticality" not in record:
            _v2_unknown(
                unknown, budget, f"unknown:{index}:criticality",
                asset_id=asset_id, field="criticality", reason="not_declared_in_evidence",
            )
        elif record["criticality"].get("level") == "unknown":
            _v2_unknown(
                unknown, budget, f"unknown:{index}:criticality",
                asset_id=asset_id, field="criticality",
                value=record["criticality"], reason="declared_criticality_unknown",
                derived_from=[f"observed:{index}:criticality"],
            )
        elif record["criticality"].get("basis") == "inferred":
            add_finding({
                "rule": "dq.criticality_inferred",
                "subject": asset_id,
                "statement": "the source labels criticality as inferred; it is contextual model data, not a measured risk score",
                "derived_from": [f"observed:{index}:criticality"],
            })
        if "depends_on" not in record:
            _v2_unknown(
                unknown, budget, f"unknown:{index}:depends_on",
                asset_id=asset_id, field="depends_on", reason="not_declared_in_evidence",
            )
        else:
            for dep_pos, dependency in enumerate(record["depends_on"]):
                if dependency not in asset_ids:
                    _v2_unknown(
                        unknown, budget, f"unknown:{index}:depends_on:{dep_pos}",
                        asset_id=asset_id, field="depends_on", value=dependency,
                        reason="relationship_endpoint_not_in_inventory",
                        derived_from=[f"observed:{index}:depends_on"],
                    )
                    add_finding({
                        "rule": "dq.unresolved_dependency_endpoint",
                        "subject": f"{asset_id}:depends_on:{dep_pos}",
                        "asset_id": asset_id,
                        "target_id": dependency,
                        "statement": f"functional dependency target {dependency!r} is not declared as a unique asset in this inventory",
                        "derived_from": [f"observed:{index}:depends_on"],
                    })
        if "feedback_dependencies" not in record:
            _v2_unknown(
                unknown, budget, f"unknown:{index}:feedback_dependencies",
                asset_id=asset_id, field="feedback_dependencies",
                reason="not_declared_in_evidence",
            )

    if "communication_paths" not in document:
        _v2_unknown(
            unknown, budget, "unknown:file:communication_paths",
            subject="file", field="communication_paths",
            reason="not_declared_in_evidence",
        )
    for index, record, _field_provenance in parsed_paths:
        if index not in path_claim_ids:
            continue
        path_id = record["path_id"]
        for endpoint_field in ("source_asset_id", "destination_asset_id"):
            endpoint = record[endpoint_field]
            if endpoint not in asset_ids:
                _v2_unknown(
                    unknown, budget, f"unknown:path:{path_id}:{endpoint_field}",
                    path_id=path_id, field=endpoint_field, value=endpoint,
                    reason="relationship_endpoint_not_in_inventory",
                    derived_from=[path_claim_ids[index]],
                )
                add_finding({
                    "rule": "dq.unresolved_communication_endpoint",
                    "subject": f"{path_id}:{endpoint_field}",
                    "path_id": path_id,
                    "endpoint_field": endpoint_field,
                    "statement": f"communication path endpoint {endpoint!r} is not declared as a unique asset in this inventory",
                    "derived_from": [path_claim_ids[index]],
                })
        for optional_field in ("protocol", "transport", "port"):
            if optional_field not in record:
                _v2_unknown(
                    unknown, budget, f"unknown:path:{path_id}:{optional_field}",
                    path_id=path_id, field=optional_field,
                    reason="not_declared_in_evidence",
                    derived_from=[path_claim_ids[index]],
                )

    base_unknown = _unknown_claims(accepted_assets, declared, budget)
    unknown = base_unknown + unknown
    inferred = _data_quality_claims(
        accepted_assets, declared, findings, budget,
        known_asset_fields=_V2_ASSET_FIELDS,
    )
    total_records = len(document["assets"]) + len(document.get("communication_paths", []))
    records_fully_claimed = len(accepted_assets) + accepted_path_count
    budget_block = budget.block(total_records, records_fully_claimed)
    if budget.exceeded:
        budget.claims_built += 1
        budget_block["intermediate_claims_built"] = budget.claims_built
        inferred.append(_budget_finding(budget, budget_block))

    return _result_envelope(
        "asset-inventory-json",
        dict(_provenance(path, digest, size), declared=dict(declared)),
        observed,
        matched,
        inferred,
        unknown,
        (len(observed), len(matched), len(inferred), len(unknown)),
        max_claims,
        {
            "inventory_schema": INVENTORY_SCHEMA_TAG_V2,
            "max_inventory_assets": _MAX_INVENTORY_ASSETS,
            "max_communication_paths": _MAX_COMMUNICATION_PATHS,
            "max_dependencies_per_asset": _MAX_DEPENDENCIES_PER_ASSET,
            "max_dependency_edges": _MAX_DEPENDENCY_EDGES,
            "max_protocols_per_asset": _MAX_PROTOCOLS_PER_ASSET,
            "max_document_depth": _MAX_DOCUMENT_DEPTH,
            "max_input_bytes": _telemetry._MAX_BYTES,
        },
        budget_block,
        claim_class=claim_class,
        claim_offset=claim_offset,
        max_output_bytes=max_output_bytes,
    )


def _read_jsonl_from_text(
    text: str,
    normalizer: Callable[[dict[str, Any]], dict[str, Any] | None],
) -> list[tuple[int, dict[str, Any]]]:
    """Parse newline-delimited JSON from the single-acquired buffer.

    This is the bounded telemetry JSONL loop consuming the already-acquired
    text instead of re-reading the file; the normalizers, the textual depth
    guard, the message texts and the event cap are the telemetry module's
    own, so behavior is identical to ``read_suricata_eve``/``read_zeek_json``
    while the digest provably covers the same bytes that are parsed here.
    """
    result: list[tuple[int, dict[str, Any]]] = []
    for line_no, line in enumerate(io.StringIO(text), 1):
        if not line.strip():
            continue
        try:
            _reject_deep_nesting(line)
            record = json.loads(line, object_pairs_hook=_reject_duplicate_json_keys)
        except (json.JSONDecodeError, RecursionError) as exc:
            detail = exc.msg if isinstance(exc, json.JSONDecodeError) else "document nested too deeply"
            raise EvidenceIngestionError(
                f"telemetry line {line_no}: invalid JSON: {detail}"
            ) from exc
        except ValueError as exc:
            # Explicit depth-guard rejection (fail closed, platform-independent).
            raise EvidenceIngestionError(
                f"telemetry line {line_no}: invalid JSON: {exc}"
            ) from exc
        if not isinstance(record, dict):
            raise EvidenceIngestionError(
                f"telemetry line {line_no}: record must be an object"
            )
        try:
            normalized = normalizer(record)
        except ValueError as exc:
            raise EvidenceIngestionError(f"telemetry line {line_no}: {exc}") from exc
        if normalized is not None:
            result.append((line_no, normalized))
            if len(result) > _telemetry._MAX_EVENTS:
                raise EvidenceIngestionError(
                    f"telemetry exceeds {_telemetry._MAX_EVENTS} normalized events"
                )
    return result


def ingest_inventory_file(
    path: str | Path,
    kb: KnowledgeBase,
    *,
    max_claims: int = _DEFAULT_MAX_CLAIMS,
    claim_class: str = "all",
    claim_offset: int = 0,
    max_output_bytes: int | None = None,
    expected_file_identity: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Ingest one operator-supplied asset inventory (htm.asset-inventory/1)."""
    if not isinstance(max_claims, int) or isinstance(max_claims, bool) or max_claims < 1:
        raise EvidenceIngestionError("max_claims must be a positive integer")
    _validate_emission_request(claim_class, claim_offset)
    digest, size, text = _acquire_input(
        Path(path), expected_file_identity=expected_file_identity
    )
    document = _parse_inventory_document(text)
    if document["schema"] == INVENTORY_SCHEMA_TAG_V2:
        _v2_validate_inventory_metadata(document)
    collection = document.get("collection") or {}
    if collection.get("method") is not None and not isinstance(collection["method"], str):
        raise EvidenceIngestionError("collection.method must be a string when present")
    if collection.get("source_system") is not None and not isinstance(
        collection["source_system"], str
    ):
        raise EvidenceIngestionError(
            "collection.source_system must be a string when present"
        )
    declared: dict[str, Any] = {
        "generated_at": _timestamp_provenance(document.get("generated_at")),
        "collection.method": {"declared": collection.get("method")},
        "collection.source_system": {"declared": collection.get("source_system")},
        "collection.collected_at": _timestamp_provenance(collection.get("collected_at")),
    }
    if document["schema"] == INVENTORY_SCHEMA_TAG_V2:
        return _v2_ingest_inventory(
            document, Path(path), digest, size, kb, declared,
            max_claims=max_claims, claim_class=claim_class,
            claim_offset=claim_offset, max_output_bytes=max_output_bytes,
        )
    # Structural validation of every asset happens before any budgeted
    # stage: a malformed record anywhere must fail the whole ingestion
    # (fail closed), never yield a budget-truncated partial result.
    parsed_assets: list[tuple[int, dict[str, Any], dict[str, Any]]] = []
    for index, record in enumerate(document["assets"]):
        normalized, extra = _parse_asset(record, index)
        parsed_assets.append((index, normalized, extra))
    provenance = _provenance(Path(path), digest, size)
    provenance["declared"] = declared

    budget = _AnalysisBudget(_MAX_MATCHING_EVALUATIONS, _MAX_INTERMEDIATE_CLAIMS)
    findings: list[Mapping[str, Any]] = []
    observed: list[dict[str, Any]] = []
    # Per-asset metadata collected in the same single pass that builds the
    # observed claims: (index, record, identity claim ids, protocol claim
    # ids, distinct protocol labels). Keeping them here removes the
    # quadratic rescans of the observed list from matching.
    asset_meta: list[tuple[int, Mapping[str, Any], list[str], list[str], list[str]]] = []
    for index, record, extra in parsed_assets:
        batch = _observed_asset_claims(record, extra, index, findings, budget)
        if batch is None:
            # The budget ran out mid-asset: the partial batch and its
            # findings were discarded (all-or-nothing per asset), so a
            # rejected asset leaves no claims behind.
            budget.observed_complete = False
            break
        observed.extend(batch)
        asset_meta.append((
            index,
            record,
            [c["claim_id"] for c in batch if c["field"] in _IDENTITY_CLAIM_FIELDS],
            [c["claim_id"] for c in batch if "normalized_protocol" in c],
            _distinct_protocol_items(
                c["normalized_protocol"] for c in batch
                if "normalized_protocol" in c
            ),
        ))
    records_fully_claimed = len(asset_meta)

    matched: list[dict[str, Any]] = []
    _match_cve_candidates(asset_meta, kb, budget, matched)
    proto_scopes = [
        (f"asset:{record['asset_id']}", protocol_claim_ids, labels)
        for _index, record, _ids, protocol_claim_ids, labels in asset_meta
        if labels
    ]
    proto_matched, _proto_unknown = _match_protocol_posture(
        proto_scopes, kb, budget, emit_unknown=False
    )
    matched.extend(proto_matched)

    inferred = _data_quality_claims(
        [(index, record) for index, record, _ids, _pc, _labels in asset_meta],
        declared,
        findings,
        budget,
    )
    unknown = _unknown_claims(
        [(index, record) for index, record, _ids, _pc, _labels in asset_meta],
        declared,
        budget,
    )

    budget_block = budget.block(len(document["assets"]), records_fully_claimed)
    if budget.exceeded:
        # The visibility marker is always built, even when the memory budget
        # refused other claims; it is counted honestly in claims_built (and
        # therefore in intermediate_claims_built, hence the increment above).
        budget.claims_built += 1
        budget_block["intermediate_claims_built"] = budget.claims_built
        inferred.append(_budget_finding(budget, budget_block))

    return _result_envelope(
        "asset-inventory-json",
        provenance,
        observed,
        matched,
        inferred,
        unknown,
        (len(observed), len(matched), len(inferred), len(unknown)),
        max_claims,
        {
            "max_inventory_assets": _MAX_INVENTORY_ASSETS,
            "max_document_depth": _MAX_DOCUMENT_DEPTH,
            "max_input_bytes": _telemetry._MAX_BYTES,
        },
        budget_block,
        claim_class=claim_class,
        claim_offset=claim_offset,
        max_output_bytes=max_output_bytes,
    )


def ingest_flow_file(
    path: str | Path,
    kb: KnowledgeBase,
    evidence_format: str,
    *,
    max_claims: int = _DEFAULT_MAX_CLAIMS,
    claim_class: str = "all",
    claim_offset: int = 0,
    max_output_bytes: int | None = None,
    expected_file_identity: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Ingest a normalized flow/event export via the existing telemetry normalizers.

    The Suricata EVE and Zeek JSON normalizers, byte/event/depth limits and
    fail-closed rejection behavior are reused unchanged from
    ``engine.agent.telemetry``; the JSONL loop consumes the single-acquired
    buffer, so the provenance digest provably covers the same bytes that
    were parsed. No second parser is introduced here.
    """
    if not isinstance(max_claims, int) or isinstance(max_claims, bool) or max_claims < 1:
        raise EvidenceIngestionError("max_claims must be a positive integer")
    _validate_emission_request(claim_class, claim_offset)
    if evidence_format not in ("suricata-eve", "zeek-json"):
        raise EvidenceIngestionError(
            "evidence_format must be one of: " + ", ".join(SUPPORTED_FORMATS)
        )
    digest, size, text = _acquire_input(
        Path(path), expected_file_identity=expected_file_identity
    )
    normalizer = normalize_suricata if evidence_format == "suricata-eve" else normalize_zeek
    events = _read_jsonl_from_text(text, normalizer)
    provenance = _provenance(Path(path), digest, size)
    provenance["declared"] = {
        "record_count": len(events),
        "declared_timestamps": "preserved per event when present in the export",
    }

    budget = _AnalysisBudget(_MAX_MATCHING_EVALUATIONS, _MAX_INTERMEDIATE_CLAIMS)
    observed: list[dict[str, Any]] = []
    flow_protocols: dict[str, list[str]] = {}
    for line_no, event in events:
        if not budget.room_for(1):
            budget.observed_complete = False
            break
        observed.append(_claim(
            f"observed:event:{line_no}",
            record_line=line_no,
            event=event.get("event"),
            source_format=event.get("source_format"),
            fields={
                key: value for key, value in event.items()
                if key not in ("event", "source_format")
            },
        ))
        protocol = event.get("protocol")
        # Telemetry events already carry normalized application-protocol ids;
        # the telemetry normalizer is applied once more as a guard so only
        # explicit protocol labels reach the knowledge layer.
        if isinstance(protocol, str) and _protocol(protocol) is not None:
            flow_protocols.setdefault(protocol, []).append(f"observed:event:{line_no}")
    records_fully_claimed = len(observed)

    scopes = [
        (f"flow:{protocol}", flow_protocols[protocol], [protocol])
        for protocol in sorted(flow_protocols)
    ]
    matched, unknown = _match_protocol_posture(scopes, kb, budget, emit_unknown=True)

    inferred: list[dict[str, Any]] = []
    budget_block = budget.block(len(events), records_fully_claimed)
    if budget.exceeded:
        budget.claims_built += 1
        budget_block["intermediate_claims_built"] = budget.claims_built
        inferred.append(_budget_finding(budget, budget_block))

    return _result_envelope(
        evidence_format,
        provenance,
        observed,
        matched,
        inferred,
        unknown,
        (len(observed), len(matched), len(inferred), len(unknown)),
        max_claims,
        {"max_events": "inherited from engine.agent.telemetry"},
        budget_block,
        claim_class=claim_class,
        claim_offset=claim_offset,
        max_output_bytes=max_output_bytes,
    )


_TEXT_EVIDENCE_PARSERS = {
    "syslog-text": parse_syslog_text,
    "windows-evtx-json": parse_windows_evtx_json,
    "database-dump-sql": parse_database_dump_sql,
    "database-select-export": parse_database_select_export,
}


def ingest_text_evidence_file(
    path: str | Path,
    kb: KnowledgeBase,
    evidence_format: str,
    *,
    max_claims: int = _DEFAULT_MAX_CLAIMS,
    claim_class: str = "all",
    claim_offset: int = 0,
    max_output_bytes: int | None = None,
    expected_file_identity: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Ingest one operator-exported text evidence file (log, dump or export).

    Parsing is offline, bounded and fail-closed. No knowledge matching runs
    on these formats: a product, vendor or version-looking string in a log
    line or dump never becomes a matched or vulnerable claim, and the
    envelope reports one explicit applicability unknown per file instead.
    The ``kb`` parameter is accepted for dispatcher signature uniformity and
    is deliberately unused here.
    """
    parser = _TEXT_EVIDENCE_PARSERS.get(evidence_format)
    if parser is None:
        raise EvidenceIngestionError(
            "evidence_format must be one of: " + ", ".join(SUPPORTED_FORMATS)
        )
    if not isinstance(max_claims, int) or isinstance(max_claims, bool) or max_claims < 1:
        raise EvidenceIngestionError("max_claims must be a positive integer")
    _validate_emission_request(claim_class, claim_offset)
    digest, size, text = _acquire_input(
        Path(path), expected_file_identity=expected_file_identity
    )
    try:
        parsed = parser(text, max_records=_TEXT_EVIDENCE_MAX_RECORDS)
    except TextEvidenceError as exc:
        raise EvidenceIngestionError(str(exc)) from exc
    provenance = _provenance(Path(path), digest, size)
    provenance["declared"] = parsed["declared"]
    budget = _AnalysisBudget(_MAX_MATCHING_EVALUATIONS, _MAX_INTERMEDIATE_CLAIMS)
    budget_block = budget.block(
        int(parsed["declared"].get("record_count", 0)), len(parsed["observed"])
    )
    return _result_envelope(
        evidence_format,
        provenance,
        parsed["observed"],
        parsed["matched"],
        parsed["inferred"],
        parsed["unknown"],
        (len(parsed["observed"]), 0, len(parsed["inferred"]), len(parsed["unknown"])),
        max_claims,
        {
            "max_records": _TEXT_EVIDENCE_MAX_RECORDS,
            "max_bytes": _telemetry._MAX_BYTES,
        },
        budget_block,
        claim_class=claim_class,
        claim_offset=claim_offset,
        max_output_bytes=max_output_bytes,
    )


def _validate_emission_request(claim_class: str, claim_offset: int) -> None:
    """Fail closed on emission requests this module cannot honor exactly."""
    if claim_class not in ("all",) + _EMISSION_CLASSES:
        raise EvidenceIngestionError(
            "claim_class must be one of: all, " + ", ".join(_EMISSION_CLASSES)
        )
    if isinstance(claim_offset, bool) or not isinstance(claim_offset, int) or claim_offset < 0:
        raise EvidenceIngestionError("claim_offset must be a non-negative integer")
    if claim_class == "all" and claim_offset != 0:
        raise EvidenceIngestionError(
            "claim_offset applies only when claim_class names a single class"
        )


def _emission_plan(
    class_sizes: Mapping[str, int],
    max_claims: int,
    claim_class: str,
    claim_offset: int,
) -> tuple[dict[str, int], int | None, int]:
    """Compute the per-class emitted counts and the paging cursor.

    ``all`` mode: every non-empty class first reserves a representative
    slice (``_REPRESENTATIVE_CLAIMS_PER_CLASS``, scaled down when the whole
    budget is smaller), then the remaining budget is distributed in the
    fixed class order exactly as before. Filtering by one class makes that
    class the emission priority — with ``claim_offset`` it pages through
    the class — so matched/unknown claims stay retrievable even when the
    observed claims of a large inventory vastly outnumber ``max_claims``.
    With fewer requested claims than there are non-empty classes, the
    scaled reservation reaches zero and the fixed class order takes the
    whole budget, so per-class representatives cannot be guaranteed below
    one claim per non-empty class; ``truncated`` reports the cut.
    Returns (emitted per class, next page offset or None, reservation used).
    """
    emitted = {name: 0 for name in _EMISSION_CLASSES}
    if claim_class == "all":
        non_empty = [name for name in _EMISSION_CLASSES if class_sizes[name] > 0]
        reservation = 0
        used = 0
        if non_empty:
            pool = min(max_claims, _REPRESENTATIVE_CLAIMS_PER_CLASS * len(non_empty))
            reservation = pool // len(non_empty)
            for name in non_empty:
                emitted[name] = min(reservation, class_sizes[name])
                used += emitted[name]
        remaining = max_claims - used
        for name in _EMISSION_CLASSES:
            extra_take = min(remaining, class_sizes[name] - emitted[name])
            emitted[name] += extra_take
            remaining -= extra_take
        return emitted, None, reservation
    available = max(0, class_sizes[claim_class] - claim_offset)
    emitted[claim_class] = min(max_claims, available)
    remaining = max_claims - emitted[claim_class]
    for name in _EMISSION_CLASSES:
        if name == claim_class:
            continue
        emitted[name] = min(remaining, class_sizes[name])
        remaining -= emitted[name]
    reached = claim_offset + emitted[claim_class]
    next_offset = reached if reached < class_sizes[claim_class] else None
    return emitted, next_offset, 0


def _encoded_size(envelope: Mapping[str, Any]) -> int:
    return len(json.dumps(envelope, ensure_ascii=False, allow_nan=False).encode("utf-8"))


def _settled_transport_size(envelope: dict[str, Any]) -> int:
    """Write the exact serialized length into ``transport.serialized_bytes``.

    The final byte count cannot be measured in one pass: writing the
    count in place of the ``0`` placeholder changes the encoded length by
    the decimal width of the count minus one byte, which changes the
    count that must be written. The assignment is therefore repeated to a
    fixed point; the value only ever grows with its own decimal width, so
    this converges in a few iterations, and the iteration cap turns a
    hypothetical divergence into a fail-closed error. Fitting decisions
    compare this settled size against ``max_output_bytes``, so a response
    that passes the fit cannot overflow when the field is written, and
    ``serialized_bytes`` always equals the final encoded length.
    """
    for _ in range(10):
        size = _encoded_size(envelope)
        if envelope["transport"]["serialized_bytes"] == size:
            return size
        envelope["transport"]["serialized_bytes"] = size
    raise EvidenceIngestionError(
        "transport.serialized_bytes did not converge to a fixed point"
    )


def _fit_transport_budget(
    envelope: dict[str, Any],
    class_sizes: Mapping[str, int],
    claim_class: str,
    claim_offset: int,
) -> None:
    """Drop emitted claims until the serialized result fits the byte budget.

    Emission truncation by claim count cannot know how many bytes a claim
    serializes to, and a single large claim (or many medium ones) could
    still overflow a consumer's output limit. This pass drops emitted
    claims deterministically — halving the first non-empty class in the
    order observed, inferred, matched, unknown per iteration, i.e. the
    abundant observed class and the re-derivable data-quality findings are
    given up first while knowledge matches and unknown gaps are kept
    longest (both remain retrievable via ``claim_class`` paging) — until
    the envelope fits, updating every visibility counter in lockstep. The
    measured size is the settled one that already includes the final
    ``transport.serialized_bytes`` value (see ``_settled_transport_size``),
    so a response that fits here cannot overflow once the field is
    written. If even an empty result cannot fit, the request fails
    closed.
    """
    claims = envelope["claims"]
    while True:
        size = _settled_transport_size(envelope)
        if size <= envelope["transport"]["max_output_bytes"]:
            return
        victim = next(
            (name for name in ("observed", "inferred", "matched", "unknown")
             if claims[name]),
            None,
        )
        if victim is None:
            raise EvidenceIngestionError(
                "max_output_bytes is below the fixed result overhead "
                f"({size} bytes); no emitted claim remains to drop"
            )
        per_claim = size / max(1, sum(len(items) for items in claims.values()))
        over = size - envelope["transport"]["max_output_bytes"]
        estimated = int(over / per_claim) + 1 if per_claim > 0 else 1
        keep = max(0, len(claims[victim]) - max(1, min(len(claims[victim]), estimated)))
        envelope["transport"]["claims_dropped_for_transport"] += len(claims[victim]) - keep
        claims[victim] = claims[victim][:keep]
        envelope["transport"]["truncated"] = True
        envelope["emission"]["emitted_per_class"] = {
            name: len(claims[name]) for name in _EMISSION_CLASSES
        }
        envelope["counts"]["emitted"] = sum(len(claims[name]) for name in _EMISSION_CLASSES)
        envelope["truncated"] = any(
            len(claims[name]) < class_sizes[name] for name in _EMISSION_CLASSES
        )
        if claim_class != "all":
            reached = claim_offset + len(claims[claim_class])
            envelope["emission"]["next_offset"] = (
                reached if reached < class_sizes[claim_class] else None
            )


def _result_envelope(
    evidence_format: str,
    provenance: dict[str, Any],
    observed: list[dict[str, Any]],
    matched: list[dict[str, Any]],
    inferred: list[dict[str, Any]],
    unknown: list[dict[str, Any]],
    totals: tuple[int, int, int, int],
    max_claims: int,
    limits: dict[str, Any],
    analysis_budget: dict[str, Any],
    *,
    claim_class: str = "all",
    claim_offset: int = 0,
    max_output_bytes: int | None = None,
) -> dict[str, Any]:
    """Assemble the claim-typed result with bounded, paged emission.

    Emission truncation by claim count never lets one class starve the
    others (see ``_emission_plan``) and is always flagged; counts always
    report the totals of the claims actually built. ``analysis_complete``
    is false and the ``analysis_budget`` block explains exactly which work
    was skipped whenever the analysis budget truncated matching or memory,
    so a truncated evaluation is never mistaken for a complete one. When
    ``max_output_bytes`` is set the serialized result is additionally
    fitted to that transport budget (see ``_fit_transport_budget``).
    ``transport.serialized_bytes`` always equals the exact encoded length
    of the returned envelope, so consumers can rely on it as the size of
    the response they receive.
    """
    _validate_emission_request(claim_class, claim_offset)
    class_lists = {
        "observed": observed, "matched": matched,
        "inferred": inferred, "unknown": unknown,
    }
    class_sizes = {
        name: totals[index] for index, name in enumerate(_EMISSION_CLASSES)
    }
    emitted, next_offset, reservation = _emission_plan(
        class_sizes, max_claims, claim_class, claim_offset
    )
    claims: dict[str, list[dict[str, Any]]] = {}
    for name in _EMISSION_CLASSES:
        start = claim_offset if (claim_class != "all" and name == claim_class) else 0
        claims[name] = class_lists[name][start:start + emitted[name]]
    envelope: dict[str, Any] = {
        "status": "ingested",
        "format": evidence_format,
        "parser": provenance["parser"],
        "provenance": provenance,
        "claims": claims,
        "counts": {
            "observed": totals[0],
            "matched": totals[1],
            "inferred": totals[2],
            "unknown": totals[3],
            "emitted": sum(len(claims[name]) for name in _EMISSION_CLASSES),
        },
        "truncated": any(
            len(claims[name]) < class_sizes[name] for name in _EMISSION_CLASSES
        ),
        "emission": {
            "claim_class": claim_class,
            "claim_offset": claim_offset if claim_class != "all" else 0,
            "representatives_per_class": reservation,
            "emitted_per_class": {
                name: len(claims[name]) for name in _EMISSION_CLASSES
            },
            "next_offset": next_offset,
        },
        "analysis_complete": not analysis_budget["exceeded"],
        "analysis_budget": analysis_budget,
        "limits": limits,
        "max_claims": max_claims,
        "transport": {
            "max_output_bytes": max_output_bytes,
            "serialized_bytes": 0,
            "claims_dropped_for_transport": 0,
            "truncated": False,
        },
        "evidence_semantics": (
            "observed claims are copied from the supplied file; matched claims are "
            "curated project knowledge applied by a deterministic matcher and are "
            "not observations of an environment; inferred claims come from explicit "
            "data-quality rules; unknown claims record what the evidence did not "
            "declare; analysis budgets bound matching work and intermediate memory, "
            "any truncation is flagged via analysis_complete, truncated and the "
            "transport/emission blocks, and every class stays retrievable by paging "
            "with claim_class and claim_offset"
        ),
    }
    if max_output_bytes is not None:
        _fit_transport_budget(envelope, class_sizes, claim_class, claim_offset)
        # The fit loop returns with the settled value already in place.
    else:
        _settled_transport_size(envelope)
    return envelope


def ingest_nmap_xml_file(
    path: str | Path,
    kb: KnowledgeBase,
    *,
    max_claims: int = _DEFAULT_MAX_CLAIMS,
    claim_class: str = "all",
    claim_offset: int = 0,
    max_output_bytes: int | None = None,
    expected_file_identity: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Import Nmap XML as offline observations; never evaluates vulnerabilities."""
    del kb  # This importer deliberately performs no knowledge matching.
    if not isinstance(max_claims, int) or isinstance(max_claims, bool) or max_claims < 1:
        raise EvidenceIngestionError("max_claims must be a positive integer")
    _validate_emission_request(claim_class, claim_offset)
    digest, size, text = _acquire_input(
        Path(path), expected_file_identity=expected_file_identity
    )
    try:
        parsed = parse_nmap_xml(text)
    except NmapXmlError as exc:
        raise EvidenceIngestionError(str(exc)) from exc

    provenance = _provenance(Path(path), digest, size)
    provenance["declared"] = {
        "scanner": parsed["scanner"],
        "scanner_version": parsed["scanner_version"],
        "host_count": parsed["host_count"],
        "port_count": parsed["port_count"],
    }
    budget = _AnalysisBudget(_MAX_MATCHING_EVALUATIONS, _MAX_INTERMEDIATE_CLAIMS)
    observed: list[dict[str, Any]] = []
    records_claimed = 0
    for host_index, host in enumerate(parsed["hosts"]):
        port_records = host.pop("ports", [])
        host_claim = _claim(
            f"observed:nmap:host:{host_index}",
            record_index=host_index,
            source_format="nmap-xml",
            observation_type="host",
            value=host,
        )
        if not budget.try_claim():
            budget.observed_complete = False
            break
        observed.append(host_claim)
        records_claimed += 1
        addresses = host.get("addresses", [])
        for port_index, port in enumerate(port_records):
            if not budget.try_claim():
                budget.observed_complete = False
                break
            observed.append(_claim(
                f"observed:nmap:host:{host_index}:port:{port_index}",
                record_index=host_index,
                source_format="nmap-xml",
                observation_type="port_service",
                subject={"host_index": host_index, "addresses": addresses},
                value=port,
            ))
        if not budget.observed_complete:
            break

    unknown: list[dict[str, Any]] = []
    if budget.try_claim():
        unknown.append(_claim(
            "unknown:nmap:vulnerability-applicability",
            subject="file",
            status="not_assessed",
            reason=(
                "Nmap XML host and service observations are imported as supplied; "
                "this adapter does not evaluate CVE applicability."
            ),
            derived_from=[],
        ))
    budget_block = budget.block(parsed["host_count"], records_claimed)
    inferred: list[dict[str, Any]] = []
    if budget.exceeded and budget.try_claim():
        budget_block = budget.block(parsed["host_count"], records_claimed)
        inferred.append(_budget_finding(budget, budget_block))
        budget_block = budget.block(parsed["host_count"], records_claimed)

    return _result_envelope(
        "nmap-xml",
        provenance,
        observed,
        [],
        inferred,
        unknown,
        (len(observed), 0, len(inferred), len(unknown)),
        max_claims,
        parsed["limits"],
        budget_block,
        claim_class=claim_class,
        claim_offset=claim_offset,
        max_output_bytes=max_output_bytes,
    )


def ingest_evidence_file(
    path: str | Path,
    evidence_format: str,
    kb: KnowledgeBase,
    *,
    max_claims: int = _DEFAULT_MAX_CLAIMS,
    claim_class: str = "all",
    claim_offset: int = 0,
    max_output_bytes: int | None = None,
    expected_file_identity: tuple[int, int] | None = None,
) -> dict[str, Any]:
    """Ingest one operator-supplied evidence file in a supported format."""
    if evidence_format not in SUPPORTED_FORMATS:
        raise EvidenceIngestionError(
            "evidence_format must be one of: " + ", ".join(SUPPORTED_FORMATS)
        )
    if evidence_format == "asset-inventory-json":
        return ingest_inventory_file(
            path, kb, max_claims=max_claims, claim_class=claim_class,
            claim_offset=claim_offset, max_output_bytes=max_output_bytes,
            expected_file_identity=expected_file_identity,
        )
    if evidence_format in ("suricata-eve", "zeek-json"):
        return ingest_flow_file(
            path, kb, evidence_format, max_claims=max_claims,
            claim_class=claim_class, claim_offset=claim_offset,
            max_output_bytes=max_output_bytes,
            expected_file_identity=expected_file_identity,
        )
    if evidence_format == "nmap-xml":
        return ingest_nmap_xml_file(
            path, kb, max_claims=max_claims, claim_class=claim_class,
            claim_offset=claim_offset, max_output_bytes=max_output_bytes,
            expected_file_identity=expected_file_identity,
        )
    if evidence_format in ("osv", "sbom", "wazuh"):
        from engine.ingest.p1_adapters import (
            P1ImportError,
            import_osv,
            import_sbom,
            import_wazuh,
        )
        try:
            importer = {"osv": import_osv, "sbom": import_sbom, "wazuh": import_wazuh}[evidence_format]
            return importer(
                path,
                max_claims=max_claims,
                max_output_bytes=max_output_bytes,
            )
        except P1ImportError as exc:
            raise EvidenceIngestionError(str(exc)) from exc
    return ingest_text_evidence_file(
        path, kb, evidence_format, max_claims=max_claims,
        claim_class=claim_class, claim_offset=claim_offset,
        max_output_bytes=max_output_bytes,
        expected_file_identity=expected_file_identity,
    )


def evaluate_inventory_identity(
    record: Mapping[str, Any],
    criteria: Mapping[str, Any],
) -> dict[str, Any]:
    """Expose the canonical single-criteria evaluation for tests/reviewers.

    This is a thin adapter over ``evaluate_applicability`` using the same
    identity mapping the ingestion matches with; it never infers identity.
    """
    result = evaluate_applicability(_identity_mapping(record), criteria)
    return {"verdict": result.status.value, "reason": result.reason}
def _v2_validate_datetime(value: Any, context: str) -> str:
    """Require a valid RFC 3339 timestamp, including an explicit UTC offset."""
    if not isinstance(value, str) or _RFC3339_DATETIME.fullmatch(value) is None:
        raise EvidenceIngestionError(
            f"{context}: must be an RFC 3339 date-time with an explicit UTC offset"
        )
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    # RFC 3339 allows 1..n fractional-second digits. Python 3.10's
    # fromisoformat only accepts exactly 3 or 6 digits while 3.11+ pads or
    # truncates to microseconds, so normalize the fraction here and keep
    # acceptance identical on every supported interpreter.
    fraction = _RFC3339_FRACTION.search(candidate)
    if fraction is not None:
        digits = (fraction.group(1) + "000000")[:6]
        candidate = (
            candidate[: fraction.start()]
            + "."
            + digits
            + candidate[fraction.end() :]
        )
    try:
        datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise EvidenceIngestionError(
            f"{context}: must be a valid RFC 3339 calendar date and time"
        ) from exc
    return value


def _v2_validate_inventory_metadata(document: Mapping[str, Any]) -> None:
    """Enforce V2 metadata constraints without tightening the legacy V1 contract."""
    if "generated_at" in document:
        _v2_validate_datetime(document["generated_at"], "generated_at")

    if "collection" not in document:
        return
    collection = document["collection"]
    if not isinstance(collection, dict):
        raise EvidenceIngestionError("collection must be an object when present")

    for field, maximum in (("method", 128), ("source_system", 256)):
        if field not in collection:
            continue
        value = collection[field]
        if not isinstance(value, str) or not value or len(value) > maximum:
            raise EvidenceIngestionError(
                f"collection.{field} must be a non-empty string of at most {maximum} characters"
            )
    if "collected_at" in collection:
        _v2_validate_datetime(collection["collected_at"], "collection.collected_at")


def _v2_field_provenance(value: Any, context: str) -> dict[str, Any]:
    """Validate one field-level provenance assertion without authenticating it."""
    if not isinstance(value, dict):
        raise EvidenceIngestionError(f"{context}: field provenance must be an object")
    required = {"basis", "source_ref"}
    allowed = required | {"method", "collected_at", "confidence"}
    missing = sorted(required - set(value))
    unknown = sorted(set(value) - allowed)
    if missing or unknown:
        raise EvidenceIngestionError(
            f"{context}: provenance keys must contain {sorted(required)} only plus "
            f"optional method/collected_at/confidence; missing={missing}, unknown={unknown}"
        )
    basis = value.get("basis")
    allowed_bases = {
        "operator_declared", "source_documented", "passive_capture", "read_only_export"
    }
    if not isinstance(basis, str) or basis not in allowed_bases:
        raise EvidenceIngestionError(f"{context}.basis: unsupported provenance basis")
    source_ref = value.get("source_ref")
    if (
        not isinstance(source_ref, str) or not source_ref.strip()
        or len(source_ref) > _MAX_FIELD_SOURCE_REF_CHARS
    ):
        raise EvidenceIngestionError(
            f"{context}.source_ref: must be a non-empty string of at most "
            f"{_MAX_FIELD_SOURCE_REF_CHARS} characters"
        )
    normalized = {"basis": basis, "source_ref": source_ref}
    if "method" in value:
        method = value["method"]
        if not isinstance(method, str) or not method.strip() or len(method) > 128:
            raise EvidenceIngestionError(
                f"{context}.method: must be a non-empty string of at most 128 characters"
            )
        normalized["method"] = method
    if "collected_at" in value:
        normalized["collected_at"] = _v2_validate_datetime(
            value["collected_at"], f"{context}.collected_at"
        )
    if "confidence" in value:
        confidence = value["confidence"]
        if not isinstance(confidence, str) or confidence not in _CONFIDENCE_LEVELS:
            raise EvidenceIngestionError(
                f"{context}.confidence: must be high, medium or low"
            )
        normalized["confidence"] = confidence
    return normalized


def _v2_validate_field_provenance(
    record: Mapping[str, Any],
    recognized_fields: frozenset[str],
    context: str,
) -> dict[str, dict[str, Any]]:
    raw = record.get("field_provenance")
    if not isinstance(raw, dict):
        raise EvidenceIngestionError(f"{context}.field_provenance: required object")
    declared = set(record) & set(recognized_fields)
    supplied = set(raw)
    missing = sorted(declared - supplied)
    orphaned = sorted(supplied - declared)
    if missing or orphaned:
        raise EvidenceIngestionError(
            f"{context}.field_provenance keys must exactly match declared recognized fields; "
            f"missing={missing}, orphaned={orphaned}"
        )
    return {
        field: _v2_field_provenance(raw[field], f"{context}.field_provenance.{field}")
        for field in sorted(supplied)
    }


def _v2_string_list(
    value: Any,
    context: str,
    *,
    maximum: int,
    max_length: int = 128,
) -> list[str]:
    if not isinstance(value, list):
        raise EvidenceIngestionError(f"{context}: must be a list")
    if len(value) > maximum:
        raise EvidenceIngestionError(f"{context}: exceeds {maximum} entries")
    seen: set[str] = set()
    normalized: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, str) or len(item) > max_length or not item.strip():
            raise EvidenceIngestionError(
                f"{context}[{index}]: must be a non-empty string of at most {max_length} characters"
            )
        if item in seen:
            raise EvidenceIngestionError(f"{context}[{index}]: duplicate value {item!r}")
        seen.add(item)
        normalized.append(item)
    return normalized



# ---------------------------------------------------------------------------
# Shared V2 inventory-contract validation (public, no-LLM, no-network)
# ---------------------------------------------------------------------------


def _module_check() -> None:  # pragma: no cover - import health probe
    return None


def validate_asset_inventory_v2_document(
    document: Mapping[str, Any],
) -> tuple[
    list[dict[str, Any]],
    list[dict[str, Any]],
    list[dict[str, dict[str, Any]]],
    list[dict[str, dict[str, Any]]],
]:
    """Validate one ``htm.asset-inventory/2`` document against the source contract.

    This is the single shared implementation of the V2 contract rules,
    extracted from the ingestor so downstream consumers (the universal
    asset adapter) validate exactly what ``ingest_inventory_file`` would
    validate — no second, divergent copy of the rules. It enforces the
    V2 top-level shape, per-asset validation (including mandatory
    field-provenance with the exact declared/recognized-fields match),
    per-path validation, resource limits and the dependency graph rules.

    Returns ``(assets, paths, asset_provenance, path_provenance)`` where
    ``assets`` and ``paths`` are the validated records (with normalized
    ``field_provenance``), and the provenance lists align by index.

    Raises :class:`EvidenceIngestionError` on any contract violation
    (fail closed). V1 documents are rejected: synthesizing the mandatory
    V2 field provenance for a V1 document would fabricate provenance the
    operator never declared.
    """
    if not isinstance(document, Mapping):
        raise EvidenceIngestionError("inventory document: must be a mapping")
    if document.get("schema") != INVENTORY_SCHEMA_TAG_V2:
        tag = document.get("schema")
        raise EvidenceIngestionError(
            f"inventory document schema {tag!r} is not supported here; this "
            f"validator accepts {INVENTORY_SCHEMA_TAG_V2} only (V1 documents keep "
            "their existing ingestion path instead of a provenance-fabricating "
            "conversion)"
        )
    if not isinstance(document.get("assets"), list) or not document["assets"]:
        raise EvidenceIngestionError("inventory must declare a non-empty assets list")
    if len(document["assets"]) > _MAX_INVENTORY_ASSETS:
        raise EvidenceIngestionError(f"inventory exceeds {_MAX_INVENTORY_ASSETS} assets")
    if "communication_paths" in document:
        paths_raw = document["communication_paths"]
        if not isinstance(paths_raw, list):
            raise EvidenceIngestionError("communication_paths must be a list when present")
        if len(paths_raw) > _MAX_COMMUNICATION_PATHS:
            raise EvidenceIngestionError(
                f"inventory exceeds {_MAX_COMMUNICATION_PATHS} communication paths"
            )
    if any(
        isinstance(asset, Mapping) and "field_provenance" not in asset
        for asset in document["assets"]
    ):
        raise EvidenceIngestionError(
            "inventory schema must be version 2 with field_provenance on every asset"
        )
    # Top-level unknown keys (the ingestor allows only the documented set).
    allowed_top = _INVENTORY_TOP_LEVEL_FIELDS | {"communication_paths"}
    unknown_top = sorted(str(key) for key in document if key not in allowed_top)
    if unknown_top:
        raise EvidenceIngestionError(
            "inventory declares unrecognized top-level fields (contract violation): "
            + ", ".join(unknown_top)
        )
    _v2_validate_inventory_metadata(document)
    collection = document.get("collection")
    if isinstance(collection, dict):
        unknown_collection = sorted(
            str(key) for key in collection if key not in _COLLECTION_FIELDS
        )
        if unknown_collection:
            raise EvidenceIngestionError(
                "collection declares unrecognized fields: "
                + ", ".join(unknown_collection)
            )

    parsed_assets: list[tuple[int, dict[str, Any], dict[str, Any], dict[str, dict[str, Any]]]] = []
    seen_asset_ids: set[str] = set()
    for index, raw in enumerate(document["assets"]):
        record, _extra, field_provenance = _v2_parse_asset(raw, index)
        asset_id = record["asset_id"]
        if asset_id in seen_asset_ids:
            raise EvidenceIngestionError(
                f"duplicate asset id {asset_id!r}; V2 relationship resolution requires unique ids"
            )
        seen_asset_ids.add(asset_id)
        parsed_assets.append((index, record, _extra, field_provenance))

    parsed_paths: list[tuple[int, dict[str, Any], dict[str, dict[str, Any]]]] = []
    seen_path_ids: set[str] = set()
    for index, raw in enumerate(document.get("communication_paths", [])):
        record, field_provenance = _v2_parse_path(raw, index)
        path_id = record["path_id"]
        if path_id in seen_path_ids:
            raise EvidenceIngestionError(f"duplicate communication path id {path_id!r}")
        seen_path_ids.add(path_id)
        parsed_paths.append((index, record, field_provenance))

    _v2_validate_dependency_graph(parsed_assets)
    asset_ids = {record["asset_id"] for _i, record, _e, _p in parsed_assets}
    for index, record, _p in parsed_paths:
        for endpoint in ("source_asset_id", "destination_asset_id"):
            if record[endpoint] not in asset_ids:
                raise EvidenceIngestionError(
                    f"communication_paths[{index}] ({record['path_id']!r}): "
                    f"{endpoint} {record[endpoint]!r} is not a declared asset"
                )

    assets = [record for _i, record, _e, _p in parsed_assets]
    paths = [record for _i, record, _p in parsed_paths]
    asset_provenance = [dict(prov) for _i, _r, _e, prov in parsed_assets]
    path_provenance = [dict(prov) for _i, _r, prov in parsed_paths]
    return assets, paths, asset_provenance, path_provenance
