---
name: endpoint-inventory
description: Review operator-supplied endpoint inventories without discovery or host control
domain: cybersecurity
subdomain: asset-management
tags:
- inventory
- endpoints
- evidence
version: "1.0"
license: MIT
---

# Endpoint inventory

## Purpose
Review a bounded, operator-supplied endpoint inventory and separate declared asset identity from observed evidence. This skill does not discover endpoints or authenticate to them.

## Inputs
Require a workspace-relative inventory export, its declared format and provenance, the operator's read-only scope, and an optional time window. Accept only fields needed for endpoint identity, platform, version, address, status, collection time, and source reference. Reject credentials, commands, shell text, payloads, and arbitrary metadata.

## MCP sequence
1. Call `list_skill_catalog` to confirm this specialist and its limits.
2. Call `list_evidence_capabilities` to confirm the accepted offline format.
3. Call `ingest_evidence_file` on the exact in-scope export.
4. If a network-flow export is supplied, call `run_evidence_assessment` only with the unchanged inventory and flow paths.
5. Call `get_knowledge_record` only when a deterministic curated match is explicitly needed; keep it separate from endpoint observation.

## Evidence and output
Preserve source path, parser, collection time, input hash when returned, normalized records, conflicts, unknowns, and the distinction between observation, curated knowledge, and inference. A hostname, address, or product label is not proof of current reachability, ownership, patch state, or vulnerability applicability.

## Limits and escalation
The inventory can be stale, incomplete, duplicated, or operator-generated. It does not prove that an endpoint exists now. Escalate conflicting identity, unmanaged assets, safety-sensitive hosts, or a high-impact remediation to the asset owner and security lead for human confirmation. Ask the owner to provide a newer read-only export rather than expanding scope.

## Non-exploitation
Never scan, connect, fingerprint, log in, execute commands, test credentials, alter inventory sources, or infer a target from one record. Do not turn an address into an active target.

## Example without secrets
Input: `evidence/endpoints.json`, format `cds.endpoint-inventory/1`, scope `offline/read-only`. Expected result: 42 declared endpoints, 3 conflicting platform versions, and 5 records with unknown collection time. No live reachability claim is made.
