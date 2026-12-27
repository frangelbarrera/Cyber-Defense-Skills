---
name: drone-security
description: Review UAV and ground-control security evidence without flight or radio interaction
domain: cybersecurity
subdomain: safety-security
tags:
- uav
- drone
- radio
- safety
version: "1.0"
license: MIT
---

# Drone and UAV security

## Purpose
Review documented UAV inventories, firmware and ground-control records, network telemetry, and safety procedures. This skill is a defensive evidence review and never operates a vehicle or radio link.

## Inputs
Require operator-supplied files, vehicle and ground-station labels, firmware versions, control-link type, mission phase, collection time, and safety constraints. Remove flight credentials, private keys, live coordinates, imagery, and personal data unless essential and authorized.

## MCP sequence
1. Call `list_skill_catalog` and `list_evidence_capabilities`.
2. Use `ingest_evidence_file` for offline inventory, logs, or flow exports.
3. Use `run_evidence_assessment` only for exact offline telemetry joins.
4. Use `lookup_cve` or `search_cves` only with exact product/version evidence and metadata scope.
5. Use `get_knowledge_record` for one named protocol or safety reference, clearly marked as curated knowledge.

## Evidence and output
Preserve source, timestamps, firmware identity, control-link observations, geofence/safety configuration fields, and gaps. A radio or protocol label does not prove control-link compromise, flight impact, or airworthiness.

## Limits and escalation
No RF capture, jamming detection, flight-controller access, mission replay, GPS manipulation test, or vendor-cloud integration is available. Escalate suspected control loss, unsafe configuration, airspace or privacy impact, and firmware changes to the remote pilot, aviation safety owner, and incident lead. Humans control the vehicle and any test window.

## Non-exploitation
Never take control, arm/disarm, transmit on a control frequency, jam, spoof navigation, replay commands, alter geofences, or access imagery. Do not infer a live aircraft target from an exported coordinate.

## Example without secrets
Input: sanitized flight-controller event log and firmware manifest for `UAV-LAB-01`. Output: a timestamp discontinuity and undocumented firmware provenance; no radio transmission or flight action is performed.
