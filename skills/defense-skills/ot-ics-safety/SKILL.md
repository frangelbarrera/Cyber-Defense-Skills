---
name: ot-ics-safety
description: Review OT and ICS defensive evidence with safety-first, passive boundaries
domain: cybersecurity
subdomain: operational-technology
tags:
- ot
- ics
- safety
- passive-evidence
version: "1.0"
license: MIT
---

# OT and ICS safety review

## Purpose
Review modeled or operator-exported OT/ICS inventories, process context, logs, and passive telemetry while protecting safety and availability. The skill does not operate controllers, alter setpoints, or certify engineering safety.

## Inputs
Require a simulation or site label, asset roles, zones, safety constraints, export format, collection time, and named owner. Prefer passive files, digital-twin data marked `simulation: true`, and sanitized protocol metadata. Never request control credentials, live setpoints, or safety-instrumented logic unless a qualified process owner has explicitly approved the handling.

## MCP sequence
1. Call `list_skill_catalog` and `list_evidence_capabilities`.
2. Call `ingest_evidence_file` for bounded offline inventory, logs, or Nmap XML already produced by the operator.
3. Call `run_evidence_assessment` only with exact offline inventory and Suricata/Zeek exports.
4. Use `lookup_cve` or `search_cves` only for exact product/version metadata, never as a safety verdict.
5. Use `get_knowledge_record` for one named OT technique or advisory, labeled curated knowledge and non-authorizing.
6. If an active check is proposed, stop and require the site safety owner and explicit structured authorization; prefer no active check.

## Evidence and output
Separate process model, passive observation, curated knowledge, inference, and unknown. Preserve simulation status, asset role, zone, source, timestamp, and provenance. A protocol, port, CVE match, or twin declaration does not prove a live condition, exploitability, process hazard, or safety compliance.

## Limits and escalation
The tool is not an engineering safety instrument, historian, PLC/SCADA connector, or incident commander. It cannot validate interlocks, process limits, fail-safe behavior, or current plant state. Escalate any potential impact to safety, production, environment, or life to the control-system owner, process safety engineer, and incident commander. Humans decide isolation, maintenance, and recovery.

## Non-exploitation
Never write to PLCs, query live controllers, change setpoints, scan safety networks, send protocol payloads, test default credentials, replay commands, or run exploit code. Do not turn a twin or imported Nmap report into an active target.

## Example without secrets
Input: a `simulation: true` water-plant twin and offline Zeek export. Output: one modeled zone relationship and one passive flow observation, with a clear statement that no live plant or safety function was tested.
