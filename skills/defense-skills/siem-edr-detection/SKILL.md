---
name: siem-edr-detection
description: Interpret SIEM and EDR exports without remote response or alert fabrication
domain: cybersecurity
subdomain: security-operations
tags:
- siem
- edr
- detection
- telemetry
version: "1.0"
license: MIT
---

# SIEM and EDR detection review

## Purpose
Review exported alerts, normalized events, detection rules, and endpoint telemetry for coverage, provenance, and uncertainty. This skill supports triage and detection engineering; it does not operate a SIEM or EDR console.

## Inputs
Require a bounded export, schema or format, time range, timezone, source sensor, and case identifier. Redact tokens, personal data, command-line secrets, and file contents. Synthetic events are acceptable when explicitly labeled.

## MCP sequence
1. Call `list_skill_catalog` and `list_evidence_capabilities`.
2. Call `ingest_evidence_file` for an offline inventory, log, Suricata, Zeek, or normalized JSONL export.
3. Call `run_evidence_assessment` only to combine the exact in-scope inventory and flow export.
4. Call `inspect_file` for a local rule/export file when its hash and type are needed.
5. Use `get_knowledge_record` for one named detection or technique reference; never treat catalog presence as an alert.

## Evidence and output
Preserve event IDs, timestamps, source, parser, rule version, deduplication, enrichment status, and missing telemetry. Separate observed alerts from rule matches, correlations, and analyst hypotheses. A clean export does not prove that the control was active everywhere or that an attack did not occur.

## Limits and escalation
The server cannot query a live SIEM/EDR, isolate hosts, kill processes, collect memory, or establish recall/precision from a small export. Escalate high-confidence compromise, safety-sensitive endpoint activity, evidence-preservation needs, or widespread telemetry loss to the SOC and incident commander. Humans approve containment and collection.

## Non-exploitation
Do not inject test events into production, run detections against live tenants, execute response actions, delete alerts, suppress rules, or retrieve unrelated endpoint content. Never fabricate an alert to fill a gap.

## Example without secrets
Input: a Zeek JSONL export for a declared one-hour window plus an inventory file. Output: one observed connection event and one unmatched asset; no claim that the SIEM saw or missed the event.
