---
name: digital-forensics
description: Triage operator-collected forensic artifacts offline without acquisition or execution
domain: cybersecurity
subdomain: digital-forensics
tags:
- forensics
- chain-of-custody
- triage
- evidence
version: "1.0"
license: MIT
---

# Digital forensics triage

## Purpose
Organize and conservatively interpret operator-collected forensic exports, timelines, logs, and hashes. This skill is triage, not forensic acquisition, malware execution, or a legal conclusion.

## Inputs
Require a case ID, collector, acquisition time, source system, chain-of-custody metadata, hash manifest, and bounded files or structured exports. Prefer copies and metadata. Do not request live access, passwords, full personal datasets, or unnecessary file contents.

## MCP sequence
1. Call `list_skill_catalog` and `list_evidence_capabilities`.
2. Call `inspect_file` for each explicitly supplied artifact or hash, one at a time.
3. Call `ingest_evidence_file` for supported logs, inventories, or reports.
4. Call `get_knowledge_record` only for a named analytic or malware-pathology reference.
5. Use `report-interpretation` guidance to distinguish artifact facts, inference, and unresolved questions.

## Evidence and output
Preserve case ID, source, hash, timestamps with timezone, parser, collection method, sequence gaps, and examiner actions. A hash proves byte identity at the time measured, not authorship, intent, compromise, or legal admissibility. Missing artifacts remain unknown.

## Limits and escalation
No disk/memory acquisition, deleted-file recovery, sandboxing, malware execution, attribution, or legal determination is provided. Escalate suspected compromise, privileged-user activity, safety impact, or preservation deadlines to the incident lead and qualified forensic examiner. Humans control evidence retention and disclosure.

## Non-exploitation
Never execute, detonate, unpack, modify, delete, upload, or publish samples. Do not attempt credential recovery, persistence removal, or live host control through this skill.

## Example without secrets
Input: a copied event log and SHA-256 manifest for case `CASE-2026-014`. Output: parser-valid events with a two-hour collection gap; the gap is reported without inferring attacker activity.
