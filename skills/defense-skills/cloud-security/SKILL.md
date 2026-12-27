---
name: cloud-security
description: Assess cloud security evidence from bounded exports without provider control
domain: cybersecurity
subdomain: cloud-security
tags:
- cloud
- configuration
- identity
- evidence
version: "1.0"
license: MIT
---

# Cloud security posture

## Purpose
Review cloud configuration, asset, identity, and audit exports supplied by an operator. The skill identifies evidence gaps and conservative control observations; it is not a cloud scanner or policy enforcer.

## Inputs
Require a bounded JSON, CSV, or provider report exported by the operator, the cloud/account or tenant label, export timestamp, region scope, and read-only authorization. Redact tokens, access keys, session cookies, private keys, and personal data before submission. A provider URL is optional and must be explicitly scoped.

## MCP sequence
1. Call `list_skill_catalog` and `list_evidence_capabilities`.
2. Use `ingest_evidence_file` for a supported offline export.
3. Use `read_only_query(kind="http-get")` only for an exact operator-supplied official URL, with a structured scope and no redirect expansion.
4. Use `get_knowledge_record` for one named control or advisory record when needed; label it curated knowledge.
5. Call `report-interpretation` workflow guidance, not an unimplemented cloud connector, when evidence is incomplete.

## Evidence and output
Record provider, account label, region, collection time, source hash, control fields, unknowns, and whether a statement is observed, documented, inferred, or curated. An exported policy does not prove effective permissions, runtime exposure, tenant ownership, or that a resource still exists.

## Limits and escalation
The server has no universal AWS, Azure, or GCP adapter and cannot validate every provider control. Escalate public exposure, privileged-role drift, key compromise, regulated data, or destructive remediation to the cloud owner, IAM owner, and incident lead. Human review must approve policy changes, key rotation, quarantine, and deletion.

## Non-exploitation
Do not enumerate provider APIs, assume roles, test permissions, access buckets, invoke functions, alter policies, rotate keys, or attempt cloud exploitation. Treat resource identifiers as evidence, never as authorization.

## Example without secrets
Input: an operator-exported `cloud-config.json` for account label `lab-tenant`, region `eu-west-1`, with tokens removed. Output: one observed storage policy allowing anonymous read in the export, marked as requiring owner verification because effective policy evaluation was not performed.
