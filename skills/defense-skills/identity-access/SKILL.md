---
name: identity-access
description: Review identity and access evidence with conservative privilege findings
domain: cybersecurity
subdomain: identity-security
tags:
- iam
- access
- authentication
- authorization
version: "1.0"
license: MIT
---

# Identity and access review

## Purpose
Assess exported identity, group, role, MFA, session, and access-review evidence without logging in as a user or changing an account. The result supports human access governance.

## Inputs
Require a redacted directory or IAM export, system/tenant label, export timestamp, reviewer scope, and source provenance. Preserve stable pseudonymous IDs where possible. Do not accept passwords, recovery codes, bearer tokens, private keys, or unbounded user attributes.

## MCP sequence
1. Call `list_skill_catalog` and `list_evidence_capabilities`.
2. Use `inspect_file` to hash and identify the supplied export without returning secrets.
3. Use `ingest_evidence_file` for a supported structured export; otherwise report the format as unsupported.
4. Use `read_only_query(kind="http-get")` only for an exact, operator-supplied official policy URL.
5. Use `get_knowledge_record` for a named control reference, keeping it separate from tenant facts.

## Evidence and output
Report source, collection time, redaction, account/group counts, privileged assignments, MFA fields, dormant indicators, conflicts, and unknowns. A role assignment in an export does not prove effective access, session validity, or malicious use. Absence of an MFA field is unknown, not proof of absence.

## Limits and escalation
The skill cannot test login, effective permissions, token validity, segregation of duties, or directory freshness. Escalate privileged-account anomalies, suspected takeover, break-glass use, or access to regulated data to the IAM owner and incident response lead. Human owners approve disablement, revocation, and role changes.

## Non-exploitation
Never guess passwords, validate tokens, attempt login, enumerate users, alter groups, disable accounts, revoke sessions, or send reset messages. Do not deanonymize pseudonymous IDs.

## Example without secrets
Input: redacted role export with account IDs `user-001` and `user-002`. Output: `user-001` has a documented privileged role and no MFA field in the export; both effective privilege and MFA state remain unverified.
