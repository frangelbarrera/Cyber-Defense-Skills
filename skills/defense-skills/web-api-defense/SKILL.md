---
name: web-api-defense
description: Review web and API security evidence without probing or abusing services
domain: cybersecurity
subdomain: application-security
tags:
- web
- api
- headers
- evidence
version: "1.0"
license: MIT
---

# Web and API defense

## Purpose
Interpret operator-supplied API specifications, logs, gateway exports, and approved read-only response captures. Focus on authentication boundaries, authorization evidence, input-handling controls, transport, and logging without active testing.

## Inputs
Require an in-scope file or exact official URL, API version, environment label, capture time, and redacted request/response metadata. Accept OpenAPI documents, gateway logs, WAF exports, and sanitized headers. Never request live credentials, tokens, cookies, payloads, or customer records.

## MCP sequence
1. Call `list_skill_catalog` and `list_evidence_capabilities`.
2. Call `inspect_file` for identity and hashes of a local specification or export.
3. Call `read_only_query(kind="http-get")` only when the exact URL, host, and read-only scope are supplied; reject redirects and avoid state-changing methods.
4. Call `get_knowledge_record` for a named protocol or advisory record, clearly marked as curated knowledge.
5. Use `report-interpretation` guidance to state evidence and gaps.

## Evidence and output
Preserve URL or file provenance, response status and headers when available, redaction status, API version, and evidence class. A missing header in a sanitized capture is unknown. A documented endpoint is not proof of authorization enforcement or absence of a vulnerability.

## Limits and escalation
No fuzzing, schema abuse, authenticated test harness, rate-limit measurement, or full API discovery is available through this skill. Escalate suspected authorization bypass, sensitive-data exposure, production impact, or an unsafe test request to the service owner and application security lead. Human approval is required for any active validation.

## Non-exploitation
Never send mutations, upload files, submit credentials, brute-force, fuzz, enumerate undocumented routes, replay tokens, or bypass access controls. Do not turn a URL in a document into a target unless the operator explicitly scopes it.

## Example without secrets
Input: a redacted OpenAPI file and a captured `GET /health` response from `https://api.example.test`. Output: documented bearer authentication on protected routes, with authorization enforcement marked unverified because no active or trusted test evidence was supplied.
