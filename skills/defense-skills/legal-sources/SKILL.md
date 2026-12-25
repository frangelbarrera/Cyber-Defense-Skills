---
name: legal-sources
description: Read operator-supplied official legal and regulatory sources without giving legal advice
domain: cybersecurity
subdomain: compliance-governance
tags:
- legal
- regulatory
- sources
version: "1.0"
license: MIT
---

# Official legal and regulatory sources

Use this skill only to locate and summarize official public source material relevant to a country or jurisdiction. It is not legal advice and does not determine compliance.

## Tool

Use `read_only_query` with `kind="http-get"` only for an operator-supplied official URL that is explicitly in the structured scope. If the URL is not in scope, do not request access. No service discovery or third-party probing is allowed.

## Steps

1. Ask for the jurisdiction, topic, and an official source URL or registry entry. Do not invent article numbers, obligations, or URLs.
2. Fetch only the exact URL within the operator's read-only scope; refuse redirects and retain the returned source metadata.
3. Record the URL, retrieval result, date, language, and what the source actually says. If it does not respond, mark the source unavailable.
4. Distinguish primary law, regulator guidance, standards, and commentary. Do not present commentary as law.
5. State that a qualified lawyer or local regulator must interpret applicability and obligations.
