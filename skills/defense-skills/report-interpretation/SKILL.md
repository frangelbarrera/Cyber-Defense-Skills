---
name: report-interpretation
description: Interpret security reports and advisories with evidence and uncertainty
domain: cybersecurity
subdomain: security-operations
tags:
- reports
- advisories
- evidence
version: "1.0"
license: MIT
---

# Security report interpretation

Use this skill to explain an assessment report, advisory, control, or evidence gap without overstating certainty.

## Tools

Call `get_knowledge_record` for one curated project record after `list_knowledge_records` identifies it. Call `list_intelligence_capabilities` or `list_evidence_capabilities` to distinguish implemented paths from cataloged or pending capabilities.

## Steps

1. Identify the report's evidence class, source, retrieval mode, timestamp, and scope.
2. Explain each finding in terms of evidence, confidence, affected asset, impact, uncertainty, and limitation.
3. Mark missing evidence and unanswered questions explicitly; never fill gaps from product names, ports, protocol names, or model output.
4. Map recommendations to operator-controlled remediation and read-only verification.
5. Do not describe a catalog entry, simulation declaration, or reachability observation as proof of a live vulnerability or compromise.
