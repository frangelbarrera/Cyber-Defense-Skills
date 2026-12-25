---
name: host-evidence
description: Review operator-exported Windows Linux and macOS evidence offline
domain: cybersecurity
subdomain: endpoint-security
tags:
- host-review
- evidence
- forensics
version: "1.0"
license: MIT
---

# Host evidence review

Use this skill to review operator-exported evidence from Windows, Linux, or macOS without taking control of the host.

## Tools

Call `ingest_evidence_file` for a bounded offline inventory, log, database export, or Nmap XML report. Call `run_evidence_assessment` to combine an inventory with a Suricata or Zeek export. Call `collect_local_endpoint_facts` only for the fixed local endpoint facts exposed by the server.

## Steps

1. Require a local export supplied by the operator; do not ask for shell access, arbitrary commands, passwords, or remote control.
2. Select the exact supported evidence format and keep provenance, hashes, parser, and unknown fields in the report.
3. Distinguish observed evidence from curated matches, inferences, and unknowns. Missing patch, OS, user, port, or configuration evidence remains unknown.
4. Recommend operator-led remediation and a later read-only verification; never change accounts, services, configuration, firmware, or process state.
5. State that imported Nmap XML is historical evidence and does not prove current reachability or vulnerability applicability.
