---
name: defensive-exposure-review
description: Review bounded local files and exports for possible defensive exposure
domain: cybersecurity
subdomain: data-protection
tags:
- secrets
- exposure
- redaction
version: "1.0"
license: MIT
---

# Defensive exposure review

Use this skill for a local path or operator-provided export. It does not probe third-party services or search external systems for leaks.

## Tools

Call `inspect_file` for identity, hashes, and declared type of one file. Call `read_only_query` with `kind="file"` for a bounded in-scope file read when the operator's scope allows it. Use `ingest_evidence_file` for supported structured exports.

## Steps

1. Confirm the exact local path, workspace or authorized path root, and the evidence format.
2. Read only the minimum bytes needed and preserve redaction and provenance. Do not recursively crawl arbitrary directories.
3. Treat a finding as a possible exposure requiring operator validation; do not exfiltrate, publish, or return secret material.
4. Do not contact or attack a third-party service to test whether a secret or leak exists.
5. Never delete, rotate, revoke, or remediate credentials automatically; provide a bounded recommendation for the operator.
