---
name: crypto-posture
description: Review cryptographic configuration evidence without key handling or active negotiation
domain: cybersecurity
subdomain: cryptography
tags:
- tls
- cryptography
- certificates
- key-management
version: "1.0"
license: MIT
---

# Cryptographic posture

## Purpose
Review certificates, algorithm inventories, protocol configuration exports, and key-management documentation for defensive posture. This skill does not handle private keys or perform live cryptographic negotiation.

## Inputs
Require redacted, operator-supplied files containing public certificate metadata, algorithm names, protocol versions, validity windows, ownership, and rotation policy. Accept fingerprints and public key metadata, never private keys, seed material, secrets, or full sensitive certificate chains unless explicitly required and sanitized.

## MCP sequence
1. Call `list_skill_catalog` and `list_evidence_capabilities`.
2. Call `inspect_file` on the exact local export for type and digest.
3. Call `ingest_evidence_file` for a supported structured report.
4. Call `read_only_query(kind="http-get")` only for an exact scoped official standard or vendor advisory URL, not a target service.
5. Call `get_knowledge_record` for one named cryptographic control or advisory and label it curated.

## Evidence and output
Record algorithm/protocol strings, certificate subject and validity metadata, source, collection time, redaction, and uncertainty. A certificate file does not prove deployment, private-key protection, negotiated parameters, or trust-store contents. A deprecated algorithm label requires context and owner validation.

## Limits and escalation
No TLS scanning, handshake, key recovery, cryptanalysis, certificate replacement, or HSM inspection is available. Escalate expired or misissued certificates, weak protocol evidence, suspected key compromise, or regulated cryptographic decisions to the PKI owner and security architect. Humans approve rotation and emergency revocation.

## Non-exploitation
Never request or print private keys, crack passwords, test weak ciphers against a live service, impersonate a certificate subject, modify trust stores, or revoke certificates automatically.

## Example without secrets
Input: `cert-inventory.json` containing SHA-256 fingerprints and validity dates only. Output: one certificate expires within the owner-defined window; deployment and renewal status remain unknown.
