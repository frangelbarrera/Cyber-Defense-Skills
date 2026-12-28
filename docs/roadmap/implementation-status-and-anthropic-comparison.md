# Implementation status and external comparison

**Date:** 2026-12-27  
**Project:** Cyber Defense Skills  
**Status:** Technical assessment; this does not imply publication or a remote upload.

## Executive summary

Cyber Defense Skills already has a functional blue-team foundation: local MCP, queryable YAML knowledge, digital twins, offline evidence analysis, bounded TCP discovery, Ed25519 authorization, auditing, endpoint inventory, defensive DAG workflows, a read-only VirusTotal connector, and remediation proposals without an executor.

The original plan is not yet complete. The implemented work covers a substantial part of the security and governance phases, but it is not yet a universal platform with live connectors across every domain, nor a knowledge catalog comparable in breadth to the largest skills libraries.

## Status against the original roadmap

| Area | Current status | Main remaining work |
|---|---|---|
| Phase A: verified authorization | Largely implemented: Ed25519 CLI, expiration, canonical signing, single-use, replay rejection, auditing, and tests | Expose a descriptive MCP authorization/fingerprint status; strengthen documentation so all adapters use the same contract; explicitly test Python 3.10–3.12 and extras in clean environments |
| Phase B: common adapter contract | Partial | Create a common `preflight/collect` interface, versioned registry, capability contract, budgets, cancellation, provenance, and shared fixtures. The current catalog and runner do not yet replace a complete common contract |
| Endpoint inventory | Implemented as offline `cds.endpoint-inventory/1` contract, with canonical digest, provenance, limits, and MCP tools using a separate envelope to preserve integrity | A local non-shell collector is still needed to produce a signed/hash-bound inventory of OS, packages, services, log/SBOM references, and collector version |
| Android | Implemented in a limited, read-only form for four ADB operations | Full inventory, malware analysis, EDR/DLP, and deeper coverage remain out of scope |
| iOS | Not live; should begin with offline exports only | Backup/diagnostic export parser, pairing model, and any reviewed live transport |
| LAN/Wi-Fi | Partial: authorized TCP connect and offline exports | Fixed ARP/DHCP/router API readers; no deauthentication, injection, or guessing |
| Drone/UAV | Exports and documentation-only skill | Fixed-message live adapter for MAVLink/PX4/ArduPilot, initially read-only telemetry/event-log access |
| OT/ICS | Twins, knowledge, fixtures, and offline analysis | Protocol-specific passive/read-only adapters, safety profiles, and lab tests; no writes |
| VirusTotal | Implemented as read-only HTTPS hash lookup | Operational verification with a configured secret and controlled integration tests; no sample uploads |
| Remediation | Proposal-only state machine with hash and internal transitions for verified integrators. MCP exposes only creation, reference-based review, phase requests, and cancellation/expiration; it cannot record attestations or reach `approved_once` | External cryptographic attestations, durable persistence, policy-digest binding, maintenance window, failure injection, and independent review. Writes remain prohibited |
| PyPI/npm release | Python 0.4.0 candidate built and validated; npm 0.1.0 launcher tested but not published | Run the clean Python 3.10/3.11/3.12 matrix, optional extras, SBOM, checksums, and coordinated publication only after explicit approval |

## Important capabilities still missing

Current documentation still acknowledges that there is no general host vulnerability scanner, malware engine, fully operational SCA/SBOM scanner, leakage scanner, process-anomaly engine, connected PCAP/PCAPNG ingestion, service fingerprinting, general configuration checker, or threat-intelligence federation. Skills may describe defensive procedures, but must not be presented as operational adapters until implementation, tests, limits, and authorization exist.

The capability catalog also still needs to become a single executable matrix. Each entry should declare its status (`implemented`, `connector_required`, `planned`, `prohibited`), adapter/version, permitted operations, inputs/outputs, safety class, limits, transmitted data, provenance, local dependency, fixtures, and tests. The README, SECURITY.md, threat model, live catalog, skill catalog, and capability registry should be generated from or validated against that same source to prevent contradictions.

## Comparison with Anthropic Cybersecurity Skills

Reviewed source: [mukul975/Anthropic-Cybersecurity-Skills](https://github.com/mukul975/Anthropic-Cybersecurity-Skills). The repository declares an Apache-2.0 license, the agentskills.io standard, `index.json`, mappings, and a library of more than 800 skills across dozens of domains. Its README declares mappings for MITRE ATT&CK, NIST CSF 2.0, MITRE ATLAS, MITRE D3FEND, NIST AI RMF, and MITRE F3.

Its main advantage over Cyber Defense Skills is the breadth and normalization of its knowledge catalog: consistent frontmatter, indexing, framework crosswalks, and domains covering cloud, identity, forensics, application/API security, AI security, fraud defense, malware, detection, and platforms. Cyber Defense Skills has more specific MCP controls, evidence handling, provenance, authorization, and live-operation limits, but a much smaller skills library.

The external repository also declares that it includes offensive and dual-use content, such as C2, phishing, and exploitation. That content must not be copied or incorporated directly into Cyber Defense Skills. Only procedures transformed into prevention, hardening, detection, defensive threat hunting, response, offline validation, or read-only evidence are candidates. Payloads, exploitation instructions, credentials, operational phishing, lateral movement, and C2 must not be imported.

The Apache-2.0 license may be compatible with an MIT project, but any reuse of specific files must preserve applicable copyright, license, and notices, document modifications, and check whether the file contains third-party material. The safe strategy is to implement an original compatible schema and rewrite defensive knowledge using primary sources, not to copy the external repository wholesale.

## Recommended work to close the knowledge gap

1. Create an original versioned skill schema compatible with agentskills.io: `skill_id`, name, domain, purpose, inputs, preconditions, defensive steps, expected evidence, limits, outputs, unknowns, safety class, references, and mappings.
2. Create original `index.json` and `mappings/` for defensive ATT&CK, NIST CSF, D3FEND, ATLAS, AI RMF, F3 and, where appropriate, IEC 62443, CIS Controls, ISO 27001, PCI DSS, HIPAA/HITECH, and local regulations. Mappings must be reviewable references, not authorization.
3. Add blue-team skills in batches, in this order: endpoint/host hardening, cloud posture, IAM, web/API defense, secure SDLC/SAST/SCA/SBOM, SIEM/EDR detection, incident response, digital forensics, malware triage, identity attack-path defense, AI/LLM security, privacy/data governance, fraud defense, mobile, IoT/cameras, drones, and OT/ICS.
4. For each batch, add valid frontmatter, official references, schema tests, link checks, dual-use content classification, and an explicit record of what is still not implemented by MCP.
5. Connect only procedures that have a reviewed adapter. The rest must remain queryable knowledge and must not be advertised as live capability.

## Next technical sequence

The next phase should implement the common adapter contract and executable matrix; then the local non-shell endpoint-inventory collector; then offline iOS/LAN/drone/OT parsers and a first low-risk live adapter per domain. In parallel, skills and mappings should be expanded using rewritten content and verifiable sources. Remediation remains proposal-only.

Do not publish 0.4.0 or the npm launcher until the release matrix is complete, changelog/SBOM/checksums are updated, all extras are verified in clean environments, and the documentation has been confirmed not to overstate universality, autonomy, or remediation.
