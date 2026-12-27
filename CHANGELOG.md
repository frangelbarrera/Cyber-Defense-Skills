# Changelog

## Unreleased

- Added the reviewed read-only VirusTotal hash adapter with exact signed approval, runtime `VIRUSTOTAL_API_KEY` resolution, bounded HTTPS access, caching and no-upload behavior.
- Added the strict `cds.endpoint-inventory/1` contract, canonical digest/provenance validation, MCP load/validate tools, bounded defensive DAG workflows and proposal-only remediation state machine.
- Added MCP SDK coverage for the new tools, explicit forbidden execution-key checks, the expanded blue-team skill catalog, npm launcher packaging, and release packaging for CDS schemas.
- Serialized final policy and kill-switch revalidation with replay-ledger consumption; added process-crash recovery and concurrent state-change tests for the local simulation.
- Added a separate local enforcement simulation with an atomic, bounded replay ledger for verified external approvals; it never executes or forwards operations and is not wired into MCP handlers.
- Added an offline, versioned policy broker and metadata-only logical gateway with deny-by-default decisions, external approval verification, sensitive-data redaction, and a local kill switch; it does not execute or forward operations.
- Added offline MCP inventory listing, canonical snapshot validation, and conservative metadata-drift comparison with versioned JSON Schemas.
- Added workspace-confined read-only MCP tools for inventory, snapshot, and diff artifacts; declared endpoints are never contacted and discovered tools are never invoked.
- Documented the MCP inventory contracts, evidence semantics, and limitations.
- Updated the pinned CI filelock dependency to address OSV advisories.
- Added a deterministic offline MCP regression harness with synthetic non-executable fixtures and exact golden expectations.
- Clarified that bounded active discovery is supported only after explicit operator approval through the local policy and per-call structured scope.
- Separated non-destructive TCP discovery from prohibited exploitation, payload injection, credential guessing, fuzzing and target writes.
- Removed internal audit reports, agent/process traces, research snapshots and historical development material from the public tree.
- Updated public repository references to https://github.com/frangelbarrera/CYBER-DEFENSE-SKILLS.
- Disabled ambient HTTP proxy inheritance in the live-read client to reduce destination confusion.

## 0.3.0

Initial Alpha packaging of the defensive assessment and local MCP surface. See the current README and SECURITY.md for the supported boundary and limitations.
