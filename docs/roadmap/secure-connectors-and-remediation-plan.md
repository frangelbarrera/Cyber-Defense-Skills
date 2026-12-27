# Secure connectors, verifiable authorization and remediation plan

**Status:** Phase A is largely implemented and Phase C has partial reviewed read-only coverage (endpoint contract, Android, bounded TCP and VirusTotal hash lookup). Phase B remains partial; iOS, LAN/Wi-Fi readers, drone live telemetry, OT/ICS protocol readers and the endpoint collector remain pending. Phase D is proposal-only: no write-capable remediation is implemented.

## Purpose

This document defines the next implementation stages for Cyber Defense Skills without turning the MCP into an autonomous offensive or operational-control system. The project must remain defensive, operator-controlled, auditable and fail-closed.

The current repository has real offline analysis, bounded read-only queries and TCP-connect discovery. The connector catalog is descriptive. This plan describes how to add reviewed read-only adapters and, separately, how a future remediation system could be designed without enabling silent changes.

## Non-negotiable boundaries

No connector or remediation feature may:

- accept model-supplied shell commands;
- execute arbitrary programs, scripts or payloads;
- exploit, fuzz, brute-force, spray credentials or inject traffic;
- write to devices, controllers, databases, firmware, accounts or production services by default;
- bypass unlock, jailbreak, pairing, safety interlocks or operator policy;
- treat a natural-language model response as authorization;
- claim that a cryptographic token proves the operator's legal identity or ownership;
- contact a target when the adapter, policy, audit path, safety profile or authorization proof is unavailable.

## Target security layers

Every live or device operation must pass all of these independent layers:

1. **Local policy** — an operator-authored policy narrows targets, transports, ports, paths, domains and safety class. The MCP cannot create or widen it.
2. **Capability contract** — the adapter exposes a fixed allowlist of named operations. There is no arbitrary command field.
3. **Scope contract** — the individual call narrows the policy and includes exact target, method, time, concurrency and safety settings.
4. **Interactive operator approval** — the operator approves the exact operation, not a broad objective such as “check everything”.
5. **Verifiable approval proof** — for high-impact live actions, the CLI creates a short-lived signed approval bound to the policy digest, scope digest, adapter, operation, target and expiry.
6. **Single-use consumption** — the server atomically consumes the approval identifier before execution and records the result locally.
7. **Audit and redaction** — only bounded metadata is returned to the model; secrets, private keys and raw approval material never cross the MCP boundary.
8. **External containment** — OS, VM, container and network controls remain required. Process-level checks are not a sandbox.

A signed approval proves possession of the local authorization key and integrity of the approved payload. It does not prove human identity, ownership of a target or that a device is safe to contact. Those remain operator and deployment responsibilities.

## Phase A — verified authorization foundation (largely implemented; hardening pending)

Implement before enabling new live connectors:

- Generate a local Ed25519 authorization key pair through an interactive CLI command.
- Keep the private key outside Git, with restrictive permissions and encrypted-at-rest storage where the secrets extra is available.
- Expose only the public-key fingerprint and authorization status to MCP tools.
- Create approvals through a CLI, not an MCP tool. Require the operator to retype an exact human-readable confirmation phrase containing the operation and target.
- Sign a canonical JSON payload containing:
  - policy SHA-256;
  - scope SHA-256;
  - adapter and operation identifiers;
  - exact target and transport;
  - safety classification;
  - creation time and short expiry;
  - unique approval identifier.
- Verify the signature, canonical payload, expiry, policy digest and scope digest server-side.
- Reject duplicate approval IDs and consume valid approvals atomically before a live operation.
- Never accept a token supplied as free-form model text. The client must pass a structured approval reference or bounded token field.
- Add tests for tampering, expiry, wrong target, wrong operation, changed policy, replay and missing crypto support.

The first version should protect newly added adapters and any future write operation. Existing read-only tools should not silently gain a weaker or stronger contract without an explicit compatibility decision and updated documentation.

## Phase B — connector adapter contract (partial; common interface pending)

Add one common adapter interface with fixed operation names and no command strings:

```text
preflight(policy, scope, authorization) -> bounded capability result
collect(target, operation, scope) -> redacted evidence
```

Each adapter must declare:

- adapter ID and version;
- transport and required local dependencies;
- supported operations;
- prohibited operations;
- safety class;
- whether it is offline, passive, read-only live or active;
- evidence schema and provenance;
- maximum time, bytes, records and concurrency;
- cleanup and cancellation behavior;
- test fixture coverage.

Adapters must return “not available” or “not implemented” rather than pretending that a catalog entry provides access.

## Phase C — implement read-only connectors in this order (mixed implemented/planned)

### 1. Endpoint inventory adapter

Start with a fixed, no-shell local agent protocol rather than SSH command execution. The agent should return signed or hash-bound JSON containing only:

- OS and kernel identity;
- installed package inventory;
- service metadata;
- security-log export references;
- SBOM references;
- agent version and collection timestamp.

The server must validate the schema, size and provenance. No arbitrary command execution should be added to `collect_host_facts`.

### 2. Android adapter

Implemented only for explicitly paired/authorized devices and these four fixed
read-only operations:

- device identity and OS version;
- package manifest and version metadata;
- selected diagnostic logs under bounded limits;
- security settings that the platform exposes read-only.

The MCP preparation/execution workflow requires local policy, an exact passive
scope with an explicit active check for the device, a short-lived signed approval
created outside MCP, single-use consumption and local redacted audit. A fixed ADB
argument allowlist is used with bounded timeout, bytes and lines. Refuse missing
or unauthorized ADB/device state, pairing or unlock bypass, package
installation, shell access, filesystem writes and backup extraction outside the
declared operation. Full device inventory and malware analysis remain planned;
the adapter is not an antivirus, EDR, DLP or complete Android security review.

### 3. iOS adapter

Begin with operator-supplied backup and diagnostic exports. A live transport should be added only after a reviewed dependency and pairing model exists. No jailbreak, unlock bypass, account access or device writes.

### 4. LAN/Wi-Fi adapter

Begin with passive/local inventory sources and explicit router exports. Add ARP/DHCP/router API readers only with fixed read-only methods. Do not add deauthentication, packet injection or credential guessing. Active TCP discovery remains a separate operation requiring explicit approval.

### 5. Drone adapter

Start with telemetry and event-log exports. A live read-only MAVLink/PX4/ArduPilot adapter must use a fixed message allowlist and reject arming, takeoff, mission changes, parameter writes and firmware operations.

### 6. OT/ICS adapter

Start offline and in a lab. Any protocol reader must be passive or explicitly read-only, protocol-specific, bounded and safety-profiled. No writes to registers, coils, tags, controllers or process state. Nuclear and safety-critical deployments should default to offline evidence and require an external safety review before any active operation.

## Phase D — remediation design only, before implementation (proposal-only)

No remediation tool should be added until the following contract is implemented and independently tested.

### Proposed remediation state machine

```text
proposed
  -> reviewed
  -> confirmation_1_pending
  -> confirmation_1_recorded
  -> confirmation_2_pending
  -> approved_once
  -> executing
  -> verification_required
  -> verified | failed | rolled_back | expired | cancelled
```

The model may prepare a remediation proposal, but it cannot approve or execute it.

A proposal must contain:

- exact asset, transport and operation;
- exact before-state assumptions;
- exact intended change;
- expected effect;
- risk and safety class;
- rollback plan and rollback availability;
- maintenance window and expiry;
- preconditions and postconditions;
- evidence supporting the proposal;
- operator-visible diff or action summary.

### Two-confirmation rule

For any write-capable operation:

1. The operator reviews a canonical, human-readable summary and confirms it interactively.
2. The system recomputes the summary and asks for a second confirmation after a short delay or fresh prompt.
3. Both confirmations must bind to the same proposal hash, target, operation, policy digest and expiry.
4. A changed target, scope, proposal, time window or precondition invalidates both confirmations.
5. The second confirmation must be generated outside the model conversation, through the local CLI or an equivalent trusted UI.
6. There must be a kill/cancel path before execution and a verification result afterward.

For OT/ICS, medical, vehicle, aviation, energy, water and nuclear domains, the default should remain **proposal-only**. A future deployment may require a second human, maintenance-ticket reference and an external interlock in addition to the two confirmations.

### Implementation gate for remediation

Do not implement write execution until there are:

- signed proposal and confirmation records;
- replay-resistant single-use tokens;
- atomic state transitions;
- dry-run and simulation mode;
- tested rollback or an explicit “no rollback” refusal;
- precondition and postcondition checks;
- bounded audit records with no secrets;
- failure injection tests;
- documentation that the OS and target device remain the final authority;
- a separate security review of every adapter that can change state.

## Release gates for PyPI and npm

Before a public simultaneous release:

- publish an executable capability matrix, not only a roadmap catalog;
- ensure README, SECURITY.md, threat model and connector registry agree;
- build and install the Python wheel in clean Python 3.10–3.12 environments;
- test every optional extra and fail-closed behavior when dependencies are missing;
- make the npm package either a tested, self-contained launcher or clearly require a preinstalled Python distribution;
- run MCP smoke tests from a clean environment for both package paths;
- create matching version, changelog, SBOM, checksums and release artifacts;
- do not label the release as universal or autonomous remediation capable until the corresponding adapters and controls are implemented.

## Current decision

Treat the authorization foundation as largely complete but continue its MCP status, cross-adapter and clean-install hardening. Proceed next with the common adapter contract and executable capability matrix, then implement one read-only connector at a time with fixtures and security tests. Expand defensive knowledge and framework mappings separately from operational capability. Keep remediation in proposal/design mode until signed proposal and confirmation records, durable atomic transitions, dry-run, rollback or explicit refusal, postcondition verification and failure-injection gates exist. Do not publish or upload a release merely because a catalog entry or skill document exists.
