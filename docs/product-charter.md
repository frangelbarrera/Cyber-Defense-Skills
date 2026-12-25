# Product mission and scope — Cyber Defense Skills

This charter separates the product direction from what the repository can execute today. It is not a certification statement or authorization to test a system.

## Mission

Cyber Defense Skills is intended to become an extensible defensive assessment platform for systems and networks that the operator is authorized to inspect. Its intended scope is technology-agnostic: enterprise IT, cloud services, endpoints, mobile devices, software dependencies, connected devices, industrial systems, vehicles, drones and other digital equipment.

The platform should combine authorized active inspection with offline evidence review. Depending on the implemented adapter and evidence available, assessment modules may identify vulnerability exposure, insecure configuration, malware indicators, information exposure and process anomalies. A domain appearing in this mission does not mean the repository currently has a working adapter or validated coverage for it.

Digital twins and offline evidence are useful assessment modes. They are not the product boundary.

## Implemented capabilities

The current executable surface is narrower than the mission:

- **Simulation assessment:** deterministic, read-only analysis of declarative twins marked `simulation: true`. Results describe the model, not a physical or production system.
- **Offline evidence:** format-specific ingestion for supported inventories, network-flow exports, logs, database dumps and saved query exports. Importing a file does not authenticate its source or prove completeness.
- **Bounded live reads:** selected HTTP, SQL, file, Android ADB and other fixed operations are governed by their documented scope, policy, audit and authorization controls.
- **Active network discovery:** the MCP workflow can perform bounded TCP connect checks against exact in-scope targets and ports after local policy, per-target operator approval and short-lived signed authorization. It sends no application payload and reads no banners. A separate `http_head` tool makes one signed, scoped HTTP(S) HEAD request, refuses redirects and reads no response body.
- **Normalized assessment core:** `engine/security_assessment.py` defines an allowlisted plugin interface and currently includes `network.tcp-exposure`. It reports a successful TCP connection as an informational exposure observation. It does not identify the service, establish a vulnerability, or determine CVE applicability.
- **Fixed Android adapter:** the reviewed ADB surface exposes four bounded read-only operations. It is not a general device agent or a complete mobile-security scanner.

`list_security_assessment_capabilities` reports which assessment plugins are implemented and which broad assessment engines are absent. Connector catalogs are descriptive; a catalog entry is not an installed adapter.

## Not implemented as general assessment engines

The repository does not currently provide a general-purpose host vulnerability scanner, service-version fingerprinting, a malware-detection engine, a universal software-composition scanner, a data-loss or secret-exposure scanner, a process-anomaly engine, or broad cloud-control-plane assessment. Existing curated knowledge, simulations and test fixtures do not substitute for those collectors and validators.

New assessment domains must arrive as reviewed adapters with an explicit evidence contract, bounded resource use, provenance, fixtures and tests. Adding a product name or a knowledge record alone does not create collection or detection capability. Plugins evaluate normalized evidence; they do not acquire authorization or perform I/O.

## Architecture and evidence rules

Collectors acquire evidence through a reviewed adapter. The adapter must enforce target scope, operation allowlists, time and result budgets, audit requirements, and any required operator approval before contacting a system. Assessment plugins consume normalized evidence and return typed findings without performing collection. Capability reporting must distinguish implemented, unavailable and prohibited operations.

Reports distinguish:

| Term | Meaning | Does not establish |
|---|---|---|
| **Declared / modeled** | A value appears in a simulation model or operator declaration. | The value is true on a live system. |
| **Imported** | A supported parser read data from an operator-supplied file. | Authenticity, completeness, freshness or correctness of the source. |
| **Observed** | A value or event was directly returned by an identified, bounded collector. | That the observation is malicious, complete or independently verified. |
| **Matched** | A deterministic rule linked evidence to a bounded knowledge record. | Exploitability or confirmed impact on the target. |
| **Inferred** | A deterministic derivation or analyst conclusion based on retained evidence. | Direct observation or certainty. |
| **Unknown / inconclusive** | Evidence or an evaluation needed for a conclusion is absent, ambiguous or insufficient. | A clean result. |

Identity and version matching must be exact enough for the claim. A port, hostname, product family or banner alone is not proof that an asset is affected by a vulnerability. Reports must retain the source, method, confidence, affected asset, limitations and relevant references. Missing coverage must remain visible.

## Authorization and safety boundaries

The operator and their organization are responsible for confirming authority and selecting a safe assessment window. The software does not establish ownership or legal authorization. A model response, natural-language request, IP address, file or MCP connection is not proof of permission.

Live operations must be bounded by the local policy and the exact structured call scope. Active discovery additionally requires explicit target approval and the signed-authorization workflow described in [SECURITY.md](../SECURITY.md). An approval for one method does not authorize a different method. If scope, policy, audit or a required approval is unavailable, execution must fail closed.

The project must not exploit vulnerabilities, guess credentials, fuzz, stress or deny service, inject code or malware, establish persistence, evade monitoring, move laterally, or change a target's state. It must not silently remediate or make production changes. A TCP connection can affect fragile equipment; passive or offline assessment is the recommended default for safety-critical environments.

`simulation: true` is a model property, not proof of host or network isolation. Process-level network guards are defense in depth, not a sandbox. Lab isolation must be enforced outside the application.

## Product claims

Do not claim universal detection, guaranteed vulnerability discovery, complete coverage of any device class, malware-free status, production safety, certification, authenticated evidence provenance or validated field accuracy. State the exact adapter, evidence source, operation, coverage denominator and tested behavior. Passing a test supports only the behavior exercised by that test.

See [architecture](architecture.md), [security policy](../SECURITY.md), [threat model](threat-model.md), [coverage matrix](coverage-matrix.md), [LLM data governance](llm-data-governance.md) and [knowledge review process](knowledge-review-process.md) for implementation details.
