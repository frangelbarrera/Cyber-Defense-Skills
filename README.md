# Cyber Defense Skills

> **About:** Defensive cybersecurity skills for an AI agent. CVE lookup, authorized scanning, malware triage, host review, secret exposure. Read-only outside the operator scope.

This repository provides the local MCP server and the `defense-skills` specialist catalog. Connect it to an MCP-capable AI client over local stdio; the client may be ChatGPT, Claude, Gemini, DeepSeek, or another compatible model. The model coordinates investigations, but the server enforces structured operator scope, local policy, approvals, audit, rate limits, and read-only boundaries.

## Specialists available now

- **Vulnerability intelligence** — `lookup_cve` and `search_cves` query NVD metadata and enrich results with CISA KEV and FIRST EPSS without downloading the NVD corpus.
- **Network exposure** — plan, approve, and execute one bounded TCP-connect objective against operator-written IPs/CIDRs and ports. No payloads, banners, fuzzing, brute force, or exploitation.
- **Malware triage** — `inspect_file` hashes one operator-supplied file and can perform explicitly authorized hash-reputation lookup. The file is never executed, rendered, uploaded, or returned.
- **Host evidence review** — `ingest_evidence_file` and `run_evidence_assessment` review operator-exported Windows, Linux, macOS, inventory, log, database, flow, and Nmap evidence offline.
- **Defensive exposure review** — inspect bounded local files and supported exports without probing third-party services or exfiltrating secrets.
- **Security report interpretation** — explain evidence, curated records, advisories, confidence, uncertainty, and gaps without turning catalog data into facts.
- **Official legal and regulatory sources** — read an operator-supplied official URL only when it is inside structured read-only scope; this is source indexing, not legal advice.

The exact tool sequence for each specialist is documented in [`skills/defense-skills/`](skills/defense-skills/) and [the integration guide](docs/defense-skills.md). If a capability is not implemented by the server, the AI must say so rather than imply universal coverage.

## Live operations layer

The MCP server exposes a bounded live-tool catalog through `list_live_tool_catalog`, an approval-only planner through `plan_live_operation`, and `execute_live_operation` for reviewed local adapters. Nmap safe discovery, ClamAV file scanning, Semgrep SAST and Trivy filesystem scanning are implemented as fixed, read-only subprocess profiles; VirusTotal hash lookup and hosted intelligence remain connector-dependent and are explicitly unavailable until their connectors are reviewed. Installed binaries are detected without execution.

The `analyze_hash_indicator` and `analyze_url_indicator` tools provide offline indicator analysis. Hashes are normalized conservatively and remain `unknown` without a source lookup. URLs are parsed without DNS, HTTP, redirects or content retrieval. See [Live Defensive Operations](docs/live-operations.md).

## Installation

Requires Python 3.10 or newer.

```bash
python -m pip install "cyber-defense-skills[mcp]"
cyber-defense-skills-mcp --workspace .
```

Example local MCP configuration:

```json
{
  "mcpServers": {
    "cyber-defense-skills": {
      "command": "cyber-defense-skills-mcp"
    }
  }
}
```

The distribution brand is **Cyber Defense Skills**: PyPI `cyber-defense-skills` and npm `cyber-defense-skills`. The `defense-skills` directory contains the specialist catalog.

## Safety boundary

This is a defensive, operator-controlled assessment surface. It does not exploit vulnerabilities, deliver payloads, execute malware, guess credentials, perform lateral movement, write to controllers or production systems, or silently remediate. Live activity requires the operator's local policy, exact structured scope, and the approvals described in [SECURITY.md](SECURITY.md). OT/ICS, medical, vehicle, camera, drone, and other safety-sensitive environments default to passive or offline evidence unless an exact active check is explicitly approved.

## Product vision and target capabilities

**Cyber Defense Skills is intended to become a technology-agnostic, defensive cyber-security assessment platform.** Its central objective is to build and continuously enrich a broad understanding of technologies, identify vulnerabilities, weaknesses, exposure and anomalous conditions, and help operators assess their environments without exploiting systems or intentionally changing their state. The project is blue-team oriented: it is not an autonomous penetration-testing or exploitation framework.

This section describes the **target product vision**, not a claim that every capability is already implemented in the current Alpha release. Current implementation status and supported inputs are documented separately below and in the project coverage documentation.

### Technology coverage and knowledge model

The long-term knowledge scope is cross-domain and includes, without being limited to:

- Operating systems, endpoints, servers, workstations and endpoint software.
- Network infrastructure, including routers, switches, firewalls, wireless networks, Wi-Fi, load balancers and network services.
- Cloud platforms, virtualization, containers, orchestration platforms and hosted infrastructure.
- Hardware, embedded systems, firmware, BIOS/UEFI, BMC, microcontrollers and storage systems.
- IoT, industrial IoT, smart-home technologies, cameras and connected devices.
- OT/ICS environments, including PLC, SCADA, DCS, HMI, RTU, industrial networks and their protocols.
- Web applications, APIs, databases, middleware, enterprise platforms, software packages and their dependencies.
- Telecommunications and other specialized technology domains, including automotive, aviation, medical and other safety- or mission-critical systems.

The objective is broad technological coverage, not a promise that every product, version or niche technology will always be known. Coverage must be measured, source-backed and explicit about gaps.

### Online-first threat and technology intelligence

The knowledge architecture should be **online-first, with a compact offline baseline**. Cyber Defense Skills should not attempt to vendor, mirror or embed massive copies of public documentation and vulnerability datasets in the repository. Instead, it should expose maintained source catalogs and lightweight connectors to public information services, preferably free and openly accessible APIs and databases, and retrieve relevant material on demand through the MCP/LLM workflow.

Relevant source categories include:

- Vulnerability and exposure intelligence, including CVE/NVD, CISA KEV, EPSS, CWE and CAPEC.
- Vendor security advisories, product security incident response pages, firmware and software lifecycle notices, end-of-life announcements and supported-version matrices.
- Official product documentation, configuration references, protocol specifications, standards and hardening guidance.
- Software and dependency intelligence, package and component metadata, SBOM-related sources and public security advisories.
- MITRE ATT&CK and other relevant defensive technique, detection and threat-knowledge references.
- Reputable technical research, security publications and investigations that can add context beyond structured vulnerability feeds.

For each external source, the platform should retain its identity, purpose, access method, URL or API endpoint, applicable technology domains and any relevant usage constraints. Retrieved facts should retain source attribution, retrieval time, publication or update date when available, affected product/version scope and confidence. The system should compare sources, identify stale or conflicting information, and proactively consult alternative authoritative sources when context is incomplete or a reference is old.

External retrieval must be bounded and efficient: query only what is relevant to the assets and questions under assessment, respect API terms and rate limits, and use small, controlled caches where useful. The offline component should preserve essential schemas, matching logic, selected high-value knowledge and enough cached context to support limited assessments without connectivity; it is not intended to contain a copy of the entire internet.

### Authorized asset and environment discovery

Cyber Defense Skills should be able to build an evidence-based picture of an environment instead of depending exclusively on manually supplied inventories. It should combine operator-provided information with authorized collection and discovery, as permitted by the selected assessment mode and scope.

Potential evidence sources include asset inventories and CMDB exports, configuration backups, software and hardware manifests, SBOMs, firmware metadata, logs, security events, flow records, packet captures, network-device telemetry, cloud and virtualization inventory APIs, and approved read-only interfaces. The platform should identify, where evidence permits, manufacturers, models, product families, versions, firmware, operating systems, services, protocols, dependencies, exposed interfaces, configurations and relationships between assets.

Collection must be explicit about what was directly observed, what was declared by an operator, what was matched from external knowledge, what was inferred by a documented rule and what remains unknown. Missing data must not be silently filled with guesses. The platform should identify blind spots and ask the operator for additional context or evidence when that could materially improve the assessment.

### Assessment modes and non-destructive operating boundary

The target platform should support clearly separated assessment modes:

1. **Offline evidence analysis:** assess files, inventories, configurations, logs, telemetry, SBOMs, firmware metadata and other operator-supplied evidence without contacting the assessed environment.
2. **Passive analysis:** interpret available network traffic, event streams and telemetry without transmitting probes to the assets being assessed.
3. **Authorized read-only inspection:** retrieve explicitly permitted information through read-only interfaces, APIs or protocols, without changing configuration or operational state.
4. **Controlled non-destructive active discovery and checks:** perform bounded network discovery, service identification and safe protocol-specific checks where the operator has explicitly authorized the exact targets and methods.

The security boundary is **assessment without exploitation or intentional state change**. The platform must not attempt exploitation, deploy payloads, perform brute-force or password-spraying activity, conduct denial-of-service or stress testing, fuzz production services, alter configurations, write to controllers, upload firmware, create or modify accounts, restart services, reboot devices, or make other operational changes. MCP tools and LLM instructions must not be treated as authorization by themselves; authorization, target scope and permitted methods must be enforced by the assessment controls.

Active discovery is not the same as passive observation: even a non-destructive probe transmits traffic and can affect fragile or safety-critical equipment. Therefore active checks must be opt-in, scope-bound, rate- and concurrency-limited, timeout-bounded, auditable and cancellable, with conservative protocol-specific safety profiles. OT/ICS and other safety-critical environments should default to passive or offline assessment unless an operator explicitly approves a suitable active profile. The system must stop or decline a check when its safety cannot be established.

### Defensive findings and conservative vulnerability assessment

The platform should assess more than CVE identifiers. Its target finding categories include known vulnerabilities and their applicability; unsupported or obsolete software and firmware; insecure or unnecessary exposed services; weak or unsafe protocols; insecure configuration and hardening gaps; vulnerable libraries and dependencies; authentication, authorization and access-control weaknesses; cryptographic weaknesses; suspicious or anomalous conditions; and risks arising from dependencies, trust relationships or combinations of otherwise separate weaknesses.

A product/version match must not automatically be reported as a confirmed vulnerability. Findings should be conservative and evidence-driven, with explicit states such as confirmed, potential, unverified or unknown where appropriate. Each finding should explain the evidence supporting it, the evidence still missing, the affected asset and version assumptions, source references, confidence, severity, potential impact and relevant limitations. Conflicting sources and incomplete visibility must remain visible. The platform should prefer asking for more context or performing an additional safe check over generating unsupported certainty or large volumes of false positives.

### Environment relationships, analysis memory and correlation

Cyber Defense Skills should maintain an efficient, bounded representation of the environment under assessment. This model should relate assets to hardware and software components, services, interfaces, protocols, dependencies, communication paths, zones, trust relationships and business or operational functions where known.

Correlation should operate at both asset level and environment level. The platform should be able to identify potential attack paths or exposure chains, vulnerable dependencies, risky communication relationships, segmentation weaknesses and combinations of findings that increase overall risk. Relationships must retain their evidence basis and must distinguish observed communication from declared topology and inferred relationships. Unknown or unobserved links must not be represented as facts.

Assessment memory should preserve only useful, structured context: asset identities, source-backed facts, relationships, previous findings, unresolved questions and assessment provenance. It should be bounded, reusable and updateable, avoiding uncontrolled ingestion of raw datasets or unbounded growth of conversational memory.

### MCP/LLM-assisted investigation and operator-led remediation

The MCP interface should expose narrowly scoped, auditable assessment and intelligence operations so a connected LLM can coordinate investigations, query relevant external sources, correlate returned evidence, identify missing context and ask the operator focused follow-up questions. The LLM should be proactive in pursuing safe avenues of verification, but tool-side authorization and safety controls must remain authoritative; an LLM must not be able to expand scope or bypass restrictions through natural-language instructions.

Reports should list findings across severity levels and provide traceable evidence, source links, confidence, affected assets, potential impact, uncertainty and recommended remediation or mitigation. When requested, the platform should retrieve additional technical references and provide a deeper explanation. It may guide an operator through remediation planning and subsequent read-only verification, but **the operator retains the decision and responsibility for any change**. The platform must not silently remediate or make production changes.

### Core design principles

- Defensive, blue-team purpose; no exploitation or destructive testing.
- Technology-agnostic ambition with measurable, source-backed coverage.
- Online-first intelligence retrieval with a deliberately small offline baseline.
- Authorized, bounded collection with passive and read-only modes preferred.
- Explicit separation of observed, declared, matched, inferred and unknown information.
- Conservative findings, transparent uncertainty and low false-positive tolerance.
- Evidence-backed asset relationships and resource-bounded assessment memory.
- MCP/LLM assistance without delegating authorization or safety enforcement to the model.
- Reproducible, auditable reports; operator-controlled remediation.



**Cyber Defense Skills** is intended to become an operator-controlled, technology-agnostic defensive assessment platform for authorized systems and networks. The current release analyzes simulation twins and supported offline evidence, provides selected bounded live reads, and performs explicitly approved TCP endpoint discovery through a local MCP. Discovery requires local policy, exact target/port scope, per-target approval and a short-lived signed authorization. The current network check sends no application payload and reads no banner; its assessment plugin reports reachability only. The platform never exploits, writes to targets, injects code or malware, guesses credentials, fuzzes services, or performs destructive testing.

[![CI](https://github.com/frangelbarrera/CYBER-DEFENSE-SKILLS/actions/workflows/ci.yml/badge.svg)](https://github.com/frangelbarrera/CYBER-DEFENSE-SKILLS/actions/workflows/ci.yml)
[![MIT License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python 3.10–3.12](https://img.shields.io/badge/Python-3.10--3.12-blue.svg)](pyproject.toml)

## What it does

- Validates and assesses declarative digital twins that explicitly set `simulation: true`.
- Reviews supported, operator-authorized offline files: inventories and flow exports (Suricata EVE, Zeek JSONL), syslog text, operator-converted Windows EVTX JSON, SQL schema/grant dumps, saved read-only SELECT exports (CSV/JSON), and previously generated Nmap XML.
- Matches evidence against curated, source-attributed product, protocol, and vulnerability knowledge while keeping unknowns explicit.
- Produces reproducible CLI/MCP reports; optional MCP tools use local stdio.
- Exposes scope-declared read-only operator tools (``read_only_query``, ``inspect_file``, ``audit_tail``, ``credentials_list``) with typed errors, secret redaction on every returned string, and a local append-only JSONL audit log under ``var/audit/``. The operator's client supplies a structured scope object per call; the server validates its structure and enforces it (the server cannot verify scope provenance, which stays the client's responsibility).
- Provides ``inspect_connector_export`` for bounded, operator-supplied JSON exports from Android, iOS, Wi-Fi/LAN, SCADA/ICS, drones and endpoints. Android additionally has one reviewed ADB read-only adapter with exactly ``device-identity``, ``app-manifest``, ``security-settings`` and ``diagnostic-logs``; it requires an already paired/authorized device, fixed bounded arguments, local policy/scope and an external signed approval. It never accepts shell, scripts or arbitrary commands and never writes, installs, unlocks or extracts backups.
- Includes a local signed-authorization foundation for future high-risk adapters. ``cyber-defense-skills-authorize`` creates short-lived, single-use approvals outside the MCP conversation; it proves integrity and possession of the local authorization key, not legal identity or ownership. No write-capable remediation operation is enabled by this feature.
- Includes a versioned, deny-by-default Policy Broker and metadata-only Logical Gateway. ``cyber-defense-skills-policy`` evaluates exact operation metadata, verifies configured external Ed25519 approval attestations and honors a local deny-all kill switch; it never invokes or forwards tools. See [Policy Broker and Logical Gateway](docs/policy-broker-gateway.md).
- Includes a separate local enforcement simulation that atomically records verified approval use and rejects replay; it remains disconnected from MCP handlers and never executes operations. See [Replay-Resistant Enforcement Simulation](docs/replay-resistant-enforcement-simulation.md).

## Coverage snapshot

| Inventory | Current coverage |
| --- | --- |
| Techniques | **49 declarative technique records** |
| Protocols | **29 source-attributed protocol entries**; **35 dedicated protocol YAML profiles** |
| Product knowledge | **76 curated product-family records** across **51 known vendors/platform publishers** |
| Digital-twin examples | **9 simulation manifests** |
| Detection benchmark | **12 deterministic synthetic cases** |
| Host / engineering platform intelligence | 64 bounded host/embedded-OS lifecycle records across 12 product families (Windows IoT/Server/Desktop, Ubuntu, Debian, macOS, iOS, Android, QNX, FreeRTOS, VxWorks, Zephyr) |
| Active network assessment | **1 bounded method** (TCP connect) and **1 assessment plugin** (reachability observation); no service identification or vulnerability confirmation |
| Offline evidence formats | **8 implemented**: asset-inventory JSON (v1/v2), Suricata EVE, Zeek JSONL, syslog text, operator-converted Windows EVTX JSON, SQL schema/grant dumps, saved SELECT exports (CSV/JSON), and Nmap XML import. **PCAP/PCAPNG remains not connected** (offline adapter design only) |

Counts are checked against repository contents. See the [quality gates and local validation policy](docs/quality-gates.md) for the complete verification contract.

Live reads and bounded active TCP discovery are available only inside the operator's local policy. Network operations fail closed unless the operator has installed `var/policy/operator-scope.json`; each call is narrowed to that policy, with no target, port or path outside it. Discovery additionally requires explicit per-target approval and a matching signed authorization, and accepts only literal IP addresses or CIDRs (not hostnames) to prevent implicit DNS resolution from changing the approved destination. The only active network scanner currently implemented is TCP connect: it sends no application payload, reads no banner and does not identify software or determine vulnerability applicability. `security_assessment` emits an informational observation for a reachable endpoint; an empty or partial result is never a clean verdict. The project has no general host vulnerability scanner, malware-detection engine, software-composition scanner, data-leakage scanner or process-anomaly engine yet. Credential guessing, brute-force authentication, exploitation, target writes and autonomous actions are prohibited. An MCP or LLM connection adds no authority. PCAP/PCAPNG ingestion remains unconnected. Read [SECURITY.md](SECURITY.md) before use; process-level network guards are not a substitute for OS, container, VM and network isolation.

For proactive investigations, the MCP also exposes an interactive operator workflow: `plan_operator_workflow` creates per-target/per-port questions without connecting, `decide_operator_workflow` records an explicit approval or rejection for one exact candidate, and `execute_approved_operator_workflow` requires a matching short-lived signed authorization and consumes both approvals once. Scope changes, missing decisions, rejected objectives, missing authorization and repeated execution fail closed. The current executable workflow action is limited to bounded TCP connect discovery. Android ADB uses the same policy/scope/authorization boundary through `prepare_android_operation` and `execute_android_operation`; preparation does not contact the device.

`list_connector_capabilities` publishes connector maturity for Android/iOS, Wi-Fi/LAN, SCADA/ICS, drones and computer/server endpoints. `list_security_assessment_capabilities` separately identifies assessment engines that actually exist and those that do not. Both are descriptive only: offline exports and simulation twins can be analyzed where listed, and Android's reviewed live surface is limited to the four fixed ADB read-only operations above. Physical router, industrial, autopilot and endpoint adapters remain unavailable until a reviewed implementation exists. Any future active adapter must ask per target and per operation before connecting; writes, firmware upload, control commands, deauthentication and unlock bypass remain outside the contract.

## Development quick start (from source)

Python 3.10 or newer is required.

```bash
git clone https://github.com/frangelbarrera/CYBER-DEFENSE-SKILLS
cd CYBER-DEFENSE-SKILLS
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"

cyber-defense-skills safety-check
cyber-defense-skills assess twin/labs/water_treatment_lab.yaml --report-dir out/water
```

For local validation, run `pytest -q` and `ruff check .`. See the [installation and first-assessment guide](docs/getting-started.md) for Windows, macOS, and additional workflows.

## MCP and CVE intelligence

The full workspace MCP server is available over local stdio after installing the optional MCP extra:

```bash
python -m pip install -e ".[mcp]"
cyber-defense-skills-ot-mcp --workspace .
```

Both `cyber-defense-skills-ot-mcp` and `cyber-defense-skills-mcp` start the full workspace server, which registers the simulation-twin, knowledge, offline-evidence, scope-declared operator, CVE metadata, and local MCP inventory/snapshot/diff tools. Inventory analysis is offline: it does not connect to declared MCP endpoints or invoke discovered tools. The CVE-metadata-only server remains separately available as `python -m intel.nvd_index.mcp`. Use this local configuration (no hosted MCP URL is provided):

```json
{
  "mcpServers": {
    "cyber-defense-skills": {
      "command": "cyber-defense-skills-mcp"
    }
  }
}
```

CVE lookups use **remote mode by default**: query NVD, CISA KEV, and EPSS without downloading the NVD corpus; small KEV/EPSS metadata caches live under `var/intel/cache/` for 24 hours. **Local mode is optional** and requires an explicit `python -m intel.nvd_index.sync` to download public feeds and build the SQLite index. Selecting local mode does not start a sync.The Node.js distribution is published on npm as cyber-defense-skills. The Python distribution is available on PyPI as cyber-defense-skills. Both installation options are documented in the Installation section above. Operator tools are scope-declared: the operator's client supplies a structured scope object per call, and the server — not the model — validates and enforces it. The server cannot verify who produced the scope; provenance is the client's responsibility.

## Documentation

- [Coverage and documentation index](docs/coverage-matrix.md)
- [Offline PCAP analysis schema](schemas/cds.pcap-analysis-1.schema.json)
- [Evidence ingestion and capability registry](docs/evidence-ingestion.md)
- [Competitor references and product roadmap](docs/competitive-landscape.md)
- [Getting started and MCP capability discovery](docs/getting-started.md)
- [Offline MCP inventory, snapshots and drift comparison](docs/mcp-inventory.md)
- [Versioned policy evaluation and the metadata-only logical gateway](docs/policy-broker-gateway.md)
- [Replay-resistant enforcement simulation](docs/replay-resistant-enforcement-simulation.md)
- [Product scope and evidence semantics](docs/product-charter.md)
- [Threat model](docs/threat-model.md)
- [CVE metadata index and source handling](docs/intel/NVD_INDEX.md)
- [Offline evidence-assessment demo](docs/evidence-assessment-demo.md)
- [Isolated Modbus lab](lab/README.md)
- [Supply-chain security](docs/supply-chain-security.md)
- [Secure connector and remediation plan](docs/roadmap/secure-connectors-and-remediation-plan.md)
- [Contributing](CONTRIBUTING.md)

**Status:** Alpha. **License:** MIT.
