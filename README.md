# Cyber Defense Skills

> Operator-controlled defensive platform for evidence analysis, vulnerability intelligence, bounded read-only operations, and local integration through MCP.

Cyber Defense Skills connects a defensive knowledge catalog and local tools to MCP-compatible AI clients such as ChatGPT, Claude, Gemini, DeepSeek, and other clients that support the protocol. AI can coordinate investigations and explain results, but it never replaces local policy, approved scope, cryptographic authorization, or operator responsibility.

[![Version](https://img.shields.io/badge/version-0.4.0--candidate-blue.svg)](https://github.com/frangelbarrera/Cyber-Defense-Skills/releases)
[![Python](https://img.shields.io/badge/python-3.10--3.12-blue.svg)](https://www.python.org/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL%20v3-blue.svg)](https://github.com/frangelbarrera/Cyber-Defense-Skills/blob/main/LICENSE)
[![Status: Alpha](https://img.shields.io/badge/status-alpha-orange.svg)](https://github.com/frangelbarrera/Cyber-Defense-Skills#readme)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)](https://github.com/frangelbarrera/Cyber-Defense-Skills/pulls)
[![Last Commit](https://img.shields.io/github/last-commit/frangelbarrera/Cyber-Defense-Skills)](https://github.com/frangelbarrera/Cyber-Defense-Skills/commits/main)
[![PyPI version](https://img.shields.io/pypi/v/cyber-defense-skills)](https://pypi.org/project/cyber-defense-skills/)
[![MCP](https://img.shields.io/badge/Model_Context_Protocol-server-black.svg)](https://modelcontextprotocol.io/)

## Available capabilities

- **Vulnerability intelligence:** CVE/NVD metadata queries enriched with CISA KEV and FIRST EPSS, without downloading the full corpus by default.
- **Bounded network discovery:** TCP connect checks against IPs/CIDRs and ports included in local policy, with exact scope, per-target approval, limits, and auditing. It sends no payloads and reads no banners.
- **File triage:** SHA-256, SHA-1, and MD5 hashes, limited file-type identification, and hash reputation when an authorized source is available. The file is never executed, rendered, downloaded, or uploaded.
- **VirusTotal hash-only:** read-only HTTPS lookup using `VIRUSTOTAL_API_KEY`, local policy, and single-use signed approval. Only the digest is transmitted; uploads and sample downloads are not supported.
- **Offline evidence:** inventories, logs, flow exports, Nmap XML, Windows data converted to JSON, SQL exports, Suricata EVE, Zeek JSONL, and other documented formats.
- **Endpoint inventory:** offline validation of the `cds.endpoint-inventory/1` contract, canonical digest, and provenance.
- **Defensive workflows:** bounded DAGs with allowlisted adapters, budgets, checkpoints, pause, and cancellation.
- **Remediation proposals:** declarative proposals with preconditions, postconditions, expiration, dual confirmation, replay rejection, and auditing. No write executor is provided.
- **Specialized skills:** vulnerabilities, network exposure, host evidence, malware triage, cloud, identity, web/API, cryptography, SIEM/EDR, forensics, IoT/cameras, drones, and OT/ICS. Documentation-only skills do not imply that a live connector exists.

See the [capability catalog](docs/coverage-matrix.md) and [live catalog](docs/live-operations.md) to distinguish `implemented`, `planned`, `unavailable`, and `prohibited`.

## Security boundaries

The project is blue-team only. It does not exploit vulnerabilities, execute malware, accept arbitrary shell commands, guess credentials, perform brute force, conduct operational phishing, C2, persistence, lateral movement, production fuzzing, traffic injection, deauthentication, sample uploads, or silent writes to production devices, controllers, or services.

Every live operation requires local policy, structured scope, an allowlisted operation, interactive approval, and an audit record. Ed25519 approvals prove payload integrity and possession of the local key; they do not prove legal identity, ownership of the target, or external authorization. Operating-system, VM, container, and network isolation remain mandatory.

OT/ICS, aviation, drones, vehicles, cameras, medical systems, energy, water, and other safety-critical environments default to offline, passive, or read-only analysis. Automatic remediation, firewall installation, patching, configuration changes, host isolation, sample uploads, malware detonation, and arbitrary command execution are outside this contract. Results are bounded evidence, not verdicts that vulnerabilities are absent. The next phase is to add explicit per-adapter preflight, cooperative cancellation, and reputation connectors with TTL, provenance, and cross-source conflict handling.

## Installation

From PyPI, once the version has been published and verified:

```bash
python -m pip install "cyber-defense-skills[mcp]"
cyber-defense-skills-mcp --workspace .
```

From a checkout:

```bash
git clone https://github.com/frangelbarrera/Cyber-Defense-Skills.git
cd Cyber-Defense-Skills
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,mcp]"
pytest -q
ruff check .
```

Local MCP configuration over stdio:

```json
{
  "mcpServers": {
    "cyber-defense-skills": {
      "command": "cyber-defense-skills-mcp",
      "args": ["--workspace", "."]
    }
  }
}
```

The Python package is named `cyber-defense-skills`. The Node.js launcher is maintained in `npm/` as `cyber-defense-skills-launcher`; it requires the Python package to be installed locally and must not be considered published until a public release has been verified.

## Coverage and knowledge

The repository includes source-attributed knowledge about products, vendors, protocols, operating systems, lifecycle, vulnerabilities, ATT&CK for ICS techniques, digital twins, and synthetic benchmarks. It also contains evidence contracts, provenance, source catalogs, and queryable skills for defensive domains.

Coverage is measured explicitly. The project is not yet a general host vulnerability scanner, antivirus/EDR engine, complete SCA system, leakage scanner, process-anomaly engine, connected PCAP/PCAPNG ingestion pipeline, service fingerprinting system, general configuration checker, or connected live PCAP system. Entries marked `planned`, `unavailable`, and `connector_required` must not be presented as operational capabilities.

Comparative expansion using external repositories is performed through defensive rewrites, references, and original mappings. Offensive skills, payloads, C2, phishing, and exploitation content are not copied automatically. See the [safe adoption matrix](docs/competitive/anthropic-skill-adoption-matrix.yaml) and the [comparative report](docs/roadmap/implementation-status-and-anthropic-comparison.md).

### Local coverage snapshot

These figures describe files and records present in this repository; they do not represent universal coverage or guaranteed compatibility:

| Inventory | Current coverage |
|---|---|
| ATT&CK for ICS | **49 declarative technique records** |
| Protocols | **29 source-attributed protocol entries**; **35 dedicated protocol YAML profiles** |
| Products and vendors | **76 curated product-family records** across **51 known vendors/platform publishers** |
| Digital-twin examples | **9 simulation manifests** |
| Detection benchmark | **12 deterministic synthetic cases** |
| Host / engineering platform intelligence | 64 bounded host/embedded-OS lifecycle records across 12 families |

The [coverage matrix](docs/coverage-matrix.md) contains the denominators, sources, limits, and runtime evidence for each figure.

## Key documentation

- [Getting started](docs/getting-started.md)
- [Coverage matrix](docs/coverage-matrix.md)
- [Defensive live operations](docs/live-operations.md)
- [Secure connectors and remediation plan](docs/roadmap/secure-connectors-and-remediation-plan.md)
- [Endpoint inventory contract](docs/endpoint-inventory.md)
- [Defensive workflows](docs/defensive-workflows.md)
- [Remediation proposals](docs/remediation-proposals.md)
- [VirusTotal hash-only connector](docs/virustotal-hash-connector.md)
- [Blue-team skills](docs/skills-expansion.md)
- [Threat model](docs/threat-model.md)
- [Supply-chain security](docs/supply-chain-security.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## Validation and releases

Before a release, the full test suite, Ruff, wheel and sdist checks, clean installation, MCP validation, npm launcher tests, extras matrix, SBOM, and checksums are run. The local `0.4.0` version is a candidate and is not published automatically from this PR.

Releases must not claim universality, offensive autonomy, or automatic remediation. Operational status must match the capability registry, catalogs, `SECURITY.md`, threat model, and documentation.
