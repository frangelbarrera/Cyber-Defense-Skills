# Skills expansion: defensive specialists

This expansion adds ten defensive specialists under `skills/defense-skills/`. They are documentation contracts for MCP-capable clients, not new server capabilities. The existing server remains authoritative: unsupported live connectors must be reported as unavailable.

## Added specialists

| Specialist | Evidence focus | Primary MCP sequence | Live-operation boundary |
|---|---|---|---|
| [Endpoint inventory](../skills/defense-skills/endpoint-inventory/SKILL.md) | Bounded endpoint exports | `list_skill_catalog` → `list_evidence_capabilities` → `ingest_evidence_file` | No discovery or endpoint connection |
| [Cloud security](../skills/defense-skills/cloud-security/SKILL.md) | Cloud/IAM/configuration exports | catalog → capabilities → offline ingest; exact scoped `read_only_query` only for official URLs | No provider API, role assumption, or policy change |
| [Web/API defense](../skills/defense-skills/web-api-defense/SKILL.md) | OpenAPI, gateway logs, redacted captures | catalog → capabilities → `inspect_file`; exact scoped GET only when approved | No fuzzing, auth testing, mutation, or route discovery |
| [Identity and access](../skills/defense-skills/identity-access/SKILL.md) | Redacted IAM and access-review exports | catalog → capabilities → `inspect_file` → `ingest_evidence_file` | No login, token validation, or account change |
| [Crypto posture](../skills/defense-skills/crypto-posture/SKILL.md) | Public certificate and crypto metadata | catalog → capabilities → `inspect_file` → ingest | No private keys, handshake, or certificate mutation |
| [SIEM/EDR detection](../skills/defense-skills/siem-edr-detection/SKILL.md) | Alerts, rules, Zeek/Suricata/normalized events | catalog → capabilities → ingest → `run_evidence_assessment` | No live console, containment, or alert fabrication |
| [Digital forensics](../skills/defense-skills/digital-forensics/SKILL.md) | Operator-collected artifacts and timelines | catalog → capabilities → `inspect_file` → ingest | No acquisition, execution, recovery, or attribution |
| [IoT/camera defense](../skills/defense-skills/iot-camera-defense/SKILL.md) | Device, firmware, privacy, and flow exports | catalog → capabilities → ingest → offline assessment | No camera stream, ONVIF/RTSP, or vendor-cloud access |
| [Drone security](../skills/defense-skills/drone-security/SKILL.md) | UAV, ground station, firmware, and flight-log evidence | catalog → capabilities → ingest → bounded metadata lookup | No RF, flight control, jamming, spoofing, or imagery access |
| [OT/ICS safety](../skills/defense-skills/ot-ics-safety/SKILL.md) | Passive OT evidence and simulation-marked twins | catalog → capabilities → ingest → offline assessment | Safety-first; no controller writes, setpoints, or active checks by default |

## Shared contract

Each specialist defines purpose, inputs, an explicit MCP sequence, evidence classes, limitations, human escalation, non-exploitation rules, and a secret-free example. The common evidence vocabulary is:

- **Observed:** facts returned by a bounded parser or explicitly supplied read-only source.
- **Curated knowledge:** a named catalog or advisory record, never proof about the operator environment.
- **Inferred:** a bounded conclusion derived from observed fields and stated assumptions.
- **Unknown:** missing, stale, conflicting, unsupported, or unauthenticated information.

The specialists do not expand scope. They do not grant authorization, create connectors, or convert identifiers, URLs, ports, coordinates, or protocol labels into targets. Remediation, containment, credential changes, firmware updates, cloud-policy changes, and safety decisions remain human-controlled.

## Consistency checks

The existing catalog still documents the authoritative implemented surface in [`skills/defense-skills/README.md`](../skills/defense-skills/README.md) and [`docs/defense-skills.md`](defense-skills.md). The endpoint inventory contract is cross-referenced by [`docs/endpoint-inventory.md`](endpoint-inventory.md). These new files are additive guidance and do not modify `pyproject.toml` or `mcp_server.py`.
