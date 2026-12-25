# Evidence assessment demo — inventory + flows in one claim report

This is the VERTICAL-1 demo path. It runs one water/Modbus
plant cell end to end from **operator evidence files** through the existing
`engine/ingest` pipeline into a single `cds.mcp.claims/1` claim report — the
same report contract as the twin-based assessment, but driven entirely by
supplied evidence instead of a hand-written twin manifest.

The fixtures are fictional and synthetic:

- `tests/fixtures/evidence/plant_cell_inventory.json` — a CMDB-style asset
  inventory: an engineering workstation (Siemens SIMATIC WinCC V7.5, `Z-ENG`),
  an HMI of the same product family **without any version field** (`Z-OT`),
  and a Modbus PLC with an unknown vendor (`Z-OT`).
- `tests/fixtures/evidence/plant_cell_flows_eve.jsonl` — a Suricata EVE
  export with a cross-zone Modbus/TCP flow (`Z-ENG` → `Z-OT`), a same-zone
  flow, and a flow whose source resolves to no inventory asset.
- `tests/fixtures/evidence/plant_cell_inventory_with_os.json` — the same
  inventory with a three-way OS-evidence control used by the tests: the
  engineering workstation declares a real `operating_system` extra field,
  the HMI declares a placeholder (`os: "unknown"`) and the PLC an empty
  value (`os: ""`). Declared values are preserved verbatim as observed
  evidence; only the real value covers that one asset's OS-identity gap,
  and no lifecycle or patch verdict is ever derived from any of them.

## Run the one-command demo

From a clean checkout, install the base package — its only runtime
dependency is PyYAML — and run the assessment directly from the checkout
root (no optional extra required for this command):

```bash
python -m pip install -e .
python -c "
from integrations.mcp_server import Workspace
report = Workspace('.').run_evidence_assessment(
    'tests/fixtures/evidence/plant_cell_inventory.json',
    'tests/fixtures/evidence/plant_cell_flows_eve.jsonl',
)
print(report['claim_report']['counts'])
for claim in report['claim_report']['claims']:
    if claim['claim_id'].startswith('unknown:evidence:'):
        print(claim['claim_class'], claim['claim_id'])
    if claim['claim_type'] in ('cve_applicability', 'product_version_applicability', 'cross_zone_flow'):
        print(claim['claim_class'], claim['claim_id'])
"
```

To run the behavioral test suite as well, install the `dev` extra first:
`pytest` is not part of the base install.

```bash
python -m pip install -e ".[dev]"
python -m pytest tests/test_mcp_evidence_assessment.py -q
```

With the optional MCP extra, the same path is exposed as the read-only
`run_evidence_assessment` tool (`inventory_path`, optional `flow_path`,
`flow_format`):

```bash
python -m pip install -e ".[mcp]"
cyber-defense-skills-ot-mcp --workspace .
```

## What the report shows

| Evidence fact | Report claim | Semantics |
|---|---|---|
| Inventory identity, zone and protocol rows | `observed` claims (`asset_identity`, `asset_context`, `asset_protocol`) with per-claim provenance (path, SHA-256, parser, record index) | Literal copies of the supplied file; the inventory and the flow export keep distinct provenance in the same report |
| WinCC V7.5 on the engineering workstation | `matched` `cve_applicability` `CVE-2026-59241` (`AFFECTED`) citing SSA-550198 | Exact curated product/version match; never labeled as an environment observation |
| HMI-01 declares no version | `unknown` `product_version_applicability` plus the `dq.incomplete_version` data-quality finding | Missing version evidence stays `unknown`; no firmware or version value is invented |
| Cross-zone Modbus flow | `inferred` `cross_zone_flow` joining the flow row with the two inventory `ip`/`zone` rows | A deterministic join of two supplied rows; not an active probe and not an isolation-policy violation, because evidence supplies no policy |
| Same-zone or unresolvable flows | no computed claim | Legitimate same-zone traffic and unattributable endpoints never over-claim |
| Modbus protocol posture | `matched` `protocol_knowledge` citing `PROTO-MODBUS-TCP` | Curated knowledge about the protocol in general; no asset-level or conversation-level authentication verdict exists in the report |
| No OS, endpoint-authentication, write-authorization or zone-policy evidence | one `unknown` scope claim per dimension (`os_identity`, `os_lifecycle_patch`, `endpoint_authentication`, `write_authorization`, `zone_isolation_policy`); the OS claims carry per-asset coverage accounting (counts plus the ids of uncovered assets, bounded) | Explicit gaps stated once at assessment scope; never inferred from the WinCC product, a hostname, a port/function code or curated posture, and never a clean result. An operator-declared `os`/`operating_system` extra field with a usable value covers only that asset's identity gap; other assets stay listed, and lifecycle/patch stays `unknown` even for the declaring asset because an identity string is not lifecycle or patch evidence. Empty and placeholder values (`""`, `"unknown"`) cover nothing |

## Limits

Assessment quality is bounded by the supplied evidence: the report never
invents identity, version or posture values, the dimensions the evidence
cannot supply (OS identity, OS lifecycle/patch, endpoint authentication,
write authorization, zone-isolation policy) are stated as explicit
`unknown` claims with per-asset coverage accounting on the OS dimensions
(the uncovered-asset id lists are bounded at 16 entries with an honest
truncation flag), and per-class emission is capped (32 claims per class)
with honest `counts.candidates` vs `counts.emitted` accounting —
assessment-scope unknowns are emitted first so the cap cannot hide them.
The `unknown` class is not a clean result. Very large evidence files
should be paged with the single-file `ingest_evidence_file` tool instead.
The path is read-only, offline and workspace-confined; no device, network
or scanner is contacted.
