# Plant Cell A — claim-typed report fixture

This fixture is the VISION-3 small plant-cell example. It is intentionally
fictional and declares `simulation: true`. It demonstrates how the VISION-2
MCP assessment report keeps the four requested story elements separate.

## Run through the MCP assessment tool

Install the optional MCP dependency and start the read-only server from the
repository root:

```bash
python -m pip install -e ".[mcp]"
cyber-defense-skills-ot-mcp --workspace .
```

Call `run_read_only_assessment` with:

```json
{
  "twin_path": "tests/fixtures/mcp/plant-cell-a.yaml"
}
```

The report is deterministic and uses the checked-in simulation twin plus
the repository's curated knowledge. No telemetry file is supplied, so missing
telemetry remains `unknown`; no real network or device is contacted.

## Expected claims

| Story element | Report claim | Evidence semantics |
|---|---|---|
| Legacy Windows engineering station | `observed` `asset_context` for `EWS-01`; Windows Embedded 7 and `legacy_os: true` | Literal simulation-twin declarations, not an OS inventory from a real host |
| Unauthenticated industrial service | `observed` `declared_service` for `PLC-01`, protocol `modbus-tcp`, port 502, authentication `none`; plus `matched` `PROTO-MODBUS-TCP` | Authentication is explicitly declared in the fixture; it is not inferred from port 502 |
| Isolation / zone-boundary break | `observed` `declared_connection` rows — a `Z-IT`→`Z-OT` Modbus/TCP `allowed: false` expected-deny rule plus the `allowed: true` `EWS-01`→`PLC-01` edge — and the derived `inferred` `zone_isolation_violation` that joins them | The break is the declared contradiction between the two model rows (same zone pair and protocol, opposite `allowed` flags); not a packet, session or live path observation |
| Sourced vulnerability applicability | `matched` `CVE-2026-59241` for SIMATIC WinCC V7.5 on `EWS-01`, with the installed software version and Siemens ProductCERT URL | Exact product/version row from SSA-550198; the record sets `automatic_applicability: false`, so the match is not promoted to a formal vulnerability finding |

The CVE is deliberately separate from the Modbus posture. Siemens describes
CVE-2026-59241 as requiring an authenticated remote attacker with database
access; this fixture does not claim that the unauthenticated Modbus service
causes or satisfies that prerequisite. The CVE match is based only on the
declared Siemens product/version identity. The isolation finding is likewise
separate: it is derived only from the two declared connection rows, never
from the service-authentication posture or the protocol-catalog match.

## Limits

The hardware manufacturer/model/catalog number of the engineering station
remain `UNKNOWN`; the fixture models installed WinCC product identity, not a
verified PC model. The Windows OS and `legacy_os` flag are synthetic scenario
inputs, not an externally verified support-status statement. The Modbus
authentication state, the isolation expectation and the boundary-violating
connection are model declarations, not observed live configuration, and the
reported violation is a contradiction inside the declared model, not a
detected network event. No exploit, credential attempt, controller
write, scan, or device interaction is included.

Primary applicability source: [Siemens ProductCERT SSA-550198](https://cert-portal.siemens.com/productcert/html/ssa-550198.html).
