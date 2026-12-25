# Home Wi-Fi / IoT claim-report fixture

This VISION-4 fixture is a fictional, simulation-only residential LAN. The
gateway, addresses, connected devices and zone membership are model data;
the assessment does not scan Wi-Fi, contact a device or observe a real home.

## Run through the read-only MCP assessment

From the repository root, install the optional MCP dependency and start the
server:

```bash
python -m pip install -e ".[mcp]"
cyber-defense-skills-ot-mcp --workspace .
```

Call `run_read_only_assessment` with:

```json
{
  "twin_path": "tests/fixtures/mcp/home-iot-lan.yaml"
}
```

## Expected report

The declared product label on `TV-01` exactly matches
`GENERIC-CONSUMER-SMART-TV` in `knowledge/intelligence/products.yaml`.
The report emits:

- an `observed` identity claim whose origin is `twin_declared`;
- a `matched` product-family claim with ETSI EN 303 645 and NIST IR 8425
  source URLs; and
- an `unknown` version-applicability claim because no model, firmware or
  software version was supplied.

Those sources support only the generic connected-smart-TV consumer-IoT class.
They do not establish a manufacturer, exact model, affected/fixed version,
software-support status, specific vulnerability or privacy/spyware behavior
for this fictional TV. The report deliberately makes none of those
conclusions. The connected speaker's identity also remains unknown.

This is a class-level knowledge match, not a vulnerability match and not
evidence that any actual television was present on a network.
