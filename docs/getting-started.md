# Getting Started: Installation and First Assessment

This guide takes a new user from a clean checkout to a verified, offline assessment report. It uses only the repository's included simulation twins. No PLC, HMI, SCADA server, sensor, SIEM or production OT network is contacted.

## 1. Scope and prerequisites

### Supported and tested environment

| Item | Current state |
|---|---|
| Python | 3.10 or newer declared by the package |
| CI-validated matrix | Python 3.10, 3.11 and 3.12 on Ubuntu 24.04 |
| Runtime dependencies | PyYAML (installed by pip from project metadata) |
| Developer/test dependencies | pytest, Ruff and jsonschema via the `dev` extra |
| Optional MCP integration | `mcp` extra |
| Optional Modbus demonstration | Docker Engine and Docker Compose v2 |
| Windows/macOS | Installation commands are provided below, but these platforms are not currently in the CI matrix; treat them as unvalidated |

For the closest match to the verified environment, use Ubuntu 24.04 with Python 3.10, 3.11 or 3.12. Windows users can use WSL2 with Ubuntu 24.04. The project does not claim that all features have been tested natively on Windows or macOS.

You need Git and access to the repository. Docker is not required for the first assessment.

## 2. Clone and install

### Linux / Ubuntu / WSL2

From a terminal:

```bash
git clone https://github.com/frangelbarrera/Cyber-Defense-Skills.git
cd Cyber-Defense-Skills

python3 --version
python3 -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

If your system has several Python versions, create the environment with the version you want to test, for example `python3.12 -m venv .venv`.

### Windows PowerShell

Open PowerShell in the directory where you keep your source projects:

```powershell
git clone https://github.com/frangelbarrera/Cyber-Defense-Skills.git
Set-Location Cyber-Defense-Skills

py -3.12 --version
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1

python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

If PowerShell blocks virtual-environment activation, allow it only for the current PowerShell process, then activate again:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

This is a process-scoped setting; do not change the machine-wide execution policy just for this project.

### macOS

The package declares Python >=3.10, but macOS is not part of the current CI matrix. If you choose to evaluate it natively, use an isolated virtual environment and report any platform-specific issues:

```bash
git clone https://github.com/frangelbarrera/Cyber-Defense-Skills.git
cd Cyber-Defense-Skills
python3 --version
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"
```

### Optional extras

Install the MCP server dependencies only if you plan to connect an MCP-compatible client:

```bash
python -m pip install -e ".[dev,mcp]"
```

The core CLI and offline assessment do not require the MCP extra or an LLM endpoint.

The MCP connector exposes `list_knowledge_records` and `get_knowledge_record` for the allowlisted `protocols`, `techniques`, `playbooks`, `malware_profiles`, `process_behaviors`, `vulnerabilities`, and `cve_intelligence` catalogs. Search results and retrieved records are labeled as curated knowledge, not observations of an environment. `run_read_only_assessment` still requires a workspace twin declaring `simulation: true`; the connector does not discover devices or collect from a live network. Catalog query limits and the read-only tool surface are enforced by the server.

## 3. First-run checks

Run these commands from the repository root with the virtual environment active:

```bash
cyber-defense-skills safety-check
cyber-defense-skills labs list
cyber-defense-skills twin validate twin/labs/minimal_lab.yaml
cyber-defense-skills twin validate twin/labs/water_treatment_lab.yaml
cyber-defense-skills knowledge
```

The package installs `cyber-defense-skills` and its short alias `htm`; both invoke the same CLI.

If the `cyber-defense-skills` executable is not on PATH, use the module entry point instead:

```bash
python -m ui.cli safety-check
python -m ui.cli labs list
python -m ui.cli twin validate twin/labs/minimal_lab.yaml
```

The safety self-test checks the configured action allowlist and the best-effort process-level egress guard. It is **not** proof that the host or container is isolated. Keep the lab disposable and apply external network restrictions.

## 4. Run the first digital-twin assessment

Start with the water-treatment example. It is a fictional model containing intentionally insecure configurations so the report has material to inspect:

```bash
cyber-defense-skills assess twin/labs/water_treatment_lab.yaml --report-dir out/water-treatment
```

The assessment writes report artifacts under `out/water-treatment/`. The console output identifies the report paths and summarizes findings, state reversion and audit verification. Inspect the Markdown report first; use the JSON report for automation and downstream analysis.

The example contains fictional assets and vendor labels. Its findings describe the declared twin only. They are not evidence that a physical plant, vendor product or live network has the same configuration.

Other included twins:

| Twin manifest | Demonstration focus |
|---|---|
| `twin/labs/minimal_lab.yaml` | Smallest onboarding model: workstation and simulated OpenPLC asset |
| `twin/labs/modbus_docker_lab.yaml` | Model of the isolated Modbus Docker validation service |
| `twin/labs/water_treatment_lab.yaml` | Fictional water-treatment plant, enterprise/DMZ/OT/SIS segmentation |
| `twin/labs/power_substation_lab.yaml` | Fictional power substation with IEC 60870-5-104 model |
| `twin/labs/multi_vendor_utility_lab.yaml` | Multi-vendor utility exercising exact-identity CVE applicability (Siemens Industrial Edge lines, Rockwell Logix model lists, Schneider M340, Windows Server historian, Ubuntu jump host) |
| `twin/labs/multi_generation_water_plant_lab.yaml` | Multi-generation water plant with generation-spanning process behavior and detection scenarios |
| `twin/labs/oil_gas_pipeline_lab.yaml` | Oil & gas pipeline SCADA simulation with DNP3/Modbus/OPC UA and a safety-instrumented overpressure trip |
| `twin/labs/smart_building_lab.yaml` | Smart building automation (BACnet/KNX/LonWorks/OPC UA) with fire-panel SIS |
| `twin/labs/wind_farm_lab.yaml` | Wind farm with IEC 61400-25 MMS turbine controllers, OPC UA upstream, pitch-control SIS |

To inspect a twin without running an assessment:

```bash
cyber-defense-skills labs show twin/labs/water_treatment_lab.yaml --full
cyber-defense-skills twin show twin/labs/power_substation_lab.yaml
```

## 5. Produce a reproducible offline baseline report

For a compact read-only baseline and an input manifest, use the dedicated assessment command:

```bash
mkdir -p out/baseline

python -m scripts.run_read_only_assessment \
  --twin twin/labs/minimal_lab.yaml \
  --output out/baseline/assessment-report.json \
  --manifest-output out/baseline/assessment-manifest.json
```

This flow runs registered read-only scenario actions against the in-memory twin. It does not run a network probe. Optional telemetry and detection rules must be supplied as local files; the tool does not connect to Suricata, Zeek or a SIEM.

Verify the report and the original twin bytes:

```bash
cyber-defense-skills-verify-assessment \
  out/baseline/assessment-report.json \
  --twin twin/labs/minimal_lab.yaml
```

A `PASS` confirms the report/manifest integrity fields and that the supplied input bytes match the recorded hashes. SHA-256 integrity is not a digital signature and does not authenticate the report author or source of the input.

See [Assessment manifest and offline verification](assessment-manifest.md) for the trust model and relocation/reproduction details.

## 6. Validate and run a read-only scenario

The included Modbus observation scenario demonstrates conditional branching. Its only registered actions are `observe` and `check`:

```bash
cyber-defense-skills scenario validate knowledge/scenarios/modbus-observation.yaml

cyber-defense-skills scenario run knowledge/scenarios/modbus-observation.yaml \
  --twin twin/labs/minimal_lab.yaml \
  --report-dir out/scenario
```

The command writes a JSON report, an audit JSONL chain and an evidence JSONL chain under `out/scenario/`. The scenario adapter reads the declared simulation twin and optional exported JSONL. It does not connect to the Modbus service or write registers.

For scenario semantics, decision conditions and optional LLM disclosure, see [Conditional agent scenarios](../knowledge/scenarios/README.md).

## 7. Run the synthetic detection-correlation benchmark

The benchmark runner uses checked-in fixtures and no network:

```bash
python benchmarks/run.py
pytest -q tests/test_detection_benchmarks.py
```

The harness contains 12 deterministic synthetic cases. It tests exact alert-rule matching, asset linkage and fail-closed behavior. These results are conformance checks on synthetic data, not real-world IDS/SIEM precision, recall, F1 or production detection coverage.

See [Benchmark harness](../benchmarks/README.md).

## 8. Optional isolated Modbus Docker lab

The separate `lab/` directory contains a small Modbus/TCP demonstration server. It is not part of the assessment engine. The engine consumes exported JSONL files and never connects to the container.

Requirements: Docker Engine and Docker Compose v2.

Start the lab from the repository root:

```bash
cd lab
docker compose up --build -d modbus-slave
docker compose ps
docker compose logs --no-log-prefix modbus-slave
docker compose --profile test run --rm modbus-client
```

The server listens on TCP/1502 inside an `internal: true` Docker bridge, and **no port is published on the host** — the host cannot reach the service even by IP address; only containers attached to the isolated `lab-net` bridge can. Container addresses are fixed to match the twin manifest (`172.18.0.10` for the slave, `172.18.0.5` for the test client, subnet `172.18.0.0/24`). It runs as the unprivileged `nobody` user. It is a disposable training service, not a PLC. Run the included optional test client from another container on the same isolated bridge: `docker compose --profile test run --rm modbus-client`. The client exercises holding-register reads (function code 3) and writes (function codes 6 and 16); writes change only the demo container's in-memory registers. Custom clients must also join this isolated Docker network. Never expose the server to the host, a real controller or a plant network.

After generating lab traffic with your local test client, export the service's JSONL ground-truth log:

```bash
docker compose logs --no-log-prefix modbus-slave > lab-log.jsonl
```

Healthcheck probes appear in the log as `connect`/`disconnect` records from `127.0.0.1` tagged with `"healthcheck": true`; `cyber-defense-skills lab-check` counts them separately and they never trigger the connection-flood pattern. See the [Modbus Docker lab operator guide](../lab/README.md) for the full topology contract.

From the repository root, analyze the exported file against the matching twin:

```bash
cd ..
cyber-defense-skills lab-check lab/lab-log.jsonl \
  --twin twin/labs/modbus_docker_lab.yaml \
  --markdown out/modbus-lab-check.md
```

The lab checker maps recognized Modbus function-code events to modeled behaviors and compares them with the twin's declared sensor coverage. A predicted detection or gap is a model-level result. It does not prove an IDS/SIEM alert fired; actual alert-log correlation is a separate offline workflow documented in [Detection correlation](detection-correlation.md).

Stop and remove the disposable service and its volumes when finished:

```bash
cd lab
docker compose down -v
```

Read [Modbus Docker lab guide](../lab/README.md) before running this demonstration.

## 9. Run tests and knowledge review

For a local development-quality check:

```bash
python -m scripts.review_knowledge --format text
ruff check .
pytest -q
```

The CI workflow additionally builds a wheel, checks packaged knowledge/lab files, generates a CycloneDX SBOM and checksum manifest, and tests Python 3.10, 3.11 and 3.12 on Ubuntu 24.04. Follow the live Actions status for the current `main` revision.

## 10. Common issues

| Symptom | Action |
|---|---|
| `cyber-defense-skills: command not found` / command not recognized | Confirm the virtual environment is active; use `python -m ui.cli ...` as a fallback |
| Python version rejected | Use Python 3.10+; for the CI-equivalent environment choose 3.10, 3.11 or 3.12 on Ubuntu 24.04 |
| `knowledge directory not found` | Run commands from the repository root or pass the supported `--knowledge-dir` option to commands that expose it |
| Twin validation fails | Confirm the manifest is the checked-in example and still declares `simulation: true`; do not remove the simulation requirement |
| Docker command unavailable | Docker is optional for the first assessment; install Docker Engine and Compose v2 only for the Modbus lab |
| Docker service cannot start | Check Docker daemon state and the server's Compose health status; keep all test clients attached only to the internal lab bridge |
| Lab log rejected | Export only the demo service's JSONL stdout with `--no-log-prefix`; do not prepend terminal text or timestamps |
| Assessment verification fails | Supply the exact original twin/telemetry/rule bytes declared in the report manifest; verification is content-based |

## 11. Generated artifacts and cleanup

The examples above write to `out/` and `lab/lab-log.jsonl`. Keep generated reports and raw telemetry outside version control unless they are sanitized, synthetic fixtures intended for contribution. Do not commit plant data, credentials, personal information, customer hostnames/IPs or unreviewed vendor advisories.

Remove local output when no longer needed:

```bash
rm -rf out
rm -f lab/lab-log.jsonl
```

On Windows PowerShell:

```powershell
Remove-Item -Recurse -Force out -ErrorAction SilentlyContinue
Remove-Item -Force lab\lab-log.jsonl -ErrorAction SilentlyContinue
```

## 12. Where to go next

- [Coverage matrix](coverage-matrix.md) — exact catalog and platform scope.
- [Architecture](architecture.md) — engine flows and trust boundaries.
- [Detection correlation](detection-correlation.md) — offline Suricata/Zeek alert contract.
- [Assessment manifest](assessment-manifest.md) — report integrity and input verification.
- [Security policy](../SECURITY.md) — permitted use and security reporting.
- [Contributing](../CONTRIBUTING.md) — review and test requirements.

## Capability discovery through MCP

The MCP server exposes two read-only discovery tools:

- `list_evidence_capabilities` reports implemented local-file parsers, unimplemented evidence formats, review-required sources and product-scope prohibitions.
- `list_intelligence_capabilities` reports the KnowledgeBase catalogs actually loaded from local files, product-family and protocol reference indexes, source-registry metadata, and NVD/KEV/EPSS source mode plus local-index freshness.

These tools return metadata only. They do not query remote services, download intelligence feeds, initiate synchronization, scan networks or contact assessed devices. Catalog records remain curated knowledge, not observations of an assessed environment. Use `list_knowledge_records` and `get_knowledge_record` to retrieve individual allowlisted records after checking which catalogs are loaded.
