# Modbus Docker Lab: Operator Guide

This lab is an optional, isolated demonstration service. It is separate from the assessment engine and must be treated as a disposable training target.

## Topology and safety

- Compose creates a Docker bridge marked `internal: true` on the fixed subnet `172.18.0.0/24`.
- The server listens on TCP/1502 inside the Docker network; **no container port is published on the host**.
- Container addresses are **fixed**, not dynamic: the slave always gets `172.18.0.10` and the optional test client `172.18.0.5`, exactly the addresses modeled in `twin/labs/modbus_docker_lab.yaml`. The twin and the running lab therefore describe the same endpoints by construction; if you change the compose subnet, update the twin manifest to match.
- `internal: true` also means the host itself has no route into `lab-net`: you cannot reach the service from the host even by IP address. Only containers attached to `lab-net` can connect. The assessment engine never connects to anything by design.
- Both the server and the optional test client attach only to the `internal: true` bridge; test traffic stays between containers.
- The container runs as the unprivileged `nobody` user.
- The service is a small custom Modbus/TCP slave with 128 in-memory holding registers.
- It supports function codes 3 (read holding registers), 6 (write single register) and 16 (write multiple registers).
- Each connection and request is emitted as one JSON object per stdout line.
- The Compose **healthcheck probes the service from loopback every 2 seconds**; those connect/disconnect records are emitted with `"healthcheck": true` so they can never be confused with analyst or test-client traffic. `cyber-defense-skills lab-check` counts them separately ("healthcheck probes excluded") and they never trigger the connection-flood pattern.
- No data is persistent and the service does not represent a real vendor PLC.

Never publish the service on `0.0.0.0`, bridge it to a plant network, or aim any test client at a production device. The Modbus writes are permitted only against this local demo container.

## Start and inspect

From the repository root:

```bash
cd lab
docker compose up --build -d modbus-slave
docker compose ps
docker compose logs --no-log-prefix modbus-slave
docker compose --profile test run --rm modbus-client
```

Expected startup output includes a JSON event with `"event":"listening"` and port 1502. The Compose health check confirms only that the demo accepts a local TCP connection; it is not a health or security certification.

There is deliberately no host-reachable Modbus endpoint. The optional `modbus-client` service is a small, standard-library-only test client that joins the same internal bridge and connects to `modbus-slave:1502`. It generates a deterministic FC3 read, FC6 single-register write, FC16 multiple-register write and FC3 read-back against the demo's in-memory registers. Custom test clients must also be attached to this isolated Docker network; do not publish the server to the host or a plant network.

## Capture ground truth

After running the included in-network client (or another client attached to `lab-net`), return to the `lab/` directory and export only the service logs:

```bash
docker compose logs --no-log-prefix modbus-slave > lab-log.jsonl
```

The JSONL includes `listening`, `connect`, `request` and `disconnect` records. Request events include the Modbus function code, unit id, client IP and write indicator. Healthcheck probes appear as `connect`/`disconnect` records from `127.0.0.1` carrying `"healthcheck": true`; to export only analyst/test-client traffic you can filter them out:

```bash
docker compose logs --no-log-prefix modbus-slave | grep -v '"healthcheck": true' > lab-log.jsonl
```

`cyber-defense-skills lab-check` already separates them, so leaving them in the file only affects the raw event count, not the flood analysis or behavior mapping.

## Compare with the modeled lab

From the repository root:

```bash
cyber-defense-skills lab-check lab/lab-log.jsonl \
  --twin twin/labs/modbus_docker_lab.yaml \
  --markdown out/modbus-lab-check.md
```

The checker classifies the function codes represented in the local protocol knowledge mapping, evaluates the modeled sensor declarations and reports predicted gaps. Function codes without a knowledge mapping are listed as unmodeled events rather than guessed.

The checker does not parse IDS/SIEM alert output. It compares the lab server's own ground-truth events with model-level expected monitoring coverage. A reported predicted detection is not evidence that a sensor generated an alert.

You can also run the conditional read-only scenario using the same exported file:

```bash
cyber-defense-skills scenario validate knowledge/scenarios/modbus-observation.yaml
cyber-defense-skills scenario run knowledge/scenarios/modbus-observation.yaml \
  --twin twin/labs/modbus_docker_lab.yaml \
  --telemetry-jsonl lab/lab-log.jsonl \
  --report-dir out/modbus-scenario
```

The scenario adapter reads the file and the simulation twin; it never opens a socket to the Docker service and never writes Modbus registers. The demo's request records carry Modbus function codes but omit a generic protocol field; for function codes 3, 6 and 16, the adapter attributes events to the explicitly configured `--protocol` value (default: `modbus-tcp`). Other event types are not assigned a protocol by inference.

## Stop and clean up

From `lab/`:

```bash
docker compose down -v
```

Remove generated logs and reports separately if they are no longer needed. Do not commit raw logs from real environments.
