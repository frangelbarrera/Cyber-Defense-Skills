# Conditional agent scenarios

Scenarios are versioned YAML decision graphs consumed by `engine.agent.ScenarioRunner`.
Each action yields structured facts/evidence; recursively validated conditions
select declared transitions; `max_steps` bounds loops.

## Validation and safety

Root/node/branch keys are strict. All nodes must be reachable from `start`
and each must have a graph path to a terminal node. Conditions use `all`,
`any`, `not`, and comparisons `eq`, `ne`, `in`, `contains`, `exists`,
`gt`, `gte`, `lt`, `lte`. The entire tree is validated before evaluation.

The CLI only exposes registered read-only `observe` and `check` actions.
Every step passes through `SafetyGate`, the audit chain and the persistent
`scenario-evidence.jsonl` hash chain. The adapter reads the simulation twin
and optional exported lab JSONL; it does not connect to devices or write
registers. Recovery and baseline verification must succeed before completion.

## Optional LLM

Deterministic YAML branch order is the default. With `--planner llm`, an
explicitly configured endpoint may choose only among branches whose conditions
already evaluated true. Input is bounded and sanitized; errors fall back to
the first matched branch. The endpoint receives lab metadata, so external
LLM use is an explicit data transfer. It is off by default.

```bash
cyber-defense-skills scenario validate knowledge/scenarios/modbus-observation.yaml
cyber-defense-skills scenario run knowledge/scenarios/modbus-observation.yaml \
  --twin twin/labs/modbus_docker_lab.yaml --telemetry-jsonl lab-log.jsonl \
  --report-dir out/scenario
```

The JSON report includes terminal status, recovery, evidence, audit and branch
decision disclosure. A run without a terminal node is inconclusive.
