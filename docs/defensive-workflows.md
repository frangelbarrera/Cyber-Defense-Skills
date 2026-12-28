# Declarative defensive workflows

`engine.defensive_workflows` provides a small engine for running defensive workflows expressed as JSON DAGs. The contract is versioned in `engine/defensive_workflow.schema.json` (`schema_version: "1.0"`). A document contains a `workflow_id`, nodes with an `id`, adapter name, dependencies, and JSON parameters, plus an optional shared budget.

## Security and limits

The client never provides a shell, `argv`, commands, executables, or callables. The integrator constructs `WorkflowEngine` with an allowlist dictionary of previously registered Python adapters. Parameters are validated as JSON and have a byte limit; the definition bounds the number of nodes and requires an acyclic DAG. Every node consumes from the same `max_steps` budget, and its results are bounded by `max_output_bytes`.

Adapters receive only `AdapterContext` and a parameter mapping. They can call `context.checkpoint()` to observe cooperative cancellation or pause requests. The engine does not import or execute processes, shells, or commands. Cancellation does not forcibly interrupt an adapter: the adapter must cooperate by calling a checkpoint, and the state transition is auditable.

## States and checkpoints

The transitions are `planned -> running -> paused|cancelled|completed|failed`; a paused workflow can be resumed with `run(..., resume=True)`, skipping nodes that have already completed. `cancel()` and `pause()` request cooperative transitions. After each node, the engine stores a checkpoint containing completed nodes, bounded results, steps, errors, and up to 512 audit events. Adapters, secret parameters, and Python objects are not persisted.

`MemoryStateStore` is the default for embedded integrations and tests. `JsonStateStore(path)` persists only those bounded snapshots as JSON; the integrating application must protect the file and define its retention policy. The MCP instance included in this PR uses the in-memory store: restarting the process discards checkpoints and results. This must not be interpreted as durable persistence or used as a long-term audit log.

## Minimal API

```python
from engine.defensive_workflows import WorkflowEngine

engine = WorkflowEngine({
    "inventory.read": read_inventory,
    "finding.summarize": summarize_findings,
})
plan = engine.plan(document)       # validates schema, allowlist, and acyclicity
record = engine.run(document)      # runs registered adapters only
engine.pause("asset-triage")
engine.cancel("asset-triage")
checkpoint = engine.checkpoint("asset-triage")
```

Adapters must maintain their own allowlist for any external source and apply the relevant authorization controls. The engine is deliberately a scheduling core; a future integration may wrap it in an API, but declarative parameters must never be turned into commands.
