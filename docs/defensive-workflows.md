# Defensive workflows declarativos

`engine.defensive_workflows` ofrece un motor pequeño para ejecutar workflows defensivos expresados como DAG JSON. El contrato está versionado en `engine/defensive_workflow.schema.json` (`schema_version: "1.0"`). Un documento contiene un `workflow_id`, nodos con `id`, nombre de `adapter`, dependencias y parámetros JSON, y un presupuesto compartido opcional.

## Seguridad y límites

El cliente nunca proporciona shell, `argv`, comandos, ejecutables ni callables. El integrador construye `WorkflowEngine` con un diccionario allowlist de adapters Python previamente registrados. Los parámetros se validan como JSON y tienen límite de bytes; la definición limita nodos y exige un DAG acíclico. Cada nodo consume el mismo `max_steps` y sus resultados están limitados por `max_output_bytes`.

Los adapters reciben únicamente `AdapterContext` y un mapping de parámetros. Pueden llamar a `context.checkpoint()` para observar cancelación o pausa cooperativa. El motor no importa ni ejecuta procesos, shell o comandos. Las cancelaciones no interrumpen de forma forzosa un adapter: el adapter debe cooperar llamando a checkpoint y el estado transiciona de forma auditable.

## Estados y checkpoints

Las transiciones son `planned -> running -> paused|cancelled|completed|failed`; un workflow pausado puede reanudarse con `run(..., resume=True)`, saltando nodos ya completados. `cancel()` y `pause()` solicitan una transición cooperativa. Después de cada nodo, el motor guarda un checkpoint con nodos completados, resultados acotados, pasos, error y un máximo de 512 eventos de auditoría. No se persisten adapters, parámetros secretos ni objetos Python.

`MemoryStateStore` es el default para integración embebida y tests. `JsonStateStore(path)` persiste solo esos snapshots acotados en JSON; la aplicación integradora debe proteger el archivo y definir su retención. La instancia MCP incluida en este PR usa el almacén en memoria: reiniciar el proceso descarta checkpoints y resultados. No debe interpretarse como persistencia durable ni utilizarse como registro de auditoría de larga duración.

## API mínima

```python
from engine.defensive_workflows import WorkflowEngine

engine = WorkflowEngine({
    "inventory.read": read_inventory,
    "finding.summarize": summarize_findings,
})
plan = engine.plan(document)       # valida schema, allowlist y aciclicidad
record = engine.run(document)      # ejecuta solo adapters registrados
engine.pause("asset-triage")
engine.cancel("asset-triage")
checkpoint = engine.checkpoint("asset-triage")
```

Los adapters deben tener una allowlist propia para cualquier fuente externa y aplicar sus controles de autorización. El motor es deliberadamente un núcleo de scheduling; la integración futura puede envolverlo en una API, pero no debe convertir parámetros declarativos en comandos.
