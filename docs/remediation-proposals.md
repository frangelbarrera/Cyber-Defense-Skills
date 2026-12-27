# Remediación defensiva proposal-only

`engine.remediation_proposals` implementa una máquina de estados offline para registrar una propuesta de remediación defensiva. No contiene executor, adaptadores, llamadas de red/MCP, subprocess, escritura de configuración ni otra primitiva que pueda cambiar un sistema. `begin_execution()` únicamente registra que un integrador externo comenzó una operación; la operación real queda fuera de este módulo.

## Contrato versionado

El contrato es `cds.remediation-proposal/1`. Una propuesta contiene `proposal_id`, `action`, `preconditions`, `postconditions`, `rollback` y `expires_at`. `action` y `rollback` son objetos declarativos; el módulo no interpreta ni ejecuta sus valores. Las precondiciones y postcondiciones son afirmaciones que el integrador externo debe evaluar y verificar. `proposal_hash` es SHA-256 sobre la representación JSON canónica ordenada de todos los campos del contrato excepto el propio hash.

## Estados y transiciones

El ciclo permitido es:

```text
proposed -> reviewed -> confirmation_1_pending -> confirmation_1_recorded
         -> confirmation_2_pending -> approved_once -> executing
         -> verification_required -> verified
```

Las salidas controladas son `failed`, `rolled_back`, `expired` y `cancelled`. `approved_once` es deliberadamente de un solo uso: una vez que se pasa a `executing`, el consentimiento no puede reutilizarse para iniciar otra ejecución. Una propuesta vencida se rechaza y pasa a `expired`; no se permite iniciar ejecución después de la expiración.

## Doble confirmación fuera del modelo

`record_confirmation_1` y `record_confirmation_2` son primitivas internas para integradores que ya hayan validado atestaciones externas. Solo registran referencias (`confirmation_id` y `actor_ref`); no autentican a las personas, no verifican una firma ni convierten esas referencias en autoridad. El segundo actor debe ser distinto y el identificador de confirmación no puede reutilizarse.

La superficie MCP de este PR **no expone** las transiciones de registro de confirmación ni `begin_execution`, `verify`, `fail` o `rollback`. Solo permite crear la propuesta, registrar una referencia de revisión, solicitar las fases de confirmación y cancelar/expirar. Por tanto, una llamada MCP no puede fabricar el estado `approved_once` ni declarar que una remediación fue ejecutada. Un integrador externo solo puede usar las primitivas internas después de validar una atestación verificable vinculada al hash de la propuesta, el policy digest, la identidad/rol y la vigencia de la aprobación.

## Auditoría y redacción

Cada transición conserva `proposal_id`, `proposal_hash`, evento y detalles. Las claves y valores que parezcan contener `password`, `secret`, `token`, `api_key`, `credential` o `private_key` se sustituyen por `[REDACTED]`. No se guardan tokens de aprobación. La auditoría en memoria de este módulo es un registro de estado; un integrador puede persistir el `snapshot()` usando su almacenamiento append-only existente. La implementación MCP mantiene las propuestas únicamente en memoria del proceso: un reinicio descarta el estado. No debe usarse como libro de aprobaciones, evidencia durable ni fuente de verdad para un cambio real.

## Uso seguro

```python
from engine.remediation_proposals import ProposalMachine, RemediationProposal

proposal = RemediationProposal.from_mapping(document)
machine = ProposalMachine(proposal)
machine.review("reviewer-42")
machine.request_confirmation_1()
# El proveedor externo autentica y separa a los confirmadores.
machine.record_confirmation_1("approval-1", "operator-1")
machine.request_confirmation_2()
machine.record_confirmation_2("approval-2", "operator-2")
# El integrador evalúa preconditions antes de solicitar la ejecución real.
machine.begin_execution()
machine.require_verification()
# El integrador verifica postconditions y decide:
machine.verify()  # o machine.fail(...), seguido de rollback declarativo
```

Las pruebas `tests/test_remediation_proposals.py` son offline y no requieren credenciales, red, MCP ni cambios reales.
