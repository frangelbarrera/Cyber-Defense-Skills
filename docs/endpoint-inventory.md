# Read-only endpoint inventory contract

`engine.endpoint_inventory` valida el documento versionado `cds.endpoint-inventory/1` como una entrada offline declarativa. El lector usa un descriptor sin seguir symlinks, limita el fichero a 2 MiB, rechaza JSON duplicado/no finito/profundamente anidado y no abre sockets, SSH, shell ni procesos. El inventario no descubre endpoints y sus campos no autorizan ninguna acción.

El objeto `provenance` conserva el tipo y etiqueta de la fuente, el colector, la hora de colección y opcionalmente el SHA-256 de los bytes de entrada. El digest del documento se calcula sobre JSON UTF-8 con claves ordenadas y separadores compactos, excluyendo únicamente `digest`; si el documento declara digest, debe coincidir exactamente. Este digest detecta cambios accidentales y liga el resultado al contenido validado, pero no autentica al editor ni a la fuente.

Las claves están cerradas. Los registros solo permiten identidad y estado (`endpoint_id`, `hostname`, `platform`, versión, direcciones, estado y referencias textuales). Campos como `command`, `exec`, `shell`, `ssh`, credenciales, secretos, payloads y escrituras no son aceptados; cualquier clave no declarada se rechaza antes de normalizar. No se conserva un `metadata` arbitrario que pudiera esconder instrucciones peligrosas.

## Integración MCP

El servidor expone `validate_endpoint_inventory` y `load_endpoint_inventory` como herramientas offline. Sus respuestas usan el envelope `cds.endpoint-inventory-result/1`: el documento normalizado completo vive en `inventory`, mientras que la ruta relativa y el estado de ejecución viven fuera del documento en `source`, `execution` y `network_access`. Esta separación preserva exactamente el digest canónico; el código de transporte no muta `provenance` ni añade campos a la raíz del contrato. Las llamadas quedan registradas mediante la auditoría del workspace.

Las herramientas no conectan a los endpoints, no ejecutan sus campos, no convierten direcciones en destinos de red y no confieren autorización para recopilar datos.

Fixture offline: `tests/fixtures/endpoint_inventory_read_only.json`. La cobertura está en `tests/test_endpoint_inventory.py`.
