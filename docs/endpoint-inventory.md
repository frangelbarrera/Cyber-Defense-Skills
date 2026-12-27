# Read-only endpoint inventory contract

`engine.endpoint_inventory` valida el documento versionado `cds.endpoint-inventory/1` como una entrada offline declarativa. El lector usa un descriptor sin seguir symlinks, limita el fichero a 2 MiB, rechaza JSON duplicado/no finito/profundamente anidado y no abre sockets, SSH, shell ni procesos. El inventario no descubre endpoints y sus campos no autorizan ninguna acción.

El objeto `provenance` conserva el tipo y etiqueta de la fuente, el colector, la hora de colección y opcionalmente el SHA-256 de los bytes de entrada. El digest del documento se calcula sobre JSON UTF-8 con claves ordenadas y separadores compactos, excluyendo únicamente `digest`; si el documento declara digest, debe coincidir exactamente. Este digest detecta cambios accidentales y liga el resultado al contenido validado, pero no autentica al editor ni a la fuente.

Las claves están cerradas. Los registros solo permiten identidad y estado (`endpoint_id`, `hostname`, `platform`, versión, direcciones, estado y referencias textuales). Campos como `command`, `exec`, `shell`, `ssh`, credenciales, secretos, payloads y escrituras no son aceptados; cualquier clave no declarada se rechaza antes de normalizar. No se conserva un `metadata` arbitrario que pudiera esconder instrucciones peligrosas.

## Integración posterior con MCP

Una futura integración puede registrar una herramienta de lectura que reciba una ruta relativa ya confinada al workspace, llame exclusivamente a `load_endpoint_inventory_file`, y devuelva el documento normalizado más su digest. Debe reutilizar el control de auditoría del workspace, mapear `EndpointInventoryError` a un resultado `INCOMPLETE`/error estructurado y conservar el `provenance` en la respuesta. No debe conectarse a los endpoints, ejecutar sus campos, convertir direcciones en destinos de red ni modificar `integrations/mcp_server.py` para hacer disponible este contrato por defecto sin una revisión separada.

Fixture offline: `tests/fixtures/endpoint_inventory_read_only.json`. La cobertura está en `tests/test_endpoint_inventory.py`.
