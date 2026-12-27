# Conector defensivo VirusTotal para hashes

`integrations.virus_total.lookup_virus_total_hash` ofrece un lookup read-only contra el endpoint v3 de VirusTotal. Acepta únicamente un MD5, SHA-1 o SHA-256 hexadecimal normalizado (espacios exteriores y mayúsculas se normalizan). Rechaza rutas, bytes, nombres de archivo y cualquier otra entrada.

## Seguridad y operación

- La única operación expuesta es `GET /api/v3/files/{hash}`. No existe método de upload y el conector nunca lee ni transmite archivos.
- La API key se obtiene en cada lookup desde `VIRUSTOTAL_API_KEY` (o el nombre configurable `api_key_env`). No se incluye en resultados, caché, provenance ni mensajes de error. No se asume que la credencial esté disponible.
- El timeout y el intervalo mínimo de solicitudes son locales y configurables. El rate limiter falla cerrado con `local_rate_limited`; no duerme ni genera una ráfaga fuera del límite.
- El transporte solo acepta el origen HTTPS oficial `www.virustotal.com`, rechaza redirecciones y limita el cuerpo de respuesta a 128 KiB. No se reenvía la API key a otros orígenes.
- Los errores HTTP 401/403, 404 y 429 se distinguen sin devolver cuerpos del proveedor ni detalles sensibles.
- La caché y el rate limiter son exclusivamente en memoria. La integración MCP conserva una instancia por workspace para que el TTL y el intervalo se apliquen entre llamadas de la misma sesión; se reinician con el proceso.
- Los fallos de credencial, red, HTTP, formato y rate limit devuelven `status: unknown`. Una combinación contradictoria de contadores `malicious`/`harmless` también es `unknown`; no se infiere limpieza por ausencia de detecciones.
- Cada respuesta válida incluye `provenance` con URL, operación, timestamp y marca read-only. El hash es un indicador solicitado por el operador, no evidencia de que un archivo local haya sido enviado.

## Integración

```python
from integrations.virus_total import lookup_virus_total_hash

result = lookup_virus_total_hash("<sha256>", timeout_seconds=8, cache_ttl_seconds=300)
```

La primera versión no promete disponibilidad live: requiere una API key válida de VirusTotal y conectividad HTTPS en el runtime donde se integre. Las pruebas del repositorio usan un transporte falso y no llaman a VirusTotal.
