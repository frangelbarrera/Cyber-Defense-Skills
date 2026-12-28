# Defensive VirusTotal hash connector

`integrations.virus_total.lookup_virus_total_hash` provides a read-only lookup against the VirusTotal v3 endpoint. It accepts only a normalized hexadecimal MD5, SHA-1, or SHA-256 value (leading/trailing whitespace and uppercase characters are normalized). It rejects paths, bytes, file names, and all other input.

## Security and operation

- The only exposed operation is `GET /api/v3/files/{hash}`. There is no upload method, and the connector never reads or transmits files.
- The API key is obtained at each lookup from `VIRUSTOTAL_API_KEY` (or the configurable `api_key_env` name). It is not included in results, cache entries, provenance, or error messages. Credential availability is not assumed.
- The timeout and minimum request interval are local and configurable. The rate limiter fails closed with `local_rate_limited`; it does not sleep or generate a burst beyond the limit.
- The transport accepts only the official HTTPS origin `www.virustotal.com`, rejects redirects, and limits the response body to 128 KiB. The API key is never forwarded to other origins.
- HTTP 401/403, 404, and 429 errors are distinguished without returning provider response bodies or sensitive details.
- The cache and rate limiter are memory-only. The MCP integration keeps one instance per workspace so the TTL and interval apply across calls in the same session; they reset when the process restarts.
- Credential, network, HTTP, format, and rate-limit failures return `status: unknown`. A contradictory combination of `malicious`/`harmless` counters is also `unknown`; cleanliness is not inferred from the absence of detections.
- Every valid response includes `provenance` with the URL, operation, timestamp, and read-only marker. The hash is an operator-requested indicator, not evidence that a local file was sent.

## Integration

```python
from integrations.virus_total import lookup_virus_total_hash

result = lookup_virus_total_hash("<sha256>", timeout_seconds=8, cache_ttl_seconds=300)
```

The first version does not promise live availability: it requires a valid VirusTotal API key and HTTPS connectivity in the integrating runtime. Repository tests use a fake transport and do not call VirusTotal.
