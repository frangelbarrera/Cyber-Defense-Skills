# Read-only endpoint inventory contract

`engine.endpoint_inventory` validates the versioned `cds.endpoint-inventory/1` document as a declarative offline input. The reader uses a file descriptor that does not follow symlinks, limits the file to 2 MiB, rejects duplicate, non-finite, or deeply nested JSON, and opens no sockets, SSH sessions, shells, or processes. The inventory does not discover endpoints, and its fields do not authorize any action.

The `provenance` object preserves the source type and label, collector, collection time, and optionally the SHA-256 digest of the input bytes. The document digest is calculated over UTF-8 JSON with sorted keys and compact separators, excluding only `digest`; if the document declares a digest, it must match exactly. This digest detects accidental changes and binds the result to the validated content, but it does not authenticate the editor or the source.

The key set is closed. Records allow only identity and state fields (`endpoint_id`, `hostname`, `platform`, version, addresses, status, and textual references). Fields such as `command`, `exec`, `shell`, `ssh`, credentials, secrets, payloads, and writes are not accepted; any undeclared key is rejected before normalization. No arbitrary `metadata` field is retained that could conceal dangerous instructions.

## MCP integration

The server exposes `validate_endpoint_inventory` and `load_endpoint_inventory` as offline tools. Their responses use the `cds.endpoint-inventory-result/1` envelope: the complete normalized document lives in `inventory`, while the relative path and execution status live outside the document in `source`, `execution`, and `network_access`. This separation preserves the canonical digest exactly; transport code does not mutate `provenance` or add fields to the contract root. Calls are recorded through workspace auditing.

The tools do not connect to endpoints, execute their fields, convert addresses into network destinations, or grant authorization to collect data.

Offline fixture: `tests/fixtures/endpoint_inventory_read_only.json`. Coverage is in `tests/test_endpoint_inventory.py`.
