# Offline MCP inventory, snapshots and drift comparison

CYBER-DEFENSE-SKILLS's workspace MCP server can inspect an operator-supplied MCP inventory document without connecting to the declared MCP server or invoking any discovered tool. These tools analyze metadata only; they do not determine whether a server is trustworthy or safe.

## Registered tools

- `list_mcp_inventory` reads a bounded JSON inventory beneath the configured workspace and returns one page from a selected collection (`servers`, `tools`, `prompts`, `resources`, `dependencies`, or `permissions`). The default page is 25 entries; the maximum is 100.
- `create_mcp_snapshot` returns a canonical `cds.mcp-snapshot/1` document from an inventory. It does not write files.
- `get_mcp_snapshot` reads and verifies a snapshot file beneath the workspace.
- `diff_mcp_snapshots` compares a current snapshot with an optional baseline. A missing baseline returns `UNKNOWN`; invalid input returns `INCOMPLETE`.

All file paths are constrained to regular files beneath the workspace root, and input/output size limits are enforced. The tool layer does not open sockets, contact declared endpoints, execute tools, or write snapshots. The returned snapshot can be retained by the operator using their normal local artifact-handling workflow before it is supplied to `get_mcp_snapshot` or `diff_mcp_snapshots`.

## Inventory contract

The canonical contract is [`cds.mcp-inventory/1`](../schemas/cds.mcp-inventory-1.schema.json). An input document has this general shape:

```json
{
  "schema": "cds.mcp-inventory/1",
  "source_label": "local-review",
  "generated_at": "2026-12-06T15:00:00Z",
  "servers": [
    {
      "server_id": "example-server",
      "name": "Example server",
      "transport": "stdio",
      "endpoint_ref": "local executable reference",
      "auth_scopes": [],
      "declared_capabilities": ["tools"]
    }
  ],
  "tools": [],
  "prompts": [],
  "resources": [],
  "dependencies": [],
  "permissions": [],
  "limitations": []
}
```

The parser rejects duplicate JSON keys, non-finite numbers, unknown contract fields, dangling server references, invalid timestamps, excessive nesting, oversized files and unsupported schema versions. Endpoint and resource URI references are represented as SHA-256 digests to preserve comparison capability without returning connection destinations or credentials. Text values are subject to bounded secret-pattern redaction. Hashes are comparison-integrity aids, not proof of origin or authenticity.

## Snapshot and diff semantics

The snapshot contract is [`cds.mcp-snapshot/1`](../schemas/cds.mcp-snapshot-1.schema.json). It carries canonicalized records, the inventory reference, a canonicalization version, a content fingerprint and an explicit integrity statement. A snapshot is rejected if its embedded records are not canonical or its fingerprints do not match.

The diff contract is [`cds.mcp-diff/1`](../schemas/cds.mcp-diff-1.schema.json). Each change has a stable identifier, a SHA-256 evidence reference, before/after digests where applicable, a field path, a conservative risk class and status `UNKNOWN`. Changes indicate metadata drift, not malicious intent. A no-change comparison is not a safety verdict. Missing baselines and invalid/corrupt snapshots never produce `SAFE`.

A diff calls out changes to tool descriptions and schemas, declared permissions/scopes, endpoint references, transports, dependencies and other normalized metadata. Records are compared by stable IDs, and output order is deterministic.

## Synthetic regression harness

Run the deterministic, offline fixture harness from a checkout with the project test dependencies installed:

```bash
python -m scripts.mcp_inventory_harness
pytest -q tests/test_mcp_inventory.py tests/test_mcp_inventory_harness.py
```

The versioned fixture catalog under `tests/fixtures/mcp_inventory/` includes exact golden diffs for poisoning, indirect injection, rug pull, privilege expansion, secret-request metadata, exfiltration intent, server shadowing, schema expansion, endpoint change, and a truncated partial-parse case. Each fixture declares that network access, execution authority, and executable content are absent; fixture file hashes are pinned in the catalog. The harness compares complete normalized diff documents and emits deterministic JSON. It does not resolve endpoint references, open a connection, invoke an MCP tool, or execute fixture data. These synthetic metadata cases exercise parser and comparison behavior only; they are not a live-server security assessment.

## Limitations

The inventory is supplied by the operator and is not cryptographically authenticated. The inventory tools do not discover a live server, verify an endpoint, evaluate an MCP policy, or inspect runtime behavior. The regression harness uses synthetic fixtures and does not test live-server behavior. An inventory may be incomplete or stale; declared metadata is not proof of effective runtime permissions or behavior. Retain provenance and review source integrity separately.
