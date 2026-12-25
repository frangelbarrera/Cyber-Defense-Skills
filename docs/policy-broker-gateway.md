# Policy Broker and Logical Gateway

## Scope and safety boundary

The Policy Broker and Logical Gateway evaluate bounded operation metadata and return one deterministic decision: `allow`, `deny`, `approval_required`, or `unknown`. They do not execute operations, invoke MCP tools, connect to an MCP server, forward requests, or consume approvals. Every result includes `execution_authority: false` and `execution_status: not_performed`. An `allow` means only that the metadata matched the active policy and any required signed external approval verified; it is not permission for this product to perform the operation.

This is an evaluation/control-plane foundation, not an enforcement proxy. Existing live MCP tools and their authorization path are unchanged and are not routed through this evaluator.

## Decision semantics

- A valid policy requires an explicit matching rule. A valid policy with no matching rule returns `deny` (`NO_MATCHING_RULE`). An explicit deny takes precedence over any matching allow.
- An explicit low/moderate-risk read rule can return `allow`. A write/change/execute or high/safety-critical operation cannot be directly allowed by policy; it must be denied or require approval.
- A rule marked `approval_required` returns that decision without a proof. A reference such as a change-ticket ID is not approval. A configured Ed25519 authority must sign a short-lived attestation bound to the normalized request and exact policy digest before evaluation can return `allow`.
- Missing, malformed, unsupported, stale, ambiguous or unverifiable policy/approval state returns `unknown`, which is not permitted.
- An active kill switch returns `deny` for every request. An unavailable or unsafe kill-switch path returns `unknown`.

All decisions are deterministic for the same policy version, normalized request, approval proof, kill-switch state and evaluation time. Callers can supply `now` in tests; CLI evaluation uses the current UTC epoch time.

## Versioned policy format

Policies use schema `cds.policy-broker/1`, an explicit semantic version, an immutable `policy_id`/version pair, a hard `default_decision: deny`, exact connector/operation/target/effect selectors, data classes, risk class, and optional external approval authority public keys. A rule must be explicit; no regex, prefix, wildcard, shell command, arbitrary parameter, or caller-supplied risk level is interpreted as authority.

Install a policy version, then activate it explicitly:

```bash
python -m integrations.policy_broker --workspace ./workspace install ./policy.json
python -m integrations.policy_broker --workspace ./workspace activate operations 1.0.0
```

An installed version cannot be overwritten with different content. The active pointer stores a SHA-256 digest, which is checked on every evaluation. Changing a policy version changes its digest and invalidates approvals bound to the earlier digest. Policy management is a local CLI operation; no MCP method writes or widens policy.

The MCP server exposes a separate `evaluate_operation_policy` tool. It accepts a bounded metadata-only `request` and an optional external approval attestation, then returns the same redacted decision envelope. It cannot install or activate policies, alter the kill switch, invoke another tool, or contact a target or approval service. The tool is not wired into any existing live handler.

A minimal read-only rule has this shape:

```json
{
  "schema": "cds.policy-broker/1",
  "policy_id": "operations",
  "version": "1.0.0",
  "default_decision": "deny",
  "rules": [
    {
      "id": "linux-inventory",
      "connector": "os.linux",
      "operation": "read_inventory",
      "target": "lab-linux-01",
      "effect": "read",
      "risk": "low",
      "data_classes": ["inventory"],
      "decision": "allow"
    }
  ],
  "approval_authorities": []
}
```

For `approval_required` rules, `approval_authorities` contains an authority ID and its base64url-encoded 32-byte Ed25519 public key. The public key must be provisioned from the external approval authority through a trusted, reviewed process; this CLI does not fetch it.

## Request and external approval contract

A request contains only `request_id`, `connector`, `operation`, `target`, `effect`, `data_classes`, and optionally a non-secret `approval_reference`. Arbitrary operation parameters and payloads are rejected and are never copied into a decision. Returned references are represented by a digest.

An external attestation uses schema `cds.external-approval/1` and contains an approval ID, authority ID, non-secret reference, decision `approved`, issued/expiry epoch seconds, request digest, policy digest, and signature. The signature covers the canonical JSON object with sorted keys, compact separators, UTF-8 encoding, and the `signature` field omitted. The attestation must expire within 15 minutes and match the exact normalized request, ticket reference, configured authority, and active policy digest. The evaluator verifies but does not consume the attestation; a future live-action integration must add replay-resistant, atomic single-use consumption outside this evaluator.

Verification proves only possession of the configured signing key and integrity of the attested payload. It does not establish a person's identity, legal authority, ownership of the target, or safety of an operation.

## Kill switch and offline evaluation

The local file `var/policy-broker/KILL_SWITCH` is a deny-all switch. Presence means active; a malformed or non-regular entry is treated as active. An unsafe or unreadable parent path yields `unknown`, not permission. Use the local CLI:

```bash
python -m integrations.policy_broker --workspace ./workspace kill-switch on
python -m integrations.policy_broker --workspace ./workspace kill-switch status
python -m integrations.policy_broker --workspace ./workspace kill-switch off
python -m integrations.policy_broker --workspace ./workspace evaluate ./request.json
```

Evaluation reads local policy/request files only. It does not contact operating systems, databases, network devices, controllers, package registries, MCP servers, or approval systems. The `LogicalGateway` Python API can accept an optional local audit sink; audit entries contain bounded metadata and digests, not request bodies or approval references.

## Limitations

This phase does not provide a live policy-enforcement point, tool proxy, external ticket-system client, external key provisioning, approval consumption/replay store, operator identity verification, or OS/container isolation. The existing MCP operation handlers remain separate. Before any future adapter is connected, its capability contract, scope narrowing, signed authorization, single-use consumption, durable audit requirements, containment and compatibility must be reviewed and independently tested. Process-level policy evaluation is not a sandbox.
