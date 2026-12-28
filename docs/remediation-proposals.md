# Proposal-only defensive remediation

`engine.remediation_proposals` implements an offline state machine for recording a defensive remediation proposal. It contains no executor, adapters, network/MCP calls, subprocess use, configuration writes, or other primitive that could change a system. `begin_execution()` only records that an external integrator has started an operation; the actual operation is outside this module.

## Versioned contract

The contract is `cds.remediation-proposal/1`. A proposal contains `proposal_id`, `action`, `preconditions`, `postconditions`, `rollback`, and `expires_at`. `action` and `rollback` are declarative objects; the module does not interpret or execute their values. Preconditions and postconditions are assertions that the external integrator must evaluate and verify. `proposal_hash` is SHA-256 over the sorted canonical JSON representation of all contract fields except the hash itself.

## States and transitions

The permitted lifecycle is:

```text
proposed -> reviewed -> confirmation_1_pending -> confirmation_1_recorded
         -> confirmation_2_pending -> approved_once -> executing
         -> verification_required -> verified
```

Controlled outcomes are `failed`, `rolled_back`, `expired`, and `cancelled`. `approved_once` is deliberately single-use: once the state advances to `executing`, consent cannot be reused to start another execution. An expired proposal is rejected and transitions to `expired`; execution cannot start after expiration.

## Dual confirmation outside the model

`record_confirmation_1` and `record_confirmation_2` are internal primitives for integrators that have already validated external attestations. They only record references (`confirmation_id` and `actor_ref`); they do not authenticate people, verify a signature, or turn those references into authority. The second actor must be different, and a confirmation identifier cannot be reused.

The MCP surface in this PR **does not expose** confirmation-recording transitions or `begin_execution`, `verify`, `fail`, or `rollback`. It only allows proposal creation, recording a review reference, requesting the confirmation phases, and cancellation/expiration. Therefore, an MCP call cannot fabricate the `approved_once` state or claim that remediation was executed. An external integrator may use the internal primitives only after validating a verifiable attestation bound to the proposal hash, policy digest, identity/role, and approval validity period.

## Auditing and redaction

Each transition retains the `proposal_id`, `proposal_hash`, event, and details. Keys and values that appear to contain `password`, `secret`, `token`, `api_key`, `credential`, or `private_key` are replaced with `[REDACTED]`. Approval tokens are not stored. This module's in-memory audit is a state record; an integrator may persist `snapshot()` using its existing append-only storage. The MCP implementation keeps proposals only in process memory: a restart discards the state. It must not be used as an approval ledger, durable evidence, or source of truth for a real change.

## Safe usage

```python
from engine.remediation_proposals import ProposalMachine, RemediationProposal

proposal = RemediationProposal.from_mapping(document)
machine = ProposalMachine(proposal)
machine.review("reviewer-42")
machine.request_confirmation_1()
# The external provider authenticates the confirmers and keeps them separate.
machine.record_confirmation_1("approval-1", "operator-1")
machine.request_confirmation_2()
machine.record_confirmation_2("approval-2", "operator-2")
# The integrator evaluates preconditions before requesting actual execution.
machine.begin_execution()
machine.require_verification()
# The integrator verifies postconditions and decides:
machine.verify()  # or machine.fail(...), followed by declarative rollback
```

The tests in `tests/test_remediation_proposals.py` are offline and require no credentials, network, MCP, or real changes.
