import datetime

import pytest

from engine.remediation_proposals import (
    CONTRACT_VERSION,
    ProposalMachine,
    ProposalState,
    ProposalStateError,
    ProposalValidationError,
    RemediationProposal,
)


UTC = datetime.timezone.utc


def proposal(expires_in: int = 3600) -> RemediationProposal:
    return RemediationProposal(
        proposal_id="prop-001",
        action={"kind": "disable-account", "target": "asset-001"},
        preconditions=("asset is identified", "operator scope is valid"),
        postconditions=("account is disabled", "event is observable"),
        rollback={"kind": "restore-account", "target": "asset-001"},
        expires_at=datetime.datetime.now(UTC) + datetime.timedelta(seconds=expires_in),
    )


def approve(machine: ProposalMachine) -> None:
    machine.review("reviewer-1")
    machine.request_confirmation_1()
    machine.record_confirmation_1("confirm-1", "operator-1")
    machine.request_confirmation_2()
    machine.record_confirmation_2("confirm-2", "operator-2")


def test_hash_is_stable_and_contract_is_versioned() -> None:
    item = proposal()
    assert item.contract == CONTRACT_VERSION
    assert len(item.proposal_hash) == 64
    rebuilt = RemediationProposal.from_mapping(item.to_mapping())
    assert rebuilt.proposal_hash == item.proposal_hash


def test_full_lifecycle_is_proposal_only() -> None:
    machine = ProposalMachine(proposal())
    approve(machine)
    assert machine.state is ProposalState.APPROVED_ONCE
    machine.begin_execution()
    machine.require_verification()
    machine.verify()
    assert machine.state is ProposalState.VERIFIED
    assert [entry["event"] for entry in machine.record.audit] == [
        "proposed", "reviewed", "confirmation_1_pending", "confirmation_1_recorded",
        "confirmation_2_pending", "approved_once", "executing", "verification_required", "verified",
    ]


def test_second_confirmation_is_independent_and_replay_is_rejected() -> None:
    machine = ProposalMachine(proposal())
    machine.review("reviewer-1")
    machine.request_confirmation_1()
    machine.record_confirmation_1("confirm-1", "operator-1")
    machine.request_confirmation_2()
    with pytest.raises(ProposalStateError, match="independent"):
        machine.record_confirmation_2("confirm-2", "operator-1")
    machine.record_confirmation_2("confirm-2", "operator-2")
    with pytest.raises(ProposalStateError, match="replay"):
        machine.record_confirmation_2("confirm-2", "operator-3")


def test_single_use_approval_cannot_be_replayed() -> None:
    machine = ProposalMachine(proposal())
    approve(machine)
    machine.begin_execution()
    with pytest.raises(ProposalStateError, match="invalid transition"):
        machine.begin_execution()


def test_expiry_rejects_confirmation_and_execution() -> None:
    machine = ProposalMachine(proposal(expires_in=-1))
    machine.review("reviewer-1")
    machine.request_confirmation_1()
    with pytest.raises(ProposalStateError, match="expired"):
        machine.record_confirmation_1("confirm-1", "operator-1")
    assert machine.state is ProposalState.EXPIRED


def test_rollback_is_declarative_and_audit_is_redacted() -> None:
    machine = ProposalMachine(proposal())
    approve(machine)
    machine.begin_execution()
    machine.fail("verification failed; secret=do-not-log")
    machine.rollback("restore requested")
    assert machine.state is ProposalState.ROLLED_BACK
    assert all("do-not-log" not in str(entry) for entry in machine.record.audit)
    assert machine.record.proposal.rollback["kind"] == "restore-account"


def test_invalid_hash_and_missing_conditions_are_rejected() -> None:
    item = proposal().to_mapping()
    item["proposal_hash"] = "0" * 64
    with pytest.raises(ProposalValidationError, match="proposal_hash"):
        RemediationProposal.from_mapping(item)
    with pytest.raises(ProposalValidationError, match="preconditions"):
        RemediationProposal(
            proposal_id="prop-002",
            action={},
            preconditions=(),
            postconditions=("observable",),
            rollback={},
            expires_at=datetime.datetime.now(UTC) + datetime.timedelta(hours=1),
        )
