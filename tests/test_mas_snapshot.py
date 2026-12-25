"""Snapshot and registry tests: read-only discipline and capability gates."""
from __future__ import annotations

import json

import pytest

import engine.mas.snapshot
from engine.execution.safety import SafetyViolation
from engine.mas.contracts import EvidenceRef
from engine.mas.registry import (
    ROLE_CAPABILITIES,
    assets_with_versions,
    get_specialist,
    select_specialists,
)
from engine.mas.scheduler import Budget, Deadline, ExecutionContext
from engine.mas.snapshot import (
    EnvironmentSnapshot,
    EvidenceChainReader,
    IntelLocalIndex,
    freeze,
)


def _ctx(*caps: str, budget_chars: int = 100000) -> ExecutionContext:
    return ExecutionContext(
        deadline=Deadline(seconds=600),
        granted_capabilities=tuple(caps),
        depth=1,
        budget=Budget(max_chars=budget_chars),
    )


def _snapshot(**overrides) -> EnvironmentSnapshot:
    kwargs = dict(
        twin_assets={
            "WS-01": {"id": "WS-01", "product": "winlog", "version": "2.1"},
            "PLC-01": {"id": "PLC-01", "product": "plcview", "version": ""},
        },
        kb_domains={"ot-ics": {"asset_key": "plc", "values": ["plc"], "protocols": ["modbus-tcp"]}},
        evidence_records={0: {"hash": "b" * 64, "payload": {"event": "alert"}}},
        intel=None,
        motor_artifacts={},
        available_asset_ids=("PLC-01", "WS-01"),
    )
    kwargs.update(overrides)
    return EnvironmentSnapshot(**kwargs)


# ---------------------------------------------------------------- freeze
def test_freeze_produces_immutable_handouts():
    frozen = freeze({"a": [1, 2], "b": {"c": "d"}})
    assert isinstance(frozen["a"], tuple)
    with pytest.raises(TypeError):
        frozen["b"]["c"] = "x"  # type: ignore[index]


def test_freeze_rejects_arbitrary_objects():
    class Opaque:
        pass

    with pytest.raises(TypeError, match="unsupported value type"):
        freeze({"x": Opaque()})


# ------------------------------------------------------- capability gates
def test_accessor_without_capability_raises_safety_violation():
    snapshot = _snapshot()
    with pytest.raises(SafetyViolation, match="not granted"):
        snapshot.assets(_ctx("read_kb"), ("WS-01",))


def test_forged_capabilities_cannot_read_twin_state():
    """Forged capability sets never widen access (SafetyViolation, fail-closed)."""
    snapshot = _snapshot()
    forged = ExecutionContext(
        deadline=Deadline(seconds=1),
        granted_capabilities=("root_everything",),
        depth=1,
        budget=Budget(max_chars=10),
    )
    with pytest.raises(SafetyViolation, match="not granted"):
        snapshot.assets(forged, ("WS-01",))


def test_assets_projection_is_scoped_and_frozen():
    snapshot = _snapshot()
    selected = snapshot.assets(_ctx("read_twin_state"), ("WS-01",))
    assert set(selected) == {"WS-01"}
    assert isinstance(selected, type(freeze({})))


def test_evidence_records_unresolvable_ref_rejected():
    snapshot = _snapshot()
    ctx = _ctx("read_evidence")
    good = EvidenceRef(ref_type="cds.evidence", id="record-0", seq=0, sha256="b" * 64)
    assert set(snapshot.evidence_records(ctx, (good,))) == {0}
    bad = EvidenceRef(ref_type="cds.evidence", id="record-9", seq=9, sha256="b" * 64)
    with pytest.raises(ValueError, match="unresolvable"):
        snapshot.evidence_records(ctx, (bad,))


def test_evidence_records_non_evidence_ref_rejected():
    snapshot = _snapshot()
    ctx = _ctx("read_evidence")
    twin_ref = EvidenceRef(ref_type="cds.twin", id="WS-01", sha256="b" * 64)
    with pytest.raises(ValueError, match="not an cds.evidence"):
        snapshot.evidence_records(ctx, (twin_ref,))


def test_role_capabilities_are_read_only_subsets():
    from engine.mas.contracts import CAPABILITIES

    for role, caps in ROLE_CAPABILITIES.items():
        assert set(caps) <= CAPABILITIES, role


# ------------------------------------------------------------ chain reader
def test_chain_reader_validates_without_writing(tmp_path):
    records = []
    previous = ""
    for seq in range(3):
        record = {
            "ts": "t",
            "seq": seq,
            "run_id": "r",
            "scenario_id": "s",
            "node_id": "n",
            "action": "observe",
            "status": "ok",
            "payload": {"n": seq},
            "prev_hash": previous,
        }
        record["hash"] = __import__("hashlib").sha256(
            json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        previous = record["hash"]
        records.append(record)
    path = tmp_path / "evidence.jsonl"
    path.write_text("\n".join(json.dumps(record) for record in records))
    reader = EvidenceChainReader(path)
    assert len(reader.read()) == 3


def test_chain_reader_rejects_tampered_payload(tmp_path):
    record = {
        "ts": "t",
        "seq": 0,
        "run_id": "r",
        "scenario_id": "s",
        "node_id": "n",
        "action": "observe",
        "status": "ok",
        "payload": {"n": 1},
        "prev_hash": "",
    }
    record["hash"] = __import__("hashlib").sha256(
        json.dumps(record, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    record["payload"] = {"n": 999}  # tamper AFTER hashing
    path = tmp_path / "evidence.jsonl"
    path.write_text(json.dumps(record))
    with pytest.raises(ValueError, match="hash mismatch"):
        EvidenceChainReader(path).read()


# ------------------------------------------------------------------ intel
def test_intel_env_preserved_and_no_sync_threads(monkeypatch):
    """2.3: MAS never mutates CDS_INTEL_AUTO_SYNC and never spawns sync threads."""
    import os
    import threading

    monkeypatch.setenv("CDS_INTEL_AUTO_SYNC", "1")
    threads_before = threading.active_count()
    index = IntelLocalIndex(None)
    assert index.missing
    assert index.lookup("CVE-2024-0001") == {"error": "INDEX_MISSING"}
    # Fresh index that turns stale between operations: per-operation gate.
    index2 = IntelLocalIndex(None)
    index2.missing = False
    monkeypatch.setattr(index2, "_check_stale", lambda: True)
    assert index2.lookup("CVE-2024-0001") == {"error": "INDEX_STALE"}
    # Fresh lookup goes to the local function only.
    import intel.nvd_index.search as search

    monkeypatch.setattr(index2, "_check_stale", lambda: False)
    monkeypatch.setattr(
        search,
        "_lookup_cve_local",
        lambda cve, path=None, allow_auto_sync=True: {"error": None},

    )
    assert index2.lookup("CVE-2024-0001") == {"error": None}
    assert os.environ.get("CDS_INTEL_AUTO_SYNC") == "1"  # EXACT original value
    assert threading.active_count() == threads_before  # no sync thread spawned


def test_intel_missing_index_typed_error(tmp_path):
    index = IntelLocalIndex(tmp_path / "nope.sqlite")
    assert index.missing and not index.stale
    assert index.lookup("CVE-2024-0001") == {"error": "INDEX_MISSING"}


def test_intel_local_lookup_uses_pinned_path_only(monkeypatch, tmp_path):
    """MAS intel access must call the LOCAL function with the pinned path."""
    monkeypatch.delenv("CDS_INTEL_AUTO_SYNC", raising=False)
    calls: list[tuple[str, object]] = []

    import intel.nvd_index.search as search

    def spy(cve_id, path=None, allow_auto_sync=True):
        calls.append((cve_id, path))
        return {"error": "NOT_FOUND", "cve_id": cve_id.upper()}

    monkeypatch.setattr(search, "_lookup_cve_local", spy)
    index = IntelLocalIndex(None)
    index.missing = False
    index.stale = False
    monkeypatch.setattr(index, "_check_stale", lambda: False)
    result = index.lookup("CVE-2024-0001")
    assert result["error"] == "NOT_FOUND"
    assert calls and calls[0][1] is None  # no path -> default local db, never remote


def test_registry_unknown_specialist_rejected():
    with pytest.raises(ValueError, match="unknown specialist"):
        get_specialist("log-agent-extra")


def _fresh_index() -> IntelLocalIndex:
    index = IntelLocalIndex(None)
    index.missing = False  # simulate a present, fresh local index
    index.stale = False
    return index


def test_selection_predicates_exact():
    empty = _snapshot(
        twin_assets={},
        evidence_records={},
        available_asset_ids=(),
        intel=None,
    )
    assert select_specialists(empty) == ()

    intel_present = _snapshot(
        intel=_fresh_index(),
        evidence_records={},
        twin_assets={"WS-01": {"id": "WS-01", "product": "winlog", "version": ""}},
        available_asset_ids=("WS-01",),
    )
    assert select_specialists(intel_present) == ("platforms",)

    with_versions = _snapshot(
        intel=_fresh_index(),
        evidence_records={},
        twin_assets={"WS-01": {"id": "WS-01", "product": "p", "version": "1"}},
        available_asset_ids=("WS-01",),
        cve_assessments_provided=True,
    )
    assert select_specialists(with_versions) == ("platforms", "intelligence")


def test_snapshot_inputs_immune_to_post_construction_mutation():
    """2.2: mutating caller structures after build cannot change hand-outs."""
    twin = {"WS-01": {"id": "WS-01", "product": "p", "version": "1"}}
    rules = [{"id": "R-1", "signature": "sig"}]
    records = {0: {"hash": "b" * 64, "payload": {"event": "alert"}}}
    snapshot = _snapshot(twin_assets=twin, detection_rules=rules,
                         evidence_records=records, available_asset_ids=("WS-01",))
    ctx = _ctx("read_twin_state", "read_evidence")
    before_assets = dict(snapshot.assets(ctx, ("WS-01",)))
    before_rules = tuple(snapshot._detection_rules)
    # Caller mutates AFTER construction.
    twin["WS-01"]["product"] = "MUTATED"
    rules.append({"id": "R-2"})
    records[0]["payload"]["event"] = "MUTATED"
    assert dict(snapshot.assets(ctx, ("WS-01",))) == before_assets
    assert tuple(snapshot._detection_rules) == before_rules
    assert snapshot.evidence_records(ctx, (EvidenceRef(
        ref_type="cds.evidence", id="record-0", seq=0, sha256="b" * 64),
    ))[0]["payload"]["event"] == "alert"


def test_assets_with_versions_requires_product_and_version():
    snapshot = _snapshot()
    assert assets_with_versions(snapshot) == ("WS-01",)


def test_intel_race_initially_fresh_then_stale_spawns_no_thread(monkeypatch, tmp_path):
    """P1 (phase 3, A2): the OUTER freshness check passes but the INNER check
    inside _lookup_cve_local finds the index stale. With allow_auto_sync=False
    the typed INDEX_STALE result is returned and NO sync thread starts, even
    with CDS_INTEL_AUTO_SYNC=1."""
    import contextlib
    import os
    import threading

    import intel.nvd_index.search as search

    monkeypatch.setenv("CDS_INTEL_AUTO_SYNC", "1")
    fake_index = tmp_path / "index.sqlite"
    fake_index.write_bytes(b"")  # exists; never opened for real
    index = IntelLocalIndex(None)
    index.index_path = fake_index
    index.missing = False
    index.stale = False
    monkeypatch.setattr(index, "_check_stale", lambda: False)  # outer: fresh

    class FakeConn:
        def execute(self, *_a, **_k):
            raise AssertionError("no query may run once the inner check is stale")

    @contextlib.contextmanager
    def fake_connect(target, read_only=False):
        yield FakeConn()

    sync_calls: list[str] = []
    monkeypatch.setattr(search, "connect", fake_connect)
    monkeypatch.setattr(search, "_stale", lambda conn: True)  # inner: stale
    monkeypatch.setattr(
        search, "_start_background_sync", lambda: sync_calls.append("sync")
    )

    threads_before = threading.active_count()
    result = index.lookup("CVE-2024-0001")
    assert result["error"] == "INDEX_STALE"
    assert sync_calls == []  # MAS path never allowed the auto-sync
    assert os.environ.get("CDS_INTEL_AUTO_SYNC") == "1"  # env preserved
    assert threading.active_count() == threads_before  # no thread spawned

    # The HISTORICAL non-MAS path keeps its behavior: auto-sync allowed.
    result2 = search._lookup_cve_local("CVE-2024-0001", fake_index)
    assert result2["error"] == "INDEX_STALE"
    assert sync_calls == ["sync"]  # default path unchanged


def test_intel_lookup_mas_passes_allow_auto_sync_false():
    """The MAS snapshot lookup never enables auto-sync, by construction."""
    import inspect

    source = inspect.getsource(engine.mas.snapshot.IntelLocalIndex.lookup)
    assert "allow_auto_sync=False" in source


# --------------------------------- phase-3 closure: engine-record digests
def _digest(payload) -> str:
    import hashlib

    from engine.assessment_manifest import _canonical_json

    return hashlib.sha256(_canonical_json(dict(payload))).hexdigest()


def _finding_record(**overrides):
    from engine.mas.integration import canonical_finding_payload

    declared = overrides.pop("sha256", None)
    payload = {
        "finding_id": "F-1",
        "title": "weak transport",
        "severity": "high",
        "category": "crypto",
        "assets": ["WS-01"],
        "description": "d",
    }
    payload.update(overrides)
    payload["sha256"] = (
        declared
        if declared is not None
        else _digest(canonical_finding_payload(payload))
    )
    return payload


def _posture_record(**overrides):
    from engine.mas.integration import canonical_posture_payload

    declared = overrides.pop("sha256", None)
    payload = {
        "protocol_id": "modbus-tcp",
        "protocol": "modbus/tcp",
        "name": "Modbus TCP",
        "assets": ["PLC-01"],
        "matched_warnings": [
            {"id": "W-1", "assets": ["PLC-01"], "enables": ["x"], "note": "n"}
        ],
    }
    payload.update(overrides)
    payload["sha256"] = (
        declared
        if declared is not None
        else _digest(canonical_posture_payload(payload))
    )
    return payload


def test_snapshot_accepts_valid_finding_and_posture_records():
    """A valid digest passes verification; records reach specialists frozen."""
    import engine.mas.snapshot as snapshot_module

    finding = _finding_record()
    posture = _posture_record()
    snapshot = _snapshot(findings=[finding], protocol_posture=[posture])
    handed_findings = snapshot.findings_snapshot(_ctx("read_findings"))
    handed_posture = snapshot.protocol_posture_snapshot(_ctx("read_protocol_posture"))
    assert handed_findings == snapshot_module.freeze([finding])
    assert handed_posture == snapshot_module.freeze([posture])
    # Frozen hand-outs: callers cannot mutate what specialists will see.
    with pytest.raises(TypeError):
        handed_findings[0]["title"] = "MUTATED"  # type: ignore[index]


def test_snapshot_rejects_finding_tampered_payload():
    """Payload modified WITHOUT updating the digest is rejected (fail-closed)."""
    tampered = _finding_record()
    tampered["title"] = "tampered title"  # digest now stale
    with pytest.raises(ValueError, match="digest mismatch"):
        _snapshot(findings=[tampered])


def test_snapshot_rejects_finding_invalid_digest():
    for declared in ("z" * 64, "abc123", "a" * 63, 12345):
        with pytest.raises(ValueError, match="invalid sha256"):
            _snapshot(findings=[_finding_record(sha256=declared)])


def test_snapshot_rejects_posture_tampered_warning():
    tampered = _posture_record()
    tampered["matched_warnings"][0]["enables"] = ["evil-enable"]  # digest stale
    with pytest.raises(ValueError, match="digest mismatch"):
        _snapshot(protocol_posture=[tampered])


def test_snapshot_rejects_empty_finding_id():
    with pytest.raises(ValueError, match="empty finding_id"):
        _snapshot(findings=[_finding_record(finding_id="")])


def test_snapshot_rejects_empty_posture_id():
    with pytest.raises(ValueError, match="empty protocol_id"):
        _snapshot(protocol_posture=[_posture_record(protocol_id="")])


def test_snapshot_rejects_duplicate_finding_ids():
    with pytest.raises(ValueError, match="duplicate finding id 'F-1'"):
        _snapshot(findings=[_finding_record(), _finding_record()])


def test_snapshot_rejects_duplicate_posture_ids():
    with pytest.raises(ValueError, match="duplicate posture id 'modbus-tcp'"):
        _snapshot(protocol_posture=[_posture_record(), _posture_record()])


def test_snapshot_rejects_malformed_finding_payload():
    extra = _finding_record()
    extra["unexpected"] = "field"
    with pytest.raises(ValueError, match="unexpected or missing fields"):
        _snapshot(findings=[extra])
    with pytest.raises(ValueError, match="assets must be a sequence of strings"):
        _snapshot(findings=[_finding_record(assets="WS-01")])
    with pytest.raises(ValueError, match="text fields must be strings"):
        _snapshot(findings=[_finding_record(severity=3)])


def test_snapshot_never_modifies_the_records_it_verifies():
    """Verification is read-only: the caller's records are not normalized."""
    record = _finding_record()
    original = dict(record)
    _snapshot(findings=[record])
    assert record == original  # untouched, not normalized in place
    posture = _posture_record()
    original_posture = dict(posture)
    _snapshot(protocol_posture=[posture])
    assert posture == original_posture
