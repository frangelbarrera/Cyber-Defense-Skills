from __future__ import annotations

import json
import time

import pytest

from integrations import operator_authorization as authorization_module
from integrations.operator_authorization import (
    AuthorizationError,
    create_approval,
    initialize,
    verify_and_consume,
)


def _payload() -> dict[str, object]:
    return {
        "policy_digest": "policy-1",
        "scope_digest": "scope-1",
        "adapter": "network",
        "operation": "discover_endpoints",
        "target": ["127.0.0.1"],
        "transport": "tcp-connect",
    }


def test_signed_approval_is_bound_and_single_use(tmp_path):
    initialize(tmp_path, "correct horse battery")
    token = create_approval(
        tmp_path,
        _payload(),
        "correct horse battery",
        "AUTHORIZE network discover_endpoints 127.0.0.1",
        "AUTHORIZE network discover_endpoints 127.0.0.1",
    )
    result = verify_and_consume(tmp_path, token["approval_id"], _payload())
    assert result["status"] == "authorized"
    with pytest.raises(AuthorizationError, match="already consumed"):
        verify_and_consume(tmp_path, token["approval_id"], _payload())


def test_signed_approval_consumption_syncs_parent_and_marker_directories(tmp_path, monkeypatch):
    initialize(tmp_path, "correct horse battery")
    token = create_approval(
        tmp_path, _payload(), "correct horse battery", "confirm", "confirm"
    )
    synced = []
    real_sync = authorization_module._fsync_directory

    def record_sync(path):
        synced.append(path)
        real_sync(path)

    monkeypatch.setattr(authorization_module, "_fsync_directory", record_sync)
    result = verify_and_consume(tmp_path, token["approval_id"], _payload())
    consumed = tmp_path / "var" / "authorization" / "consumed"
    assert result["status"] == "authorized"
    assert consumed.parent in synced
    assert consumed in synced


def test_signed_approval_rejects_changed_binding(tmp_path):
    initialize(tmp_path, "correct horse battery")
    token = create_approval(
        tmp_path,
        _payload(),
        "correct horse battery",
        "confirm",
        "confirm",
    )
    changed = dict(_payload(), target=["127.0.0.2"])
    with pytest.raises(AuthorizationError, match="not bound"):
        verify_and_consume(tmp_path, token["approval_id"], changed)


def test_signed_approval_rejects_wrong_phrase_and_expiry(tmp_path):
    initialize(tmp_path, "correct horse battery")
    with pytest.raises(AuthorizationError, match="did not match"):
        create_approval(tmp_path, _payload(), "correct horse battery", "no", "yes")
    token = create_approval(tmp_path, _payload(), "correct horse battery", "yes", "yes", lifetime_seconds=1)
    path = tmp_path / "var" / "authorization" / "approvals" / f"{token['approval_id']}.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document["expires_at"] = int(time.time()) - 1
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(AuthorizationError, match="expired"):
        verify_and_consume(tmp_path, token["approval_id"], _payload())


def test_signed_approval_is_expired_at_exact_expiry_second(tmp_path, monkeypatch):
    initialize(tmp_path, "correct horse battery")
    token = create_approval(
        tmp_path, _payload(), "correct horse battery", "yes", "yes", lifetime_seconds=30
    )
    path = tmp_path / "var" / "authorization" / "approvals" / f"{token['approval_id']}.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    monkeypatch.setattr(authorization_module.time, "time", lambda: document["expires_at"])

    with pytest.raises(AuthorizationError) as error:
        verify_and_consume(tmp_path, token["approval_id"], _payload())
    assert error.value.code == "AUTH_APPROVAL_EXPIRED"
    assert not (tmp_path / "var" / "authorization" / "consumed" / f"{token['approval_id']}.json").exists()


@pytest.mark.parametrize("field", ["created_at", "expires_at"])
@pytest.mark.parametrize("value", [None, "not-a-timestamp", True])
def test_signed_approval_rejects_invalid_timestamp_types(tmp_path, field, value):
    initialize(tmp_path, "correct horse battery")
    token = create_approval(tmp_path, _payload(), "correct horse battery", "yes", "yes")
    path = tmp_path / "var" / "authorization" / "approvals" / f"{token['approval_id']}.json"
    document = json.loads(path.read_text(encoding="utf-8"))
    document[field] = value
    path.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(AuthorizationError, match="timestamps are invalid"):
        verify_and_consume(tmp_path, token["approval_id"], _payload())
