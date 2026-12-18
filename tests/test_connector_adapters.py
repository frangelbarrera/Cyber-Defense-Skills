from __future__ import annotations

import hashlib
import json
import os

import pytest

import integrations.connector_adapters as connector_adapters
from integrations.connector_adapters import inspect_connector_export


def test_offline_connector_export_is_normalized_and_never_live(tmp_path):
    export = tmp_path / "android.json"
    export.write_text(json.dumps({
        "connector_id": "android",
        "asset": {"model": "test-phone", "os_version": "14"},
        "facts": [
            {"kind": "app", "name": "example", "version": "1.2.3"},
            {"kind": "log", "message": "token=secret-value"},
        ],
    }), encoding="utf-8")
    result = inspect_connector_export(tmp_path, "android", "android.json", "app-manifest")
    assert result["status"] == "ok"
    assert result["transport"] == "offline-export"
    assert result["live_connection"] is False
    assert result["device_write"] is False
    assert result["fact_count"] == 2
    assert result["provenance"]["workspace_relative_path"] == "android.json"
    assert "secret-value" not in json.dumps(result)


def test_offline_connector_export_rejects_connector_mismatch(tmp_path):
    export = tmp_path / "wrong.json"
    export.write_text(json.dumps({"connector_id": "ios", "facts": []}), encoding="utf-8")
    result = None
    try:
        inspect_connector_export(tmp_path, "android", "wrong.json")
    except ValueError as exc:
        result = getattr(exc, "code", "")
    assert result == "CONNECTOR_ID_MISMATCH"


def test_export_digest_and_parsed_facts_use_the_same_snapshot(tmp_path, monkeypatch):
    export = tmp_path / "android.json"
    replacement = tmp_path / "replacement.json"
    original_bytes = json.dumps({"connector_id": "android", "facts": [{"name": "before"}]}).encode()
    replacement.write_text(json.dumps({"connector_id": "android", "facts": [{"name": "after"}]}))
    export.write_bytes(original_bytes)
    real_loads = json.loads

    def replace_path_before_parse(payload):
        os.replace(replacement, export)
        return real_loads(payload)

    monkeypatch.setattr(connector_adapters.json, "loads", replace_path_before_parse)
    result = inspect_connector_export(tmp_path, "android", "android.json")
    assert result["facts"] == [{"name": "before"}]
    assert result["provenance"]["sha256"] == hashlib.sha256(original_bytes).hexdigest()
    assert result["provenance"]["sha256"] != hashlib.sha256(export.read_bytes()).hexdigest()


def test_offline_connector_export_rejects_symlink(tmp_path):
    target = tmp_path / "target.json"
    target.write_text(json.dumps({"connector_id": "android", "facts": []}))
    link = tmp_path / "linked.json"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks are unavailable on this platform")
    with pytest.raises(connector_adapters.ConnectorAdapterError, match="symbolic link"):
        inspect_connector_export(tmp_path, "android", "linked.json")


def test_offline_connector_export_rejects_oversized_file(tmp_path, monkeypatch):
    monkeypatch.setattr(connector_adapters, "_MAX_EXPORT_BYTES", 32)
    export = tmp_path / "large.json"
    export.write_text(json.dumps({"connector_id": "android", "facts": ["x" * 64]}))
    with pytest.raises(connector_adapters.ConnectorAdapterError, match="bounded regular file"):
        inspect_connector_export(tmp_path, "android", "large.json")


def test_offline_connector_export_rejects_fifo_without_blocking(tmp_path):
    if not hasattr(os, "mkfifo"):
        pytest.skip("named pipes are unavailable on this platform")
    os.mkfifo(tmp_path / "pipe.json")
    with pytest.raises(connector_adapters.ConnectorAdapterError) as caught:
        inspect_connector_export(tmp_path, "android", "pipe.json")
    assert caught.value.code == "CONNECTOR_EXPORT_INVALID"


def test_parent_directory_symlink_swap_is_rejected(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    subdir = root / "subdir"
    subdir.mkdir()
    (subdir / "export.json").write_text(json.dumps({"connector_id": "android", "facts": []}))
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "export.json").write_text(json.dumps({"connector_id": "android", "facts": [{"secret": "outside"}]}))
    real_open = os.open

    def swap_parent_before_open(path, flags, *args, **kwargs):
        if path == "subdir":
            subdir.rename(root / "moved-subdir")
            (root / "subdir").symlink_to(outside, target_is_directory=True)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(connector_adapters.os, "open", swap_parent_before_open)
    with pytest.raises(connector_adapters.ConnectorAdapterError) as caught:
        inspect_connector_export(root, "android", "subdir/export.json")
    assert caught.value.code == "CONNECTOR_EXPORT_UNAVAILABLE"


def test_workspace_root_swap_between_stat_and_open_is_rejected(tmp_path, monkeypatch):
    root = tmp_path / "workspace"
    root.mkdir()
    (root / "export.json").write_text(json.dumps({"connector_id": "android", "facts": []}))
    replacement = tmp_path / "replacement-workspace"
    replacement.mkdir()
    (replacement / "export.json").write_text(
        json.dumps({"connector_id": "android", "facts": [{"secret": "outside"}]})
    )
    real_open = os.open
    swapped = False

    def swap_root_before_open(path, flags, *args, **kwargs):
        nonlocal swapped
        if path == root and not swapped:
            swapped = True
            root.rename(tmp_path / "original-workspace")
            replacement.rename(root)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(connector_adapters.os, "open", swap_root_before_open)
    with pytest.raises(connector_adapters.ConnectorAdapterError) as caught:
        inspect_connector_export(root, "android", "export.json")
    assert caught.value.code == "CONNECTOR_EXPORT_UNAVAILABLE"


def test_offline_connector_export_fails_if_file_changes_during_read(tmp_path, monkeypatch):
    export = tmp_path / "android.json"
    original = json.dumps({"connector_id": "android", "facts": [{"version": "old"}]}).encode()
    replacement = json.dumps({"connector_id": "android", "facts": [{"version": "new"}]}).encode()
    assert len(original) == len(replacement)
    export.write_bytes(original)
    old_time = 1_600_000_000_000_000_000
    os.utime(export, ns=(old_time, old_time))
    real_fdopen = os.fdopen

    class MutatingStream:
        def __init__(self, fd, mode):
            self.stream = real_fdopen(fd, mode)

        def __enter__(self):
            return self

        def __exit__(self, *exc_info):
            self.stream.close()

        def fileno(self):
            return self.stream.fileno()

        def read(self, size):
            payload = self.stream.read(size)
            export.write_bytes(replacement)
            return payload

    monkeypatch.setattr(connector_adapters.os, "fdopen", lambda fd, mode: MutatingStream(fd, mode))
    with pytest.raises(connector_adapters.ConnectorAdapterError, match="changed while being read"):
        inspect_connector_export(tmp_path, "android", "android.json")


def test_offline_connector_export_normalizes_deep_json_recursion_error(tmp_path):
    export = tmp_path / "deep.json"
    export.write_text('{"connector_id":"android","facts":' + "[" * 10000 + "0" + "]" * 10000 + "}")
    with pytest.raises(connector_adapters.ConnectorAdapterError, match="valid UTF-8 JSON"):
        inspect_connector_export(tmp_path, "android", "deep.json")
