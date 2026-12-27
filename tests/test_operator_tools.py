"""Operator capability tests: scope contracts, typed failures, redaction,
path containment, the products catalog, the credential store and the four
text-evidence formats.

These tests exercise the Workspace methods directly (the repo's existing
convention); the MCP surface itself is covered by tests/test_mcp_sdk.py.
The security assertions are deliberately adversarial: secrets must never
appear in tool output or the audit log, out-of-scope paths/hosts must be
refused before any byte is read or any connection is made, and every
unknown must stay unknown instead of becoming a clean result.
"""
from __future__ import annotations

import hashlib
import http.server
import json
import sqlite3
import ssl
import threading
from pathlib import Path

import pytest

import integrations.file_inspect as file_inspect_module
from engine.ingest.evidence import SUPPORTED_FORMATS, EvidenceIngestionError
from integrations.mcp_server import Workspace
from integrations.operator_scope import ScopeContract, ScopeError
from integrations.operator_secrets import SecretStore, SecretStoreError

ROOT = Path(__file__).resolve().parent.parent
TEST_DSN = "postgres://admin:S3cr3tOperatorPass@db.internal:5432/prod"
TEST_BEARER = "BearerMaterialForSmoke12345"
TEST_LOG_MARK = "SuperSecretLogValue1"


def _scope(**overrides):
    base = {
        "scope_id": "test-scope",
        "mode": "read-only",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "max_seconds": 5,
        "max_concurrency": 1,
    }
    base.update(overrides)
    return base


def _signed_get_scope(tmp_path, scope, url, credential_ref=""):
    from urllib.parse import urlsplit

    from integrations.operator_authorization import create_approval, initialize, payload_digest
    from integrations.operator_policy import load_policy

    initialize(tmp_path, "correct horse battery")
    parsed = urlsplit(url)
    port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    policy = load_policy(tmp_path)
    assert policy is not None
    token = create_approval(tmp_path, {
        "policy_digest": payload_digest(policy),
        "scope_digest": payload_digest(scope),
        "adapter": "network", "operation": "http-get",
        "target": parsed.hostname.casefold().rstrip("."), "port": port,
        "method": "GET",
        "request_digest": payload_digest({"url": url.strip(), "credential_ref": credential_ref}),
    }, "correct horse battery", "AUTHORIZE", "AUTHORIZE")
    return {**scope, "authorization_id": token["approval_id"]}


def _signed_sql_scope(tmp_path, scope, dialect, sql, credential_ref, host, port):
    from integrations.operator_authorization import create_approval, initialize, payload_digest
    from integrations.operator_policy import load_policy

    initialize(tmp_path, "correct horse battery")
    policy = load_policy(tmp_path)
    assert policy is not None
    token = create_approval(tmp_path, {
        "policy_digest": payload_digest(policy),
        "scope_digest": payload_digest(scope),
        "adapter": "network", "operation": "sql-read",
        "target": host, "port": port, "method": "SQL-READ",
        "request_digest": payload_digest({
            "dialect": dialect, "sql": sql, "credential_ref": credential_ref,
        }),
    }, "correct horse battery", "AUTHORIZE", "AUTHORIZE")
    return {**scope, "authorization_id": token["approval_id"]}


# ---------------------------------------------------------------------------
# Scope contracts and typed failures
# ---------------------------------------------------------------------------


def test_scope_is_required_and_typed(tmp_path):
    workspace = Workspace(tmp_path)
    result = workspace.operator_audit_tail(None, 5)
    assert result["status"] == "error"
    assert result["error"]["code"] == "SCOPE_REQUIRED"
    result = workspace.operator_read_only_query({"scope_id": "x"}, "file")
    assert result["error"]["code"] == "SCOPE_INVALID"
    result = workspace.operator_read_only_query(_scope(), "gopher")
    assert result["error"]["code"] == "QUERY_KIND_INVALID"


def test_scope_contract_rejects_invalid_payloads():
    with pytest.raises(ScopeError):
        ScopeContract.from_payload({"scope_id": "x", "mode": "stealth"})
    with pytest.raises(ScopeError):
        ScopeContract.from_payload(_scope(allowed_ports=[0]))
    with pytest.raises(ScopeError):
        ScopeContract.from_payload(_scope(allowed_ports=[70000]))
    with pytest.raises(ScopeError):
        ScopeContract.from_payload(_scope(targets=["not a host!"]))
    with pytest.raises(ScopeError):
        ScopeContract.from_payload(_scope(max_seconds=900))
    contract = ScopeContract.from_payload(_scope())
    assert contract.host_in_scope("127.0.0.1")
    assert contract.host_in_scope("127.0.0.1".upper())
    assert not contract.host_in_scope("10.0.0.1")
    assert contract.host_in_scope("10.1.2.3") is False
    cidr = ScopeContract.from_payload(_scope(targets=["10.0.0.0/8"]))
    assert cidr.host_in_scope("10.1.2.3")
    assert not cidr.host_in_scope("11.1.2.3")
    assert ScopeContract.from_payload(_scope(asset_domains=["ot", "vehicle"])).ot_sensitive()
    assert not ScopeContract.from_payload(_scope(asset_domains=["enterprise"])).ot_sensitive()


def test_scope_mode_ladder_blocks_live_operations(tmp_path):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path)
    offline = _scope(mode="offline")
    result = workspace.operator_read_only_query(offline, "http-get", url="http://127.0.0.1:9/x")
    assert result["error"]["code"] == "SCOPE_MODE_FORBIDDEN"
    result = workspace.operator_read_only_query(offline, "file", path="x.txt")
    assert result["error"]["code"] == "SCOPE_MODE_FORBIDDEN"
    passive = _scope(mode="passive")
    result = workspace.operator_read_only_query(passive, "http-get", url="http://127.0.0.1:9/x")
    assert result["error"]["code"] == "SCOPE_MODE_FORBIDDEN"


def test_http_head_is_single_request_without_redirect_or_body(monkeypatch):
    import urllib.error

    from integrations import live_read

    scope = ScopeContract.from_payload(_scope(allowed_ports=[80], active_check=True, active_check_targets=["127.0.0.1"]))
    seen = []
    class FakeOpener:
        def open(self, request, timeout):
            seen.append((request.get_method(), request.full_url, timeout))
            raise urllib.error.HTTPError(request.full_url, 302, "redirect", {"Location": "http://outside.invalid/"}, None)
    monkeypatch.setattr(live_read.urllib.request, "build_opener", lambda *_: FakeOpener())
    result = live_read.http_head(scope, "http://127.0.0.1/x")
    assert result["observation"] == "redirect_refused"
    assert result["redirects_followed"] == 0 and result["body_read"] is False
    assert seen == [("HEAD", "http://127.0.0.1/x", 5)]


def test_http_head_tls_error_is_inconclusive(monkeypatch):
    import urllib.error

    from integrations import live_read

    scope = ScopeContract.from_payload(_scope(allowed_ports=[443], active_check=True, active_check_targets=["127.0.0.1"]))
    class FakeOpener:
        def open(self, *_args, **_kwargs):
            raise urllib.error.URLError("certificate verify failed")
    monkeypatch.setattr(live_read.urllib.request, "build_opener", lambda *_: FakeOpener())
    result = live_read.http_head(scope, "https://127.0.0.1/")
    assert result["status"] == "inconclusive"
    assert result["observation"] == "tls_error"


def test_dns_resolution_must_match_explicit_ip_scope(monkeypatch):
    from integrations import live_read

    scope = ScopeContract.from_payload(_scope(targets=["asset.example", "192.0.2.8"]))
    monkeypatch.setattr(
        live_read.socket, "getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("192.0.2.8", 443))],
    )
    assert live_read._pinned_address(scope, "asset.example", 443) == "192.0.2.8"
    monkeypatch.setattr(
        live_read.socket, "getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("127.0.0.1", 443))],
    )
    with pytest.raises(live_read.LiveReadError, match="explicitly covered"):
        live_read._pinned_address(scope, "asset.example", 443)


def test_pinned_https_connection_preserves_original_tls_hostname(monkeypatch):
    from integrations import live_read

    class FakeSocket:
        def close(self):
            pass

    class FakeContext:
        def __init__(self):
            self.server_name = None
            self.check_hostname = True
            self.verify_mode = ssl.CERT_REQUIRED
            self.post_handshake_auth = None

        def wrap_socket(self, sock, server_hostname):
            self.server_name = server_hostname
            return sock

    fake_socket = FakeSocket()
    connects = []
    monkeypatch.setattr(
        live_read.socket, "create_connection",
        lambda address, timeout, source_address: connects.append((address, timeout, source_address)) or fake_socket,
    )
    context = FakeContext()
    connection = live_read._PinnedHTTPSConnection(
        "sensor.example", "192.0.2.8", context=context, timeout=3,
    )
    connection.connect()
    assert connects == [(("192.0.2.8", 443), 3, None)]
    assert context.server_name == "sensor.example"
    assert connection.host == "sensor.example"
    connection.close()


def test_ot_scope_requires_explicit_per_target_active_check(tmp_path):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [9],
        "allowed_paths": [],
        "asset_domains": [],
    })
    ot_scope = _scope(asset_domains=["ot", "plc"], allowed_ports=[9])
    result = workspace.operator_read_only_query(
        ot_scope, "http-get", url="http://127.0.0.1:9/inventory"
    )
    assert result["error"]["code"] == "SCOPE_ACTIVE_CHECK_REQUIRED"
    # An acknowledgment naming a target OUTSIDE the policy is refused at
    # scope parsing (the acknowledgment list obeys the policy too).
    ot_scope["active_check"] = True
    ot_scope["active_check_targets"] = ["10.9.9.9"]
    result = workspace.operator_read_only_query(
        ot_scope, "http-get", url="http://127.0.0.1:9/inventory"
    )
    assert result["error"]["code"] == "SCOPE_TARGET_NOT_IN_POLICY"
    # With the exact target listed the check proceeds; the closed port then
    # yields an honest unknown instead of an exception.
    ot_scope["active_check_targets"] = ["127.0.0.1"]
    url = "http://127.0.0.1:9/inventory"
    authorized_scope = _signed_get_scope(tmp_path, ot_scope, url)
    result = workspace.operator_read_only_query(
        authorized_scope, "http-get", url=url
    )
    assert result["error"]["code"] == "LIVE_UNREACHABLE"


# ---------------------------------------------------------------------------
# Local HTTP server for live GET tests
# ---------------------------------------------------------------------------


class _EchoHandler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header("Location", "http://example.invalid/escaped")
            self.end_headers()
            return
        if self.path == "/same-origin-redirect":
            self.send_response(302)
            self.send_header("Location", "/inventory")
            self.end_headers()
            return
        body = json.dumps({
            "echo_authorization": self.headers.get("Authorization", ""),
            "echo_api_key": self.headers.get("X-API-Key", ""),
            "password": "response-secret-777",
        }).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def http_server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _EchoHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server.server_address[1]
    server.shutdown()
    thread.join(timeout=5)


# ---------------------------------------------------------------------------
# Credential store and redaction
# ---------------------------------------------------------------------------


def test_secrets_never_cross_the_tool_boundary(tmp_path, http_server):
    workspace = Workspace(tmp_path)
    store = SecretStore(tmp_path)
    store.initialize("correct-horse-9")
    store.add_credential("db-prod", "connection_string", TEST_DSN)
    store.add_credential("api", "bearer", TEST_BEARER)
    workspace.secret_store().unlock_with_passphrase("correct-horse-9")
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [http_server],
        "allowed_paths": [],
        "asset_domains": [],
    })

    listed = workspace.operator_credentials_list(_scope())
    assert listed["status"] == "ok"
    blob = json.dumps(listed)
    assert TEST_DSN not in blob and TEST_BEARER not in blob

    scope = _scope(allowed_ports=[http_server])
    url = f"http://127.0.0.1:{http_server}/inventory"
    authorized_scope = _signed_get_scope(tmp_path, scope, url, "api")
    result = workspace.operator_read_only_query(
        authorized_scope, "http-get", url=url, credential_ref="api",
    )
    assert result["status"] == "ok"
    blob = json.dumps(result)
    assert TEST_BEARER not in blob, "bearer token leaked into tool output"
    assert "response-secret-777" not in blob, "response secret leaked unredacted"
    assert "[REDACTED]" in blob

    audit_bytes = (tmp_path / "var" / "audit" / "mcp-operator-audit.jsonl").read_bytes()
    assert TEST_DSN.encode() not in audit_bytes
    assert TEST_BEARER.encode() not in audit_bytes
    tail = workspace.operator_audit_tail(_scope(), 50)
    tail_blob = json.dumps(tail)
    assert TEST_DSN not in tail_blob and TEST_BEARER not in tail_blob


def test_locked_store_fails_closed(tmp_path):
    workspace = Workspace(tmp_path)
    store = SecretStore(tmp_path)
    store.initialize("correct-horse-9")
    # No unlock happened in this workspace instance: the tool must return a
    # typed locked error, never a prompt and never a plaintext fallback.
    result = workspace.operator_credentials_list(_scope())
    assert result["error"]["code"] == "CREDENTIAL_STORE_LOCKED"


def test_credential_ref_resolution_is_in_process(tmp_path):
    store = SecretStore(tmp_path)
    store.initialize("correct-horse-9")
    store.add_credential("db-prod", "connection_string", TEST_DSN)
    store.unlock_with_passphrase("correct-horse-9")
    kind, secret, meta = store.resolve("db-prod")
    assert kind == "connection_string" and secret == TEST_DSN
    assert all("S3cr3t" not in json.dumps(item) for item in store.list_refs())
    with pytest.raises(SecretStoreError):
        store.resolve("missing-ref")
    with pytest.raises(SecretStoreError):
        store.add_credential("bad kind", "bearer", "x")


# ---------------------------------------------------------------------------
# Live reads: HTTP GET, SQL, file paths
# ---------------------------------------------------------------------------


def test_http_get_in_scope_returns_redacted_body(tmp_path, http_server):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [http_server],
        "allowed_paths": [],
        "asset_domains": [],
    })
    scope = _scope(allowed_ports=[http_server])
    url = f"http://127.0.0.1:{http_server}/inventory"
    result = workspace.operator_read_only_query(
        _signed_get_scope(tmp_path, scope, url), "http-get", url=url,
    )
    assert result["status"] == "ok"
    assert result["http_status"] == 200
    assert "response-secret-777" not in result["body_text"]


def test_http_get_requires_signature_bound_to_exact_url_before_collector(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [9],
        "allowed_paths": [],
        "asset_domains": [],
    })
    scope = _scope(allowed_ports=[9])
    approved_url = "http://127.0.0.1:9/inventory"
    authorized_scope = _signed_get_scope(tmp_path, scope, approved_url)
    calls = []
    monkeypatch.setattr("integrations.mcp_server._live_http_get", lambda *_: calls.append(True))
    result = workspace.operator_read_only_query(
        authorized_scope, "http-get", url="http://127.0.0.1:9/other?x=1"
    )
    assert result["error"]["code"] == "AUTH_BINDING_MISMATCH"
    assert calls == []


def test_remote_sql_requires_signed_exact_approval_before_collector(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [5432],
        "allowed_paths": [],
        "asset_domains": [],
    })
    store = SecretStore(tmp_path)
    store.initialize("correct-horse-9")
    store.add_credential("db", "connection_string", "postgresql://u:pw@127.0.0.1:5432/app")
    workspace.secret_store().unlock_with_passphrase("correct-horse-9")
    calls = []
    monkeypatch.setattr("integrations.mcp_server._live_sql_read", lambda *_args, **_kwargs: calls.append(True))
    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[5432]), "sql", dialect="postgres",
        sql="SELECT 1", credential_ref="db",
    )
    assert result["error"]["code"] == "AUTHORIZATION_REQUIRED"
    assert calls == []


def test_http_redirect_out_of_scope_is_refused(tmp_path, http_server):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [http_server],
        "allowed_paths": [],
        "asset_domains": [],
    })
    scope = _scope(allowed_ports=[http_server])
    url = f"http://127.0.0.1:{http_server}/redirect"
    result = workspace.operator_read_only_query(
        _signed_get_scope(tmp_path, scope, url), "http-get", url=url,
    )
    assert result["error"]["code"] == "LIVE_REDIRECT_OUT_OF_SCOPE"


def test_http_redirect_inside_scope_is_refused_without_following(tmp_path, http_server):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [http_server],
        "allowed_paths": [],
        "asset_domains": [],
    })
    scope = _scope(allowed_ports=[http_server])
    url = f"http://127.0.0.1:{http_server}/same-origin-redirect"
    result = workspace.operator_read_only_query(
        _signed_get_scope(tmp_path, scope, url), "http-get", url=url,
    )
    assert result["error"]["code"] == "LIVE_REDIRECT_REFUSED"


def test_http_out_of_scope_host_is_refused_before_connection(tmp_path):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [80],
        "allowed_paths": [],
        "asset_domains": [],
    })
    # A URL host outside the SCOPE targets is refused by the live read
    # before any connection (policy narrowing covers the scope's own
    # target list; the URL host is checked at connection time).
    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[80]), "http-get", url="http://10.9.8.7/inventory"
    )
    assert result["error"]["code"] == "SCOPE_TARGET_OUT_OF_SCOPE"
    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[80]), "http-get", url="http://127.0.0.1:22/x"
    )
    assert result["error"]["code"] == "SCOPE_PORT_NOT_ALLOWED"


def _make_sqlite(tmp_path):
    db_dir = tmp_path / "databases"
    db_dir.mkdir(exist_ok=True)
    db_path = db_dir / "app.sqlite"
    connection = sqlite3.connect(db_path)
    connection.execute("CREATE TABLE t (id INTEGER, name TEXT)")
    connection.execute("INSERT INTO t VALUES (1, 'alpha')")
    connection.commit()
    connection.close()
    return db_path


def test_sql_write_statements_are_rejected_before_any_connection(tmp_path):
    workspace = Workspace(tmp_path)
    (tmp_path / "databases").mkdir(exist_ok=True)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "allowed_paths": [str(tmp_path / "databases")],
        "asset_domains": [],
    })
    _make_sqlite(tmp_path)
    scope = _scope(allowed_paths=[str(tmp_path / "databases")])
    good = workspace.operator_read_only_query(
        scope, "sql", dialect="sqlite", path="databases/app.sqlite", sql="SELECT * FROM t"
    )
    assert good["status"] == "ok" and good["row_count"] == 1
    show = workspace.operator_read_only_query(
        scope, "sql", dialect="sqlite", path="databases/app.sqlite",
        sql="SHOW TABLES",
    )
    assert show["status"] == "ok" or show["error"]["code"] == "LIVE_SQL_ERROR"
    rejected = [
        ("INSERT INTO t VALUES (2, 'x')", "SQL_NON_READ_STATEMENT"),
        ("UPDATE t SET name = 'x'", "SQL_NON_READ_STATEMENT"),
        ("DELETE FROM t", "SQL_NON_READ_STATEMENT"),
        ("DROP TABLE t", "SQL_NON_READ_STATEMENT"),
        ("CREATE TABLE x (id INT)", "SQL_NON_READ_STATEMENT"),
        ("GRANT ALL ON t TO someone", "SQL_NON_READ_STATEMENT"),
        ("COPY t TO '/tmp/x'", "SQL_NON_READ_STATEMENT"),
        ("SELECT 1; SELECT 2", "SQL_MULTIPLE_STATEMENTS"),
        ("SELECT * FROM t INTO OUTFILE '/tmp/x'", "SQL_WRITE_REJECTED"),
        ("SELECT id FROM t FOR UPDATE", "SQL_WRITE_REJECTED"),
        ("SELECT id FROM t FOR SHARE", "SQL_WRITE_REJECTED"),
        ("SELECT 1; DROP TABLE t", "SQL_MULTIPLE_STATEMENTS"),
    ]
    for statement, expected_code in rejected:
        result = workspace.operator_read_only_query(
            scope, "sql", dialect="sqlite", path="databases/app.sqlite", sql=statement
        )
        assert result["error"]["code"] == expected_code, (statement, result)
    # A comment hides the semicolon, so what remains IS one read statement;
    # the driver layer still only ever executes that single statement.
    trick = workspace.operator_read_only_query(
        scope, "sql", dialect="sqlite", path="databases/app.sqlite",
        sql="SELECT 1 --; DROP TABLE t",
    )
    assert trick["status"] == "ok"


def test_sql_server_dialects_fail_honest(tmp_path):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path)
    result = workspace.operator_read_only_query(
        _scope(), "sql", dialect="mysql", sql="SELECT 1"
    )
    assert result["error"]["code"] in (
        "DBAPI_DRIVER_NOT_INSTALLED", "LIVE_CREDENTIAL_REQUIRED",
        "CREDENTIAL_STORE_LOCKED",
    )
    result = workspace.operator_read_only_query(
        _scope(), "sql", dialect="postgres", sql="SELECT 1"
    )
    # The call fails closed before any connection, either because the
    # optional psycopg2 driver is absent in this environment or because no
    # credential_ref was supplied, or because the local store is locked.
    assert result["error"]["code"] in (
        "DBAPI_DRIVER_NOT_INSTALLED", "LIVE_CREDENTIAL_REQUIRED",
        "CREDENTIAL_STORE_LOCKED",
    )


def test_paths_outside_scope_and_workspace_are_refused(tmp_path):
    workspace = Workspace(tmp_path)
    (tmp_path / "logs").mkdir(exist_ok=True)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "allowed_paths": [str(tmp_path / "logs")],
        "asset_domains": [],
    })
    (tmp_path / "logs").mkdir(exist_ok=True)
    outside = tmp_path.parent / f"htm-outside-{tmp_path.name}.txt"
    outside.write_text("outside material password=hunter3\n")
    try:
        result = workspace.operator_read_only_query(_scope(), "file", path="/etc/passwd")
        assert result["error"]["code"] == "SCOPE_PATH_NOT_AUTHORIZED"
        result = workspace.operator_read_only_query(_scope(), "file", path=str(outside))
        assert result["error"]["code"] == "SCOPE_PATH_NOT_AUTHORIZED"
        result = workspace.operator_read_only_query(
            _scope(allowed_paths=[str(tmp_path / "logs")]), "file", path="logs/ops.log"
        )
        assert result["error"]["code"] == "LIVE_PATH_UNRESOLVABLE"
    finally:
        outside.unlink(missing_ok=True)


def test_file_read_is_redacted_and_bounded(tmp_path):
    workspace = Workspace(tmp_path)
    logs = tmp_path / "logs"
    logs.mkdir(exist_ok=True)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "allowed_paths": [str(logs)],
        "asset_domains": [],
    })
    (logs / "ops.log").write_text("line one\naudit with password=hunter2 inside\n")
    result = workspace.operator_read_only_query(_scope(allowed_paths=[str(logs)]), "file", path="logs/ops.log")
    assert result["status"] == "ok"
    assert "hunter2" not in result["content_text"]
    listing = workspace.operator_read_only_query(_scope(allowed_paths=[str(logs)]), "file", path="logs")
    assert listing["status"] == "ok" and listing["entry_count"] == 1


# ---------------------------------------------------------------------------
# inspect_file
# ---------------------------------------------------------------------------


def test_inspect_file_hashes_type_and_unknown_reputation(tmp_path):
    workspace = Workspace(tmp_path)
    sample = tmp_path / "sample.bin"
    payload = b"PK\x03\x04" + b"A" * 4096
    sample.write_bytes(payload)
    result = workspace.operator_inspect_file(_scope(), "sample.bin")
    assert result["status"] == "ok"
    assert result["hashes"]["sha256"] == hashlib.sha256(payload).hexdigest()
    assert result["declared_type"]["sniffed_type"] == "zip-archive"
    assert result["reputation"]["status"] == "not_requested"
    # The content is never echoed and the file is never executed.
    assert "AAAA" not in json.dumps(result)
    # A reputation lookup is a network read: without an operator policy it
    # fails closed before any connection.
    refused = workspace.operator_inspect_file(_scope(), "sample.bin", allow_reputation_lookup=True)
    assert refused["error"]["code"] == "SCOPE_POLICY_REQUIRED"
    # With a policy installed the lookup runs, finds no registered
    # hash-reputation source and reports an honest unknown.
    _install_policy(tmp_path)
    allowed = workspace.operator_inspect_file(_scope(), "sample.bin", allow_reputation_lookup=True)
    assert allowed["reputation"]["status"] == "unknown"
    assert "no compatible hash-reputation source is registered" in allowed["reputation"]["reason"]
    assert "no request was made" in allowed["reputation"]["reason"]
    assert "no sample was uploaded" in allowed["reputation"]["reason"]


def test_reputation_lookup_requires_signed_exact_approval(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from integrations.operator_authorization import create_approval, initialize, payload_digest
    from integrations.operator_policy import load_policy

    workspace = Workspace(tmp_path)
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"reputation-test-payload")
    source = {
        "CIRCL-HASHLOOKUP": {
            "id": "CIRCL-HASHLOOKUP",
            "type": "hash_reputation_lookup",
            "url": "https://hashlookup.circl.lu/lookup/sha256",
        }
    }
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["hashlookup.circl.lu", "203.0.113.10"],
        "allowed_ports": [443],
        "allowed_paths": [],
        "asset_domains": [],
    })
    monkeypatch.setattr(
        "integrations.mcp_server.KnowledgeBase.load",
        lambda _path: SimpleNamespace(source_registry=source),
    )
    calls = []

    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return None

        def read(self, _limit):
            return b'{"known":true}'

    class Opener:
        def open(self, request, timeout):
            calls.append((request.full_url, timeout))
            return Response()

    monkeypatch.setattr(
        file_inspect_module.urllib.request,
        "build_opener",
        lambda *handlers: (calls.append(("proxy_handlers", len(handlers))) or Opener()),
    )
    monkeypatch.setattr(
        "integrations.live_read.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("203.0.113.10", 443))],
    )
    scope = _scope(targets=["hashlookup.circl.lu", "203.0.113.10"], allowed_ports=[443])
    denied = workspace.operator_inspect_file(scope, "sample.bin", allow_reputation_lookup=True)
    assert denied["error"]["code"] == "AUTHORIZATION_REQUIRED"
    assert not any(isinstance(item, tuple) and item[0].startswith("https://") for item in calls)

    initialize(tmp_path, "correct horse battery")
    policy = load_policy(tmp_path)
    assert policy is not None
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    request_url = f"https://hashlookup.circl.lu/lookup/sha256/{digest}"
    token = create_approval(tmp_path, {
        "policy_digest": payload_digest(policy),
        "scope_digest": payload_digest(scope),
        "adapter": "network", "operation": "hash-reputation",
        "target": "hashlookup.circl.lu", "port": 443, "method": "GET",
        "request_digest": payload_digest({"url": request_url, "sha256": digest}),
    }, "correct horse battery", "AUTHORIZE", "AUTHORIZE")
    approved_scope = {**scope, "authorization_id": token["approval_id"]}
    allowed = workspace.operator_inspect_file(
        approved_scope, "sample.bin", allow_reputation_lookup=True
    )
    assert allowed["reputation"]["status"] == "known"
    assert (request_url, 5) in calls


# ---------------------------------------------------------------------------
# Products catalog
# ---------------------------------------------------------------------------


def test_products_catalog_lists_known_family_without_vulnerable_verdict():
    workspace = Workspace(ROOT)
    listed = workspace.list_knowledge_records("products", query="MITEL-TELECOM", limit=10)
    assert any(record["id"] == "MITEL-TELECOM" for record in listed["records"])
    assert listed["evidence_class"] == "curated_knowledge_not_observed_environment"
    record = workspace.get_knowledge_record("products", "MITEL-TELECOM")
    assert record["record"]["id"] == "MITEL-TELECOM"
    assert record["record"]["vendor"] == "Mitel"
    blob = json.dumps(record)
    assert '"vulnerable"' not in blob and '"clean"' not in blob
    assert "unknown" in record["applicability_note"]
    assert record["evidence_class"] == "curated_knowledge_not_observed_environment"
    with pytest.raises(ValueError):
        workspace.get_knowledge_record("products", "NOT-A-FAMILY")


def test_products_catalog_is_not_a_network_observation():
    workspace = Workspace(ROOT)
    listed = workspace.list_knowledge_records("products", limit=5)
    assert listed["evidence_class"] == "curated_knowledge_not_observed_environment"
    assert listed["applicability_note"].startswith("documented registry record")
    assert "not a network observation" in listed["applicability_note"]
    assert "never vulnerable" in listed["applicability_note"]


def test_audit_tail_limit_is_pinned(tmp_path):
    workspace = Workspace(tmp_path)
    for bad_n in (0, 101, True, 5.5, "10"):
        result = workspace.operator_audit_tail(_scope(), bad_n)
        assert result["error"]["code"] == "AUDIT_LIMIT_INVALID", bad_n


def test_credentials_list_on_missing_store_fails_typed(tmp_path):
    workspace = Workspace(tmp_path)
    result = workspace.operator_credentials_list(_scope())
    assert result["error"]["code"] == "SECRET_STORE_MISSING"


def test_redactor_handles_quoted_values_unsigned_jwts_and_multialert_urls():
    from engine.redaction import redact_text

    quoted_pair = "password " + '= "hunter 2"'
    assert "[REDACTED]" in redact_text(quoted_pair)
    assert "hunter 2" not in redact_text(quoted_pair)
    unsigned = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhZG1pbmlzdHJhdG9yIn0."
    assert unsigned not in redact_text(f"token={unsigned}")
    assert "ss@dbhost" not in redact_text("postgres://user:p@ss@dbhost/prod")
    assert "hunter" not in redact_text("-----begin rsa private key-----\nhunter\n-----end rsa private key-----")


def test_sql_guard_is_quote_and_comment_aware(tmp_path):
    workspace = Workspace(tmp_path)
    (tmp_path / "databases").mkdir(exist_ok=True)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "allowed_paths": [str(tmp_path / "databases")],
        "asset_domains": [],
    })
    db_path = _make_sqlite(tmp_path)
    connection = sqlite3.connect(db_path)
    connection.execute("CREATE TABLE t2 (name TEXT)")
    connection.execute("INSERT INTO t2 VALUES ('a;b')")
    connection.commit()
    connection.close()
    scope = _scope(allowed_paths=[str(tmp_path / "databases")])
    # A semicolon inside a string literal is ONE statement: allowed.
    literal = workspace.operator_read_only_query(
        scope, "sql", dialect="sqlite", path="databases/app.sqlite",
        sql="SELECT name FROM t2 WHERE name = 'a;b'",
    )
    assert literal["status"] == "ok", literal
    # A stacked statement hidden behind a comment inside a string is still
    # split correctly and rejected.
    stacked = workspace.operator_read_only_query(
        scope, "sql", dialect="sqlite", path="databases/app.sqlite",
        sql="SELECT 'x -- y' ; DROP TABLE t2",
    )
    assert stacked["error"]["code"] == "SQL_MULTIPLE_STATEMENTS"
    # SELECT ... INTO creates a table on some engines: refused.
    into = workspace.operator_read_only_query(
        scope, "sql", dialect="sqlite", path="databases/app.sqlite",
        sql="SELECT * FROM t INTO backup_t",
    )
    assert into["error"]["code"] == "SQL_WRITE_REJECTED"
    for hostile in ("ATTACH DATABASE '/x' AS evil", "PRAGMA journal_mode = DELETE",
                    "SELECT 1 UNION SELECT 2; PRAGMA journal_mode=WAL"):
        result = workspace.operator_read_only_query(
            scope, "sql", dialect="sqlite", path="databases/app.sqlite", sql=hostile
        )
        assert result.get("status") != "ok", hostile


def test_sql_rows_with_secret_named_columns_are_fully_redacted(tmp_path):
    workspace = Workspace(tmp_path)
    db_dir = tmp_path / "databases"
    db_dir.mkdir(exist_ok=True)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "allowed_paths": [str(tmp_path / "databases")],
        "asset_domains": [],
    })
    db_path = db_dir / "users.sqlite"
    connection = sqlite3.connect(db_path)
    connection.execute("CREATE TABLE users (id INTEGER, password_hash TEXT, api_key TEXT, note TEXT)")
    connection.execute("INSERT INTO users VALUES (1, '$2y$10$abcdefghijklmnop', 'gsk_live_secretvalue', 'hello')")
    connection.commit()
    connection.close()
    result = workspace.operator_read_only_query(
        _scope(allowed_paths=[str(db_dir)]), "sql", dialect="sqlite",
        path="databases/users.sqlite", sql="SELECT * FROM users",
    )
    assert result["status"] == "ok"
    blob = json.dumps(result)
    assert "$2y$10$" not in blob and "gsk_live_secretvalue" not in blob
    assert "[REDACTED]" in blob


# ---------------------------------------------------------------------------
# Text evidence formats
# ---------------------------------------------------------------------------


@pytest.fixture()
def evidence_workspace():
    """A Workspace on the repo root with fixtures under the git-ignored var/."""
    fixture_dir = ROOT / "var" / "pytest-evidence-fixtures"
    fixture_dir.mkdir(parents=True, exist_ok=True)
    yield fixture_dir
    for child in fixture_dir.iterdir():
        child.unlink()
    fixture_dir.rmdir()


def test_syslog_text_produces_claims_redacted_findings_and_unknown(evidence_workspace):
    workspace = Workspace(ROOT)
    (evidence_workspace / "sys.log").write_text(
        f"<11>Nov 30 10:20:30 web01 nginx[4242]: password={TEST_LOG_MARK} failed\n"
        "<13>Nov 30 10:20:31 db01 sshd[99]: listening on 0.0.0.0:22\n"
        "unparseable nonsense line\n"
    )
    result = workspace.ingest_evidence_file("var/pytest-evidence-fixtures/sys.log", "syslog-text")
    blob = json.dumps(result)
    assert TEST_LOG_MARK not in blob, "log secret leaked into tool output"
    rules = [claim.get("rule") for claim in result["claims"]["inferred"]]
    assert "finding.secret_material_in_log" in rules
    assert "finding.management_service_exposed" in rules
    assert any(
        claim["claim_id"] == "unknown:version-applicability"
        for claim in result["claims"]["unknown"]
    )
    assert result["counts"]["observed"] == 2
    assert result["provenance"]["declared"]["unparseable_lines"] == 1


def test_evtx_json_records_and_missing_event_ids(evidence_workspace):
    workspace = Workspace(ROOT)
    (evidence_workspace / "events.json").write_text(json.dumps([
        {"EventID": 4688, "Provider": "Security", "Level": 4, "TimeCreated": "2026-11-30T10:00:00Z"},
        {"Provider": "No-Event-ID"},
    ]))
    result = workspace.ingest_evidence_file("var/pytest-evidence-fixtures/events.json", "windows-evtx-json")
    assert result["counts"]["observed"] == 2
    assert any(
        claim["claim_id"] == "unknown:evtx-event-id:2"
        for claim in result["claims"]["unknown"]
    )


def test_database_dump_finds_over_privilege_but_never_confirms(evidence_workspace):
    workspace = Workspace(ROOT)
    (evidence_workspace / "dump.sql").write_text(
        "CREATE TABLE users (id INT);\n"
        "GRANT ALL PRIVILEGES ON *.* TO appuser WITH GRANT OPTION;\n"
        "CREATE ROLE boss WITH SUPERUSER;\n"
        "INSERT INTO users VALUES (1);\n"
    )
    result = workspace.ingest_evidence_file("var/pytest-evidence-fixtures/dump.sql", "database-dump-sql")
    rules = [claim.get("rule") for claim in result["claims"]["inferred"]]
    assert "finding.database_grant_all_privileges" in rules
    assert "finding.database_grant_with_grant_option" in rules
    assert "finding.database_role_powerful_attribute" in rules
    for claim in result["claims"]["inferred"]:
        assert "not confirmed" in claim["note"] or "not a confirmed" in claim["statement"]
    assert result["provenance"]["declared"]["data_statements_present_in_dump"] == 1


def test_select_export_rows_unknown_cells_and_volume_anomaly(evidence_workspace):
    workspace = Workspace(ROOT)
    (evidence_workspace / "export.csv").write_text(
        "user,count,note\na,5,x\nb,7,\nc,900000,\nd,6,\ne,8,\nf,9,\ng,5,\nh,7,\ni,6,\nj,8,\n"
    )
    result = workspace.ingest_evidence_file("var/pytest-evidence-fixtures/export.csv", "database-select-export")
    assert result["counts"]["observed"] == 10
    assert any(
        claim["reason"] == "absent_or_placeholder_in_evidence"
        for claim in result["claims"]["unknown"]
    )
    rules = [claim.get("rule") for claim in result["claims"]["inferred"]]
    assert "finding.export_volume_anomaly" in rules


def test_malformed_text_evidence_fails_closed(evidence_workspace):
    workspace = Workspace(ROOT)
    (evidence_workspace / "broken.json").write_text("[{not-json}]")
    with pytest.raises((ValueError, EvidenceIngestionError)):
        workspace.ingest_evidence_file("var/pytest-evidence-fixtures/broken.json", "windows-evtx-json")
    with pytest.raises(ValueError):
        workspace.ingest_evidence_file("var/pytest-evidence-fixtures/broken.json", "not-a-format")


def test_csv_over_large_field_fails_typed_and_duplicate_headers_reported(evidence_workspace):
    import csv as _csv

    workspace = Workspace(ROOT)
    limit = _csv.field_size_limit()
    big = "x" * (limit + 1024)
    (evidence_workspace / "big.csv").write_text(f"col\n\"{big}\"\n")
    with pytest.raises((ValueError, EvidenceIngestionError)):
        workspace.ingest_evidence_file("var/pytest-evidence-fixtures/big.csv", "database-select-export")
    (evidence_workspace / "dup.csv").write_text("user,count,count\na,5,50\nb,7,70\n")
    result = workspace.ingest_evidence_file("var/pytest-evidence-fixtures/dup.csv", "database-select-export")
    assert result["provenance"]["declared"]["duplicate_column_headers"] is True
    assert any(
        claim["reason"] == "duplicate_column_header" for claim in result["claims"]["unknown"]
    )


def test_unrecognized_sql_statement_gets_its_unknown_claim(evidence_workspace):
    workspace = Workspace(ROOT)
    (evidence_workspace / "weird.sql").write_text("123abc;\nCREATE TABLE t (id INT);\n")
    result = workspace.ingest_evidence_file("var/pytest-evidence-fixtures/weird.sql", "database-dump-sql")
    assert any(
        claim["reason"] == "unclassified_sql_statement" for claim in result["claims"]["unknown"]
    )


# ---------------------------------------------------------------------------
# Audit log
# ---------------------------------------------------------------------------


def test_audit_log_is_append_only_and_redacted(tmp_path):
    workspace = Workspace(tmp_path)
    first = workspace.operator_audit_tail(_scope(), 10)
    assert first["count"] >= 1
    audit_path = tmp_path / "var" / "audit" / "mcp-operator-audit.jsonl"
    before = audit_path.read_text()
    workspace.operator_audit_tail(_scope(), 10)
    after = audit_path.read_text()
    assert after.startswith(before)
    assert len(after.splitlines()) == len(before.splitlines()) + 1
    entry = json.loads(after.splitlines()[0])
    assert entry["schema"] == "cds.operator-audit/1"
    assert "ts" in entry and "tool" in entry and "outcome" in entry


def test_registered_sources_view_is_descriptive():
    workspace = Workspace(ROOT)
    capabilities = workspace.list_intelligence_capabilities()
    view = capabilities["specialized_indexes"]["source_registry"]["registered_sources"]
    ids = [entry["id"] for entry in view["operational_cve_sources"]]
    assert set(ids) == {"NVD", "CISA-KEV", "FIRST-EPSS"}
    assert all(entry["url"] for entry in view["operational_cve_sources"])
    assert view["vendor_source_records"] > 0
    assert view["total_registered"] > view["vendor_source_records"]


def test_supported_formats_include_the_four_text_formats():
    assert set(SUPPORTED_FORMATS) >= {
        "syslog-text", "windows-evtx-json", "database-dump-sql", "database-select-export",
    }


# ---------------------------------------------------------------------------
# Local operator scope policy
# ---------------------------------------------------------------------------


def _install_policy(tmp_path, *, document=None):
    """Write a policy through the CLI (the only write path) and return it."""
    from integrations.operator_policy import main as policy_main

    logs = tmp_path / "logs"
    logs.mkdir(exist_ok=True)
    if document is None:
        document = {
            "schema": "cds.operator-scope-policy/1",
            "targets": ["127.0.0.1"],
            "allowed_ports": [443],
            "allowed_paths": [str(logs)],
            "asset_domains": [],
            "note": "test policy",
        }
    source = tmp_path / "policy-src.json"
    source.write_text(json.dumps(document))
    exit_code = policy_main(["--workspace", str(tmp_path), "set", str(source)])
    assert exit_code == 0
    return document


def test_network_kinds_require_the_operator_policy(tmp_path):
    workspace = Workspace(tmp_path)
    assert workspace._operator_policy() is None
    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[9]), "http-get", url="http://127.0.0.1:9/x"
    )
    assert result["error"]["code"] == "SCOPE_POLICY_REQUIRED"
    result = workspace.operator_read_only_query(
        _scope(), "sql", dialect="postgres", sql="SELECT 1", credential_ref="db"
    )
    assert result["error"]["code"] == "SCOPE_POLICY_REQUIRED"
    result = workspace.operator_inspect_file(_scope(), "x.bin", allow_reputation_lookup=True)
    assert result["error"]["code"] == "SCOPE_POLICY_REQUIRED"
    # Local-only kinds keep working without a policy.
    sample = tmp_path / "sample.txt"
    sample.write_text("plain content\n")
    result = workspace.operator_read_only_query(_scope(), "file", path="sample.txt")
    assert result["status"] == "ok"


def test_android_prepare_is_planned_bounded_and_does_not_contact_adb(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["serial-01"],
        "allowed_ports": [1],
        "allowed_paths": [],
        "asset_domains": [],
        "note": "Android fixture",
    })
    scope = {
        "scope_id": "android-test",
        "mode": "passive",
        "targets": ["serial-01"],
        "allowed_ports": [1],
        "max_seconds": 5,
        "max_concurrency": 1,
        "active_check": True,
        "active_check_targets": ["serial-01"],
    }
    monkeypatch.setattr(
        "integrations.mcp_server._android_adb_available",
        lambda: pytest.fail("prepare must not check or contact ADB"),
    )

    result = workspace.operator_prepare_android_operation(
        scope, "serial-01", "security-settings", max_bytes=4096, max_lines=20
    )

    assert result["status"] == "planned"
    assert result["device_contacted"] is False
    payload = result["approval_payload"]
    assert payload["adapter"] == "android-adb"
    assert payload["operation"] == "security-settings"
    assert payload["target"] == "serial-01"
    assert payload["transport"] == "adb"
    assert len(payload["policy_digest"]) == 64
    assert len(payload["scope_digest"]) == 64
    assert len(payload["parameters_digest"]) == 64

    audit = (tmp_path / "var" / "audit" / "mcp-operator-audit.jsonl").read_text()
    assert "serial-01" not in audit


def test_scope_may_only_narrow_the_policy(tmp_path):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path)
    (tmp_path / "logs" / "nginx").mkdir(parents=True)

    # An out-of-scope host.
    result = workspace.operator_read_only_query(
        _scope(targets=["10.0.0.1"]), "file", path="sample.txt"
    )
    assert result["error"]["code"] == "SCOPE_TARGET_NOT_IN_POLICY"
    # 0.0.0.0/0 is rejected when the policy does not list it exactly.
    result = workspace.operator_read_only_query(
        _scope(targets=["0.0.0.0/0"]), "file", path="sample.txt"
    )
    assert result["error"]["code"] == "SCOPE_TARGET_NOT_IN_POLICY"
    # A CIDR wider than /24 (IPv4) is rejected by the prefix floor.
    result = workspace.operator_read_only_query(
        _scope(targets=["10.0.0.0/8"]), "file", path="sample.txt"
    )
    assert result["error"]["code"] == "SCOPE_TARGET_NOT_IN_POLICY"
    # A host CIDR inside the policy target is accepted.
    result = workspace.operator_read_only_query(
        _scope(targets=["127.0.0.1/32"]), "file", path="sample.txt"
    )
    assert result["error"]["code"] != "SCOPE_TARGET_NOT_IN_POLICY"
    # Ports must be a subset of the policy's ports.
    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[443, 8443]), "file", path="sample.txt"
    )
    assert result["error"]["code"] == "SCOPE_PORT_NOT_IN_POLICY"
    # allowed_paths must hang from a policy root.
    result = workspace.operator_read_only_query(
        _scope(allowed_paths=[str(tmp_path / "etc")]), "file", path="sample.txt"
    )
    assert result["error"]["code"] == "SCOPE_PATH_NOT_IN_POLICY"
    # "/" is rejected: it is the filesystem root and hangs from no policy root.
    result = workspace.operator_read_only_query(
        _scope(allowed_paths=["/"]), "file", path="sample.txt"
    )
    assert result["error"]["code"] == "SCOPE_PATH_NOT_IN_POLICY"
    # A subdirectory of a policy root is accepted.
    result = workspace.operator_read_only_query(
        _scope(allowed_paths=[str(tmp_path / "logs" / "nginx")]), "file", path="sample.txt"
    )
    assert result["error"]["code"] != "SCOPE_PATH_NOT_IN_POLICY"


def test_policy_may_list_a_wide_network_exactly(tmp_path):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["10.0.0.0/8"],
        "allowed_ports": [443],
        "allowed_paths": [],
        "asset_domains": [],
    })
    # The exact wide network is allowed because the policy lists it verbatim.
    result = workspace.operator_read_only_query(
        _scope(targets=["10.0.0.0/8"]), "file", path="sample.txt"
    )
    assert result["error"]["code"] != "SCOPE_TARGET_NOT_IN_POLICY"
    result = workspace.operator_read_only_query(
        _scope(targets=["10.1.2.3"]), "file", path="sample.txt"
    )
    assert result["error"]["code"] != "SCOPE_TARGET_NOT_IN_POLICY"
    # A different wide network is not.
    result = workspace.operator_read_only_query(
        _scope(targets=["11.0.0.0/8"]), "file", path="sample.txt"
    )
    assert result["error"]["code"] == "SCOPE_TARGET_NOT_IN_POLICY"


def test_policy_ot_mark_forces_active_check_without_client_declaration(tmp_path):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [9],
        "allowed_paths": [],
        "asset_domains": ["ot"],
    })
    scope = _scope(allowed_ports=[9])  # client declares NO asset_domains
    assert not ScopeContract.from_payload(scope).ot_sensitive()
    result = workspace.operator_read_only_query(
        scope, "http-get", url="http://127.0.0.1:9/inventory"
    )
    assert result["error"]["code"] == "SCOPE_ACTIVE_CHECK_REQUIRED"
    # The acknowledgment list obeys the policy too: a blanket 0.0.0.0/0
    # cannot satisfy a per-target gate.
    scope["active_check"] = True
    scope["active_check_targets"] = ["0.0.0.0/0"]
    result = workspace.operator_read_only_query(
        scope, "http-get", url="http://127.0.0.1:9/inventory"
    )
    assert result["error"]["code"] == "SCOPE_TARGET_NOT_IN_POLICY"


def test_malformed_policy_fails_closed_as_policy_invalid(tmp_path):
    workspace = Workspace(tmp_path)
    # A CORRUPT policy that exists on disk fails closed as POLICY_INVALID.
    policy_path = tmp_path / "var" / "policy" / "operator-scope.json"
    policy_path.parent.mkdir(parents=True)
    policy_path.write_text('{"schema": "wrong"}')
    result = workspace.operator_read_only_query(
        _scope(), "http-get", url="http://127.0.0.1:9/x"
    )
    assert result["error"]["code"] == "POLICY_INVALID"
    # The CLI refuses to WRITE a malformed policy, so the file stays absent
    # and network reads fail with SCOPE_POLICY_REQUIRED.
    policy_path.unlink()
    from integrations.operator_policy import main as policy_main

    broken = tmp_path / "broken.json"
    broken.write_text('{"schema": "wrong"}')
    assert policy_main(["--workspace", str(tmp_path), "set", str(broken)]) == 1
    result = workspace.operator_read_only_query(
        _scope(), "http-get", url="http://127.0.0.1:9/x"
    )
    assert result["error"]["code"] == "SCOPE_POLICY_REQUIRED"


def test_postgres_dsn_enforcement_happens_before_any_connection(tmp_path, monkeypatch):
    import sys
    from types import ModuleType
    from unittest.mock import MagicMock

    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [5432],
        "allowed_paths": [],
        "asset_domains": [],
    })
    store = SecretStore(tmp_path)
    store.initialize("correct-horse-9")
    store.add_credential("db", "connection_string", "placeholder")
    store.add_credential("out-of-scope", "connection_string", "postgresql://u:pw@10.9.8.7:5432/db")
    store.add_credential("keyword-dsn", "connection_string", "host=db.internal port=5432 dbname=app user=svc")
    store.add_credential("no-host", "connection_string", "user=svc dbname=app")
    store.add_credential("bad-port", "connection_string", "host=127.0.0.1 port=9999 dbname=app")
    store.add_credential("in-scope", "connection_string", "host=127.0.0.1 port=5432 dbname=app user=svc")
    store.add_credential("hostaddr-smuggle", "connection_string", "host=127.0.0.1 hostaddr=10.9.8.7 port=5432 dbname=app")
    store.add_credential("service-smuggle", "connection_string", "host=127.0.0.1 port=5432 service=redirect dbname=app")
    store.add_credential("url-hostaddr", "connection_string", "postgresql://u:pw@127.0.0.1:5432/db?hostaddr=10.9.8.7")
    store.add_credential("url-host-override", "connection_string", "postgresql://u:pw@127.0.0.1:5432/db?host=10.9.8.7")
    store.add_credential("url-port-override", "connection_string", "postgresql://u:pw@127.0.0.1:5432/db?port=9")
    # One unlock per process: resolve the workspace's cached store AFTER all
    # credentials are persisted.
    workspace.secret_store().unlock_with_passphrase("correct-horse-9")

    # A driver stand-in that records connect() calls; a real connection
    # must NEVER be attempted for refused endpoints.
    fake_module = ModuleType("psycopg2")
    connect_mock = MagicMock()
    fake_module.connect = connect_mock
    monkeypatch.setitem(sys.modules, "psycopg2", fake_module)

    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[5432]), "sql", dialect="postgres",
        sql="SELECT 1", credential_ref="out-of-scope",
    )
    assert result["error"]["code"] == "SCOPE_TARGET_OUT_OF_SCOPE", result
    connect_mock.assert_not_called()

    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[5432]), "sql", dialect="postgres",
        sql="SELECT 1", credential_ref="keyword-dsn",
    )
    assert result["error"]["code"] == "SCOPE_TARGET_OUT_OF_SCOPE", result
    connect_mock.assert_not_called()

    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[5432]), "sql", dialect="postgres",
        sql="SELECT 1", credential_ref="no-host",
    )
    assert result["error"]["code"] == "LIVE_DSN_INVALID", result
    connect_mock.assert_not_called()

    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[5432]), "sql", dialect="postgres",
        sql="SELECT 1", credential_ref="bad-port",
    )
    assert result["error"]["code"] == "SCOPE_PORT_NOT_ALLOWED", result
    connect_mock.assert_not_called()

    # libpq dials hostaddr and consults pg_service.conf: either parameter
    # could move the real endpoint away from the validated one, so the DSN
    # is refused outright.
    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[5432]), "sql", dialect="postgres",
        sql="SELECT 1", credential_ref="hostaddr-smuggle",
    )
    assert result["error"]["code"] == "LIVE_DSN_INVALID", result
    connect_mock.assert_not_called()

    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[5432]), "sql", dialect="postgres",
        sql="SELECT 1", credential_ref="service-smuggle",
    )
    assert result["error"]["code"] == "LIVE_DSN_INVALID", result
    connect_mock.assert_not_called()

    result = workspace.operator_read_only_query(
        _scope(allowed_ports=[5432]), "sql", dialect="postgres",
        sql="SELECT 1", credential_ref="url-hostaddr",
    )
    assert result["error"]["code"] == "LIVE_DSN_INVALID", result
    connect_mock.assert_not_called()

    for credential_ref in ("url-host-override", "url-port-override"):
        result = workspace.operator_read_only_query(
            _scope(allowed_ports=[5432]), "sql", dialect="postgres",
            sql="SELECT 1", credential_ref=credential_ref,
        )
        assert result["error"]["code"] == "LIVE_DSN_INVALID", result
        connect_mock.assert_not_called()

    # An in-scope endpoint passes enforcement and ONLY THEN connects.
    fake_cursor = MagicMock()
    fake_cursor.description = [("id",)]
    fake_cursor.fetchmany.return_value = [(1,)]
    fake_connection = MagicMock()
    fake_connection.cursor.return_value.__enter__.return_value = fake_cursor
    connect_mock.return_value = fake_connection
    scope = _scope(allowed_ports=[5432])
    result = workspace.operator_read_only_query(
        _signed_sql_scope(tmp_path, scope, "postgres", "SELECT 1", "in-scope", "127.0.0.1", 5432),
        "sql", dialect="postgres",
        sql="SELECT 1", credential_ref="in-scope",
    )
    assert result["status"] == "ok", result
    connect_mock.assert_called_once()


def test_sql_uses_same_credential_snapshot_for_authorization_and_execution(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1", "127.0.0.2"],
        "allowed_ports": [5432],
        "allowed_paths": [],
        "asset_domains": [],
    })
    dsn_a = "postgresql://u:pw@127.0.0.1:5432/db"
    dsn_b = "postgresql://u:pw@127.0.0.2:5432/db"
    resolution_count = 0

    def rotating_resolver(_credential_ref):
        nonlocal resolution_count
        resolution_count += 1
        return "connection_string", dsn_a if resolution_count == 1 else dsn_b, {}

    monkeypatch.setattr(workspace, "_secret_resolver", lambda: rotating_resolver)
    seen_dsns = []

    def fake_sql_read(_scope, _dialect, _sql, credential_ref, resolve_secret, _root, path=""):
        del path
        seen_dsns.append(resolve_secret(credential_ref)[1])
        return {"status": "ok", "kind": "sql", "row_count": 0}

    monkeypatch.setattr("integrations.mcp_server._live_sql_read", fake_sql_read)
    scope = _scope(targets=["127.0.0.1", "127.0.0.2"], allowed_ports=[5432])
    authorized = _signed_sql_scope(
        tmp_path, scope, "postgres", "SELECT 1", "rotating-ref", "127.0.0.1", 5432,
    )
    result = workspace.operator_read_only_query(
        authorized, "sql", dialect="postgres", sql="SELECT 1", credential_ref="rotating-ref",
    )
    assert result["status"] == "ok", result
    assert seen_dsns == [dsn_a]
    assert resolution_count == 1


def test_sqlite_reads_disable_extension_loading(tmp_path, monkeypatch):
    from unittest.mock import MagicMock

    workspace = Workspace(tmp_path)
    _make_sqlite(tmp_path)
    (tmp_path / "databases").mkdir(exist_ok=True)
    events = []
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "allowed_paths": [str(tmp_path / "databases")],
        "asset_domains": [],
    })

    def fake_connect(*args, **kwargs):
        connection = MagicMock()
        connection.enable_load_extension.side_effect = (
            lambda flag: events.append(("extension-loading", flag))
        )
        cursor = MagicMock()
        cursor.description = [("id",)]
        cursor.fetchmany.return_value = [(1, "alpha")]

        def fake_execute(statement, *a, **k):
            events.append(("execute", statement))
            return cursor

        connection.execute.side_effect = fake_execute
        return connection

    monkeypatch.setattr("integrations.live_read.sqlite3.connect", fake_connect)
    result = workspace.operator_read_only_query(
        _scope(allowed_paths=[str(tmp_path / "databases")]), "sql", dialect="sqlite",
        path="databases/app.sqlite", sql="SELECT * FROM t",
    )
    assert result["status"] == "ok", result
    # Extension loading is disabled BEFORE the first statement executes.
    assert events[0] == ("extension-loading", False)
    assert events[1][0] == "execute"


def test_extra_filesystem_roots_require_an_operator_policy(tmp_path):
    workspace = Workspace(tmp_path)
    assert workspace._operator_policy() is None
    # Without a policy the client cannot grant itself extra roots: that is
    # an operator decision, made through the policy CLI.
    result = workspace.operator_read_only_query(
        _scope(allowed_paths=[str(tmp_path.parent)]), "file", path="sample.txt"
    )
    assert result["error"]["code"] == "SCOPE_POLICY_REQUIRED"
    result = workspace.operator_inspect_file(
        _scope(allowed_paths=[str(tmp_path.parent)]), "sample.bin"
    )
    assert result["error"]["code"] == "SCOPE_POLICY_REQUIRED"


def test_policy_cli_roundtrip(tmp_path):
    from integrations.operator_policy import load_policy, policy_file
    from integrations.operator_policy import main as policy_main

    assert load_policy(tmp_path) is None
    _install_policy(tmp_path)
    document = load_policy(tmp_path)
    assert document is not None
    assert document["targets"] == ["127.0.0.1"]
    assert policy_file(tmp_path).exists()
    assert policy_main(["--workspace", str(tmp_path), "clear"]) == 0
    assert load_policy(tmp_path) is None
    # The CLI refuses a policy whose root is the filesystem root "/".
    source = tmp_path / "root-policy.json"
    source.write_text(json.dumps({
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "allowed_paths": ["/"],
        "asset_domains": [],
    }))
    assert policy_main(["--workspace", str(tmp_path), "set", str(source)]) == 1
    assert load_policy(tmp_path) is None


# ---------------------------------------------------------------------------
# Policy-bounded discovery, hash reputation, MySQL and fixed host facts
# ---------------------------------------------------------------------------


def test_direct_discovery_requires_signed_workflow_before_socket(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "allowed_paths": [],
        "asset_domains": [],
    })
    called = False

    def forbidden_socket(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("out-of-policy discovery opened a socket")

    monkeypatch.setattr("integrations.discovery.socket.create_connection", forbidden_socket)
    result = workspace.operator_discover_endpoints(
        _scope(targets=["10.9.8.7"], active_check=True, active_check_targets=["10.9.8.7"])
    )
    assert result["error"]["code"] == "SIGNED_WORKFLOW_REQUIRED"
    assert called is False


def test_direct_discovery_rejects_even_scoped_active_target_without_signed_workflow(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path, document={
        "schema": "cds.operator-scope-policy/1",
        "targets": ["127.0.0.1"],
        "allowed_ports": [443],
        "allowed_paths": [],
        "asset_domains": [],
    })
    called = False

    def forbidden_socket(*args, **kwargs):
        nonlocal called
        called = True
        raise AssertionError("discovery without approval opened a socket")

    monkeypatch.setattr("integrations.discovery.socket.create_connection", forbidden_socket)
    result = workspace.operator_discover_endpoints(
        _scope(active_check=True, active_check_targets=["127.0.0.1"])
    )
    assert result["error"]["code"] == "SIGNED_WORKFLOW_REQUIRED"
    assert called is False


def test_circl_timeout_is_unknown_and_sends_only_digest(monkeypatch):
    monkeypatch.setattr(
        "integrations.live_read.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("203.0.113.10", 443))],
    )
    scope = ScopeContract.from_payload(_scope(targets=["hashlookup.circl.lu", "203.0.113.10"], allowed_ports=[443]))

    class TimeoutOpener:
        def open(self, request, timeout):
            assert request.full_url.endswith("/" + ("a" * 64))
            raise TimeoutError("simulated timeout")

    monkeypatch.setattr(file_inspect_module.urllib.request, "build_opener", lambda *args: TimeoutOpener())
    result = file_inspect_module._reputation_lookup(
        scope,
        "a" * 64,
        allow_reputation_lookup=True,
        source_registry={"CIRCL-HASHLOOKUP": {
            "id": "CIRCL-HASHLOOKUP",
            "type": "hash_reputation_lookup",
            "url": "https://hashlookup.circl.lu/lookup/sha256",
        }},
        authorize_lookup=lambda *_: None,
    )
    assert result["status"] == "unknown"
    assert "did not respond" in result["reason"]


def test_mysql_dsn_out_of_scope_is_refused_before_driver_or_connection(tmp_path, monkeypatch):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path)
    store = SecretStore(tmp_path)
    store.initialize("correct-horse-9")
    store.add_credential(
        "mysql-prod",
        "connection_string",
        "mysql://reader:password@db.internal:3306/prod",
    )
    workspace.secret_store().unlock_with_passphrase("correct-horse-9")
    monkeypatch.setattr(
        "integrations.live_read._mysql_fetch",
        lambda *args, **kwargs: pytest.fail("MySQL connection was attempted"),
    )
    result = workspace.operator_read_only_query(
        _scope(),
        "sql",
        dialect="mysql",
        sql="SELECT 1",
        credential_ref="mysql-prod",
    )
    assert result["error"]["code"] in (
        "SCOPE_TARGET_OUT_OF_SCOPE",
        "LIVE_CREDENTIAL_REQUIRED",
        "DBAPI_DRIVER_NOT_INSTALLED",
    )


def test_host_facts_rejects_model_command_without_connecting(tmp_path):
    workspace = Workspace(tmp_path)
    _install_policy(tmp_path)
    result = workspace.operator_collect_host_facts(
        _scope(), "127.0.0.1", command="cat /etc/shadow"
    )
    assert result["error"]["code"] == "HOST_FACTS_COMMAND_FORBIDDEN"


def test_product_name_without_version_stays_unknown():
    result = Workspace(ROOT).get_knowledge_record("products", "MITEL-TELECOM")
    record = result["record"]
    assert record.get("version") in (None, "")
    assert "unknown" in result["applicability_note"].casefold()
    assert "vulnerable" not in json.dumps(record).casefold()
