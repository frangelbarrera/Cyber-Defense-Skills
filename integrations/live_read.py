"""Live read-only operations for the operator MCP tools (strictly scoped).

Three kinds and none more in this change, all behind one tool
(``read_only_query``) and one mandatory, client-supplied scope:

- ``http-get``: a single GET request to an inventory or API URL whose host
  and port are inside the scope. No request body, no other verb, and no
  redirect is followed; the operator must approve a redirected URL separately.
- ``sql``: exactly one statement per call, starting with SELECT or SHOW.
  INSERT/UPDATE/DELETE/DDL/COPY/INTO-OUTFILE/FOR-UPDATE and multi-statement
  strings are rejected before a connection is opened. Dialects: ``sqlite``
  (a workspace-confined file opened with a read-only URI) and ``postgres``
  (via the optional psycopg2 driver with a read-only session). MySQL is
  reported as NOT IMPLEMENTED rather than half-implemented.
- ``file``: one operator-named file or one directory listing inside the
  workspace or a scope-authorized root. No deletion, no truncation, no
  execution, no recursive discovery.

Every string that returns to the LLM passes ``engine.redaction`` first.
Failures are typed; an unreachable target is reported as unknown, never as
"clean".
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import os
import re
import socket
import sqlite3
import ssl
import stat
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from engine.ingest.text_evidence import _split_sql_statements
from engine.redaction import is_secret_field_name, redact_text
from integrations.operator_scope import (
    ScopeContract,
    ensure_active_check,
    ensure_active_discovery_approval,
    ensure_mode,
)

_MAX_URL_CHARS = 2048
_MAX_SQL_CHARS = 8192
_MAX_HTTP_BODY_BYTES = 256 * 1024
_MAX_HTTP_OUTPUT_CHARS = 64 * 1024
_MAX_SQL_ROWS = 200
_MAX_SQL_CELL_CHARS = 1024
_MAX_READ_BYTES = 2 * 1024 * 1024
_MAX_READ_OUTPUT_CHARS = 64 * 1024
_MAX_DIR_ENTRIES = 200
_HEADER_WHITELIST = ("content-type", "content-length", "server", "date", "last-modified")
_FORBIDDEN_SQL_FRAGMENTS = (
    ("into outfile", "SQL_WRITE_REJECTED"),
    ("into dumpfile", "SQL_WRITE_REJECTED"),
    (" for update", "SQL_WRITE_REJECTED"),
    (" for share", "SQL_WRITE_REJECTED"),
    ("lock in share mode", "SQL_WRITE_REJECTED"),
    (" into ", "SQL_WRITE_REJECTED"),
    ("lo_import(", "SQL_WRITE_REJECTED"),
    ("lo_export(", "SQL_WRITE_REJECTED"),
    ("attach database", "SQL_NON_READ_STATEMENT"),
    ("detach database", "SQL_NON_READ_STATEMENT"),
)
# Belt and braces: these keywords can never legitimately appear inside a
# single SELECT/SHOW statement body, so any occurrence is hostile.
_FORBIDDEN_SQL_KEYWORD_RE = re.compile(
    r"\b(attach|detach|pragma)\b", re.IGNORECASE
)
_SQL_FIRST_KEYWORDS = ("SELECT", "SHOW")
_SUPPORTED_SQL_DIALECTS = ("sqlite", "postgres", "mysql")
_HEADER_TOKEN_RE = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]+$")


class LiveReadError(ValueError):
    """Typed live-read failure with a stable machine code."""

    def __init__(self, code: str, message: str, details: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.details = details or {}


def _pinned_address(scope: ScopeContract, host: str, port: int) -> str:
    """Resolve once and require every candidate address to be explicitly in scope."""
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        try:
            results = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise LiveReadError("LIVE_UNREACHABLE", "the scoped host could not be resolved") from exc
        addresses = list(dict.fromkeys(str(result[4][0]).split("%", 1)[0] for result in results))
    else:
        addresses = [str(literal)]
    if not addresses or any(not scope.host_in_scope(address) for address in addresses):
        raise LiveReadError(
            "SCOPE_RESOLVED_ADDRESS_OUT_OF_SCOPE",
            "every resolved destination IP must also be explicitly covered by a scope IP/CIDR target; no connection was made",
        )
    return addresses[0]


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, pinned_ip: str, **kwargs: Any) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, getattr(self, "source_address", None)
        )


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, pinned_ip: str, **kwargs: Any) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(host, **kwargs)

    def connect(self) -> None:
        sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, getattr(self, "source_address", None)
        )
        context = getattr(self, "_context", None) or ssl._create_default_https_context()
        server_name = self.host.strip("[]")
        self.sock = context.wrap_socket(sock, server_hostname=server_name)


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, pinned_ip: str) -> None:
        super().__init__()
        self._pinned_ip = pinned_ip

    def http_open(self, request):
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPConnection(host, self._pinned_ip, **kwargs),
            request,
        )


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, pinned_ip: str) -> None:
        super().__init__()
        self._pinned_ip = pinned_ip

    def https_open(self, request):
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPSConnection(host, self._pinned_ip, **kwargs),
            request, context=getattr(self, "_context", None),
            check_hostname=getattr(self, "_check_hostname", None),
        )


def _build_pinned_opener(scope: ScopeContract, host: str, port: int) -> urllib.request.OpenerDirector:
    pinned_ip = _pinned_address(scope, host, port)
    return urllib.request.build_opener(
        NoRedirectHandler, urllib.request.ProxyHandler({}),
        _PinnedHTTPHandler(pinned_ip), _PinnedHTTPSHandler(pinned_ip),
    )


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def http_get(  # noqa: C901 - bounded redirect and response policy is intentionally explicit
    scope: ScopeContract,
    url: str,
    credential_ref: str,
    resolve_secret: Callable[[str], tuple[str, str, dict[str, Any]]] | None,
) -> dict[str, Any]:
    """One GET request inside the scope; redirects re-validated per hop."""
    ensure_mode(scope, "read-only", "read_only_query(http-get)")
    if not isinstance(url, str) or not url.strip() or len(url) > _MAX_URL_CHARS:
        raise LiveReadError("LIVE_URL_INVALID", "url must be non-empty text of at most 2048 characters")
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise LiveReadError("LIVE_URL_INVALID", "url scheme must be http or https")
    if not parsed.hostname:
        raise LiveReadError("LIVE_URL_INVALID", "url must carry a host name")
    try:
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    except ValueError as exc:
        raise LiveReadError(
            "LIVE_URL_INVALID", f"url port is out of range: {exc}"
        ) from None
    host = parsed.hostname.strip().casefold().rstrip(".")
    deadline = time.monotonic() + min(scope.max_seconds, 300)
    if not scope.host_in_scope(host):
        raise LiveReadError(
            "SCOPE_TARGET_OUT_OF_SCOPE",
            f"host '{host}' is not in the scope targets; no connection was made",
            {"host": host},
        )
    ensure_active_check(scope, host, "read_only_query(http-get)")
    if not scope.port_allowed(port):
        raise LiveReadError(
            "SCOPE_PORT_NOT_ALLOWED",
            f"port {port} is not in the scope allowed_ports; no connection was made",
            {"port": port},
        )
    headers = {
        "User-Agent": "cyber-defense-skills-read-only-operator-mcp",
        "Accept": "*/*",
    }
    if credential_ref:
        kind, secret, meta = _resolve_credential(credential_ref, resolve_secret, allow_db_kind=False)
        headers.update(_credential_headers(kind, secret, meta))

    current_url = url.strip()
    redirects_followed = 0
    status = None
    response_headers: dict[str, str] = {}
    raw = b""
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise LiveReadError(
                "LIVE_UNREACHABLE",
                "the scope time budget was exhausted before the response "
                "completed; this is unknown, not a clean result",
            )
        request = urllib.request.Request(  # noqa: S310 - URL scheme and every redirect are validated before opening
            current_url, method="GET", headers=headers
        )
        # Never inherit HTTP(S)_PROXY/ALL_PROXY from the host environment.
        # A proxy would make the effective destination differ from the scoped
        # hostname and must be explicitly designed into a future policy.
        current_parsed = urllib.parse.urlsplit(current_url)
        current_host = (current_parsed.hostname or "").strip().casefold().rstrip(".")
        current_port = current_parsed.port or (443 if current_parsed.scheme == "https" else 80)
        opener = _build_pinned_opener(scope, current_host, current_port)
        timeout = min(remaining, 300)
        try:
            response = opener.open(request, timeout=timeout)  # noqa: S310 - URL scheme and every redirect are validated before opening
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                location = exc.headers.get("Location")
                if not location:
                    raise LiveReadError(
                        "LIVE_REDIRECT_INVALID",
                        f"the target returned HTTP {exc.code} without a Location header",
                    ) from None
                _validate_redirect(scope, current_url, location)
                raise LiveReadError(
                    "LIVE_REDIRECT_REFUSED",
                    "redirects require their own explicit operator approval; "
                    "the redirected URL was not requested",
                ) from None
            raise LiveReadError(
                "LIVE_HTTP_ERROR",
                f"the target returned HTTP {exc.code}",
                {"http_status": exc.code},
            ) from None
        except (urllib.error.URLError, socket.timeout, TimeoutError, OSError) as exc:
            raise LiveReadError(
                "LIVE_UNREACHABLE",
                "the target did not respond within the scope time budget; "
                "this is unknown, not a clean result",
                {"reason": str(exc)[:200]},
            ) from None
        status = response.status
        response_headers = {
            key.lower(): value for key, value in response.headers.items()
            if key.lower() in _HEADER_WHITELIST
        }
        raw = response.read(_MAX_HTTP_BODY_BYTES + 1)
        response.close()
        break
    body_truncated = len(raw) > _MAX_HTTP_BODY_BYTES
    if body_truncated:
        raw = raw[:_MAX_HTTP_BODY_BYTES]
    body_text = redact_text(raw.decode("utf-8", errors="replace"))
    text_truncated = len(body_text) > _MAX_HTTP_OUTPUT_CHARS
    if text_truncated:
        body_text = body_text[:_MAX_HTTP_OUTPUT_CHARS]
    return {
        "status": "ok",
        "kind": "http-get",
        "url": redact_text(url.strip()),
        "final_url": redact_text(current_url),
        "redirects_followed": redirects_followed,
        "http_status": status,
        "headers": response_headers,
        "size_bytes": len(raw),
        "body_truncated": body_truncated,
        "text_truncated": text_truncated,
        "body_text": body_text,
        "started_at": _now(),
        "note": (
            "one read-only GET; no write body, no scan, no recursive discovery; "
            "all redirects are refused before any follow-up connection"
        ),
    }


def http_head(scope: ScopeContract, url: str) -> dict[str, Any]:
    """Make one scoped HTTP(S) HEAD request; redirects and bodies are never followed/read."""
    ensure_mode(scope, "read-only", "http_head")
    if not isinstance(url, str) or not url.strip() or len(url) > _MAX_URL_CHARS:
        raise LiveReadError("LIVE_URL_INVALID", "url must be non-empty text of at most 2048 characters")
    parsed = urllib.parse.urlsplit(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise LiveReadError("LIVE_URL_INVALID", "url must be an http(s) URL with a host")
    try:
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise LiveReadError("LIVE_URL_INVALID", "url carries an invalid port") from None
    host = parsed.hostname.strip().casefold().rstrip(".")
    if not scope.host_in_scope(host):
        raise LiveReadError("SCOPE_TARGET_OUT_OF_SCOPE", "host is outside the scope; no connection was made", {"host": host})
    ensure_active_discovery_approval(scope, host, "http_head")
    if not scope.port_allowed(port):
        raise LiveReadError("SCOPE_PORT_NOT_ALLOWED", "port is outside the scope; no connection was made", {"port": port})
    request = urllib.request.Request(url.strip(), method="HEAD", headers={"User-Agent": "cyber-defense-skills-read-only-operator-mcp", "Accept": "*/*"})  # noqa: S310 - URL scheme and destination are scope-validated
    opener = _build_pinned_opener(scope, host, port)
    try:
        response = opener.open(request, timeout=min(scope.max_seconds, 300))  # noqa: S310 - URL scheme and destination are scope-validated
        try:
            status = response.status
            headers = {key.lower(): value for key, value in response.headers.items() if key.lower() in _HEADER_WHITELIST}
        finally:
            response.close()
    except urllib.error.HTTPError as exc:
        if 300 <= exc.code < 400:
            return {"status": "inconclusive", "kind": "http-head", "observation": "redirect_refused", "http_status": exc.code, "redirects_followed": 0, "body_read": False, "note": "redirect was not followed"}
        status = exc.code
        headers = {key.lower(): value for key, value in exc.headers.items() if key.lower() in _HEADER_WHITELIST}
    except urllib.error.URLError as exc:
        reason = str(exc.reason).casefold()
        category = "tls_error" if any(token in reason for token in ("ssl", "certificate", "tls")) else "unreachable"
        return {"status": "inconclusive", "kind": "http-head", "observation": category, "body_read": False, "note": "connection result is unknown, not a clean assessment"}
    except (socket.timeout, TimeoutError, OSError) as exc:
        category = "tls_error" if any(token in str(exc).casefold() for token in ("ssl", "certificate", "tls")) else "unreachable"
        return {"status": "inconclusive", "kind": "http-head", "observation": category, "body_read": False, "note": "connection result is unknown, not a clean assessment"}
    return {"status": "ok", "kind": "http-head", "observation": "http_response", "url": redact_text(url.strip()), "http_status": status, "headers": headers, "redirects_followed": 0, "body_read": False, "started_at": _now(), "note": "single HEAD request; no response body or redirect was read/followed; an HTTP response is not a vulnerability verdict"}


class NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect; callers re-validate each hop against the scope."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: N802
        return None


def _validate_redirect(scope: ScopeContract, current_url: str, location: str) -> str:
    next_url = urllib.parse.urljoin(current_url, location)
    parsed = urllib.parse.urlsplit(next_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise LiveReadError(
            "LIVE_REDIRECT_OUT_OF_SCOPE",
            "the redirect target is not an http(s) URL inside the scope; "
            "no connection was made to it",
        )
    host = parsed.hostname.strip().casefold().rstrip(".")
    try:
        port = parsed.port if parsed.port is not None else (443 if parsed.scheme == "https" else 80)
    except ValueError:
        raise LiveReadError(
            "LIVE_REDIRECT_OUT_OF_SCOPE",
            "the redirect target carries an invalid port; no connection was made to it",
        ) from None
    if not scope.host_in_scope(host) or not scope.port_allowed(port):
        raise LiveReadError(
            "LIVE_REDIRECT_OUT_OF_SCOPE",
            f"the redirect target {host}:{port} is outside the scope; "
            "no connection was made to it",
            {"host": host, "port": port},
        )
    ensure_active_check(scope, host, "read_only_query(http-get redirect)")
    return next_url


def _resolve_credential(
    credential_ref: str,
    resolve_secret: Callable[[str], tuple[str, str, dict[str, Any]]] | None,
    *,
    allow_db_kind: bool,
) -> tuple[str, str, dict[str, Any]]:
    if resolve_secret is None:
        raise LiveReadError(
            "CREDENTIAL_STORE_LOCKED",
            "no credential store is available to resolve credential_ref; "
            "unlock the operator store first",
        )
    kind, secret, meta = resolve_secret(credential_ref)
    if not allow_db_kind and kind == "connection_string":
        raise LiveReadError(
            "LIVE_CREDENTIAL_KIND_INVALID",
            "a connection_string credential cannot be used for an HTTP GET",
        )
    return kind, secret, meta


def _credential_headers(kind: str, secret: str, meta: dict[str, Any]) -> dict[str, str]:
    if kind == "bearer":
        return {"Authorization": f"Bearer {secret}"}
    if kind == "basic":
        return {"Authorization": f"Basic {secret}"}
    if kind == "api_key":
        return {"X-API-Key": secret}
    if kind == "header":
        header_name = str(meta.get("header_name", "")).strip()
        if not header_name or not _HEADER_TOKEN_RE.match(header_name):
            raise LiveReadError(
                "LIVE_CREDENTIAL_KIND_INVALID",
                "the header credential has an invalid header_name "
                "(an RFC 7230 token is required)",
            )
        return {header_name: secret}
    raise LiveReadError(
        "LIVE_CREDENTIAL_KIND_INVALID",
        f"credential kind '{kind}' cannot authenticate an HTTP GET",
    )


def sql_read(
    scope: ScopeContract,
    dialect: str,
    query: str,
    credential_ref: str,
    resolve_secret: Callable[[str], tuple[str, str, dict[str, Any]]] | None,
    workspace_root: Path,
    path: str = "",
) -> dict[str, Any]:
    """Exactly one read-only statement against a scoped database."""
    ensure_mode(scope, "read-only", "read_only_query(sql)")
    if dialect not in _SUPPORTED_SQL_DIALECTS:
        raise LiveReadError(
            "LIVE_SQL_DIALECT_INVALID",
            "dialect must be one of: " + ", ".join(_SUPPORTED_SQL_DIALECTS),
        )
    statement = _sql_guard(query)
    if dialect == "sqlite":
        return _sqlite_read(scope, workspace_root, path, statement)
    return _server_read(scope, dialect, statement, credential_ref, resolve_secret)


def _sql_guard(query: Any) -> str:
    """Reject anything that is not exactly one SELECT/SHOW statement.

    Splitting is quote- and comment-aware (the same scanner the SQL dump
    parser uses), so a ``--`` or ``;`` inside a string literal can no longer
    hide a stacked statement from this guard while the driver executes the
    full text. The driver receives exactly the extracted statement — never
    the original raw string.
    """
    if not isinstance(query, str) or not query.strip() or len(query) > _MAX_SQL_CHARS:
        raise LiveReadError(
            "LIVE_SQL_INVALID",
            "sql must be non-empty text of at most 8192 characters",
        )
    statements = [
        candidate.strip()
        for candidate in _split_sql_statements(query.strip())
        if candidate.strip()
    ]
    if len(statements) > 1:
        raise LiveReadError(
            "SQL_MULTIPLE_STATEMENTS",
            "multi-statement SQL is rejected; supply exactly one statement",
        )
    if not statements:
        raise LiveReadError(
            "LIVE_SQL_INVALID",
            "the statement is empty once comments are removed",
        )
    statement = statements[0]
    first_keyword = re.match(r"[A-Za-z]+", statement)
    if not first_keyword or first_keyword.group(0).upper() not in _SQL_FIRST_KEYWORDS:
        raise LiveReadError(
            "SQL_NON_READ_STATEMENT",
            "only a single SELECT or SHOW statement is permitted",
        )
    flattened = re.sub(r"\s+", " ", statement).casefold()
    for fragment, code in _FORBIDDEN_SQL_FRAGMENTS:
        if fragment in flattened:
            raise LiveReadError(
                code,
                f"the statement contains '{fragment}'; write-side effects are refused",
            )
    if _FORBIDDEN_SQL_KEYWORD_RE.search(statement):
        raise LiveReadError(
            "SQL_NON_READ_STATEMENT",
            "the statement contains a database-management keyword "
            "(attach/detach/pragma) that a read-only query never needs",
        )
    return statement


def _sqlite_read(scope: ScopeContract, workspace_root: Path, path: str, statement: str) -> dict[str, Any]:
    if dialect_path_empty(path):
        raise LiveReadError(
            "LIVE_SQL_PATH_REQUIRED",
            "dialect 'sqlite' requires the workspace-relative path of the database file",
        )
    db_path = _resolve_read_path(scope, workspace_root, path)
    if not stat.S_ISREG(db_path.stat().st_mode):
        raise LiveReadError("LIVE_SQL_PATH_INVALID", "the sqlite path is not a regular file")
    uri = db_path.as_uri() + "?mode=ro"
    started = _now()
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=min(scope.max_seconds, 300))
        try:
            # Belt and braces on top of the read-only URI: extension loading
            # stays disabled so a crafted database file cannot pull native
            # code into this process. Builds without the API are already off.
            if hasattr(connection, "enable_load_extension"):
                connection.enable_load_extension(False)
            cursor = connection.execute(statement)
            columns = [column[0] for column in cursor.description or []]
            rows = cursor.fetchmany(_MAX_SQL_ROWS)
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise LiveReadError(
            "LIVE_SQL_ERROR",
            redact_text(f"the database rejected the read: {exc}"),
        ) from None
    return {
        "status": "ok",
        "kind": "sql",
        "dialect": "sqlite",
        "mode": "read_only_uri",
        "path": path,
        "statement": redact_text(statement[:256]),
        "columns": columns[:64],
        "row_count": len(rows),
        "rows_truncated": len(rows) >= _MAX_SQL_ROWS,
        "rows": [_redact_row(columns, row) for row in rows],
        "started_at": started,
        "note": (
            "one SELECT/SHOW statement against a read-only SQLite URI; "
            "write statements are rejected before any connection"
        ),
    }


def dialect_path_empty(path: str) -> bool:
    return not isinstance(path, str) or not path.strip()


def _server_read(  # noqa: C901 - fail-closed dialect, credential, endpoint and driver gates are intentionally explicit
    scope: ScopeContract,
    dialect: str,
    statement: str,
    credential_ref: str,
    resolve_secret: Callable[[str], tuple[str, str, dict[str, Any]]] | None,
) -> dict[str, Any]:
    if dialect == "mysql":
        try:
            import mysql.connector  # type: ignore[import-not-found]  # noqa: F401
        except ImportError as exc:
            raise LiveReadError(
                "DBAPI_DRIVER_NOT_INSTALLED",
                "the pinned mysql-connector-python driver is not installed; "
                "MySQL reads are NOT IMPLEMENTED in this environment",
            ) from exc
    if dialect == "postgres":
        try:
            import psycopg2  # noqa: F401
        except ImportError as exc:
            raise LiveReadError(
                "DBAPI_DRIVER_NOT_INSTALLED",
                "the optional psycopg2 driver is not installed in this "
                "environment; postgres reads are NOT IMPLEMENTED here",
            ) from exc
    if not credential_ref:
        raise LiveReadError(
            "LIVE_CREDENTIAL_REQUIRED",
            "a server database read requires a credential_ref holding a "
            "connection_string; the model never sees the connection string",
        )
    kind, dsn, _meta = _resolve_credential(credential_ref, resolve_secret, allow_db_kind=True)
    if kind != "connection_string":
        raise LiveReadError(
            "LIVE_CREDENTIAL_KIND_INVALID",
            "a server database read requires a credential of kind connection_string",
        )
    # BEFORE any connection: the DSN must expose an explicit host and port,
    # and both must sit inside the scope. A DSN that relies on environment
    # defaults (PGHOST, a unix socket path) is refused — the scope check
    # needs a concrete endpoint or it does not happen at all.
    dsn_host, dsn_port = _dsn_endpoint(dsn, default_port=3306 if dialect == "mysql" else 5432)
    if not scope.host_in_scope(dsn_host):
        raise LiveReadError(
            "SCOPE_TARGET_OUT_OF_SCOPE",
            f"the connection string points at '{dsn_host}', which is not in "
            "the scope targets; no connection was made",
            {"host": dsn_host},
        )
    ensure_active_check(scope, dsn_host, "read_only_query(sql)")
    if not scope.port_allowed(dsn_port):
        raise LiveReadError(
            "SCOPE_PORT_NOT_ALLOWED",
            f"the connection string port {dsn_port} is not in the scope "
            "allowed_ports; no connection was made",
            {"port": dsn_port},
        )
    pinned_ip = _pinned_address(scope, dsn_host, dsn_port)
    if dialect == "mysql":
        try:
            ipaddress.ip_address(dsn_host)
        except ValueError:
            raise LiveReadError(
                "LIVE_DNS_TLS_UNSUPPORTED",
                "MySQL hostname pinning cannot preserve TLS identity with this driver; use an explicitly scoped IP target",
            ) from None
    started = _now()
    try:
        if dialect == "postgres":
            rows, columns = _postgres_fetch(dsn, statement, scope.max_seconds, dsn_host, dsn_port, pinned_ip)
        elif dialect == "mysql":
            rows, columns = _mysql_fetch(dsn, statement, scope.max_seconds, pinned_ip)
        else:  # pragma: no cover - dialect validation is above
            raise LiveReadError("LIVE_SQL_DIALECT_NOT_IMPLEMENTED", "dialect is not implemented")
    except LiveReadError:
        raise
    except Exception as exc:  # driver errors carry arbitrary text
        message = str(exc)
        if "statement timeout" in message.casefold():
            raise LiveReadError(
                "LIVE_SQL_TIMEOUT",
                "the statement exceeded the scope time budget and was "
                "cancelled by the server; this is unknown, not a clean result",
            ) from None
        raise LiveReadError(
            "LIVE_SQL_ERROR",
            redact_text(message.replace(dsn, "[REDACTED]"))[:500],
        ) from None
    return {
        "status": "ok",
        "kind": "sql",
        "dialect": dialect,
        "mode": "read_only_session",
        "statement": redact_text(statement[:256]),
        "columns": columns[:64],
        "row_count": len(rows),
        "rows_truncated": len(rows) >= _MAX_SQL_ROWS,
        "rows": [_redact_row(columns, row) for row in rows],
        "started_at": started,
        "note": (
            "one SELECT/SHOW statement on a read-only session; the connection "
            "string came from the local credential store and is never returned"
        ),
    }


_DSN_DEFAULT_PORT = 5432


def _split_dsn_keywords(text: str) -> list[str]:
    """Split a keyword-style DSN on whitespace, honoring single quotes."""
    tokens: list[str] = []
    buffer: list[str] = []
    in_single = False
    for char in text:
        if char == "'":
            in_single = not in_single
            continue
        if char.isspace() and not in_single:
            if buffer:
                tokens.append("".join(buffer))
                buffer = []
            continue
        buffer.append(char)
    if buffer:
        tokens.append("".join(buffer))
    return tokens


def _dsn_endpoint(dsn: str, default_port: int = _DSN_DEFAULT_PORT) -> tuple[str, int]:  # noqa: C901 - URL and keyword DSN forms require separate fail-closed validation branches
    """Extract (host, port) from a connection string; refuse when unreadable.

    Supports the URL form (``postgresql://user@host:port/db``) and the
    keyword form (``host=db.internal port=5432 user=...``). A missing port
    defaults to 5432 (still enforced against the scope); a missing HOST is
    refused — there is no environment fallback such as PGHOST, and unix
    socket paths are not endpoints the scope can reason about.
    """
    if not isinstance(dsn, str) or not dsn.strip():
        raise LiveReadError(
            "LIVE_DSN_INVALID",
            "the connection string is empty; no connection was made",
        )
    text = dsn.strip()
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        # libpq dials hostaddr and consults pg_service.conf for extra
        # parameters, so either keyword could move the real endpoint away
        # from the one this guard validated. They are refused outright: the
        # scope can only reason about an explicit, single host and port.
        query = urllib.parse.parse_qs(parsed.query)
        if any(key.casefold() in {"host", "hostaddr", "port", "service"} for key in query):
            raise LiveReadError(
                "LIVE_DSN_INVALID",
                "the connection string carries host/port/service override parameters "
                "that could redirect the connection outside the validated "
                "endpoint; no connection was made",
            )
        host = parsed.hostname
        if not host:
            raise LiveReadError(
                "LIVE_DSN_INVALID",
                "the connection string URL carries no host; no connection was made",
            )
        try:
            port = parsed.port if parsed.port is not None else _DSN_DEFAULT_PORT
        except ValueError:
            raise LiveReadError(
                "LIVE_DSN_INVALID",
                "the connection string URL carries an invalid port; no connection was made",
            ) from None
        return host.strip().casefold().rstrip("."), port
    values: dict[str, str] = {}
    tokens = _split_dsn_keywords(text)
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if "=" in token:
            key, value = token.split("=", 1)
            if not value and index + 1 < len(tokens):
                index += 1
                value = tokens[index]
            values[key.casefold()] = value
        index += 1
    host = values.get("host") or values.get("hostname")
    if "hostaddr" in values or "service" in values:
        raise LiveReadError(
            "LIVE_DSN_INVALID",
            "the connection string carries hostaddr/service parameters that "
            "could redirect the connection outside the validated endpoint "
            "(libpq dials hostaddr and pg_service.conf may add parameters); "
            "no connection was made",
        )
    if not host:
        raise LiveReadError(
            "LIVE_DSN_INVALID",
            "the connection string does not expose an explicit host "
            "(no environment fallbacks); no connection was made",
        )
    if host.startswith("/"):
        raise LiveReadError(
            "LIVE_DSN_INVALID",
            "unix socket paths are not enforceable endpoints; use an explicit "
            "host and port in the connection string. No connection was made.",
        )
    port_text = values.get("port")
    try:
        port = int(port_text) if port_text else default_port
    except ValueError:
        raise LiveReadError(
            "LIVE_DSN_INVALID",
            "the connection string port is not an integer; no connection was made",
        ) from None
    return host.strip().casefold().rstrip("."), port


def _postgres_fetch(
    dsn: str, statement: str, max_seconds: int, host: str, port: int, pinned_ip: str
) -> tuple[list, list]:
    import psycopg2

    connection = psycopg2.connect(
        dsn, host=host, port=port, hostaddr=pinned_ip,
        connect_timeout=min(max_seconds, 300), application_name="cyber-defense-skills-readonly"
    )
    try:
        connection.set_session(readonly=True, autocommit=True)
        with connection.cursor() as cursor:
            # Bound the STATEMENT, not only the connect: max_seconds was
            # validated to an integer in 1..300 by the scope contract.
            cursor.execute(f"SET statement_timeout = {int(max_seconds) * 1000}")
            cursor.execute(statement)
            columns = [column[0] for column in cursor.description or []]
            rows = cursor.fetchmany(_MAX_SQL_ROWS)
    finally:
        connection.close()
    return rows, columns


def _mysql_config(dsn: str) -> dict[str, Any]:
    """Extract only explicit MySQL connection fields from a DSN."""
    text = dsn.strip()
    if "://" in text:
        parsed = urllib.parse.urlsplit(text)
        if parsed.scheme.casefold() not in {"mysql", "mysql+mysqlconnector"} or parsed.query:
            raise LiveReadError(
                "LIVE_DSN_INVALID",
                "MySQL DSN must be a mysql URL without query parameters; no connection was made",
            )
        if not parsed.hostname or not parsed.username or parsed.password is None:
            raise LiveReadError(
                "LIVE_DSN_INVALID",
                "MySQL URL must include explicit host, user and password; no connection was made",
            )
        return {
            "host": parsed.hostname,
            "port": parsed.port or 3306,
            "user": urllib.parse.unquote(parsed.username),
            "password": urllib.parse.unquote(parsed.password),
            "database": parsed.path.lstrip("/"),
        }
    values: dict[str, str] = {}
    tokens = _split_dsn_keywords(text)
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if "=" in token:
            key, value = token.split("=", 1)
            if not value and index + 1 < len(tokens):
                index += 1
                value = tokens[index]
            values[key.casefold()] = value
        index += 1
    if not values.get("user") or "password" not in values or not values.get("database", values.get("db")):
        raise LiveReadError(
            "LIVE_DSN_INVALID",
            "MySQL keyword DSN must include host, port, user, password and database; no connection was made",
        )
    host = values.get("host") or values.get("hostname")
    if not host:
        raise LiveReadError("LIVE_DSN_INVALID", "MySQL DSN has no explicit host; no connection was made")
    try:
        port = int(values.get("port", "3306"))
    except ValueError:
        raise LiveReadError("LIVE_DSN_INVALID", "MySQL DSN port is invalid; no connection was made") from None
    return {
        "host": host,
        "port": port,
        "user": values["user"],
        "password": values["password"],
        "database": values.get("database", values.get("db", "")),
    }


def _mysql_fetch(dsn: str, statement: str, max_seconds: int, pinned_ip: str) -> tuple[list, list]:
    import mysql.connector  # type: ignore[import-not-found]

    config = _mysql_config(dsn)
    config["host"] = pinned_ip
    connection = mysql.connector.connect(
        **config,
        connection_timeout=min(max_seconds, 300),
        autocommit=False,
    )
    try:
        cursor = connection.cursor()
        # Fail closed if the driver/server cannot establish both read-only
        # transaction semantics and a bounded server-side execution budget.
        cursor.execute("SET SESSION TRANSACTION READ ONLY")
        cursor.execute(f"SET SESSION MAX_EXECUTION_TIME = {int(max_seconds) * 1000}")
        cursor.execute("START TRANSACTION READ ONLY")
        cursor.execute(statement)
        columns = [column[0] for column in cursor.description or []]
        rows = cursor.fetchmany(_MAX_SQL_ROWS)
        connection.rollback()
        cursor.close()
    finally:
        connection.close()
    return rows, columns


def _redact_row(columns: list[str], row: Any) -> list[str]:
    """Redact one result row; secret-named columns are fully redacted."""
    cells: list[str] = []
    for index, value in enumerate(list(row)[:64]):
        text = "" if value is None else str(value)
        if index < len(columns) and is_secret_field_name(columns[index]):
            cells.append("[REDACTED]")
        else:
            cells.append(redact_text(text[:_MAX_SQL_CELL_CHARS]))
    return cells


def read_path(
    scope: ScopeContract,
    workspace_root: Path,
    path_value: str,
) -> dict[str, Any]:
    """Read one operator-named file or list one directory, in scope."""
    ensure_mode(scope, "passive", "read_only_query(file)")
    target = _resolve_read_path(scope, workspace_root, path_value)
    started = _now()
    try:
        info = target.stat()
    except OSError as exc:
        raise LiveReadError(
            "LIVE_PATH_UNREADABLE",
            redact_text(f"the path cannot be inspected: {exc}"),
        ) from None
    if stat.S_ISDIR(info.st_mode):
        return _list_directory(target, path_value, started)
    if not stat.S_ISREG(info.st_mode):
        raise LiveReadError(
            "LIVE_PATH_INVALID",
            "the path is not a regular file or a directory",
        )
    return _read_file(target, path_value, started)


def _resolve_read_path(scope: ScopeContract, workspace_root: Path, path_value: str) -> Path:
    if not isinstance(path_value, str) or not path_value.strip() or len(path_value) > 1024:
        raise LiveReadError(
            "LIVE_PATH_INVALID",
            "path must be non-empty text of at most 1024 characters",
        )
    candidate = Path(path_value).expanduser()
    if not candidate.is_absolute():
        candidate = workspace_root / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise LiveReadError(
            "LIVE_PATH_UNRESOLVABLE",
            redact_text(f"the path does not exist or cannot be resolved: {exc}"),
        ) from None
    if not scope.path_allowed(resolved, workspace_root):
        raise LiveReadError(
            "SCOPE_PATH_NOT_AUTHORIZED",
            "the resolved path is outside the workspace and outside every "
            "scope-authorized root; no byte was read",
            {"path": str(path_value)[:256]},
        )
    return resolved


def _read_file(target: Path, path_value: str, started: str) -> dict[str, Any]:
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(target, flags)
    except OSError:
        raise LiveReadError(
            "LIVE_PATH_UNREADABLE",
            "the file cannot be opened safely (symlinks are not followed)",
        ) from None
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise LiveReadError("LIVE_PATH_INVALID", "the path stopped being a regular file")
        if info.st_size > _MAX_READ_BYTES:
            raise LiveReadError(
                "LIVE_FILE_TOO_LARGE",
                f"the file exceeds the {_MAX_READ_BYTES}-byte read limit",
            )
        raw = os.read(descriptor, _MAX_READ_BYTES + 1)
    finally:
        os.close(descriptor)
    content_truncated = len(raw) > _MAX_READ_BYTES
    if content_truncated:
        raw = raw[:_MAX_READ_BYTES]
    digest = hashlib.sha256(raw).hexdigest()
    text = redact_text(raw.decode("utf-8", errors="replace"))
    output_truncated = len(text) > _MAX_READ_OUTPUT_CHARS
    if output_truncated:
        text = text[:_MAX_READ_OUTPUT_CHARS]
    return {
        "status": "ok",
        "kind": "file",
        "path": str(path_value)[:256],
        "type": "file",
        "size_bytes": info.st_size,
        "sha256": digest,
        "content_truncated": content_truncated,
        "text_truncated": output_truncated,
        "content_text": text,
        "started_at": started,
        "note": (
            "read-only: no delete, no truncate, no execution; the content is "
            "redacted before it leaves the process"
        ),
    }


def _list_directory(target: Path, path_value: str, started: str) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    truncated = False
    try:
        with os.scandir(target) as scanner:
            for item in scanner:
                if len(entries) >= _MAX_DIR_ENTRIES:
                    truncated = True
                    break
                try:
                    item_info = item.stat(follow_symlinks=False)
                    kind = "symlink" if item.is_symlink() else (
                        "directory" if stat.S_ISDIR(item_info.st_mode) else "file"
                    )
                    entries.append({
                        "name": redact_text(item.name)[:256],
                        "type": kind,
                        "size_bytes": None if kind == "directory" else item_info.st_size,
                    })
                except OSError:
                    entries.append({"name": redact_text(item.name)[:256], "type": "inaccessible"})
    except OSError as exc:
        raise LiveReadError(
            "LIVE_PATH_UNREADABLE",
            redact_text(f"the directory cannot be listed: {exc}"),
        ) from None
    return {
        "status": "ok",
        "kind": "file",
        "path": str(path_value)[:256],
        "type": "directory",
        "entry_count": len(entries),
        "listing_truncated": truncated,
        "entries": entries,
        "started_at": started,
        "note": (
            "single-level listing; no recursive discovery beyond the operator-"
            "named path; symlinks are reported but never followed"
        ),
    }
