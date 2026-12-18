"""Pure text-evidence parsers for operator-exported logs, dumps and exports.

Four offline formats join the ingestion registry in the operator capability
change:

- ``syslog-text``: RFC 3164/5424-style syslog lines.
- ``windows-evtx-json``: a Windows event export that the OPERATOR already
  converted to JSON or JSONL (no native EVTX parsing, no archive handling).
- ``database-dump-sql``: a schema/grant SQL dump the operator exported.
- ``database-select-export``: a saved read-only SELECT result (CSV or JSON).

Everything here is a pure function of the acquired text: no network, no
subprocess, no file access. Parsers return claim dicts in the four claim
classes (observed, matched, inferred, unknown); the caller in
``engine.ingest.evidence`` owns acquisition, provenance digests, analysis
budgets and the emission envelope.

Two standing semantics apply to every format:

- A product, vendor or version-looking string inside a log line NEVER
  becomes a matched or vulnerable claim. Each file reports one explicit
  unknown claim stating that version applicability stays unknown without
  the exact product identity and software/firmware version.
- Findings about suspected secret material report the presence and
  location of the material only; the FINDING never copies the value. The
  observed claims carry the raw line text (evidence fidelity) and every
  string is redacted at the MCP tool boundary before it reaches a model.
"""
from __future__ import annotations

import csv
import io
import json
import re
import statistics
from typing import Any

from engine.redaction import contains_secret_material

MAX_TEXT_RECORDS = 50_000
_MAX_LINE_CHARS = 8192
_MAX_CELL_CHARS = 1024
_MAX_COLUMNS = 32
_MAX_STATEMENTS = 10_000
_MAX_VALUE_PREVIEW = 256

_VOLUME_CONCENTRATION_MIN_RECORDS = 100
_VOLUME_CONCENTRATION_SHARE = 0.9
_VOLUME_ANOMALY_MIN_ROWS = 10
_VOLUME_ANOMALY_FACTOR = 100
_PLACEHOLDER_VALUES = frozenset({"", "unknown", "n/a", "not specified"})
_NUMERIC_COLUMN_HINTS = ("count", "bytes", "size", "total", "rows", "volume")

_TEXT_EVIDENCE_SEMANTICS = (
    "a product, vendor or version-looking string in operator-exported text "
    "does not confirm CVE applicability; without an exact product identity "
    "and software/firmware version the applicability stays unknown"
)


class TextEvidenceError(ValueError):
    """Raised for malformed text evidence (fail closed, no partial result)."""


def _cut(value: Any) -> dict[str, Any]:
    if not isinstance(value, str):
        value = str(value)
    if len(value) <= _MAX_CELL_CHARS:
        return {"value": value, "value_truncated": False}
    return {
        "value": value[:_MAX_CELL_CHARS],
        "value_truncated": True,
        "full_length": len(value),
    }


def _claim(claim_id: str, **fields: Any) -> dict[str, Any]:
    claim: dict[str, Any] = {"claim_id": claim_id}
    claim.update(fields)
    return claim


def _applicability_unknown_claim(format_id: str) -> dict[str, Any]:
    return _claim(
        "unknown:version-applicability",
        reason="not_declared_in_evidence",
        subject=f"{format_id} export",
        statement=(
            "no exact product model, hardware revision and firmware/software "
            "version is declared in this export; any product name seen in the "
            "text keeps applicability unknown and never confirms a CVE"
        ),
        evidence_class="operator_supplied_file",
    )


def _secret_finding(
    rule: str,
    subject: str,
    line_no: int,
    evidence_claim_id: str,
    missing: str,
) -> dict[str, Any]:
    return _claim(
        f"inferred:{rule}:{line_no}",
        rule=rule,
        subject=subject,
        statement=(
            "secret-like material appears in the operator export; the value "
            "is redacted and is not copied into any claim, report or log"
        ),
        evidence=[evidence_claim_id],
        missing=[missing],
        confidence="medium",
        note=(
            "not a confirmed credential exposure without correlation to the "
            "credential owner and rotation state"
        ),
        evidence_class="operator_supplied_file",
        assertion_status="declared_not_runtime_verified",
    )


def _volume_concentration_finding(
    label: str,
    top_key: str,
    top_count: int,
    total: int,
    evidence_claim_id: str,
) -> dict[str, Any]:
    share = round(top_count / total, 4) if total else 0.0
    return _claim(
        f"inferred:finding.event_volume_concentration:{evidence_claim_id}",
        rule="finding.event_volume_concentration",
        subject=label,
        statement=(
            f"{top_count} of {total} records ({share:.0%}) concentrate on "
            f"'{top_key}'; a single-source concentration can indicate a "
            "looping client, a noisy sensor or an incident and is reported "
            "as an anomaly on the evidence, not as an environment fact"
        ),
        evidence=[evidence_claim_id],
        missing=["baseline event volumes for comparison"],
        confidence="low",
        note="volume concentration is an anomaly on collected evidence, not a confirmed incident",
        evidence_class="operator_supplied_file",
        assertion_status="declared_not_runtime_verified",
    )


def _serialize_record(record: Any) -> str:
    try:
        return json.dumps(record, ensure_ascii=False, sort_keys=True, default=str)
    except (TypeError, ValueError):
        return str(record)[:4096]


def _skip_json_whitespace(text: str, position: int) -> int:
    while position < len(text) and text[position] in " \t\r\n":
        position += 1
    return position


def _validate_json_array_tail(text: str, format_id: str, position: int) -> None:  # noqa: C901
    """Check unparsed array tail closure without decoding records."""
    stack: list[str] = []
    in_string = False
    escaped = False
    while position < len(text):
        char = text[position]
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            stack.append("]" if char == "[" else "}")
        elif char in "]}":
            if stack:
                if stack.pop() != char:
                    raise TextEvidenceError(f"{format_id} JSON export has mismatched delimiters")
            elif char == "]":
                if _skip_json_whitespace(text, position + 1) != len(text):
                    raise TextEvidenceError(f"{format_id} JSON export has trailing data")
                return
            else:
                raise TextEvidenceError(f"{format_id} JSON export has mismatched delimiters")
        position += 1
    raise TextEvidenceError(f"{format_id} JSON export is not a closed array")


def _parse_json_array_records(
    text: str, format_id: str, max_records: int, position: int,
) -> tuple[list[tuple[int, Any]], bool]:
    decoder = json.JSONDecoder()
    position = _skip_json_whitespace(text, position)
    if position < len(text) and text[position] == "]":
        if _skip_json_whitespace(text, position + 1) != len(text):
            raise TextEvidenceError(f"{format_id} JSON export has trailing data")
        return [], False
    records: list[tuple[int, Any]] = []
    while True:
        try:
            record, position = decoder.raw_decode(text, position)
        except (json.JSONDecodeError, ValueError) as exc:
            raise TextEvidenceError(f"{format_id} JSON export is not valid JSON: {exc}") from exc
        records.append((len(records) + 1, record))
        position, finished, truncated = _next_json_array_position(
            text, format_id, position, len(records), max_records
        )
        if finished:
            return records, truncated


def _next_json_array_position(
    text: str, format_id: str, position: int, count: int, max_records: int,
) -> tuple[int, bool, bool]:
    position = _skip_json_whitespace(text, position)
    if position >= len(text):
        raise TextEvidenceError(f"{format_id} JSON export is not a closed array")
    if text[position] == "]":
        if _skip_json_whitespace(text, position + 1) != len(text):
            raise TextEvidenceError(f"{format_id} JSON export has trailing data")
        return position, True, False
    if text[position] != ",":
        raise TextEvidenceError(f"{format_id} JSON export is not a valid array")
    next_position = _skip_json_whitespace(text, position + 1)
    if next_position >= len(text) or text[next_position] == "]":
        raise TextEvidenceError(f"{format_id} JSON export has an empty array item")
    if count >= max_records:
        _validate_json_array_tail(text, format_id, next_position)
        return next_position, True, True
    return next_position, False, False


def _parse_jsonl_records(
    text: str, format_id: str, max_records: int,
) -> tuple[list[tuple[int, Any]], bool]:
    records: list[tuple[int, Any]] = []
    for line_no, line in enumerate(io.StringIO(text), start=1):
        candidate = line.strip()
        if not candidate:
            continue
        if len(records) >= max_records:
            return records, True
        try:
            records.append((line_no, json.loads(candidate)))
        except (json.JSONDecodeError, ValueError) as exc:
            raise TextEvidenceError(
                f"{format_id} JSONL export has an invalid record on line {line_no}: {exc}"
            ) from exc
    return records, False


def _parse_json_records(
    text: str,
    format_id: str,
    max_records: int,
) -> tuple[list[tuple[int, Any]], bool]:
    """Decode at most ``max_records`` JSON array or JSONL records."""
    if isinstance(max_records, bool) or not isinstance(max_records, int) or max_records < 1:
        raise ValueError("max_records must be a positive integer")
    position = _skip_json_whitespace(text, 0)
    if position < len(text) and text[position] == "[":
        return _parse_json_array_records(text, format_id, max_records, position + 1)
    return _parse_jsonl_records(text, format_id, max_records)


def _text_evidence_result(
    observed: list[dict[str, Any]],
    inferred: list[dict[str, Any]],
    unknown: list[dict[str, Any]],
    declared: dict[str, Any],
    format_id: str,
) -> dict[str, Any]:
    unknown.append(_applicability_unknown_claim(format_id))
    return {
        "observed": observed,
        "matched": [],
        "inferred": inferred,
        "unknown": unknown,
        "declared": declared,
    }


def parse_syslog_text(text: str, *, max_records: int = MAX_TEXT_RECORDS) -> dict[str, Any]:
    """Parse RFC 3164/5424-style syslog lines into claim dicts."""
    rfc3164 = re.compile(
        r"^(?:<(?P<priority>\d{1,3})>)?(?P<timestamp>[A-Z][a-z]{2}\s+\s?\d{1,2}\s+"
        r"\d{2}:\d{2}:\d{2})\s+(?P<host>\S+)\s+(?P<app>[^:\s\[]+)(?:\[(?P<pid>\d+)\])?:\s(?P<message>.*)$"
    )
    rfc5424 = re.compile(
        r"^(?:<(?P<priority>\d{1,3})>)?(?P<version>\d)\s+(?P<timestamp>\S+)\s+"
        r"(?P<host>\S+)\s+(?P<app>\S+)\s+(?P<procid>\S+)\s+(?P<msgid>\S+)\s+(?:-|(?P<sd>\[.*?\]))\s*(?P<message>.*)$"
    )
    observed: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    inferred: list[dict[str, Any]] = []
    host_counts: dict[str, int] = {}
    first_claim_by_host: dict[str, str] = {}
    unparseable = 0
    secret_lines = 0
    exposed_lines = 0
    total = 0
    truncated_file = False
    admin_ports = frozenset({"22", "23", "80", "443", "445", "3389", "5900", "8080", "8443", "502", "44818", "102"})
    for line_no, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        if total >= max_records:
            truncated_file = True
            break
        total += 1
        match3164 = rfc3164.match(line[:_MAX_LINE_CHARS])
        match5424 = rfc5424.match(line[:_MAX_LINE_CHARS])
        fields: dict[str, Any]
        if match5424:
            parts = match5424.groupdict()
            fields = {
                "format": "rfc5424",
                "priority": parts.get("priority"),
                "timestamp": parts.get("timestamp"),
                "host": parts.get("host"),
                "app": parts.get("app"),
                "procid": None if parts.get("procid") == "-" else parts.get("procid"),
                "msgid": None if parts.get("msgid") == "-" else parts.get("msgid"),
                "structured_data": parts.get("sd"),
                "message": _cut(parts.get("message", "")),
            }
        elif match3164:
            parts = match3164.groupdict()
            fields = {
                "format": "rfc3164",
                "priority": parts.get("priority"),
                "timestamp": parts.get("timestamp"),
                "host": parts.get("host"),
                "app": parts.get("app"),
                "pid": parts.get("pid"),
                "message": _cut(parts.get("message", "")),
            }
        else:
            unparseable += 1
            unknown.append(_claim(
                f"unknown:syslog:{line_no}",
                reason="line_did_not_match_syslog_format",
                subject=f"syslog line {line_no}",
                statement="the line did not match an RFC 3164 or RFC 5424 shape and is not parsed further",
                evidence_class="operator_supplied_file",
            ))
            continue
        host = fields.get("host") or "unknown-host"
        host_counts[host] = host_counts.get(host, 0) + 1
        claim_id = f"observed:syslog:{line_no}"
        first_claim_by_host.setdefault(host, claim_id)
        observed.append(_claim(
            claim_id,
            record_line=line_no,
            event="syslog",
            source_format="syslog-text",
            fields=fields,
        ))
        message_text = str((fields.get("message") or {}).get("value", ""))
        if contains_secret_material(message_text):
            secret_lines += 1
            inferred.append(_secret_finding(
                "finding.secret_material_in_log",
                f"syslog line {line_no} (host {host})",
                line_no,
                claim_id,
                "credential owner and rotation state for the exposed secret",
            ))
        exposed = re.search(
            r"(?i)\b(listening|bound|started|service)\b.*?\b(?:0\.0\.0\.0|\[::\]|::)[:(\s]+(\d{1,5})",
            message_text,
        )
        if exposed and exposed.group(2) in admin_ports:
            exposed_lines += 1
            inferred.append(_claim(
                f"inferred:finding.management_service_exposed:{line_no}",
                rule="finding.management_service_exposed",
                subject=f"syslog line {line_no} (host {host})",
                statement=(
                    f"a log line reports a service bound to all interfaces on "
                    f"port {exposed.group(2)}; this is an exposure-review "
                    "posture on collected evidence, not a confirmed reachable "
                    "service or a confirmed vulnerability"
                ),
                evidence=[claim_id],
                missing=["network reachability and firewall policy for the host"],
                confidence="medium",
                note="not confirmed without the exact service version and a network observation",
                evidence_class="operator_supplied_file",
                assertion_status="declared_not_runtime_verified",
            ))
    if total >= _VOLUME_CONCENTRATION_MIN_RECORDS and host_counts:
        top_host, top_count = max(host_counts.items(), key=lambda item: item[1])
        if top_count / total > _VOLUME_CONCENTRATION_SHARE:
            inferred.append(_volume_concentration_finding(
                "syslog hosts", top_host, top_count, total,
                first_claim_by_host.get(top_host, "observed:syslog:1"),
            ))
    return _text_evidence_result(
        observed,
        inferred,
        unknown,
        {
            "record_count": total,
            "unparseable_lines": unparseable,
            "secret_like_lines_redacted": secret_lines,
            "management_exposure_lines": exposed_lines,
            "records_beyond_limit_not_parsed": truncated_file,
        },
        "syslog-text",
    )


def parse_windows_evtx_json(
    text: str,
    *,
    max_records: int = MAX_TEXT_RECORDS,
) -> dict[str, Any]:
    """Parse an operator-converted Windows event export (JSON array or JSONL)."""
    records, truncated_file = _parse_json_records(text, "windows-evtx-json", max_records)
    observed: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    inferred: list[dict[str, Any]] = []
    provider_counts: dict[str, int] = {}
    first_claim_by_provider: dict[str, str] = {}
    secret_records = 0
    total = 0
    for line_no, record in records:
        # Every input record consumes the same budget, whether it is a JSON
        # object or malformed evidence. Otherwise scalar values can bypass
        # max_records while still producing one claim per record.
        total += 1
        if not isinstance(record, dict):
            unknown.append(_claim(
                f"unknown:evtx:{line_no}",
                reason="evtx_record_not_an_object",
                subject=f"event record {line_no}",
                statement="the record is not a JSON object and is not parsed further",
                evidence_class="operator_supplied_file",
            ))
            continue
        event_id = _first_present(record, (
            "EventID", "event_id", ("Event", "EventID"),
            ("System", "EventID"), ("Event", "System", "EventID"),
        ))
        provider = _first_present(record, (
            "Provider", "provider", "SourceName", ("System", "Provider", "@Name"),
        ))
        level = _first_present(record, ("Level", "level", ("System", "Level")))
        time_value = _first_present(record, (
            "TimeCreated", "timestamp", "@timestamp",
            ("TimeCreated", "#text"), ("System", "TimeCreated", "@SystemTime"),
        ))
        record_id = _first_present(record, ("EventRecordID", "record_id", ("System", "EventRecordID")))
        claim_id = f"observed:evtx:{line_no}"
        if event_id is None:
            unknown.append(_claim(
                f"unknown:evtx-event-id:{line_no}",
                reason="evtx_record_missing_event_id",
                subject=f"event record {line_no}",
                statement="the record carries no recognizable EventID; it is preserved as unclassified evidence",
                evidence_class="operator_supplied_file",
            ))
        fields = {
            "event_id": event_id,
            "provider": provider,
            "level": level,
            "time": time_value,
            "record_id": record_id,
        }
        observed.append(_claim(
            claim_id,
            record_line=line_no,
            event="windows-event",
            source_format="windows-evtx-json",
            fields=fields,
        ))
        if provider:
            provider_counts[str(provider)] = provider_counts.get(str(provider), 0) + 1
            first_claim_by_provider.setdefault(str(provider), claim_id)
        if contains_secret_material(_serialize_record(record)[:8192]):
            secret_records += 1
            inferred.append(_secret_finding(
                "finding.secret_material_in_log",
                f"windows event record {line_no}",
                line_no,
                claim_id,
                "credential owner and rotation state for the exposed secret",
            ))
    if total >= _VOLUME_CONCENTRATION_MIN_RECORDS and provider_counts:
        top_provider, top_count = max(provider_counts.items(), key=lambda item: item[1])
        if top_count / total > _VOLUME_CONCENTRATION_SHARE:
            inferred.append(_volume_concentration_finding(
                "event providers", top_provider, top_count, total,
                first_claim_by_provider.get(top_provider, "observed:evtx:1"),
            ))
    return _text_evidence_result(
        observed,
        inferred,
        unknown,
        {
            "record_count": total,
            "records_beyond_limit_not_parsed": truncated_file,
            "secret_like_records_redacted": secret_records,
            "input_shape": "json_array_or_jsonl_already_converted_by_operator",
        },
        "windows-evtx-json",
    )


def _first_present(record: dict[str, Any], paths: tuple) -> Any:
    for path in paths:
        keys = (path,) if isinstance(path, str) else path
        cursor: Any = record
        for key in keys:
            if isinstance(cursor, dict) and key in cursor:
                cursor = cursor[key]
            else:
                cursor = None
                break
        if cursor is not None and not (isinstance(cursor, dict)):
            return cursor
    return None


def _split_sql_statements(text: str) -> list[str]:  # noqa: C901 - quote/comment state machine is intentionally explicit and bounded
    statements: list[str] = []
    buffer: list[str] = []
    in_single = in_double = in_line_comment = in_block_comment = False
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if in_line_comment:
            if char == "\n":
                in_line_comment = False
                buffer.append(char)
            index += 1
            continue
        if in_block_comment:
            if text.startswith("*/", index):
                in_block_comment = False
                index += 2
                continue
            index += 1
            continue
        if not in_single and not in_double and text.startswith("--", index):
            in_line_comment = True
            index += 2
            continue
        if not in_single and not in_double and text.startswith("/*", index):
            in_block_comment = True
            index += 2
            continue
        if char == "'" and not in_double:
            in_single = not in_single
        elif char == '"' and not in_single:
            in_double = not in_double
        elif char == ";" and not in_single and not in_double:
            statement = "".join(buffer).strip()
            if statement:
                statements.append(statement)
            buffer = []
            index += 1
            continue
        buffer.append(char)
        index += 1
    statement = "".join(buffer).strip()
    if statement:
        statements.append(statement)
    return statements


def parse_database_dump_sql(
    text: str,
    *,
    max_records: int = MAX_TEXT_RECORDS,
) -> dict[str, Any]:
    """Parse a schema/grant SQL dump into claim dicts with conservative findings."""
    statements = _split_sql_statements(text)[: max_records + 1]
    truncated_file = len(statements) > max_records
    statements = statements[:max_records]
    observed: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    inferred: list[dict[str, Any]] = []
    grant_all = grant_option = superuser = data_statements = 0
    for index, statement in enumerate(statements, start=1):
        flat = re.sub(r"\s+", " ", statement)
        head = flat[:256]
        keyword = re.match(r"[A-Za-z]+", head)
        statement_type = keyword.group(0).upper() if keyword else "UNRECOGNIZED"
        claim_id = f"observed:db-statement:{index}"
        fields: dict[str, Any] = {"statement_type": statement_type, "statement_head": _cut(head)}
        object_match = re.match(
            r"(?i)\s*CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[\"'`\[]?([A-Za-z0-9_.]+)",
            flat,
        )
        if object_match:
            fields["object"] = object_match.group(1)
        observed.append(_claim(
            claim_id,
            record_line=index,
            event="db-statement",
            source_format="database-dump-sql",
            fields=fields,
        ))
        if statement_type in {"INSERT", "UPDATE", "DELETE", "COPY", "MERGE", "REPLACE"}:
            data_statements += 1
        grant_match = re.match(
            r"(?i)\s*GRANT\s+(?P<privileges>.+?)\s+(?:ON\s+(?P<on>.+?)\s+)?TO\s+(?P<grantee>[^;\s]+(?:\s+[^;\s]+)*?)"
            r"(?:\s+WITH\s+(?P<options>GRANT\s+OPTION|ADMIN\s+OPTION))?\s*$",
            flat,
        )
        if grant_match:
            privileges = grant_match.group("privileges") or ""
            grantee = (grant_match.group("grantee") or "").strip()
            options = grant_match.group("options") or ""
            if re.search(r"(?i)\bALL(\s+PRIVILEGES)?\b", privileges):
                grant_all += 1
                inferred.append(_claim(
                    f"inferred:finding.database_grant_all_privileges:{index}",
                    rule="finding.database_grant_all_privileges",
                    subject=f"grantee '{grantee}' (statement {index})",
                    statement=(
                        "the dump grants ALL PRIVILEGES to the grantee; this is "
                        "a configuration-review finding on the exported dump, "
                        "not a confirmed privilege-escalation path"
                    ),
                    evidence=[claim_id],
                    missing=["the role's membership assignments and the environment's least-privilege policy"],
                    confidence="medium",
                    note="not confirmed without the role's assignment context",
                    evidence_class="operator_supplied_file",
                    assertion_status="declared_not_runtime_verified",
                ))
            if options:
                grant_option += 1
                inferred.append(_claim(
                    f"inferred:finding.database_grant_with_grant_option:{index}",
                    rule="finding.database_grant_with_grant_option",
                    subject=f"grantee '{grantee}' (statement {index})",
                    statement=(
                        f"the grant carries {options.upper()}; re-granting rights "
                        "widens the privilege surface and is reported as a "
                        "configuration-review finding on the exported dump"
                    ),
                    evidence=[claim_id],
                    missing=["the role's membership assignments and the environment's least-privilege policy"],
                    confidence="medium",
                    note="not confirmed without the role's assignment context",
                    evidence_class="operator_supplied_file",
                    assertion_status="declared_not_runtime_verified",
                ))
        role_match = re.search(
            r"(?i)\b(SUPERUSER|CREATEROLE|CREATEDB|CREATEUSER|REPLICATION)\b",
            flat,
        ) if statement_type in {"CREATE", "ALTER"} else None
        if role_match and re.match(r"(?i)\s*(CREATE|ALTER)\s+(USER|ROLE)\b", flat[:256]):
            superuser += 1
            inferred.append(_claim(
                f"inferred:finding.database_role_powerful_attribute:{index}",
                rule="finding.database_role_powerful_attribute",
                subject=f"role definition (statement {index})",
                statement=(
                    f"the role declares {role_match.group(1).upper()}; this is a "
                    "configuration-review finding on the exported dump, not a "
                    "confirmed abuse path"
                ),
                evidence=[claim_id],
                missing=["the role's membership assignments and the environment's least-privilege policy"],
                confidence="medium",
                note="not confirmed without the role's assignment context",
                evidence_class="operator_supplied_file",
                assertion_status="declared_not_runtime_verified",
            ))
        if statement_type == "UNRECOGNIZED":
            unknown.append(_claim(
                f"unknown:db-statement:{index}",
                reason="unclassified_sql_statement",
                subject=f"SQL statement {index}",
                statement="the statement starts with an unrecognized keyword and is preserved as unclassified evidence",
                evidence_class="operator_supplied_file",
            ))
    return _text_evidence_result(
        observed,
        inferred,
        unknown,
        {
            "record_count": len(statements),
            "statements_beyond_limit_not_parsed": truncated_file,
            "data_statements_present_in_dump": data_statements,
            "grant_all_privileges_findings": grant_all,
            "grant_option_findings": grant_option,
            "powerful_role_findings": superuser,
        },
        "database-dump-sql",
    )


def parse_database_select_export(  # noqa: C901 - JSON, JSONL and CSV input shapes have independent bounded parsing rules
    text: str,
    *,
    max_records: int = MAX_TEXT_RECORDS,
) -> dict[str, Any]:
    """Parse a saved read-only SELECT result (JSON array/object, JSONL or CSV)."""
    stripped = text.lstrip()
    rows: list[dict[str, Any]]
    columns: list[str] = []
    input_shape = "json"
    duplicate_columns = False
    extra_cells_dropped = 0
    if not text.strip():
        input_shape = "empty"
        rows = []
    elif stripped.startswith(("[", "{")):
        try:
            payload = json.loads(stripped)
        except (json.JSONDecodeError, ValueError) as exc:
            raise TextEvidenceError(
                f"database-select-export JSON is not valid JSON: {exc}"
            ) from exc
        if isinstance(payload, dict):
            rows = [payload] if payload else []
        elif isinstance(payload, list):
            rows = [row for row in payload if isinstance(row, dict)]
        else:
            raise TextEvidenceError("database-select-export JSON must be an object or an array of objects")
        columns = list(rows[0].keys()) if rows else []
    elif stripped and all((line.lstrip().startswith("{") and line.rstrip().endswith("}")) for line in stripped.splitlines() if line.strip()):
        input_shape = "jsonl"
        rows = []
        for line_no, line in enumerate(stripped.splitlines(), start=1):
            candidate = line.strip()
            if not candidate:
                continue
            try:
                record = json.loads(candidate)
            except (json.JSONDecodeError, ValueError) as exc:
                raise TextEvidenceError(
                    f"database-select-export JSONL has an invalid record on line {line_no}: {exc}"
                ) from exc
            if not isinstance(record, dict):
                raise TextEvidenceError(
                    f"database-select-export JSONL record on line {line_no} is not an object"
                )
            rows.append(record)
        columns = list(rows[0].keys()) if rows else []
    else:
        input_shape = "csv"
        sample = stripped[:4096]
        delimiter = ","
        if sample.count("\t") > sample.count(","):
            delimiter = "\t"
        raw_rows: list[list[str]]
        try:
            reader = csv.reader(io.StringIO(stripped), delimiter=delimiter)
            raw_rows = [row for row in reader if any(cell.strip() for cell in row)]
        except csv.Error as exc:
            # The stdlib csv module enforces a process-wide field-size limit
            # (128 KiB by default) and csv.Error is NOT a ValueError, so it
            # must be converted here to keep the fail-closed contract typed.
            raise TextEvidenceError(
                f"database-select-export CSV exceeds the stdlib parser limits: {exc}"
            ) from None
        if not raw_rows:
            rows = []
        else:
            columns = [cell.strip() for cell in raw_rows[0]]
            duplicate_columns = len(columns) != len(set(columns))
            rows = []
            for raw in raw_rows[1:]:
                row: dict[str, Any] = {}
                for col_index, column in enumerate(columns):
                    row[column] = raw[col_index] if col_index < len(raw) else ""
                if len(raw) > len(columns):
                    extra_cells_dropped += len(raw) - len(columns)
                rows.append(row)
    truncated_file = len(rows) > max_records
    rows = rows[:max_records]
    observed: list[dict[str, Any]] = []
    unknown: list[dict[str, Any]] = []
    inferred: list[dict[str, Any]] = []
    secret_rows = 0
    numeric_columns: dict[str, list[float]] = {}
    if duplicate_columns:
        unknown.append(_claim(
            "unknown:select-export:duplicate-column-headers",
            reason="duplicate_column_header",
            subject="header row",
            statement=(
                "the CSV header contains duplicate column names; values from "
                "later columns overwrite earlier ones under the same name, "
                "so those cells cannot be attributed"
            ),
            evidence_class="operator_supplied_file",
        ))
    for row_no, row in enumerate(rows, start=1):
        claim_id = f"observed:select-row:{row_no}"
        fields: dict[str, Any] = {}
        for column in list(row.keys())[:_MAX_COLUMNS]:
            raw_value = row.get(column)
            cell_text = "" if raw_value is None else str(raw_value)
            if cell_text.strip().casefold() in _PLACEHOLDER_VALUES:
                unknown.append(_claim(
                    f"unknown:select-row:{row_no}:{column}",
                    reason="absent_or_placeholder_in_evidence",
                    subject=f"row {row_no}, column '{column}'",
                    statement="the cell is empty or a declared placeholder; the value is not known",
                    evidence_class="operator_supplied_file",
                ))
            fields[column] = _cut(cell_text)
            numeric = _as_number(cell_text)
            if numeric is not None:
                numeric_columns.setdefault(column, []).append(numeric)
        observed.append(_claim(
            claim_id,
            record_line=row_no,
            event="select-row",
            source_format="database-select-export",
            columns=columns[:_MAX_COLUMNS],
            fields=fields,
        ))
        row_text = " ".join(str(row.get(column, "")) for column in list(row.keys())[:_MAX_COLUMNS])
        if contains_secret_material(row_text[:8192]):
            secret_rows += 1
            inferred.append(_secret_finding(
                "finding.secret_material_in_export",
                f"row {row_no}",
                row_no,
                claim_id,
                "credential owner and rotation state for the exposed secret",
            ))
    if len(rows) >= _VOLUME_ANOMALY_MIN_ROWS:
        for column, values in numeric_columns.items():
            if not values:
                continue
            hint = any(token in column.casefold() for token in _NUMERIC_COLUMN_HINTS)
            if not hint:
                continue
            median = statistics.median(values)
            if median > 0 and max(values) > median * _VOLUME_ANOMALY_FACTOR:
                max_value = max(values)
                max_row_no = next(
                    row_no for row_no, row in enumerate(rows, start=1)
                    if _as_number(str(row.get(column, ""))) == max_value
                )
                inferred.append(_claim(
                    f"inferred:finding.export_volume_anomaly:{column}",
                    rule="finding.export_volume_anomaly",
                    subject=f"column '{column}'",
                    statement=(
                        f"the maximum value ({max_value:g}) exceeds {int(_VOLUME_ANOMALY_FACTOR)}x "
                        f"the median ({median:g}) in the saved export; reported as an "
                        "anomaly on collected evidence, not as an environment fact"
                    ),
                    evidence=[f"observed:select-row:{max_row_no}"],
                    missing=["historical baselines for the same export"],
                    confidence="low",
                    note="a volume spike is an anomaly, not a confirmed incident",
                    evidence_class="operator_supplied_file",
                    assertion_status="declared_not_runtime_verified",
                ))
                break
    return _text_evidence_result(
        observed,
        inferred,
        unknown,
        {
            "record_count": len(rows),
            "rows_beyond_limit_not_parsed": truncated_file,
            "columns": columns[:_MAX_COLUMNS],
            "input_shape": input_shape,
            "duplicate_column_headers": duplicate_columns,
            "extra_cells_dropped": extra_cells_dropped,
            "secret_like_rows_redacted": secret_rows,
        },
        "database-select-export",
    )


def _as_number(text: str) -> float | None:
    try:
        return float(text)
    except (TypeError, ValueError):
        return None
