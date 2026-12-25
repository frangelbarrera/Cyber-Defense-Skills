"""Privacy controls and metadata-only audit for optional external LLM transfers."""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import secrets
import unicodedata
import urllib.request
from datetime import datetime, timezone
from itertools import islice
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlsplit

# Shared POSIX-hardened log primitives (one mechanism for both audit logs).
from engine.execution.securefs import (
    lock_open_file,
    open_regular_file_append,
    read_open_file_bytes,
    read_regular_bytes,
    verify_open_file_path,
)

_SECRET_KEYS = (
    "password", "passwd", "secret", "token", "credential", "authorization",
    "api_key", "apikey", "private_key", "access_key",
)
_MAC = re.compile(r"(?i)(?<![\w])(?:[0-9a-f]{2}[:-]){5,7}[0-9a-f]{2}(?![\w])")
_MAX_DEPTH = 5
_MAX_ITEMS = 100
_MAX_STRING = 500
_G1_MAX_TOTAL_ITEMS = 1000


def transfer_audit_record(*, endpoint: str, model: str, purpose: str,
                           payload: Mapping[str, Any], redactions: Mapping[str, int]) -> dict[str, Any]:
    """Describe an outbound request without persisting its prompt, body or credentials."""
    encoded = json.dumps(payload, sort_keys=True, ensure_ascii=False,
                         separators=(",", ":"), allow_nan=False).encode("utf-8")
    parsed = urlsplit(endpoint)
    return {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": "external_llm_transfer",
        "purpose": purpose,
        "endpoint_origin": f"{parsed.scheme}://{parsed.hostname or ''}" + (
            f":{parsed.port}" if parsed.port else ""
        ),
        "model": model[:120],
        "payload_bytes": len(encoded),
        "payload_sha256": hashlib.sha256(encoded).hexdigest(),
        "payload_top_level_fields": sorted(str(key) for key in payload.keys()),
        "redactions": dict(redactions),
        "prompt_persisted": False,
        "credentials_persisted": False,
    }


_AUDIT_GENESIS = "0" * 64
# Bound the transfer audit like the execution audit log (64 MiB): the file is
# validated as a whole before every append, so an unbounded log would be both
# a memory DoS during validation and an unbounded latency tax on every call.
_MAX_TRANSFER_AUDIT_BYTES = 64 * 1024 * 1024
_MAX_TRANSFER_RECORD_BYTES = 256 * 1024


def _canonical_record(record: Mapping[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _validate_transfer_chain(payload: bytes) -> tuple[int, str]:
    """Validate a bounded JSONL transfer-audit chain; return (count, head).

    Every line must be a complete, self-consistent record: a blank or
    malformed line anywhere fails validation (the log is machine-written, so
    any gap is tampering or truncation, never normal content).
    """
    previous_hash = _AUDIT_GENESIS
    count = 0
    lines = payload.split(b"\n")
    if lines and lines[-1] == b"":
        lines.pop()
    for line_number, line in enumerate(lines, start=1):
        if len(line) > _MAX_TRANSFER_RECORD_BYTES:
            raise ValueError(
                f"transfer audit integrity failure at line {line_number}: "
                f"record exceeds {_MAX_TRANSFER_RECORD_BYTES} bytes"
            )
        try:
            record = json.loads(line.decode("utf-8"))
            if not isinstance(record, dict):
                raise ValueError("record is not an object")
            stored_hash = record.pop("record_hash")
            linked_hash = record.get("previous_hash")
            if linked_hash != previous_hash:
                raise ValueError("previous hash does not match")
            calculated_hash = hashlib.sha256(_canonical_record(record)).hexdigest()
            if not isinstance(stored_hash, str) or stored_hash != calculated_hash:
                raise ValueError("record hash does not match")
        except (json.JSONDecodeError, UnicodeDecodeError, KeyError, TypeError,
                ValueError) as exc:
            raise ValueError(
                f"transfer audit integrity failure at line {line_number}: {exc}"
            ) from exc
        previous_hash = stored_hash
        count += 1
    return count, previous_hash


def _verified_audit_head(path: Path) -> tuple[str, int]:
    """Read and verify the whole chain through one no-follow descriptor."""
    try:
        raw = read_regular_bytes(path, max_bytes=_MAX_TRANSFER_AUDIT_BYTES)
    except FileNotFoundError:
        return _AUDIT_GENESIS, 0
    count, head = _validate_transfer_chain(raw)
    return head, count


def verify_transfer_audit(path: str | Path) -> tuple[bool, str]:
    """Verify the local metadata audit hash chain without modifying the file."""
    target = Path(path).expanduser()
    try:
        head, count = _verified_audit_head(target)
    except (OSError, ValueError) as exc:
        return False, str(exc)
    return True, f"verified {count} records; head={head}"


def append_transfer_audit(path: str | Path, record: Mapping[str, Any]) -> None:
    """Append one chained metadata record; fail closed on tampering or write errors.

    The log is opened through the shared POSIX-hardened primitives
    (``engine.execution.securefs``), which enforce, in order:

    - regular file only — no directories, FIFOs, devices or other specials;
    - no symbolic links (``O_NOFOLLOW``) and no hard-link aliases
      (``st_nlink == 1``), so the audit cannot be redirected to or shared
      with a decoy file;
    - owner-only permissions (``0o600``), tightened on the open descriptor
      even for files created earlier under a permissive umask;
    - an exclusive inter-process lock: a second concurrent writer fails
      closed instead of racing a duplicate ``previous_hash`` into the chain;
    - the whole chain is re-verified through the same descriptor before the
      append, and the file identity is re-checked around the write, closing
      the read/append TOCTOU window.

    If any step fails (or the record cannot be fsynced), the exception
    propagates so callers block the external request instead of sending an
    unaudited transfer.
    """
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    stream = open_regular_file_append(target)
    try:
        lock_open_file(stream)
        raw = read_open_file_bytes(target, stream, max_bytes=_MAX_TRANSFER_AUDIT_BYTES)
        _record_count, previous_hash = _validate_transfer_chain(raw)
        chained = dict(record)
        chained["previous_hash"] = previous_hash
        chained["record_hash"] = hashlib.sha256(_canonical_record(chained)).hexdigest()
        encoded = _canonical_record(chained)
        if len(encoded) > _MAX_TRANSFER_RECORD_BYTES:
            raise ValueError(
                f"transfer audit record exceeds {_MAX_TRANSFER_RECORD_BYTES} bytes"
            )
        line = encoded + b"\n"
        verify_open_file_path(target, stream)
        if os.fstat(stream.fileno()).st_size != len(raw):
            raise ValueError("transfer audit changed while the writer lock was held")
        written = stream.write(line)
        if written != len(line):
            raise OSError("incomplete transfer audit record write")
        stream.flush()
        os.fsync(stream.fileno())
        verify_open_file_path(target, stream)
    finally:
        stream.close()

def validate_llm_endpoint(endpoint: str) -> bool:
    """Allow HTTPS endpoints; permit plaintext HTTP only for loopback development."""
    try:
        parsed = urlsplit(endpoint)
        hostname = (parsed.hostname or "").lower()
        _ = parsed.port
    except ValueError:
        return False
    if (parsed.scheme not in {"https", "http"} or not parsed.netloc or not hostname
            or parsed.username or parsed.password or parsed.query or parsed.fragment):
        return False
    if parsed.scheme == "https":
        return True
    return hostname in {"localhost", "127.0.0.1", "::1"}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect for LLM calls.

    The stdlib redirect handler follows 301/302/303 with the ``Authorization``
    header preserved — including a cross-scheme https-to-http downgrade, which
    would leak the bearer API key in plaintext to the redirect target. Refusing
    all redirects fails the call closed (callers fall back to the deterministic
    plan and disclose it), so the request is only ever sent to the exact
    endpoint that :func:`validate_llm_endpoint` approved.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


_opener = urllib.request.build_opener(_NoRedirectHandler)


def urlopen_no_redirect(request: urllib.request.Request, timeout: float):
    """urlopen that raises ``HTTPError`` on any 3xx instead of following it."""
    return _opener.open(request, timeout=timeout)


# G1 privacy policy: exact operator rules + request-scoped pseudonyms.
_G1_IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.[a-z])", re.IGNORECASE)
_G1_VERSION_KEYS = (
    "version", "firmware", "software_version", "firmware_version",
    "revision", "build", "release",
)
_G1_IPV6 = re.compile(
    r"(?i)(?:\[(?P<bracket>[0-9a-f:.]+(?:%[a-z0-9_.-]+)?)\]|"
    r"(?<![0-9a-f\[])(?<![0-9a-f:\[]:)(?!(?::)(?!:))"
    r"(?P<plain>(?:[0-9a-f]{0,4}:){2,7}"
    r"(?:\d{1,3}(?:\.\d{1,3}){3}|[0-9a-f]{0,4})(?:%[a-z0-9_.-]+)?)(?![0-9a-f:])"
    r")"
)
_G1_EMAIL = re.compile(
    r"(?i)(?<![a-z0-9.!#$%&'*+/=?^_\x60{|}~-])"
    r"[a-z0-9.!#$%&'*+/=?^_\x60{|}~-]+@"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*"
    r"(?![a-z0-9_-])"
)
_G1_SID = re.compile(r"(?i)(?<![a-z0-9-])S-1-\d{1,2}-\d{1,2}(?:-\d+){1,}(?![a-z0-9-])")
_G1_SECRET_ASSIGNMENT = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|client[_-]?secret|token|"
    r"access[_-]?token|refresh[_-]?token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|authorization)\b(?:\"|')?\s*[:=]\s*)((?:(?:Bearer|Basic)\s+)?(?:\"[^\"]*\"|'[^']*'|[^\s,;]+))"
)
_G1_BEARER = re.compile(
    r"(?i)(\bBearer\s+)(?:\"[^\"]*\"|'[^']*'|[A-Za-z0-9._~+/=-]{8,})"
)
_G1_PRIVATE_KEY = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)
_G1_WINDOWS_PATH = re.compile(
    r"(?i)(?<![\w:])[a-z]:\\(?:[^\\/\s]+\\)*[^\\/\s]+"
)
_G1_POSIX_PATH = re.compile(
    r"(?<![\w:/])/[A-Za-z0-9._~+-]+(?:/[A-Za-z0-9._~+-]+)+(?:/)?"
)
_G1_TEXT_HOSTNAME = re.compile(
    r"(?i)(\b(?:hostname|host\s+name)\s*(?:is\s*)?[:=]?\s*)"
    r"([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*)(?![\w-])"
)
_G1_UNC_BACKSLASH = re.compile(
    r"(?i)(?<![\w:])(?:\\\\\?\\UNC\\|\\\\)[^\\/\s]+(?:\\[^\\/\s]+)+"
)
_G1_UNC_SLASH = re.compile(r"(?<!:)//[^/\s]+/[^/\s]+(?:/[^/\s]*)*")
_G1_VERSION_CONTEXT = re.compile(
    r"(?i)\b(?:firmware|software|version|build|revision|release)"
    r"\s*(?:is\s*)?(?:[:=]\s*)?$"
)
_G1_DOMAIN_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE)
_G1_MAX_POLICY_BYTES = 16_384
_G1_MAX_POLICY_ITEMS = 128
_G1_MAX_POLICY_VALUE_LENGTH = 256


class LLMPrivacyConfigurationError(ValueError):
    """Raised when operator-supplied LLM redaction settings are invalid."""


class LLMRedactionPolicy:
    """One-request policy with opaque, link-preserving pseudonyms.

    The reverse mapping is held only in this object for the duration of the
    local request. It is not included in outbound payloads or audit records.
    """

    def __init__(self, sensitive_values=(), dns_suffixes=()):
        self.namespace = secrets.token_hex(16)
        self.tokens = {}
        self.category_counts = {}
        self.registered = {}
        self._registered_pattern_cache = None
        self.value_patterns = tuple(
            self._value_pattern(value)
            for value in sorted(set(sensitive_values), key=len, reverse=True)
        )
        self.domain_patterns = tuple(
            self._domain_pattern(value)
            for value in sorted(set(dns_suffixes), key=len, reverse=True)
        )

    @staticmethod
    def _identity(value, category):
        if isinstance(value, str):
            identity = unicodedata.normalize("NFKC", value).casefold()
        else:
            identity = json.dumps(value, sort_keys=True, ensure_ascii=False,
                                  separators=(",", ":"), default=lambda item: f"<{type(item).__name__}>")
        if category == "MAC":
            identity = identity.replace("-", ":").lower()
        elif category == "IP":
            try:
                identity = ipaddress.ip_address(identity).compressed.lower()
            except ValueError:
                identity = identity.lower()
        return identity

    @staticmethod
    def _value_pattern(value):
        left = r"(?<![\w])" if (value[0].isalnum() or value[0] == "_") else ""
        right = r"(?![\w])" if (value[-1].isalnum() or value[-1] == "_") else ""
        return re.compile(left + re.escape(value) + right, re.IGNORECASE)

    @staticmethod
    def _domain_pattern(domain):
        subdomain = r"(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
        return re.compile(
            r"(?i)(?<![a-z0-9-])" + subdomain + re.escape(domain) + r"(?![a-z0-9-])"
        )

    def token(self, category, value):
        identity = self._identity(value, category)
        existing = self.tokens.get(identity)
        if existing is not None:
            return existing
        safe_category = re.sub(r"[^A-Z0-9]+", "_", category.upper()).strip("_") or "OT_ID"
        sequence = self.category_counts.get(safe_category, 0) + 1
        self.category_counts[safe_category] = sequence
        token = f"[{safe_category}_{self.namespace}_{sequence:03d}]"
        self.tokens[identity] = token
        return token

    def register_identifier(self, category, value):
        self.token(category, value)
        if not isinstance(value, str):
            return
        literal = value.strip()
        if len(literal) < 3 or len(literal) > _MAX_STRING:
            return
        # Avoid turning common words such as "PLC", "SIS" or vendor names into
        # global text filters. Operator exact-value rules cover ambiguous labels.
        distinctive = any(char.isdigit() for char in literal) or any(
            not char.isalnum() for char in literal
        )
        if distinctive:
            identity = self._identity(literal, category)
            if identity not in self.registered:
                self.registered[identity] = (literal, category)
                self._registered_pattern_cache = None

    def registered_patterns(self):
        if self._registered_pattern_cache is None:
            patterns = []
            for _identity, (literal, category) in sorted(
                self.registered.items(), key=lambda item: len(item[1][0]), reverse=True
            ):
                left = r"(?<![\w])" if (literal[0].isalnum() or literal[0] == "_") else ""
                right = r"(?![\w])" if (literal[-1].isalnum() or literal[-1] == "_") else ""
                patterns.append((
                    re.compile(left + re.escape(literal) + right, re.IGNORECASE), category
                ))
            self._registered_pattern_cache = tuple(patterns)
        return self._registered_pattern_cache


def _g1_read_json_string_list(environment_name):
    raw = os.environ.get(environment_name, "")
    if not raw.strip():
        return ()
    try:
        encoded_size = len(raw.encode("utf-8", errors="strict"))
    except UnicodeError as exc:
        raise LLMPrivacyConfigurationError(
            f"{environment_name} must contain valid UTF-8 JSON"
        ) from exc
    if encoded_size > _G1_MAX_POLICY_BYTES:
        raise LLMPrivacyConfigurationError(
            f"{environment_name} exceeds the {_G1_MAX_POLICY_BYTES}-byte limit"
        )
    try:
        parsed = json.loads(raw)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise LLMPrivacyConfigurationError(
            f"{environment_name} must be a JSON array of strings"
        ) from exc
    if type(parsed) is not list or len(parsed) > _G1_MAX_POLICY_ITEMS:
        raise LLMPrivacyConfigurationError(
            f"{environment_name} must be a JSON array with at most {_G1_MAX_POLICY_ITEMS} entries"
        )
    values, seen = [], set()
    for item in parsed:
        if type(item) is not str:
            raise LLMPrivacyConfigurationError(f"{environment_name} entries must be strings")
        value = item.strip()
        if (len(value) < 2 or len(value) > _G1_MAX_POLICY_VALUE_LENGTH
                or any(unicodedata.category(char) == "Cc" for char in value)):
            raise LLMPrivacyConfigurationError(
                f"{environment_name} entries must be 2-{_G1_MAX_POLICY_VALUE_LENGTH} printable characters"
            )
        normalized = value.casefold()
        if normalized not in seen:
            values.append(value)
            seen.add(normalized)
    return tuple(values)


def load_llm_redaction_policy():
    """Load bounded operator rules; strings are literals, never user regexes."""
    values = _g1_read_json_string_list("CDS_LLM_SENSITIVE_VALUES_JSON")
    raw_domains = _g1_read_json_string_list("CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON")
    domains = []
    for raw_domain in raw_domains:
        domain = raw_domain.strip().lower().rstrip(".")
        if (len(domain) > 253 or "." not in domain
                or any(not _G1_DOMAIN_LABEL.fullmatch(label) for label in domain.split("."))):
            raise LLMPrivacyConfigurationError(
                "CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON contains an invalid DNS suffix"
            )
        try:
            ipaddress.ip_address(domain)
        except ValueError:
            pass
        else:
            raise LLMPrivacyConfigurationError(
                "CDS_LLM_SENSITIVE_DNS_SUFFIXES_JSON entries must be DNS suffixes, not IP literals"
            )
        domains.append(domain)
    return LLMRedactionPolicy(values, tuple(domains))


def _g1_key_matches(key, terms):
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    normalized = re.sub(r"[^a-z0-9]+", "_", separated.lower()).strip("_")
    return any(normalized == term or normalized.endswith("_" + term)
               or normalized.startswith(term + "_") for term in terms)


def _g1_identifier_category(key):
    separated = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key)
    normalized = re.sub(r"[^a-z0-9]+", "_", separated.lower()).strip("_")
    parts = normalized.split("_") if normalized else []
    if normalized in {
        "ip", "ip_address", "src_ip", "dst_ip", "source_ip", "destination_ip",
        "asset_ip", "host_ip", "ipv6", "ipv6_address", "src_ipv6", "dst_ipv6",
        "source_ipv6", "destination_ipv6",
    } or parts[-1:] == ["ip"]:
        return "IP"
    if normalized in {"mac", "mac_address", "asset_mac", "device_mac"} or any(
        normalized.endswith("_" + suffix) for suffix in ("mac", "mac_address")
    ):
        return "MAC"
    if normalized in {"host", "hostname", "host_name", "fqdn", "domain_name"} or any(
        normalized.endswith("_" + suffix)
        for suffix in ("hostname", "host_name", "fqdn", "domain_name")
    ):
        return "HOST"
    if normalized in {"email", "email_address", "contact_email", "operator_email"} or normalized.endswith("_email"):
        return "EMAIL"
    if normalized in {"serial", "serial_number", "asset_serial", "device_serial"} or any(
        normalized.endswith("_" + suffix) for suffix in ("serial", "serial_number")
    ):
        return "SERIAL"
    if normalized in {
        "site", "site_name", "site_id", "facility", "facility_name", "facility_id",
        "plant", "plant_name", "plant_id", "location", "location_name", "location_id",
    } or any(
        normalized.endswith("_" + suffix) for suffix in ("site", "facility", "plant", "location")
    ):
        return "SITE"
    if normalized in {"filepath", "file_path", "filename", "file_name"} or any(
        normalized.endswith("_" + suffix) for suffix in ("filepath", "file_path", "filename", "file_name")
    ):
        return "PATH"
    if normalized in {
        "asset_id", "device_id", "host_id", "node_id", "next_node",
        "transition_id", "candidate_id", "branch_id",
    } or any(
        normalized.endswith("_" + suffix)
        for suffix in ("asset_id", "device_id", "host_id", "node_id", "transition_id", "candidate_id", "branch_id")
    ):
        return "OT_ID"
    return ""


def _g1_new_counts():
    return {
        "secret_fields": 0, "identifier_fields": 0, "string_patterns": 0, "truncated": 0,
        "ipv4_addresses": 0, "ipv6_addresses": 0, "mac_addresses": 0, "email_addresses": 0,
        "windows_sids": 0, "unc_paths": 0, "file_paths": 0, "configured_values": 0,
        "configured_domains": 0,
    }


def _g1_sanitize_text(text, policy, counts, redact_network=True):
    def replace(pattern, category, metric, group=0, extra_metric=None):
        nonlocal text
        def substitute(match):
            value = match.group(group)
            counts[metric] += 1
            if extra_metric:
                counts[extra_metric] += 1
            return policy.token(category, value)
        text = pattern.sub(substitute, text)

    def redact_secret(match):
        counts["secret_fields"] += 1
        return match.group(1) + "[REDACTED]"

    def inside_url(match):
        # Do not reinterpret a slash pair in a URI path as a network share or
        # absolute POSIX path. The prefix must contain a scheme and no intervening
        # whitespace, so a later standalone UNC/POSIX path is still detected.
        prefix = text[:match.start()]
        return re.search(r"(?i)\b[a-z][a-z0-9+.-]*://[^\s<>\"']*$", prefix) is not None

    def redact_unc_slash(match):
        if inside_url(match):
            return match.group(0)
        counts["unc_paths"] += 1
        return policy.token("UNC", match.group(0))

    def redact_posix_path(match):
        if inside_url(match):
            return match.group(0)
        counts["file_paths"] += 1
        return policy.token("PATH", match.group(0))

    text = _G1_SECRET_ASSIGNMENT.sub(redact_secret, text)
    text = _G1_BEARER.sub(redact_secret, text)
    if _G1_PRIVATE_KEY.search(text):
        # The string may already have hit the 500-character bound, so do not
        # require an END marker that could have been truncated away.
        text = "[PRIVATE_KEY_REDACTED]"
        counts["secret_fields"] += 1
    replace(_G1_UNC_BACKSLASH, "UNC", "unc_paths")
    text = _G1_UNC_SLASH.sub(redact_unc_slash, text)
    replace(_G1_WINDOWS_PATH, "PATH", "file_paths")
    text = _G1_POSIX_PATH.sub(redact_posix_path, text)
    replace(_G1_EMAIL, "EMAIL", "email_addresses")
    replace(_G1_SID, "SID", "windows_sids")

    def redact_text_hostname(match):
        if inside_url(match):
            return match.group(0)
        hostname = match.group(2)
        # Require a distinctive label (digit, hyphen or FQDN dot) to avoid
        # redacting ordinary words after phrases such as "hostname appears".
        if not any(char.isdigit() or char in ".-" for char in hostname):
            return match.group(0)
        counts["identifier_fields"] += 1
        return match.group(1) + policy.token("HOST", hostname)

    text = _G1_TEXT_HOSTNAME.sub(redact_text_hostname, text)
    if redact_network:
        # MAC runs before IPv6 so a colon-form EUI-64 (00:11:22:33:44:55:66:77)
        # is classified as a MAC token; it is syntactically valid IPv6, and
        # the MAC interpretation preserves same-category pseudonym linkage.
        replace(_MAC, "MAC", "mac_addresses", extra_metric="string_patterns")

        def ipv6(match):
            candidate = match.group("bracket") or match.group("plain")
            try:
                address = ipaddress.ip_address(candidate)
            except ValueError:
                return match.group(0)
            counts["ipv6_addresses"] += 1
            counts["string_patterns"] += 1
            return policy.token("IP", address.compressed)

        text = _G1_IPV6.sub(ipv6, text)

        def ipv4(match):
            candidate = match.group(0)
            prefix = text[max(0, match.start() - 64):match.start()]
            if _G1_VERSION_CONTEXT.search(prefix):
                return candidate
            # Leading zeros (192.168.001.001) are a valid address shape that
            # strict parsing rejects; normalize before validating so the
            # value is redacted instead of leaking, while genuinely invalid
            # octets (999.999.1.2) still fail closed and pass through.
            normalized = ".".join(
                str(int(octet)) for octet in candidate.split("."))
            try:
                address = ipaddress.IPv4Address(normalized)
            except ValueError:
                return candidate
            counts["ipv4_addresses"] += 1
            counts["string_patterns"] += 1
            return policy.token("IP", str(address))

        text = _G1_IPV4.sub(ipv4, text)
    for pattern, category in policy.registered_patterns():
        replace(pattern, category, "identifier_fields")
    for pattern in policy.domain_patterns:
        replace(pattern, "HOST", "configured_domains")
    for pattern in policy.value_patterns:
        replace(pattern, "CUSTOM", "configured_values")
    return text


def _g1_register_identifiers(value, key, depth, policy, budget):
    if budget[0] <= 0 or depth >= _MAX_DEPTH:
        return
    budget[0] -= 1
    if _g1_key_matches(key, _SECRET_KEYS):
        return
    category = _g1_identifier_category(key)
    if category:
        policy.register_identifier(category, value)
        return
    if isinstance(value, Mapping):
        for raw_key, item in islice(value.items(), _MAX_ITEMS):
            if isinstance(raw_key, str):
                child_key = raw_key[:100]
            elif type(raw_key) in (int, float, bool):
                child_key = str(raw_key)
            else:
                child_key = ""
            _g1_register_identifiers(item, child_key, depth + 1, policy, budget)
    elif isinstance(value, (list, tuple)):
        for item in value[:_MAX_ITEMS]:
            _g1_register_identifiers(item, "", depth + 1, policy, budget)


def _g1_sanitize_value(value, key, depth, policy, counts, budget):
    if budget[0] <= 0:
        counts["truncated"] += 1
        return "[ITEM_LIMIT]"
    budget[0] -= 1
    if _g1_key_matches(key, _SECRET_KEYS):
        counts["secret_fields"] += 1
        return "[REDACTED]"
    category = _g1_identifier_category(key)
    if category:
        counts["identifier_fields"] += 1
        return policy.token(category, value)
    if depth >= _MAX_DEPTH:
        counts["truncated"] += 1
        return "[DEPTH_LIMIT]"
    if isinstance(value, Mapping):
        output = {}
        total = len(value)
        if total > _MAX_ITEMS:
            counts["truncated"] += total - _MAX_ITEMS
        for raw_key, item in islice(value.items(), _MAX_ITEMS):
            if isinstance(raw_key, str):
                name = raw_key
            elif type(raw_key) in (int, float, bool):
                name = str(raw_key)
            else:
                name = f"<{type(raw_key).__name__}>"
            if len(name) > 100:
                counts["truncated"] += 1
                name = name[:100]
            # Mapping keys can themselves be asset IDs or hostnames. Apply
            # the same targeted patterns while preserving ordinary schema keys.
            safe_name = _g1_sanitize_text(name, policy, counts)
            candidate, suffix = safe_name, 2
            while candidate in output:
                candidate = f"{safe_name}#{suffix}"
                suffix += 1
            output[candidate] = _g1_sanitize_value(
                item, name, depth + 1, policy, counts, budget)
        return output
    if isinstance(value, (list, tuple)):
        total = len(value)
        if total > _MAX_ITEMS:
            counts["truncated"] += total - _MAX_ITEMS
        return [_g1_sanitize_value(item, "", depth + 1, policy, counts, budget)
                for item in value[:_MAX_ITEMS]]
    if isinstance(value, str):
        text = value[:_MAX_STRING]
        if len(value) > _MAX_STRING:
            counts["truncated"] += 1
        return _g1_sanitize_text(
            text, policy, counts, redact_network=not _g1_key_matches(key, _G1_VERSION_KEYS))
    if value is None or type(value) in (bool, int, float):
        return value
    counts["truncated"] += 1
    return "[UNSUPPORTED_VALUE_REDACTED]"


def build_local_alias_map(original_items, sanitized_items, field):
    """Resolve only pseudonymized allowlisted IDs locally; never persist this map."""
    if not isinstance(original_items, list) or not isinstance(sanitized_items, list):
        return {}
    pairs, originals = [], set()
    # strict=False is deliberate: the sanitized list is the bounded
    # counterpart (capped at _MAX_ITEMS) of the original list, so pairing
    # stops at the sanitized length and unpaired originals simply get no
    # alias resolution.
    for original, sanitized in zip(original_items, sanitized_items, strict=False):
        if not isinstance(original, Mapping) or not isinstance(sanitized, Mapping):
            continue
        raw_id, safe_id = original.get(field), sanitized.get(field)
        if isinstance(raw_id, str):
            originals.add(raw_id)
        if isinstance(raw_id, str) and isinstance(safe_id, str) and raw_id != safe_id:
            pairs.append((safe_id, raw_id))
    aliases: dict[str, str] = {}
    ambiguous: set[str] = set()
    for safe_id, raw_id in pairs:
        previous = aliases.get(safe_id)
        if previous is not None and previous != raw_id:
            ambiguous.add(safe_id)
        else:
            aliases[safe_id] = raw_id
    for safe_id in ambiguous:
        aliases.pop(safe_id, None)
    for safe_id, raw_id in list(aliases.items()):
        if safe_id in originals and safe_id != raw_id:
            aliases.pop(safe_id, None)
    return aliases


def sanitize_llm_context(value, key="", depth=0, *, policy=None):
    """Return bounded, JSON-safe context with secrets/identifiers pseudonymized.

    Same-request pseudonyms preserve relationships; a fresh namespace prevents
    the same identity from being correlated by token across separate requests.
    """
    active_policy = policy or load_llm_redaction_policy()
    if not isinstance(active_policy, LLMRedactionPolicy):
        raise TypeError("policy must be an LLMRedactionPolicy")
    counts = _g1_new_counts()
    _g1_register_identifiers(
        value, key, depth, active_policy, [_G1_MAX_TOTAL_ITEMS])
    sanitized = _g1_sanitize_value(
        value, key, depth, active_policy, counts, [_G1_MAX_TOTAL_ITEMS])
    return sanitized, counts

