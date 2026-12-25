"""Offline indicator analysis for the live defensive operations layer.

No DNS, HTTP, redirects, downloads or reputation lookups occur here. A
separate reviewed connector may enrich the normalized indicator later.
"""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit
from typing import Any

_HEX = re.compile(r"^[0-9a-fA-F]+$")
_HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 96: "sha384", 128: "sha512"}
_MAX_INDICATOR = 4096


def analyze_hash(indicator: str, algorithms: list[str] | None = None) -> dict[str, Any]:
    """Normalize one hash and return a conservative, source-free assessment."""
    if not isinstance(indicator, str) or not indicator.strip():
        raise ValueError("hash indicator must be non-empty text")
    value = indicator.strip().lower()
    if len(value) > _MAX_INDICATOR or not _HEX.fullmatch(value):
        raise ValueError("hash indicator must be bounded hexadecimal text")
    algorithm = _HASH_LENGTHS.get(len(value))
    requested = algorithms if algorithms is not None else []
    if not isinstance(requested, list) or any(item not in _HASH_LENGTHS.values() for item in requested):
        raise ValueError("algorithms must contain only supported hash names")
    if requested and algorithm not in requested:
        return {
            "schema": "cds.indicator-assessment/1",
            "indicator_type": "hash",
            "indicator": value,
            "algorithm": algorithm,
            "verdict": "unknown",
            "sources": [],
            "reason": "hash algorithm was not included in the requested algorithm set",
            "network_access": False,
        }
    return {
        "schema": "cds.indicator-assessment/1",
        "indicator_type": "hash",
        "indicator": value,
        "algorithm": algorithm,
        "verdict": "unknown",
        "sources": [],
        "reason": "no reputation source was queried; absence of a hit is not benign",
        "network_access": False,
        "sample_downloaded": False,
        "sample_executed": False,
    }


def analyze_url(url: str) -> dict[str, Any]:
    """Canonicalize and classify URL structure without resolving it."""
    if not isinstance(url, str) or not url.strip() or len(url.encode("utf-8")) > _MAX_INDICATOR:
        raise ValueError("URL must be bounded non-empty text")
    raw = url.strip()
    parts = urlsplit(raw)
    if parts.scheme.lower() not in {"http", "https"} or not parts.netloc:
        raise ValueError("only absolute http/https URLs are supported")
    hostname = parts.hostname
    if not hostname:
        raise ValueError("URL has no hostname")
    flags: list[str] = []
    if parts.username is not None or parts.password is not None:
        flags.append("userinfo_present")
    if parts.scheme.lower() == "http":
        flags.append("cleartext_http")
    try:
        address = ipaddress.ip_address(hostname)
    except ValueError:
        address = None
    if address is not None:
        flags.append("ip_literal")
        if address.is_private or address.is_loopback or address.is_link_local:
            flags.append("private_or_local_ip")
    if parts.port not in (None, 80, 443):
        flags.append("non_default_port")
    normalized = urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", parts.query, ""))
    return {
        "schema": "cds.indicator-assessment/1",
        "indicator_type": "url",
        "indicator": normalized,
        "hostname": hostname.casefold(),
        "verdict": "suspicious" if flags else "unknown",
        "flags": flags,
        "sources": [],
        "network_access": False,
        "dns_resolved": False,
        "redirects_followed": False,
        "content_fetched": False,
        "reason": "structural analysis only; no DNS or HTTP request was made",
    }
