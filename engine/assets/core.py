"""Canonical universal asset model core.

A small, domain-neutral core every CYBER-DEFENSE-SKILLS consumer can reuse:

- one closed kind taxonomy (physical / logical / component assets),
- identity fields that are always explicit about being declared, unknown or
  conflicting (placeholder strings never become known values),
- typed identifier records (CPE 2.3, purl, SWID tag ids, serials, MACs,
  cloud resource ids, ...),
- bounded, versioned domain profiles (see ``engine/assets/profiles.py``),
- explicit relationship records instead of arbitrary strings,
- a deterministic interchange document ``cds.universal-assets/1`` with a
  stable content fingerprint.

Design rules inherited from the existing architecture (ADR in
``docs/universal-asset-model.md``):

1. Unknown stays unknown: absent or placeholder values are represented with
   ``status: "unknown"`` and an empty value, never coerced or defaulted.
2. Conflicts are recorded, never resolved: a field with disagreeing sources
   keeps a primary value plus ``alternatives`` and ``status: "conflicting"``.
3. The canonical internal ``uid`` is derived from the source label and the
   operator-scoped ``asset_id``; it is always separate from any external
   identifier supplied by a source.
4. Parsing is deterministic, fail-closed and bounded (byte cap, depth cap,
   duplicate JSON key rejection, per-asset budgets) exactly like the
   evidence ingestor in ``engine/ingest/evidence.py``.
5. No network interaction: loading and converting assets only reads local
   regular files supplied by the operator.

This module deliberately does NOT replace the asset-inventory V1/V2
contracts or the digital-twin model; adapters in
``engine/assets/adapters.py`` map those existing representations onto this
core.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Mapping, TypeVar

from engine.agent.safe_file import read_regular_file_bytes
from engine.agent.telemetry import _MAX_BYTES, _reject_deep_nesting
from engine.assets.profiles import (
    ProfileValidationError,
    _preserve_unknown_payload,
    validate_profile,
)

#: Interchange document discriminator. One integer major version, following
#: the repository's ``cds.<domain>/<major>`` schema-tag convention.
UNIVERSAL_SCHEMA_TAG = "cds.universal-assets/1"

#: Placeholder strings that mean "declared but not actually known". Same
#: vocabulary as the evidence ingestor and the applicability matcher; the
#: universal model is the single place where it is now defined for reuse.
PLACEHOLDERS = frozenset({"", "unknown", "n/a", "not specified"})

# ---------------------------------------------------------------------------
# Taxonomy
# ---------------------------------------------------------------------------

#: Physical assets: things you can touch or that occupy a physical port.
PHYSICAL_KINDS = (
    "endpoint", "server", "network_device", "firewall", "wireless_access_point",
    "plc", "rtu", "hmi", "camera", "sensor", "actuator", "iot_device",
    "embedded_device", "hardware_appliance", "specialized_equipment",
)
#: Logical assets: software identities and virtual/cloud constructs.
LOGICAL_KINDS = (
    "operating_system", "application", "service", "api", "database",
    "virtual_machine", "container", "cloud_workload", "cloud_resource",
    "software_package", "library", "module", "agent", "dependency",
)
#: Hardware and software components: parts contained by other assets.
COMPONENT_KINDS = (
    "cpu", "chipset", "motherboard", "memory", "storage", "network_interface",
    "firmware", "bios_uefi", "bmc", "tpm", "driver", "package", "runtime",
)
#: Closed kind vocabulary. Anything else is preserved as ``other`` with the
#: original declaration kept in ``extra`` (never silently coerced).
ASSET_KINDS = PHYSICAL_KINDS + LOGICAL_KINDS + COMPONENT_KINDS + ("other",)

KIND_CLASS: dict[str, str] = {
    **{kind: "physical" for kind in PHYSICAL_KINDS},
    **{kind: "logical" for kind in LOGICAL_KINDS},
    **{kind: "component" for kind in COMPONENT_KINDS},
    "other": "unspecified",
}

#: Relationship types. Kept deliberately simple; the graph-analysis engine
#: belongs to a future graph-analysis engine, not to the core model.
RELATIONSHIP_TYPES = (
    "contains", "component_of", "runs_on", "hosts", "depends_on",
    "connected_to", "manages", "feedback_dependency",
)
#: Relationship types that must form a DAG. ``feedback_dependency`` is
#: excluded on purpose: declared process feedback may legitimately cycle
#: (mirroring the twin model's depends_on/feedback split).
DAG_RELATIONSHIP_TYPES = (
    "contains", "component_of", "runs_on", "hosts", "depends_on", "manages",
)

#: Explicit per-field value states.
FIELD_STATUS_VALUES = ("declared", "unknown", "conflicting")

#: Flat identity fields always present on every asset. Instance-level
#: identifiers (serial, MAC, CPE, purl, SWID, cloud ids) live in the typed
#: ``identifiers`` collection instead of here.
IDENTITY_FIELDS = (
    "vendor", "product", "model", "catalog_number", "hardware_revision",
    "software_version", "firmware", "hostname",
)

# ---------------------------------------------------------------------------
# Bounded resource limits (fail-closed, mirroring evidence.py constants)
# ---------------------------------------------------------------------------

MAX_ASSETS = 10_000
MAX_ASSET_ID_CHARS = 128
MAX_TEXT_CHARS = 1024
MAX_NAME_CHARS = 128
MAX_SOURCE_LABEL_CHARS = 256
MAX_IDENTIFIERS_PER_ASSET = 32
MAX_INTERFACES_PER_ASSET = 64
# Per-asset relationship bound. Covers the V2 declared limits (128
# depends_on + 128 feedback_dependencies) plus generous headroom for the
# synthetic connected_to edges derived from communication paths. A
# pathological fan-out beyond this bound fails CLOSED with a clear error
# (the 200k total-edge cap behind it still bounds the document).
MAX_RELATIONSHIPS_PER_ASSET = 1024
MAX_PROFILES_PER_ASSET = 8
MAX_RELATIONSHIP_EDGES = 200_000
MAX_IDENTIFIER_VALUE_CHARS = 512
MAX_PROVENANCE_SOURCE_REF_CHARS = 512
MAX_ALTERNATIVES_PER_FIELD = 8

#: Typed identifier vocabulary. Superset of the product-identity schema's
#: identifier types plus the instance-level physical identifiers.
IDENTIFIER_TYPES = (
    "cpe23", "purl", "swid", "sku", "catalog_number", "mlfb", "part_number",
    "model_number", "serial", "mac", "vendor_product_id", "cloud_resource_id",
    "android_patch_level", "apple_platform_version", "other",
)
#: Identifier exactness vocabulary, reused verbatim from
#: ``schemas/intelligence/product-identity.schema.json``.
IDENTIFIER_EXACTNESS = ("exact", "family", "pattern", "descriptive", "unknown")

# Kept byte-identical to the evidence ingestor's RFC 3339 pattern
# (engine/ingest/evidence.py) so acceptance is truly identical.
_RFC3339_DATETIME = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T"
    r"(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]"
    r"(?:\.[0-9]+)?"
    r"(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$"
)
_RFC3339_FRACTION = re.compile(r"(\.\d+)$")
# One delimiter style per MAC: IEEE 802 textual addresses use either all
# colons (Unix canonical) or all hyphens (Windows canonical), never a
# mixture. Mixed forms such as "AA:BB-CC:DD:EE:FF" are rejected. Dotted
# Cisco notation (4-hex groups) is deliberately not accepted: it is a
# display convention, not an IEEE 802 standard form, and the repository's
# existing evidence does not produce it.
_MAC_COLON_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$")
_MAC_HYPHEN_PATTERN = re.compile(r"^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$")


def _valid_mac(value: str) -> bool:
    return any(
        pattern.fullmatch(value) is not None
        for pattern in (_MAC_COLON_PATTERN, _MAC_HYPHEN_PATTERN)
    )


class UniversalAssetModelError(ValueError):
    """Raised when an interchange document or asset record is invalid."""


def validate_rfc3339(value: Any, context: str) -> str:
    """Require an RFC 3339 date-time with an explicit UTC offset.

    Reproduces the evidence ingestor's validation (including the Python 3.10
    ``fromisoformat`` fraction workaround) so acceptance is identical on
    every supported interpreter.
    """
    if not isinstance(value, str) or _RFC3339_DATETIME.fullmatch(value) is None:
        raise UniversalAssetModelError(
            f"{context}: must be an RFC 3339 date-time with an explicit UTC offset"
        )
    candidate = value[:-1] + "+00:00" if value.endswith("Z") else value
    fraction = _RFC3339_FRACTION.search(candidate)
    if fraction is not None:
        digits = (fraction.group(1)[1:] + "000000")[:6]
        candidate = (
            candidate[: fraction.start()] + "." + digits + candidate[fraction.end() :]
        )
    try:
        datetime.fromisoformat(candidate)
    except ValueError as exc:
        raise UniversalAssetModelError(
            f"{context}: must be a valid RFC 3339 calendar date and time"
        ) from exc
    return value


def usable_text(value: Any) -> str | None:
    """Return the declared text value, or ``None`` when absent/placeholder."""
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    if stripped.casefold() in PLACEHOLDERS:
        return None
    return stripped


def _bounded_text(value: Any, maximum: int, context: str) -> str:
    if not isinstance(value, str) or not value:
        raise UniversalAssetModelError(
            f"{context}: must be a non-empty string of at most {maximum} characters"
        )
    if len(value) > maximum:
        raise UniversalAssetModelError(
            f"{context}: exceeds {maximum} characters (got {len(value)})"
        )
    return value


# ---------------------------------------------------------------------------
# Field-level provenance (V2 inventory vocabulary, reused verbatim)
# ---------------------------------------------------------------------------

PROVENANCE_BASES = (
    "operator_declared", "source_documented", "passive_capture", "read_only_export",
)
PROVENANCE_CONFIDENCE = ("high", "medium", "low")


@dataclass(frozen=True)
class FieldProvenance:
    """One field-level provenance assertion (declared, not authenticated)."""

    basis: str
    source_ref: str
    method: str | None = None
    collected_at: str | None = None
    confidence: str | None = None

    def __post_init__(self) -> None:
        if self.basis not in PROVENANCE_BASES:
            raise UniversalAssetModelError(
                f"provenance.basis: unsupported basis {self.basis!r}"
            )
        if (
            not isinstance(self.source_ref, str)
            or not self.source_ref.strip()
            or len(self.source_ref) > MAX_PROVENANCE_SOURCE_REF_CHARS
        ):
            raise UniversalAssetModelError(
                "provenance.source_ref: must be a non-empty string of at most "
                f"{MAX_PROVENANCE_SOURCE_REF_CHARS} characters"
            )
        if self.method is not None:
            _bounded_text(self.method, 128, "provenance.method")
        if self.collected_at is not None:
            validate_rfc3339(self.collected_at, "provenance.collected_at")
        if self.confidence is not None and self.confidence not in PROVENANCE_CONFIDENCE:
            raise UniversalAssetModelError(
                f"provenance.confidence: must be one of {list(PROVENANCE_CONFIDENCE)}"
            )

    @classmethod
    def from_dict(cls, value: Any, context: str) -> FieldProvenance:
        if not isinstance(value, dict):
            raise UniversalAssetModelError(f"{context}: provenance must be an object")
        required = {"basis", "source_ref"}
        allowed = required | {"method", "collected_at", "confidence"}
        missing = sorted(required - set(value))
        unknown = sorted(set(value) - allowed)
        if missing or unknown:
            raise UniversalAssetModelError(
                f"{context}: provenance keys must contain {sorted(required)} only "
                f"plus optional method/collected_at/confidence; "
                f"missing={missing}, unknown={unknown}"
            )
        return cls(
            basis=value["basis"],
            source_ref=value["source_ref"],
            method=value.get("method"),
            collected_at=value.get("collected_at"),
            confidence=value.get("confidence"),
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"basis": self.basis, "source_ref": self.source_ref}
        if self.method is not None:
            result["method"] = self.method
        if self.collected_at is not None:
            result["collected_at"] = self.collected_at
        if self.confidence is not None:
            result["confidence"] = self.confidence
        return result


# ---------------------------------------------------------------------------
# Field values: declared / unknown / conflicting
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FieldValue:
    """One identity field value with an explicit state.

    ``value`` is the primary declared value (empty iff status is unknown).
    ``alternatives`` holds disagreeing values from other sources; when non-
    empty the status is ``conflicting`` and no value is chosen.
    """

    value: str = ""
    status: str = "unknown"
    alternatives: tuple[str, ...] = ()
    provenance: FieldProvenance | None = None

    def __post_init__(self) -> None:
        if self.status not in FIELD_STATUS_VALUES:
            raise UniversalAssetModelError(
                f"field status must be one of {list(FIELD_STATUS_VALUES)}"
            )
        if not isinstance(self.value, str) or len(self.value) > MAX_TEXT_CHARS:
            raise UniversalAssetModelError(
                "field value must be a string bounded to the model text limit"
            )
        if self.status == "unknown" and self.value:
            raise UniversalAssetModelError(
                "an unknown field cannot carry a value; use 'declared' or 'conflicting'"
            )
        if self.status == "declared":
            if not self.value:
                raise UniversalAssetModelError(
                    "a declared field requires a non-empty value"
                )
            if usable_text(self.value) is None:
                # Direct construction cannot smuggle a placeholder string in
                # as a declared value; from_dict normalizes these to unknown.
                raise UniversalAssetModelError(
                    "a declared field cannot carry a placeholder value "
                    f"({sorted(PLACEHOLDERS)})"
                )
        self._validate_conflicting()

    def _validate_conflicting(self) -> None:
        if self.provenance is not None and not isinstance(
            self.provenance, FieldProvenance
        ):
            # Duck-typed fakes with a to_dict() must not launder arbitrary
            # provenance assertions past construction (reviewer finding).
            raise UniversalAssetModelError(
                "field.provenance: must be a FieldProvenance instance"
            )
        if self.status == "conflicting":
            if not self.value:
                raise UniversalAssetModelError(
                    "a conflicting field requires a primary declared value"
                )
            if not self.alternatives:
                raise UniversalAssetModelError(
                    "a conflicting field requires at least one alternative value"
                )
        if self.alternatives and self.status != "conflicting":
            raise UniversalAssetModelError(
                "alternatives are only valid on a conflicting field"
            )
        for alternative in self.alternatives:
            if not isinstance(alternative, str) or not alternative:
                raise UniversalAssetModelError(
                    "alternatives must be non-empty strings"
                )

    @classmethod
    def from_dict(cls, value: Any, context: str) -> FieldValue:
        if isinstance(value, str):
            # Plain string shorthand: declared, or unknown when placeholder.
            usable = usable_text(value)
            return cls(value=usable or "", status="declared" if usable else "unknown")
        if not isinstance(value, dict):
            raise UniversalAssetModelError(
                f"{context}: must be a string or an object with value/status"
            )
        allowed = {"value", "status", "alternatives", "provenance"}
        unknown = sorted(set(value) - allowed)
        if unknown:
            raise UniversalAssetModelError(f"{context}: unknown keys {unknown}")
        raw = value.get("value", "")
        if not isinstance(raw, str) or len(raw) > MAX_TEXT_CHARS:
            raise UniversalAssetModelError(
                f"{context}.value: must be a string of at most {MAX_TEXT_CHARS} characters"
            )
        alternatives = _alternatives_from_dict(value.get("alternatives", []), context)
        provenance = None
        if "provenance" in value and value["provenance"] is not None:
            provenance = FieldProvenance.from_dict(value["provenance"], f"{context}.provenance")
        usable = usable_text(raw)
        if usable is None:
            if alternatives:
                raise UniversalAssetModelError(
                    f"{context}: a placeholder primary value cannot be conflicting"
                )
            return cls(value="", status="unknown", provenance=provenance)
        status = value.get("status", "declared")
        if status == "conflicting" and not alternatives:
            raise UniversalAssetModelError(
                f"{context}: status 'conflicting' requires alternatives"
            )
        if status not in FIELD_STATUS_VALUES:
            raise UniversalAssetModelError(
                f"{context}.status: must be one of {list(FIELD_STATUS_VALUES)}"
            )
        return cls(
            value=usable,
            status=status,
            alternatives=tuple(alternatives),
            provenance=provenance,
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"value": self.value, "status": self.status}
        if self.alternatives:
            result["alternatives"] = list(self.alternatives)
        if self.provenance is not None:
            result["provenance"] = self.provenance.to_dict()
        return result


# ---------------------------------------------------------------------------
# Typed identifier records
# ---------------------------------------------------------------------------


def _valid_cpe23(value: str) -> bool:
    """Structural check of a CPE 2.3 formatted string binding.

    Verifies the ``cpe:2.3:<part>:<10 components>`` shape with 11 bounded
    components total (part plus ten), per the official ``cpe23Type`` pattern
    from the NIST CPE Naming 2.3 XSD. Component characters are restricted to
    the CPE character set; full semantic validation stays out of scope.
    """
    if not value.startswith("cpe:2.3:"):
        return False
    parts = value.split(":")
    if len(parts) != 13:
        return False
    if parts[2] not in ("a", "o", "h", "*", "-"):
        return False
    # Components: bounded CPE character set (underscore included, as in real
    # NVD dictionary entries such as windows_server_2019), optional backslash
    # escapes, or the wildcard/NA markers. Colons and whitespace are invalid.
    component = re.compile(r"^(?:[A-Za-z0-9._~%_\-]|\\.)+$|^[*-]$")
    return all(component.fullmatch(part) is not None for part in parts[3:])


# ECMA-427 (Package-URL) structural validation, from the normative Clause 5
# component rules and the Annex C ABNF grammar of the purl-spec repository
# (docs/specification/standard/, ECMA-427 2nd edition). Structural only:
# it proves the string is a well-formed purl, never that the package exists
# or is installed.
_PURL_TYPE_RE = re.compile(r"[a-z][a-z0-9.\-]*")
_PURL_QUALIFIER_KEY_RE = re.compile(r"[a-z][a-z0-9.\-_]*")
# Every character that may appear anywhere in a purl (Clause 5.2: alphanumerics,
# punctuation .-_~, percent, separators :/@?=&#).
_PURL_ALLOWED_RE = re.compile(r"[A-Za-z0-9._~%:/@?=&#\-]+")


def _valid_percent_encoding(component: str, *, forbid_encoded_slash: bool) -> bool:
    """Validate percent triplets per Annex C and UTF-8 decodability.

    ``pct-encoded-ns`` (namespace/subpath segments) additionally forbids the
    encoded slash ``%2F``; name/version/qualifier values may carry it.
    """
    index = 0
    while index < len(component):
        char = component[index]
        if char == "%":
            if index + 2 >= len(component):
                return False
            triplet = component[index + 1:index + 3]
            if not re.fullmatch(r"[0-9A-Fa-f]{2}", triplet):
                return False
            if triplet.lower() == "2f" and forbid_encoded_slash:
                return False
            index += 3
        else:
            index += 1
    try:
        raw = re.sub(
            rb"%([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]),
            component.encode("ascii", errors="strict"),
        )
        raw.decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        return False
    return True


def _valid_purl_subpath(subpath: str) -> bool:
    if not subpath:
        return True
    segments = subpath.strip("/").split("/")
    for segment in segments:
        if not segment or segment in (".", ".."):
            return False
        if not _valid_percent_encoding(segment, forbid_encoded_slash=True):
            return False
        # Clause 5.6.7 applies the dot-segment rule to the DECODED
        # segment: "%2E%2E" decodes to ".." and must be rejected too.
        decoded = re.sub(
            rb"%([0-9A-Fa-f]{2})", lambda m: bytes([int(m.group(1), 16)]),
            segment.encode("ascii"),
        ).decode("utf-8")
        if decoded in (".", ".."):
            return False
    return True


def _valid_purl_qualifiers(qualifiers: str) -> bool:
    if not qualifiers:
        return True
    seen_keys: set[str] = set()
    for pair in qualifiers.split("&"):
        key, separator, qualifier_value = pair.partition("=")
        if not separator:
            return False
        if _PURL_QUALIFIER_KEY_RE.fullmatch(key) is None or key in seen_keys:
            return False
        seen_keys.add(key)
        # A value shall not be empty (Clause 5.6.6): an empty value is as if
        # the pair did not exist, and is therefore malformed here.
        if not qualifier_value or not _valid_percent_encoding(
            qualifier_value, forbid_encoded_slash=False
        ):
            return False
    return True


def _valid_purl(value: str) -> bool:
    """Structural ECMA-427 check of ``pkg:type[/ns]/name[@v][?q][#s]``.

    Enforces the Clause 5.6 component rules: constant lowercase ``pkg``
    scheme, type of ASCII letters/digits/period/dash starting with a letter
    and not percent-encoded, required non-empty name, non-empty
    namespace/subpath segments with no ``.``/``..`` subpath segments,
    percent-encoded components that decode to valid UTF-8 (no encoded
    slash inside namespace/subpath segments), non-empty version after
    ``@``, and unique qualifier keys with non-empty values. Structural
    validity does not prove the package exists or is installed.
    """
    if not isinstance(value, str) or not value or len(value) > 512:
        return False
    if _PURL_ALLOWED_RE.fullmatch(value) is None:
        return False
    if not value.startswith("pkg:"):
        return False
    remainder = _split_purl_components(value[4:])
    if remainder is None:
        return False
    # Remainder is now type/[/namespace/]name; a trailing slash before the
    # end is not significant (Clause 5.6.4) and is stripped.
    remainder = remainder.rstrip("/")
    if not remainder:
        return False
    parts = remainder.split("/")
    if _PURL_TYPE_RE.fullmatch(parts[0]) is None:
        return False
    segments = parts[1:]
    if not segments or any(segment == "" for segment in segments):
        return False
    name = segments[-1]
    if not _valid_percent_encoding(name, forbid_encoded_slash=False):
        return False
    return all(
        _valid_percent_encoding(segment, forbid_encoded_slash=True)
        for segment in segments[:-1]
    )


def _split_purl_components(remainder: str) -> str | None:
    """Split off and validate subpath, qualifiers and version components.

    Returns the remaining ``type/[/namespace/]name`` portion, or ``None``
    when any split-off component is invalid.
    """
    # PURL parsers should accept and strip slashes after the scheme colon.
    remainder = remainder.lstrip("/")
    if not remainder:
        return None
    if "#" in remainder:
        remainder, _, subpath = remainder.partition("#")
        if not _valid_purl_subpath(subpath):
            return None
    if "?" in remainder:
        remainder, _, qualifiers = remainder.partition("?")
        if not _valid_purl_qualifiers(qualifiers):
            return None
    if "@" in remainder:
        remainder, _, version = remainder.partition("@")
        if not version or not _valid_percent_encoding(version, forbid_encoded_slash=False):
            return None
    return remainder


def _alternatives_from_dict(raw: Any, context: str) -> list[str]:
    """Parse and bound the alternatives of a conflicting field value."""
    if not isinstance(raw, list) or len(raw) > MAX_ALTERNATIVES_PER_FIELD:
        raise UniversalAssetModelError(
            f"{context}.alternatives: must be a list of at most "
            f"{MAX_ALTERNATIVES_PER_FIELD} values"
        )
    alternatives: list[str] = []
    for item in raw:
        if not isinstance(item, str) or not item or len(item) > MAX_TEXT_CHARS:
            raise UniversalAssetModelError(
                f"{context}.alternatives: every value must be a non-empty string "
                f"of at most {MAX_TEXT_CHARS} characters"
            )
        alternatives.append(item)
    return alternatives


@dataclass(frozen=True)
class Identifier:
    """One typed external identifier with declared exactness."""

    type: str
    value: str
    exactness: str = "unknown"
    namespace: str | None = None
    source_ref: str | None = None

    def __post_init__(self) -> None:
        if self.type not in IDENTIFIER_TYPES:
            raise UniversalAssetModelError(
                f"identifier.type: {self.type!r} is not one of {list(IDENTIFIER_TYPES)}"
            )
        if (
            not isinstance(self.value, str)
            or not self.value
            or len(self.value) > MAX_IDENTIFIER_VALUE_CHARS
        ):
            raise UniversalAssetModelError(
                f"identifier.value: must be a non-empty string of at most "
                f"{MAX_IDENTIFIER_VALUE_CHARS} characters"
            )
        if self.exactness not in IDENTIFIER_EXACTNESS:
            raise UniversalAssetModelError(
                f"identifier.exactness: must be one of {list(IDENTIFIER_EXACTNESS)}"
            )
        if self.type == "cpe23" and not _valid_cpe23(self.value):
            raise UniversalAssetModelError(
                "identifier.value: not a valid CPE 2.3 formatted string binding "
                "(expected cpe:2.3:<part> plus 11 bounded components)"
            )
        if self.type == "purl" and not _valid_purl(self.value):
            raise UniversalAssetModelError(
                "identifier.value: not a valid purl (expected pkg:<type>/...)"
            )
        if self.type == "mac" and not _valid_mac(self.value):
            raise UniversalAssetModelError(
                "identifier.value: not a valid MAC address (expected 12 hex digits "
                "in :- separated pairs)"
            )
        if self.namespace is not None:
            _bounded_text(self.namespace, 128, "identifier.namespace")
        if self.source_ref is not None:
            _bounded_text(self.source_ref, MAX_PROVENANCE_SOURCE_REF_CHARS, "identifier.source_ref")

    @classmethod
    def from_dict(cls, value: Any, context: str) -> Identifier:
        if not isinstance(value, dict):
            raise UniversalAssetModelError(f"{context}: identifier must be an object")
        required = {"type", "value"}
        allowed = required | {"exactness", "namespace", "source_ref"}
        missing = sorted(required - set(value))
        unknown = sorted(set(value) - allowed)
        if missing or unknown:
            raise UniversalAssetModelError(
                f"{context}: identifier keys must contain {sorted(required)} plus "
                f"optional exactness/namespace/source_ref; missing={missing}, unknown={unknown}"
            )
        return cls(
            type=value["type"],
            value=value["value"],
            exactness=value.get("exactness", "unknown"),
            namespace=value.get("namespace"),
            source_ref=value.get("source_ref"),
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {"type": self.type, "value": self.value}
        if self.exactness != "unknown":
            result["exactness"] = self.exactness
        if self.namespace is not None:
            result["namespace"] = self.namespace
        if self.source_ref is not None:
            result["source_ref"] = self.source_ref
        return result


# ---------------------------------------------------------------------------
# Interfaces, relationships, profiles
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Interface:
    """One network interface attachment (an asset may have several)."""

    ip: str | None = None
    mac: str | None = None
    zone: str | None = None
    network: str | None = None

    def __post_init__(self) -> None:
        if self.ip is not None:
            _bounded_text(self.ip, 45, "interface.ip")
            try:
                ipaddress.ip_address(self.ip)
            except ValueError as exc:
                raise UniversalAssetModelError(
                    "interface.ip: must be a valid IPv4 or IPv6 address"
                ) from exc
        if self.mac is not None and not _valid_mac(self.mac):
            raise UniversalAssetModelError("interface.mac: not a valid MAC address")
        if self.zone is not None:
            _bounded_text(self.zone, 128, "interface.zone")
        if self.network is not None:
            _bounded_text(self.network, 128, "interface.network")
        if self.ip is None and self.mac is None and self.zone is None and self.network is None:
            raise UniversalAssetModelError(
                "interface: at least one of ip/mac/zone/network must be present"
            )

    @classmethod
    def from_dict(cls, value: Any, context: str) -> Interface:
        if not isinstance(value, dict):
            raise UniversalAssetModelError(f"{context}: interface must be an object")
        allowed = {"ip", "mac", "zone", "network"}
        unknown = sorted(set(value) - allowed)
        if unknown:
            raise UniversalAssetModelError(f"{context}: unknown interface keys {unknown}")
        return cls(
            ip=value.get("ip"),
            mac=value.get("mac"),
            zone=value.get("zone"),
            network=value.get("network"),
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        if self.ip is not None:
            result["ip"] = self.ip
        if self.mac is not None:
            result["mac"] = self.mac
        if self.zone is not None:
            result["zone"] = self.zone
        if self.network is not None:
            result["network"] = self.network
        return result


@dataclass(frozen=True)
class Relationship:
    """One typed relationship to another asset in the same document."""

    target_asset_id: str
    type: str
    note: str | None = None

    def __post_init__(self) -> None:
        if self.type not in RELATIONSHIP_TYPES:
            raise UniversalAssetModelError(
                f"relationship.type: {self.type!r} is not one of {list(RELATIONSHIP_TYPES)}"
            )
        _bounded_text(self.target_asset_id, MAX_ASSET_ID_CHARS, "relationship.target_asset_id")
        if self.note is not None:
            _bounded_text(self.note, 256, "relationship.note")

    @classmethod
    def from_dict(cls, value: Any, context: str) -> Relationship:
        if not isinstance(value, dict):
            raise UniversalAssetModelError(f"{context}: relationship must be an object")
        required = {"target_asset_id", "type"}
        allowed = required | {"note"}
        missing = sorted(required - set(value))
        unknown = sorted(set(value) - allowed)
        if missing or unknown:
            raise UniversalAssetModelError(
                f"{context}: relationship keys must contain {sorted(required)} plus "
                f"optional note; missing={missing}, unknown={unknown}"
            )
        return cls(
            target_asset_id=value["target_asset_id"],
            type=value["type"],
            note=value.get("note"),
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "target_asset_id": self.target_asset_id,
            "type": self.type,
        }
        if self.note is not None:
            result["note"] = self.note
        return result


@dataclass(frozen=True)
class ProfileRef:
    """One attached domain profile: versioned name plus validated payload.

    ``status`` is ``"validated"`` for a known profile/version whose payload
    passed its contract, or ``"unknown_profile"`` when the name/version is
    not known to this model version — preserved bounded, never interpreted.
    """

    name: str
    version: int
    status: str
    payload: Mapping[str, Any]

    def __post_init__(self) -> None:
        # Defensive copy first: the payload that gets validated is the one
        # the object keeps, and a validated profile cannot be mutated into
        # an invalid payload afterwards through the caller's mapping.
        object.__setattr__(self, "payload", copy.deepcopy(self.payload))
        # Direct construction must not bypass profile validation: the only
        # way to obtain a "validated" profile is a payload that conforms to
        # its versioned spec (same check from_dict performs).
        try:
            status, _ = validate_profile(self.name, self.version, self.payload, "profile")
        except ProfileValidationError as exc:
            raise UniversalAssetModelError(str(exc)) from exc
        if status != self.status:
            raise UniversalAssetModelError(
                f"profile.status: declared {self.status!r} but validation "
                f"computed {status!r}"
            )

    @classmethod
    def from_dict(cls, value: Any, context: str) -> ProfileRef:
        if not isinstance(value, dict):
            raise UniversalAssetModelError(f"{context}: profile must be an object")
        required = {"name", "version", "payload"}
        allowed = required | {"status"}
        missing = sorted(required - set(value))
        unknown = sorted(set(value) - allowed)
        if missing or unknown:
            raise UniversalAssetModelError(
                f"{context}: profile keys must contain {sorted(required)} plus "
                f"optional status; missing={missing}, unknown={unknown}"
            )
        try:
            status, payload = validate_profile(
                value["name"], value["version"], value["payload"], context
            )
        except ProfileValidationError as exc:
            raise UniversalAssetModelError(str(exc)) from exc
        declared_status = value.get("status")
        if declared_status is not None and declared_status != status:
            raise UniversalAssetModelError(
                f"{context}.status: declared {declared_status!r} but validation "
                f"computed {status!r}"
            )
        return cls(name=value["name"], version=value["version"], status=status, payload=payload)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "status": self.status,
            "payload": dict(self.payload),
        }


# ---------------------------------------------------------------------------
# Canonical asset
# ---------------------------------------------------------------------------


def canonical_uid(source_label: str, asset_id: str) -> str:
    """Derive the canonical internal id for one asset.

    Deterministic (sha256 over the source label and the operator-scoped
    asset id) and deliberately separate from every external identifier: a
    CPE/purl/SWID string names a class or package, never this operator's
    instance. The uid is scoped to one evaluation source; cross-snapshot
    resolution is future work and must not overload it.

    Components are length-prefixed before hashing so no delimiter-collision
    can make two different (label, id) pairs produce the same uid.
    """
    digest = hashlib.sha256()
    for part in (UNIVERSAL_SCHEMA_TAG, source_label, asset_id):
        encoded = part.encode("utf-8")
        digest.update(len(encoded).to_bytes(8, "big"))
        digest.update(encoded)
    return f"u1-{digest.hexdigest()}"


def _declared_or_canonical_uid(
    declared_uid: Any, source_label: str, asset_id: str, context: str
) -> str:
    """Return the canonical uid, rejecting any disagreeing declared uid."""
    uid = canonical_uid(source_label, asset_id)
    if declared_uid is not None and declared_uid != uid:
        raise UniversalAssetModelError(
            f"{context}.uid: declared {declared_uid!r} does not match the "
            "canonical uid derived from this document's source label and asset id"
        )
    return uid


def _kind_from_dict(value: dict[str, Any], context: str) -> tuple[str, str]:
    """Resolve (kind, kind_source) from one serialized asset record."""
    declared_kind_source = value.get("kind_source")
    if declared_kind_source is not None and declared_kind_source not in (
        "declared", "fallback_unspecified"
    ):
        raise UniversalAssetModelError(f"{context}.kind_source: unsupported value")
    kind = value.get("kind")
    if kind is None:
        return "other", "fallback_unspecified"
    if not isinstance(kind, str) or kind not in ASSET_KINDS:
        raise UniversalAssetModelError(
            f"{context}.kind: must be one of the canonical kinds; unsupported "
            "declarations must be preserved in 'extra' with kind 'other'"
        )
    if declared_kind_source is None:
        return kind, "declared"
    # Honor the declared source so roundtrips preserve the fallback marker;
    # a fallback is only ever the "other" kind.
    if declared_kind_source == "fallback_unspecified" and kind != "other":
        raise UniversalAssetModelError(
            f"{context}: kind_source 'fallback_unspecified' requires kind 'other'"
        )
    return kind, declared_kind_source


def _identity_from_dict(identity_raw: Any, context: str) -> dict[str, FieldValue]:
    """Parse the identity block, defaulting every field to explicit unknown."""
    if not isinstance(identity_raw, dict):
        raise UniversalAssetModelError(f"{context}.identity: must be an object")
    identity: dict[str, FieldValue] = {}
    for field_name, field_value in identity_raw.items():
        if field_name not in IDENTITY_FIELDS:
            raise UniversalAssetModelError(
                f"{context}.identity.{field_name}: not a canonical identity field"
            )
        identity[field_name] = FieldValue.from_dict(field_value, f"{context}.identity.{field_name}")
    for field_name in IDENTITY_FIELDS:
        identity.setdefault(field_name, FieldValue())
    return identity


_RecordT = TypeVar("_RecordT", Identifier, ProfileRef, Interface, Relationship)


def _typed_records(
    value: dict[str, Any], key: str, record_cls: type[_RecordT], context: str
) -> tuple[_RecordT, ...]:
    """Parse one bounded collection of typed records off an asset record."""
    raw = value.get(key, [])
    if not isinstance(raw, list):
        raise UniversalAssetModelError(f"{context}.{key}: must be a list")
    return tuple(
        record_cls.from_dict(item, f"{context}.{key}[{position}]")
        for position, item in enumerate(raw)
    )


def _extra_from_dict(extra_raw: Any, context: str) -> dict[str, Any]:
    """Parse the bounded unknown-preservation block of an asset record."""
    if not isinstance(extra_raw, dict):
        raise UniversalAssetModelError(f"{context}.extra: must be an object")
    try:
        return _preserve_unknown_payload(extra_raw, f"{context}.extra") if extra_raw else {}
    except ProfileValidationError as exc:
        raise UniversalAssetModelError(str(exc)) from exc


@dataclass(frozen=True)
class CanonicalAsset:
    """One asset in the canonical universal model."""

    asset_id: str
    uid: str
    kind: str
    kind_source: str
    identity: dict[str, FieldValue]
    identifiers: tuple[Identifier, ...] = ()
    profiles: tuple[ProfileRef, ...] = ()
    interfaces: tuple[Interface, ...] = ()
    relationships: tuple[Relationship, ...] = ()
    name: str | None = None
    description: str | None = None
    extra: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        _bounded_text(self.asset_id, MAX_ASSET_ID_CHARS, "asset.asset_id")
        # Defensive copies: a validated asset can never be mutated through
        # the caller's mappings after construction, and to_dict() can never
        # serialize caller-mutated state.
        object.__setattr__(self, "identity", dict(self.identity))
        object.__setattr__(self, "extra", copy.deepcopy(self.extra))
        self._validate_kind()
        self._validate_identity_fields()
        self._validate_identifiers()
        self._validate_profiles()
        self._validate_interfaces()
        self._validate_relationships()
        if self.name is not None:
            _bounded_text(self.name, MAX_NAME_CHARS, "asset.name")
        if self.description is not None:
            _bounded_text(self.description, MAX_TEXT_CHARS, "asset.description")
        # Direct construction (adapters) is bounded exactly like from_dict.
        if self.extra:
            try:
                _preserve_unknown_payload(dict(self.extra), "asset.extra")
            except ProfileValidationError as exc:
                raise UniversalAssetModelError(str(exc)) from exc

    def _validate_kind(self) -> None:
        if self.kind not in ASSET_KINDS:
            raise UniversalAssetModelError(
                f"asset.kind: {self.kind!r} is not one of the {len(ASSET_KINDS)} "
                "canonical kinds"
            )
        if self.kind_source not in ("declared", "fallback_unspecified"):
            raise UniversalAssetModelError("asset.kind_source: unsupported value")

    def _validate_identity_fields(self) -> None:
        missing = [name for name in IDENTITY_FIELDS if name not in self.identity]
        if missing:
            raise UniversalAssetModelError(
                f"asset.identity: every identity field must be explicit; missing {missing}"
            )
        unknown_keys = sorted(set(self.identity) - set(IDENTITY_FIELDS))
        if unknown_keys:
            raise UniversalAssetModelError(
                f"asset.identity: unknown identity fields {unknown_keys}"
            )

    def _validate_identifiers(self) -> None:
        if len(self.identifiers) > MAX_IDENTIFIERS_PER_ASSET:
            raise UniversalAssetModelError(
                f"asset.identifiers: at most {MAX_IDENTIFIERS_PER_ASSET} per asset"
            )
        seen_identifiers: set[tuple[str, str]] = set()
        for identifier in self.identifiers:
            key = (identifier.type, identifier.value)
            if key in seen_identifiers:
                raise UniversalAssetModelError(
                    f"asset.identifiers: duplicate {identifier.type} record"
                )
            seen_identifiers.add(key)

    def _validate_profiles(self) -> None:
        if len(self.profiles) > MAX_PROFILES_PER_ASSET:
            raise UniversalAssetModelError(
                f"asset.profiles: at most {MAX_PROFILES_PER_ASSET} per asset"
            )
        seen_profiles: set[str] = set()
        for profile in self.profiles:
            if profile.name in seen_profiles:
                raise UniversalAssetModelError(
                    f"asset.profiles: profile {profile.name!r} attached twice"
                )
            seen_profiles.add(profile.name)

    def _validate_interfaces(self) -> None:
        if len(self.interfaces) > MAX_INTERFACES_PER_ASSET:
            raise UniversalAssetModelError(
                f"asset.interfaces: at most {MAX_INTERFACES_PER_ASSET} per asset"
            )
        seen_interfaces: set[tuple[str | None, str | None, str | None, str | None]] = set()
        for interface in self.interfaces:
            interface_key = (interface.ip, interface.mac, interface.zone, interface.network)
            if interface_key in seen_interfaces:
                raise UniversalAssetModelError("asset.interfaces: duplicate interface")
            seen_interfaces.add(interface_key)

    def _validate_relationships(self) -> None:
        if len(self.relationships) > MAX_RELATIONSHIPS_PER_ASSET:
            raise UniversalAssetModelError(
                f"asset.relationships: at most {MAX_RELATIONSHIPS_PER_ASSET} per asset"
            )
        seen_relationships: set[tuple[str, str]] = set()
        for relationship in self.relationships:
            if relationship.target_asset_id == self.asset_id:
                raise UniversalAssetModelError(
                    "asset.relationships: self-references are not allowed"
                )
            key = (relationship.target_asset_id, relationship.type)
            if key in seen_relationships:
                raise UniversalAssetModelError(
                    "asset.relationships: duplicate relationship record"
                )
            seen_relationships.add(key)

    @classmethod
    def from_dict(cls, value: Any, index: int, source_label: str) -> CanonicalAsset:
        context = f"assets[{index}]"
        if not isinstance(value, dict):
            raise UniversalAssetModelError(f"{context}: asset must be an object")
        required = {"asset_id"}
        allowed = required | {
            "uid", "kind", "kind_source", "name", "description", "identity",
            "identifiers", "profiles", "interfaces", "relationships", "extra",
        }
        missing = sorted(required - set(value))
        unknown = sorted(set(value) - allowed)
        if missing or unknown:
            raise UniversalAssetModelError(
                f"{context}: asset keys must contain {sorted(required)} plus known "
                f"optional keys; missing={missing}, unknown={unknown}"
            )
        asset_id = value["asset_id"]
        if not isinstance(asset_id, str) or not asset_id or len(asset_id) > MAX_ASSET_ID_CHARS:
            raise UniversalAssetModelError(
                f"{context}.asset_id: must be a non-empty string of at most "
                f"{MAX_ASSET_ID_CHARS} characters"
            )
        uid = _declared_or_canonical_uid(value.get("uid"), source_label, asset_id, context)
        kind, kind_source = _kind_from_dict(value, context)
        return cls(
            asset_id=asset_id,
            uid=uid,
            kind=kind,
            kind_source=kind_source,
            identity=_identity_from_dict(value.get("identity", {}), context),
            identifiers=_typed_records(value, "identifiers", Identifier, context),
            profiles=_typed_records(value, "profiles", ProfileRef, context),
            interfaces=_typed_records(value, "interfaces", Interface, context),
            relationships=_typed_records(value, "relationships", Relationship, context),
            name=value.get("name"),
            description=value.get("description"),
            extra=_extra_from_dict(value.get("extra", {}), context),
        )

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "asset_id": self.asset_id,
            "uid": self.uid,
            "kind": self.kind,
            "kind_source": self.kind_source,
        }
        if self.name is not None:
            result["name"] = self.name
        if self.description is not None:
            result["description"] = self.description
        result["identity"] = {name: self.identity[name].to_dict() for name in IDENTITY_FIELDS}
        if self.identifiers:
            result["identifiers"] = [identifier.to_dict() for identifier in self.identifiers]
        if self.profiles:
            result["profiles"] = [profile.to_dict() for profile in self.profiles]
        if self.interfaces:
            result["interfaces"] = [interface.to_dict() for interface in self.interfaces]
        if self.relationships:
            result["relationships"] = [rel.to_dict() for rel in self.relationships]
        if self.extra:
            result["extra"] = dict(self.extra)
        return result

    def fingerprint(self) -> str:
        """Stable content fingerprint of this asset (canonical JSON sha256)."""
        return _fingerprint(self.to_dict())


def _fingerprint(payload: Any) -> str:
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise UniversalAssetModelError(f"duplicate JSON object key {key!r}")
        result[key] = value
    return result


def _find_cycle(edges: list[tuple[str, str]]) -> list[str] | None:
    """Return one directed cycle over asset-id edges, or None (iterative DFS)."""
    graph: dict[str, list[str]] = {}
    for source, target in edges:
        graph.setdefault(source, []).append(target)
    state: dict[str, int] = {}  # 1 = on stack, 2 = done
    for start in sorted(graph):
        if state.get(start):
            continue
        state[start] = 1
        path = [start]
        stack: list[tuple[str, Any]] = [(start, iter(graph.get(start, ())))]
        while stack:
            node, neighbors = stack[-1]
            advanced = False
            for neighbor in neighbors:
                if state.get(neighbor) == 1:
                    # Cycle found: slice the path back to the neighbor.
                    position = path.index(neighbor)
                    return path[position:] + [neighbor]
                if state.get(neighbor) is None:
                    state[neighbor] = 1
                    path.append(neighbor)
                    stack.append((neighbor, iter(graph.get(neighbor, ()))))
                    advanced = True
                    break
            if not advanced:
                stack.pop()
                path.pop()
                state[node] = 2
    return None


# ---------------------------------------------------------------------------
# Collection and interchange document
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UniversalAssetCollection:
    """A set of canonical assets from one source, with stable identity.

    ``communication_paths`` carries the typed, provenance-bearing path
    records declared by the source (V2 inventories declare them; twin
    declarations model connections as relationships instead). Paths are
    graph edges with richer evidence than a bare relationship: multiple
    distinct paths between the same endpoint pair are legitimate network
    evidence and remain individually representable.
    """

    assets: tuple[CanonicalAsset, ...]
    source_label: str = "unspecified"
    communication_paths: tuple[Any, ...] = ()

    def __post_init__(self) -> None:
        # Collection invariants hold for EVERY construction path, not only
        # from_document: direct construction (adapters, future consumers)
        # cannot ship duplicate ids, dangling relationship endpoints,
        # per-type cycles or dangling path endpoints (reviewer finding).
        if not isinstance(self.source_label, str) or not self.source_label or len(
            self.source_label
        ) > MAX_SOURCE_LABEL_CHARS:
            raise UniversalAssetModelError(
                f"document.source_label: must be a non-empty string of at most "
                f"{MAX_SOURCE_LABEL_CHARS} characters"
            )
        if len(self.assets) > MAX_ASSETS:
            raise UniversalAssetModelError(
                f"document.assets: at most {MAX_ASSETS} assets per document"
            )
        _reject_duplicate_asset_ids(self.assets)
        _validate_relationship_graph(self.assets)
        object.__setattr__(
            self, "communication_paths",
            _validate_collection_paths(
                self.assets, self.communication_paths
            )
        )

    def by_asset_id(self) -> dict[str, CanonicalAsset]:
        return {asset.asset_id: asset for asset in self.assets}

    def to_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "schema": UNIVERSAL_SCHEMA_TAG,
            "source_label": self.source_label,
            "assets": [asset.to_dict() for asset in self.assets],
        }
        if self.communication_paths:
            result["communication_paths"] = [
                path.to_dict() for path in self.communication_paths
            ]
        return result

    def fingerprint(self) -> str:
        return _fingerprint(self.to_dict())

    @classmethod
    def from_document(cls, document: Any) -> UniversalAssetCollection:
        if not isinstance(document, dict):
            raise UniversalAssetModelError("document: must be a JSON object")
        unknown = sorted(set(document) - {
            "schema", "source_label", "generated_at", "assets", "communication_paths",
        })
        if unknown:
            raise UniversalAssetModelError(f"document: unknown top-level keys {unknown}")
        if document.get("schema") != UNIVERSAL_SCHEMA_TAG:
            raise UniversalAssetModelError(
                f"document.schema: must be {UNIVERSAL_SCHEMA_TAG!r}"
            )
        source_label = document.get("source_label", "unspecified")
        if not isinstance(source_label, str) or not source_label or len(
            source_label
        ) > MAX_SOURCE_LABEL_CHARS:
            raise UniversalAssetModelError(
                f"document.source_label: must be a non-empty string of at most "
                f"{MAX_SOURCE_LABEL_CHARS} characters"
            )
        if "generated_at" in document:
            validate_rfc3339(document["generated_at"], "document.generated_at")
        assets_raw = document.get("assets")
        if not isinstance(assets_raw, list):
            raise UniversalAssetModelError("document.assets: must be a list")
        if len(assets_raw) > MAX_ASSETS:
            raise UniversalAssetModelError(
                f"document.assets: at most {MAX_ASSETS} assets per document"
            )
        assets = tuple(
            CanonicalAsset.from_dict(item, index, source_label)
            for index, item in enumerate(assets_raw)
        )
        _reject_duplicate_asset_ids(assets)
        _validate_relationship_graph(assets)
        paths = _communication_paths_from_document(document, assets)
        return cls(assets=assets, source_label=source_label, communication_paths=paths)


def _validate_collection_paths(
    assets: tuple[CanonicalAsset, ...], paths: tuple[Any, ...]
) -> tuple[Any, ...]:
    """Validate collection-level path invariants (duplicate ids, endpoints)."""
    known_ids = {asset.asset_id for asset in assets}
    seen_path_ids: set[str] = set()
    for path in paths:
        if path.path_id in seen_path_ids:
            raise UniversalAssetModelError(
                f"duplicate communication path id {path.path_id!r}: path identity "
                "is ambiguous"
            )
        seen_path_ids.add(path.path_id)
        for endpoint in (path.source_asset_id, path.destination_asset_id):
            if endpoint not in known_ids:
                raise UniversalAssetModelError(
                    f"communication path {path.path_id!r}: endpoint {endpoint!r} "
                    "is not an asset in this document"
                )
    return paths


def _communication_paths_from_document(
    document: dict[str, Any], assets: tuple[CanonicalAsset, ...]
) -> tuple[Any, ...]:
    """Parse and validate the communication-path block of a document.

    Imported lazily so the core keeps no import cycle with the paths
    module (which imports core constants and FieldProvenance).
    """
    from engine.assets.paths import MAX_PATHS_PER_DOCUMENT, CommunicationPath

    raw = document.get("communication_paths", [])
    if not isinstance(raw, list):
        raise UniversalAssetModelError("document.communication_paths: must be a list")
    if len(raw) > MAX_PATHS_PER_DOCUMENT:
        raise UniversalAssetModelError(
            f"document.communication_paths: at most {MAX_PATHS_PER_DOCUMENT} paths"
        )
    paths = tuple(
        CommunicationPath.from_dict(item, f"communication_paths[{index}]")
        for index, item in enumerate(raw)
    )
    known_ids = {asset.asset_id for asset in assets}
    seen_path_ids: set[str] = set()
    for path in paths:
        if path.path_id in seen_path_ids:
            raise UniversalAssetModelError(
                f"duplicate communication path id {path.path_id!r}: path identity "
                "is ambiguous"
            )
        seen_path_ids.add(path.path_id)
        for endpoint in (path.source_asset_id, path.destination_asset_id):
            if endpoint not in known_ids:
                raise UniversalAssetModelError(
                    f"communication path {path.path_id!r}: endpoint {endpoint!r} "
                    "is not an asset in this document"
                )
    return paths


def _reject_duplicate_asset_ids(assets: tuple[CanonicalAsset, ...]) -> None:
    """Duplicate asset ids are ambiguous identity: fail closed, never merge."""
    seen_ids: set[str] = set()
    for asset in assets:
        if asset.asset_id in seen_ids:
            raise UniversalAssetModelError(
                f"duplicate asset id {asset.asset_id!r}: identity is ambiguous and "
                "the universal model fails closed instead of merging"
            )
        seen_ids.add(asset.asset_id)


def _validate_relationship_graph(assets: tuple[CanonicalAsset, ...]) -> None:
    """Resolve endpoints, bound edges and reject cycles per relationship type.

    DAG semantics are evaluated **per relationship type**: the types in
    ``DAG_RELATIONSHIP_TYPES`` describe different hierarchies (containment,
    runtime placement, functional dependency, management), and a cycle in
    one hierarchy is meaningless evidence about another. A document is
    rejected only when one single relationship type contains a directed
    cycle of its own edges — e.g. ``A contains B contains A``. Semantically
    inverse pairs across types (``contains`` + ``component_of``,
    ``runs_on`` + ``hosts``) do NOT compose into a cycle, mirroring how the
    twin model keeps depends_on/feedback_dependencies semantics separate
    from network adjacency. ``feedback_dependency`` is excluded entirely:
    declared process feedback may legitimately cycle.
    """
    known_ids = {asset.asset_id for asset in assets}
    edge_count = 0
    edges_by_type: dict[str, list[tuple[str, str]]] = {}
    for asset in assets:
        for relationship in asset.relationships:
            if relationship.target_asset_id not in known_ids:
                raise UniversalAssetModelError(
                    f"asset {asset.asset_id!r}: relationship target "
                    f"{relationship.target_asset_id!r} is not in this document"
                )
            edge_count += 1
            if relationship.type in DAG_RELATIONSHIP_TYPES:
                edges_by_type.setdefault(relationship.type, []).append(
                    (asset.asset_id, relationship.target_asset_id)
                )
    if edge_count > MAX_RELATIONSHIP_EDGES:
        raise UniversalAssetModelError(
            f"document: at most {MAX_RELATIONSHIP_EDGES} relationship edges"
        )
    for relationship_type, dag_edges in sorted(edges_by_type.items()):
        cycle = _find_cycle(dag_edges)
        if cycle is not None:
            raise UniversalAssetModelError(
                f"document: {relationship_type} relationship cycle detected: "
                + " -> ".join(cycle)
            )


def load_universal_assets_text(text: str) -> UniversalAssetCollection:
    """Parse and validate an interchange document from text (fail-closed).

    Every input-shaped rejection surfaces as :class:`UniversalAssetModelError`
    (never a bare ``ValueError``), so callers can catch one exception type.
    """
    if len(text.encode("utf-8", errors="replace")) > _MAX_BYTES:
        raise UniversalAssetModelError(
            f"document exceeds the {_MAX_BYTES}-byte input cap"
        )
    try:
        _reject_deep_nesting(text)
        document = json.loads(text, object_pairs_hook=_reject_duplicate_json_keys)
    except json.JSONDecodeError as exc:
        raise UniversalAssetModelError(f"malformed JSON: {exc}") from exc
    except ValueError as exc:
        raise UniversalAssetModelError(str(exc)) from exc
    return UniversalAssetCollection.from_document(document)


def load_universal_assets(path: str | Path) -> UniversalAssetCollection:
    """Load an interchange document from a local regular file.

    Uses the hardened regular-file reader (no symlinks, FIFOs or devices;
    byte cap enforced on actual bytes read, not on path metadata).
    """
    file_path = Path(path)
    try:
        payload = read_regular_file_bytes(
            file_path, max_bytes=_MAX_BYTES, label="universal asset document"
        )
    except ValueError as exc:
        raise UniversalAssetModelError(str(exc)) from exc
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UniversalAssetModelError(
            f"universal asset document is not valid UTF-8: {exc}"
        ) from exc
    return load_universal_assets_text(text)


__all__ = [
    "ASSET_KINDS",
    "COMPONENT_KINDS",
    "DAG_RELATIONSHIP_TYPES",
    "FIELD_STATUS_VALUES",
    "FieldValue",
    "FieldProvenance",
    "IDENTIFIER_EXACTNESS",
    "IDENTIFIER_TYPES",
    "IDENTITY_FIELDS",
    "Interface",
    "KIND_CLASS",
    "LOGICAL_KINDS",
    "MAX_ASSETS",
    "PHYSICAL_KINDS",
    "PLACEHOLDERS",
    "ProfileRef",
    "RELATIONSHIP_TYPES",
    "Relationship",
    "UNIVERSAL_SCHEMA_TAG",
    "CanonicalAsset",
    "Identifier",
    "UniversalAssetCollection",
    "UniversalAssetModelError",
    "canonical_uid",
    "load_universal_assets",
    "load_universal_assets_text",
    "usable_text",
    "validate_rfc3339",
]
