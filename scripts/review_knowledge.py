"""Independent, deterministic review gates for the OT/ICS knowledge corpus.

This tool verifies repository-internal structure and consistency. It cannot prove
that a vendor statement is true or that a web page has not changed; those checks
belong to the source-review agents and must retain evidence in each record.
"""
from __future__ import annotations

import argparse
import json
import os
import re
from dataclasses import asdict, dataclass
from datetime import date
from fnmatch import fnmatchcase
from itertools import combinations
from pathlib import Path
from typing import Any, Mapping, cast

import yaml

from engine.strict_yaml import load_yaml_text
from scripts.os_lifecycle import validate_os_lifecycle

ROOT = Path(os.path.abspath(__file__)).parents[1]
DEFAULT_ROOT = ROOT.resolve()
KB_DIR = ROOT / "knowledge"
INTEL_DIR = KB_DIR / "intelligence"

from engine.applicability import (  # noqa: E402
    row_affected_version_scope,
    version_scopes_comparable,
    version_scopes_disjoint,
)
from engine.cve_matrix import (  # noqa: E402
    SUPPORTED_VERSION_SCHEMES,
    VERSION_FIELD_VALUES,
    VERSION_RANGE_KEYS,
    NormalizedProductRow,
    normalize_product_row,
)
from engine.cve_policy import (  # noqa: E402
    RECOGNIZED_REVIEW_STATUSES,
    automatic_applicability_review_errors,
    row_evidence_review_errors,
)
from engine.kb import KBError, KnowledgeBase  # noqa: E402
from engine.predicates import PREDICATE_KEYS, PredicateError, parse_query  # noqa: E402
from twin.models import ASSET_TYPES, KNOWN_ATTRIBUTES  # noqa: E402

CVE_RE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,}$")

# CVSS v4.0 metric order and values from the FIRST specification. Safety (S)
# is supplemental; MSI:S/MSA:S are environmental safety-impact values.
_CVSS_V4_METRIC_VALUES = {
    "AV": {"N", "A", "L", "P"},
    "AC": {"L", "H"},
    "AT": {"N", "P"},
    "PR": {"N", "L", "H"},
    "UI": {"N", "P", "A"},
    "VC": {"H", "L", "N"},
    "VI": {"H", "L", "N"},
    "VA": {"H", "L", "N"},
    "SC": {"H", "L", "N"},
    "SI": {"H", "L", "N"},
    "SA": {"H", "L", "N"},
    "E": {"X", "A", "P", "U"},
    "CR": {"X", "H", "M", "L"},
    "IR": {"X", "H", "M", "L"},
    "AR": {"X", "H", "M", "L"},
    "MAV": {"X", "N", "A", "L", "P"},
    "MAC": {"X", "L", "H"},
    "MAT": {"X", "N", "P"},
    "MPR": {"X", "N", "L", "H"},
    "MUI": {"X", "N", "P", "A"},
    "MVC": {"X", "N", "L", "H"},
    "MVI": {"X", "N", "L", "H"},
    "MVA": {"X", "N", "L", "H"},
    "MSC": {"X", "N", "L", "H"},
    "MSI": {"X", "N", "L", "H", "S"},
    "MSA": {"X", "N", "L", "H", "S"},
    "S": {"X", "N", "P"},
    "AU": {"X", "N", "Y"},
    "R": {"X", "A", "U", "I"},
    "V": {"X", "D", "C"},
    "RE": {"X", "L", "M", "H"},
    "U": {"X", "Clear", "Green", "Amber", "Red"},
}
_CVSS_V4_METRIC_ORDER = tuple(_CVSS_V4_METRIC_VALUES)
_CVSS_V4_BASE_METRICS = frozenset(
    {"AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA"}
)


def _cvss_v4_vector_errors(vector: Any) -> list[str]:
    """Validate CVSS v4.0 syntax/order without recomputing its published score."""
    if not isinstance(vector, str) or not vector:
        return ["vector must be a non-empty string"]
    parts = vector.split("/")
    if not parts or parts[0] != "CVSS:4.0":
        return ["vector must start with CVSS:4.0/"]

    errors: list[str] = []
    seen: set[str] = set()
    last_position = -1
    for component in parts[1:]:
        if not component or component.count(":") != 1:
            errors.append(f"invalid metric component {component!r}")
            continue
        metric, value = component.split(":", 1)
        if metric not in _CVSS_V4_METRIC_VALUES:
            errors.append(f"unknown CVSS v4.0 metric {metric!r}")
            continue
        if metric in seen:
            errors.append(f"duplicate CVSS v4.0 metric {metric}")
            continue
        seen.add(metric)
        position = _CVSS_V4_METRIC_ORDER.index(metric)
        if position < last_position:
            errors.append(f"CVSS v4.0 metric {metric} is out of order")
        last_position = max(last_position, position)
        if value not in _CVSS_V4_METRIC_VALUES[metric]:
            errors.append(f"invalid value {value!r} for CVSS v4.0 metric {metric}")

    missing = [metric for metric in _CVSS_V4_METRIC_ORDER
               if metric in _CVSS_V4_BASE_METRICS and metric not in seen]
    if missing:
        errors.append(f"missing mandatory CVSS v4.0 base metrics: {', '.join(missing)}")
    return errors


ALLOWED_VULN_KINDS = {"protocol", "configuration", "lifecycle"}
ALLOWED_SEVERITIES = {"info", "low", "medium", "high", "critical"}
ALLOWED_CONFIDENCE = {"high", "medium", "low"}
ALLOWED_REVIEW_STATES = set(RECOGNIZED_REVIEW_STATUSES)

# MITRE ATT&CK Software/ICS identifiers reviewed against the upstream
# software pages for malware profiles currently curated in this corpus.
# Unknown IDs fail closed and require explicit source review before use.
_ATTACK_SOFTWARE_IDENTITIES = {
    "S0029": ("PsExec", ()),
    "S0089": ("BlackEnergy", ("BlackEnergy2", "BlackEnergy3")),
    "S0093": ("Backdoor.Oldrea", ("Havex", "Energetic Bear", "Crouching Yeti")),
    "S0603": ("Stuxnet", ("Operation Olympic Games",)),
    "S0604": ("Industroyer", ("CrashOverride",)),
    "S1157": ("Fuxnet", ()),
    "S1165": ("FrostyGoop", ()),
    "S0608": ("Conficker", ()),
    "S0609": ("TRITON", ("TRISIS", "HatMan")),
    "S1009": ("Triton", ("TRITON", "TRISIS", "HatMan")),
}
_DEPRECATED_ATTACK_SOFTWARE_IDS = {"S0609"}
_ATTACK_SOFTWARE_URL = re.compile(
    r"https://attack\.mitre\.org/software/(?P<software_id>S[0-9]{4})/?",
    re.IGNORECASE,
)
_ATTACK_SOFTWARE_LABEL = re.compile(
    r"Software\s+(?P<software_id>S[0-9]{4})\s*\((?P<name>[^)]+)\)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class Finding:
    reviewer: str
    level: str
    code: str
    path: str
    message: str


def _finding(out: list[Finding], reviewer: str, level: str, code: str,
             path: Path | str, message: str) -> None:
    try:
        label = str(Path(path).relative_to(ROOT))
    except (ValueError, TypeError):
        label = str(path)
    out.append(Finding(reviewer, level, code, label, message))


def _read_yaml(path: Path, out: list[Finding]) -> dict[str, Any] | None:
    try:
        obj = load_yaml_text(path.read_text(encoding="utf-8"), source=str(path))
    except (OSError, yaml.YAMLError, ValueError) as exc:
        _finding(out, "cross-reference", "ERROR", "YAML_PARSE", path, str(exc))
        return None
    if not isinstance(obj, dict):
        _finding(out, "cross-reference", "ERROR", "YAML_ROOT", path,
                 "YAML root must be a mapping.")
        return None
    return obj


def _date_ok(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = date.fromisoformat(value)
    except ValueError:
        return False
    return parsed.isoformat() == value


def _as_strings(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value]
    return [str(value)]


def _validate_query(query: Any, location: str, out: list[Finding], path: Path) -> None:
    try:
        parsed = parse_query(query, location)
    except PredicateError as exc:
        _finding(out, "cross-reference", "ERROR", "PREDICATE_SCHEMA", path, str(exc))
        return
    if "unknown" in parsed.service_auths:
        _finding(
            out,
            "technical-consistency",
            "ERROR",
            "UNKNOWN_AUTH_AS_POSITIVE",
            path,
            f"{location}: service_auth=unknown must not activate an intelligence predicate; "
            "model unknown evidence separately from confirmed authentication states.",
        )
    invalid_types = sorted(set(parsed.types) - set(ASSET_TYPES))
    if invalid_types:
        _finding(out, "cross-reference", "ERROR", "UNKNOWN_ASSET_TYPE", path,
                 f"{location}: unsupported asset types: {invalid_types}")
    invalid_attrs = sorted(set(parsed.attributes) - set(KNOWN_ATTRIBUTES))
    if invalid_attrs:
        _finding(out, "cross-reference", "ERROR", "UNKNOWN_ASSET_ATTRIBUTE", path,
                 f"{location}: unsupported risk attributes: {invalid_attrs}")


def _validate_predicates(items: Any, location: str, out: list[Finding], path: Path) -> None:
    if items is None:
        return
    if not isinstance(items, list):
        _finding(out, "cross-reference", "ERROR", "PREDICATE_LIST", path,
                 f"{location} must be a list.")
        return
    for index, item in enumerate(items):
        label = f"{location}[{index}]"
        if not isinstance(item, dict) or len(item) != 1:
            _finding(out, "cross-reference", "ERROR", "PREDICATE_ITEM", path,
                     f"{label} must be a single-key mapping.")
            continue
        keys = set(item)
        if not keys <= PREDICATE_KEYS or len(keys) != 1:
            _finding(out, "cross-reference", "ERROR", "PREDICATE_OPERATOR", path,
                     f"{label} must use one of {sorted(PREDICATE_KEYS)}.")
            continue
        op = next(iter(keys))
        if op == "any_asset":
            _validate_query(item[op], f"{label}.any_asset", out, path)
        elif op == "all_asset":
            queries = item[op]
            if not isinstance(queries, list) or not queries:
                _finding(out, "cross-reference", "ERROR", "ALL_ASSET_SHAPE", path,
                         f"{label}.all_asset must be a non-empty list of asset queries.")
                continue
            for qindex, query in enumerate(queries):
                _validate_query(query, f"{label}.all_asset[{qindex}]", out, path)
        else:
            alternatives = item[op]
            if not isinstance(alternatives, list) or not alternatives:
                _finding(out, "cross-reference", "ERROR", "ANY_OF_SHAPE", path,
                         f"{label}.any_of must be a non-empty list.")
                continue
            for aindex, alternative in enumerate(alternatives):
                alabel = f"{label}.any_of[{aindex}]"
                if not isinstance(alternative, dict) or len(alternative) != 1:
                    _finding(out, "cross-reference", "ERROR", "ANY_OF_ITEM", path,
                             f"{alabel} must be a single-key mapping.")
                    continue
                aop = next(iter(alternative))
                if aop == "any_asset":
                    _validate_query(alternative[aop], f"{alabel}.any_asset", out, path)
                elif aop == "all_asset":
                    queries = alternative[aop]
                    if not isinstance(queries, list) or not queries:
                        _finding(out, "cross-reference", "ERROR", "ANY_OF_ALL_ASSET", path,
                                 f"{alabel}.all_asset must be a non-empty list.")
                    else:
                        for qindex, query in enumerate(queries):
                            _validate_query(query, f"{alabel}.all_asset[{qindex}]", out, path)
                else:
                    _finding(out, "cross-reference", "ERROR", "ANY_OF_OPERATOR", path,
                             f"{alabel} uses unsupported operator {aop!r}.")


def _source_reviewer(out: list[Finding]) -> dict[str, Any]:
    path = INTEL_DIR / "sources.yaml"
    data = _read_yaml(path, out)
    if data is None:
        return {}
    source_entries = data.get("sources")
    if not isinstance(source_entries, list) or not source_entries:
        _finding(out, "source-verifier", "ERROR", "SOURCE_REGISTRY_EMPTY", path,
                 "Source registry must contain source records.")
        return {}
    registry: dict[str, Any] = {}
    for index, item in enumerate(source_entries):
        label = f"sources[{index}]"
        if not isinstance(item, dict):
            _finding(out, "source-verifier", "ERROR", "SOURCE_RECORD", path,
                     f"{label} must be a mapping.")
            continue
        sid, url = item.get("id"), item.get("url")
        if not isinstance(sid, str) or not sid.strip():
            _finding(out, "source-verifier", "ERROR", "SOURCE_ID", path,
                     f"{label} has no source id.")
            continue
        if sid in registry:
            _finding(out, "source-verifier", "ERROR", "SOURCE_DUPLICATE", path,
                     f"Duplicate source id {sid!r}.")
        registry[sid] = item
        if not isinstance(url, str) or not url.startswith("https://"):
            _finding(out, "source-verifier", "ERROR", "SOURCE_URL", path,
                     f"{sid}: source URL must use HTTPS.")
        if not item.get("organization") or not item.get("type"):
            _finding(out, "source-verifier", "ERROR", "SOURCE_PROVENANCE", path,
                     f"{sid}: organization and source type are required.")
    return registry


def _identity_selectors_compatible(
    left: Mapping[str, Any], right: Mapping[str, Any]
) -> bool | None:
    """Decide whether two affected-product rows can match the same asset.

    Mirrors the runtime selector precedence: product_prefix takes precedence
    over the descriptive product label when both are present. Additional
    identity discriminators are compared when their intersection can be
    proved; unsupported pattern intersections return None rather than
    inventing compatibility or disjointness.
    """
    unprovable = object()

    left_vendor, right_vendor = left.get("vendor"), right.get("vendor")
    if (
        not isinstance(left_vendor, str) or not left_vendor.strip()
        or not isinstance(right_vendor, str) or not right_vendor.strip()
    ):
        return None
    if left_vendor.strip().casefold() != right_vendor.strip().casefold():
        return False

    def selector(row: Mapping[str, Any]) -> tuple[str, str] | None | object:
        prefix = row.get("product_prefix")
        if prefix is not None and prefix != "":
            if not isinstance(prefix, str) or not prefix.strip():
                return unprovable
            return ("prefix", prefix.strip().casefold())
        product = row.get("product")
        if product is None:
            return None
        if not isinstance(product, str) or not product.strip():
            return unprovable
        return ("exact", product.strip().casefold())

    left_sel, right_sel = selector(left), selector(right)
    if left_sel is unprovable or right_sel is unprovable:
        return None
    if left_sel is None or right_sel is None:
        return None
    left_kind, left_value = cast(tuple[str, str], left_sel)
    right_kind, right_value = cast(tuple[str, str], right_sel)
    if left_kind == "exact" and right_kind == "exact":
        if left_value != right_value:
            return False
    elif left_kind == "prefix" and right_kind == "prefix":
        if not (left_value.startswith(right_value) or right_value.startswith(left_value)):
            return False
    else:
        exact, prefix = (
            (left_value, right_value) if left_kind == "exact" else (right_value, left_value)
        )
        if not exact.startswith(prefix):
            return False

    def string_constraint(row: Mapping[str, Any], field: str) -> str | None | object:
        if field not in row or row[field] is None:
            return None
        value = row[field]
        if not isinstance(value, str) or not value.strip():
            return unprovable
        return value.strip().casefold()

    left_hw = string_constraint(left, "hardware_revision")
    right_hw = string_constraint(right, "hardware_revision")
    if left_hw is unprovable or right_hw is unprovable:
        return None
    if left_hw is not None and right_hw is not None and left_hw != right_hw:
        return False

    def allowed_values(
        row: Mapping[str, Any], single_key: str, list_key: str
    ) -> set[str] | None | object:
        allowed: set[str] | None = None
        single = row.get(single_key)
        if single is not None:
            if not isinstance(single, str) or not single.strip():
                return unprovable
            allowed = {single.strip().casefold()}
        listed = row.get(list_key)
        if listed is not None:
            values = [listed] if isinstance(listed, str) else listed
            if (
                not isinstance(values, (list, tuple)) or not values
                or any(not isinstance(value, str) or not value.strip() for value in values)
            ):
                return unprovable
            normalized = {value.strip().casefold() for value in values}
            allowed = normalized if allowed is None else allowed & normalized
        return allowed

    left_models = allowed_values(left, "model", "models")
    right_models = allowed_values(right, "model", "models")
    if left_models is unprovable or right_models is unprovable:
        return None
    if (left_models is not None and not left_models) or (
        right_models is not None and not right_models
    ):
        return False
    if (
        left_models is not None and right_models is not None
        and not cast(set[str], left_models).intersection(cast(set[str], right_models))
    ):
        return False

    def catalog_constraint(
        row: Mapping[str, Any]
    ) -> tuple[str, set[str]] | None | object:
        exact = row.get("catalog_numbers")
        patterns = row.get("catalog_number_patterns")
        exact_values: set[str] | None = None
        pattern_values: set[str] | None = None
        if exact is not None:
            values = [exact] if isinstance(exact, str) else exact
            if (
                not isinstance(values, (list, tuple)) or not values
                or any(not isinstance(value, str) or not value.strip() for value in values)
            ):
                return unprovable
            exact_values = {value.strip().casefold() for value in values}
        if patterns is not None:
            values = [patterns] if isinstance(patterns, str) else patterns
            if (
                not isinstance(values, (list, tuple)) or not values
                or any(not isinstance(value, str) or not value.strip() for value in values)
            ):
                return unprovable
            pattern_values = {value.strip().casefold() for value in values}
        if exact_values is not None:
            if pattern_values is not None:
                exact_values = {
                    value for value in exact_values
                    if any(fnmatchcase(value, pattern) for pattern in pattern_values)
                }
            return ("exact", exact_values)
        if pattern_values is not None:
            return ("patterns", pattern_values)
        return None

    left_catalog, right_catalog = catalog_constraint(left), catalog_constraint(right)
    if left_catalog is unprovable or right_catalog is unprovable:
        return None
    if left_catalog is not None and cast(tuple[str, set[str]], left_catalog)[0] == "exact" and not cast(tuple[str, set[str]], left_catalog)[1]:
        return False
    if right_catalog is not None and cast(tuple[str, set[str]], right_catalog)[0] == "exact" and not cast(tuple[str, set[str]], right_catalog)[1]:
        return False
    if left_catalog is not None and right_catalog is not None:
        left_kind, left_values = cast(tuple[str, set[str]], left_catalog)
        right_kind, right_values = cast(tuple[str, set[str]], right_catalog)
        if left_kind == "exact" and right_kind == "exact":
            if not left_values.intersection(right_values):
                return False
        elif left_kind == "exact":
            if not any(
                fnmatchcase(value, pattern)
                for value in left_values for pattern in right_values
            ):
                return False
        elif right_kind == "exact":
            if not any(
                fnmatchcase(value, pattern)
                for value in right_values for pattern in left_values
            ):
                return False
        elif left_values == right_values:
            pass
        else:
            # The intersection of two different glob languages is not
            # established here; a WARNING would be speculative.
            return None

    return True


def _review_row_scope_overlaps(
    out: list[Finding],
    path: Path,
    cve_id: str,
    rows: list[tuple[int, Mapping[str, Any], NormalizedProductRow]],
) -> None:
    """LAB-5 follow-up: flag identity-compatible rows with overlapping scopes.

    Two rows that can match the same asset and whose proven affected-version
    scopes intersect make the record internally inconsistent about where
    affectedness ends: for versions inside one row but outside the other the
    engine can only fail closed to UNKNOWN. Disjoint branch rows (the vendor
    matrix pattern: one prefix row per legacy range plus exact per-line rows)
    are correct and never flagged. Diagnosis is deterministic - proven scopes
    only, conservative identity compatibility - and runs at WARNING level so
    it surfaces curation work without blocking on vendor judgments.
    """
    for (i_index, i_row, i_norm), (j_index, j_row, j_norm) in combinations(rows, 2):
        if i_norm.rejected or j_norm.rejected:
            continue
        compatible = _identity_selectors_compatible(i_row, j_row)
        if not compatible:
            continue
        i_scope = row_affected_version_scope(i_norm)
        j_scope = row_affected_version_scope(j_norm)
        if i_scope is None or j_scope is None:
            continue
        if not version_scopes_comparable(i_scope, j_scope):
            continue
        if version_scopes_disjoint(i_scope, j_scope):
            continue

        def _format(scope: Any) -> str:
            lower = "*" if scope.lower is None else ("[" if scope.lower[1] else "(") + ".".join(str(p) for p in scope.lower[0])
            upper = "*" if scope.upper is None else (".".join(str(p) for p in scope.upper[0]) + ("]" if scope.upper[1] else ")"))
            return f"{lower}, {upper}"

        _finding(out, "product-applicability", "WARNING", "CVE_ROW_SCOPE_OVERLAP", path,
                 f"{cve_id}: affected_products[{i_index}] and affected_products[{j_index}] "
                 f"can match the same asset and their affected version scopes overlap "
                 f"({_format(i_scope)} vs {_format(j_scope)}); the conflict gate fails "
                 f"closed to UNKNOWN for versions inside one row but outside the other. "
                 f"Make the rows disjoint per version branch or merge them.")


def _review_cve_records(out: list[Finding], source_registry: dict[str, Any]) -> set[str]:
    known_ids: set[str] = set()
    posture_claims: dict[str, list[str]] = {}
    folder = INTEL_DIR / "vulnerabilities"
    for path in sorted(folder.glob("CVE-*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        cve_id = record.get("cve_id")
        if not isinstance(cve_id, str) or not CVE_RE.fullmatch(cve_id):
            _finding(out, "source-verifier", "ERROR", "CVE_ID", path,
                     "cve_id must use canonical CVE-YYYY-NNNN format.")
            continue
        if path.stem != cve_id:
            _finding(out, "source-verifier", "ERROR", "CVE_FILENAME", path,
                     f"Filename {path.stem!r} does not match cve_id {cve_id!r}.")
        if cve_id in known_ids:
            _finding(out, "source-verifier", "ERROR", "CVE_DUPLICATE", path,
                     f"Duplicate intelligence record for {cve_id}.")
        known_ids.add(cve_id)

        for required in ("title", "reviewed_at", "summary", "mitigations", "references"):
            if not record.get(required):
                _finding(out, "source-verifier", "ERROR", "CVE_REQUIRED_FIELD", path,
                         f"{cve_id}: missing {required}.")
        if not _date_ok(record.get("reviewed_at")):
            _finding(out, "source-verifier", "ERROR", "REVIEW_DATE", path,
                     f"{cve_id}: reviewed_at must be YYYY-MM-DD.")
        references = record.get("references")
        if not isinstance(references, list) or not references:
            _finding(out, "source-verifier", "ERROR", "CVE_REFERENCES", path,
                     f"{cve_id}: at least one source URL is required.")
        elif any(not isinstance(url, str) or not url.startswith("https://") for url in references):
            _finding(out, "source-verifier", "ERROR", "CVE_REFERENCE_HTTPS", path,
                     f"{cve_id}: every reference must be an HTTPS URL.")

        source_ids = record.get("source_ids")
        if not isinstance(source_ids, list) or not source_ids:
            _finding(out, "source-verifier", "ERROR", "CVE_SOURCE_IDS", path,
                     f"{cve_id}: add source_ids linking the record to sources.yaml.")
        else:
            for sid in source_ids:
                if not isinstance(sid, str) or sid not in source_registry:
                    _finding(out, "source-verifier", "ERROR", "UNKNOWN_SOURCE_ID", path,
                             f"{cve_id}: source id {sid!r} is absent from sources.yaml.")

        affected = record.get("affected_products") or record.get("affected_product_families")
        row_norms: list[tuple[int, NormalizedProductRow]] = []
        row_entries: list[tuple[int, Mapping[str, Any], NormalizedProductRow]] = []
        if not isinstance(affected, list) or not affected:
            _finding(out, "product-applicability", "ERROR", "AFFECTED_PRODUCTS", path,
                     f"{cve_id}: affected products/families must be explicit.")
        else:
            for index, product in enumerate(affected):
                label = f"{cve_id}: affected_products[{index}]"
                if not isinstance(product, dict):
                    _finding(out, "product-applicability", "ERROR", "PRODUCT_IDENTITY", path,
                             f"{label} must be a mapping.")
                    continue
                if not product.get("vendor") or not (
                    product.get("product") or product.get("product_prefix")
                ):
                    _finding(out, "product-applicability", "ERROR", "PRODUCT_IDENTITY", path,
                             f"{label} needs vendor and product or product_prefix.")
                if not any(product.get(k) for k in (
                    "affected_versions", "versions", "version_range", "catalog_numbers",
                    "models", "model", "catalog_number_patterns", "all_versions_affected"
                )):
                    _finding(out, "product-applicability", "ERROR", "PRODUCT_VERSION_EVIDENCE", path,
                             f"{label} lacks version, model or catalog evidence.")
                for field_name in ("catalog_numbers", "catalog_number_patterns", "models"):
                    value = product.get(field_name)
                    if value is not None:
                        values = [value] if isinstance(value, str) else value
                        if not isinstance(values, list) or not values or any(
                            not isinstance(item, str) or not item.strip() for item in values
                        ):
                            _finding(out, "product-applicability", "ERROR",
                                     "PRODUCT_IDENTITY_LIST", path,
                                     f"{label}.{field_name} must be a non-empty string or list of non-empty strings.")
                if product.get("model") is not None and (
                    not isinstance(product["model"], str) or not product["model"].strip()
                ):
                    _finding(out, "product-applicability", "ERROR", "PRODUCT_MODEL", path,
                             f"{label}.model must be a non-empty string.")
                if product.get("version_field") is not None and product["version_field"] not in set(VERSION_FIELD_VALUES):
                    _finding(out, "product-applicability", "ERROR", "VERSION_FIELD", path,
                             f"{label}.version_field must be firmware or software_version.")
                if product.get("version_scheme") is not None and product["version_scheme"] not in set(SUPPORTED_VERSION_SCHEMES):
                    _finding(out, "product-applicability", "ERROR", "VERSION_SCHEME", path,
                             f"{label}.version_scheme is not a supported comparator.")
                # Canonical normalization (D-2/D-3): reject contradictory or
                # ambiguous matrices with exactly the same rules the loader,
                # comparator and promotion gates apply.
                norm = normalize_product_row(product)
                row_norms.append((index, norm))
                row_entries.append((index, product, norm))
                for issue in norm.errors:
                    _finding(out, "product-applicability", "ERROR", "PRODUCT_MATRIX",
                             path, f"{label}: {issue}.")
                version_range = product.get("version_range")
                if version_range is not None and not isinstance(version_range, dict):
                    _finding(out, "product-applicability", "ERROR", "VERSION_RANGE_SHAPE", path,
                             f"{label}.version_range must be a mapping.")
                elif isinstance(version_range, dict):
                    allowed_bounds = set(VERSION_RANGE_KEYS)
                    unknown_bounds = sorted(set(version_range) - allowed_bounds)
                    if unknown_bounds:
                        _finding(out, "product-applicability", "ERROR", "VERSION_RANGE_KEYS", path,
                                 f"{label}.version_range has unsupported keys: {unknown_bounds}.")
                    nested_field = version_range.get("version_field")
                    if nested_field is not None and nested_field not in set(VERSION_FIELD_VALUES):
                        _finding(out, "product-applicability", "ERROR", "VERSION_FIELD", path,
                                 f"{label}.version_range.version_field must be firmware or software_version.")
                    nested_scheme = version_range.get("version_scheme")
                    if nested_scheme is not None and nested_scheme not in set(SUPPORTED_VERSION_SCHEMES):
                        _finding(out, "product-applicability", "ERROR", "VERSION_SCHEME", path,
                                 f"{label}.version_range.version_scheme is not a supported comparator.")
                    all_versions = version_range.get("all_versions_affected")
                    if all_versions is not None and type(all_versions) is not bool:
                        _finding(out, "product-applicability", "ERROR", "ALL_VERSIONS_TYPE", path,
                                 f"{label}.version_range.all_versions_affected must be a boolean.")
            # LAB-5 follow-up: identity-compatible rows whose proven affected
            # scopes overlap are a curation defect (conservative UNKNOWN
            # verdicts); disjoint per-branch rows are the correct pattern.
            _review_row_scope_overlaps(out, path, cve_id, row_entries)

        mitigations = record.get("mitigations")
        if not isinstance(mitigations, list) or not mitigations:
            _finding(out, "source-verifier", "ERROR", "MITIGATIONS", path,
                     f"{cve_id}: mitigations must be a non-empty list.")
        policy = record.get("execution_policy") or record.get("assessment_policy")
        if not isinstance(policy, dict):
            _finding(out, "ot-safety", "ERROR", "EXECUTION_POLICY", path,
                     f"{cve_id}: execution_policy or assessment_policy is required.")
        elif policy.get("exploit_content_included", policy.get("payload_included")) is not False:
            _finding(out, "ot-safety", "ERROR", "EXPLOIT_CONTENT", path,
                     f"{cve_id}: embedded exploit content must be explicitly false.")
        elif policy.get("automatic_device_actions", False) is not False:
            _finding(out, "ot-safety", "ERROR", "AUTOMATIC_DEVICE_ACTIONS", path,
                     f"{cve_id}: automatic device actions must be false.")

        review = record.get("review")
        if not isinstance(review, dict):
            _finding(out, "source-verifier", "ERROR", "REVIEW_METADATA", path,
                     f"{cve_id}: review.status, review.confidence and caveats are required.")
        else:
            if review.get("status") not in ALLOWED_REVIEW_STATES:
                _finding(out, "source-verifier", "ERROR", "REVIEW_STATUS", path,
                         f"{cve_id}: review.status is missing or unsupported.")
            if review.get("confidence") not in ALLOWED_CONFIDENCE:
                _finding(out, "source-verifier", "ERROR", "REVIEW_CONFIDENCE", path,
                         f"{cve_id}: confidence must be high, medium or low.")
            caveats = review.get("caveats") or []
            if review.get("confidence") in {"medium", "low"} and not caveats:
                _finding(out, "skeptical-reviewer", "ERROR", "MISSING_CAVEATS", path,
                         f"{cve_id}: medium/low confidence must explain uncertainty.")
            if review.get("confidence") == "low":
                _finding(out, "skeptical-reviewer", "WARNING", "LOW_CONFIDENCE", path,
                         f"{cve_id}: record should remain excluded from automatic applicability decisions.")

        if (isinstance(review, dict) and review.get("confidence") != "high"
                and record.get("automatic_applicability") is True):
            _finding(out, "skeptical-reviewer", "ERROR", "UNCERTAIN_AUTO_APPLICABILITY", path,
                     f"{cve_id}: only high-confidence records may opt into automatic applicability.")
        # Shared review policy (D-1): opting into automatic applicability also
        # requires the final review state, not just high confidence.
        for code, message in automatic_applicability_review_errors(record):
            if code == "UNCERTAIN_AUTO_APPLICABILITY":
                continue  # already emitted above with the canonical wording
            _finding(out, "skeptical-reviewer", "ERROR", code, path,
                     f"{cve_id}: {message}")
        # Rev1 per-row evidence: opting in additionally requires row-level
        # source_refs on every structured row (and an explicit lower bound
        # or attestation for fixed_version-only rows).
        for code, message in row_evidence_review_errors(record, row_norms, source_registry):
            _finding(out, "skeptical-reviewer", "ERROR", code, path,
                     f"{cve_id}: {message}")
        link = record.get("knowledge_links", {})
        posture_id = link.get("posture_record") if isinstance(link, dict) else None
        if not posture_id:
            _finding(out, "cross-reference", "ERROR", "POSTURE_LINK", path,
                     f"{cve_id}: knowledge_links.posture_record is required.")
        elif isinstance(posture_id, str):
            posture_claims.setdefault(posture_id, []).append(cve_id)
            if (posture_id.startswith("VUL-CVE-")
                    and posture_id != f"VUL-{cve_id}"):
                _finding(out, "cross-reference", "ERROR", "POSTURE_ID_MISMATCH", path,
                         f"{cve_id}: CVE-specific posture id must be VUL-{cve_id}, "
                         f"not {posture_id!r}.")
            if not (KB_DIR / "vulns" / f"{posture_id}.yaml").is_file():
                _finding(out, "cross-reference", "ERROR", "POSTURE_TARGET", path,
                         f"{cve_id}: posture record {posture_id!r} does not exist.")
        else:
            _finding(out, "cross-reference", "ERROR", "POSTURE_LINK_TYPE", path,
                     f"{cve_id}: knowledge_links.posture_record must be a string.")

        scores = record.get("source_scores", {})
        if isinstance(scores, dict):
            for key, value in scores.items():
                if key.endswith(("cvss_v3_1", "cvss_v4_0")) and value is not None:
                    if (type(value) not in (int, float) or not 0.0 <= value <= 10.0):
                        _finding(out, "skeptical-reviewer", "ERROR", "CVSS_RANGE", path,
                                 f"{cve_id}: {key} must be between 0.0 and 10.0 or null.")
                    if key.endswith("_cvss_v4_0") and f"{key}_vector" not in scores:
                        _finding(
                            out, "skeptical-reviewer", "WARNING", "CVSS_V4_VECTOR_MISSING", path,
                            f"{cve_id}: {key} has no source-attributed vector; retain the exact "
                            "publisher vector when available rather than synthesizing one.",
                        )
                elif key.endswith("_cvss_v4_0_vector"):
                    for issue in _cvss_v4_vector_errors(value):
                        _finding(out, "skeptical-reviewer", "ERROR", "CVSS_V4_VECTOR", path,
                                 f"{cve_id}: {key}: {issue}.")
                    score_key = key[:-len("_vector")]
                    score = scores.get(score_key)
                    if score is None:
                        _finding(out, "skeptical-reviewer", "ERROR", "CVSS_V4_VECTOR_SCORE", path,
                                 f"{cve_id}: {key} has no corresponding numeric {score_key} score.")
        else:
            _finding(out, "skeptical-reviewer", "ERROR", "CVSS_SHAPE", path,
                     f"{cve_id}: source_scores must be a mapping.")

    # Enforce the reverse direction too: every CVE-specific posture record is
    # claimed by exactly one CVE record, and each record's id matches its filename.
    for posture_path in sorted((KB_DIR / "vulns").glob("VUL-CVE-*.yaml")):
        posture_record = _read_yaml(posture_path, out)
        if posture_record is None:
            continue
        posture_id = posture_path.stem
        if posture_record.get("id") != posture_id:
            _finding(out, "cross-reference", "ERROR", "POSTURE_ID_FILENAME", posture_path,
                     f"{posture_id}: record id must match its filename.")
        claimants = posture_claims.get(posture_id, [])
        if not claimants:
            _finding(out, "cross-reference", "ERROR", "POSTURE_ORPHAN", posture_path,
                     f"{posture_id}: no CVE record claims this CVE-specific posture record.")
        elif len(claimants) > 1:
            _finding(out, "cross-reference", "ERROR", "POSTURE_DUPLICATE_CLAIM", posture_path,
                     f"{posture_id}: claimed by multiple CVE records: {', '.join(sorted(claimants))}.")
    return known_ids



def _predicate_reviewer(out: list[Finding]) -> None:
    folders = [
        (KB_DIR / "vulns", "applicability"),
        (KB_DIR / "playbooks", "trigger"),
        (KB_DIR / "attack-techniques", "preconditions"),
    ]
    for folder, field_name in folders:
        for path in sorted(folder.glob("*.yaml")):
            record = _read_yaml(path, out)
            if record is None:
                continue
            _validate_predicates(record.get(field_name), f"{path.name}.{field_name}", out, path)
    for path in sorted((KB_DIR / "protocols").glob("*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        for index, warning in enumerate(record.get("posture_warnings", []) or []):
            _validate_predicates(
                warning.get("condition"), f"{path.name}.posture_warnings[{index}].condition",
                out, path,
            )
    for path in sorted((KB_DIR / "malware-pathology").glob("*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        for behavior in record.get("behaviors", []) or []:
            _validate_predicates(
                behavior.get("requires"), f"{path.name}.{behavior.get('id')}.requires", out, path
            )


def _protocol_reviewer(out: list[Finding], source_registry: dict[str, Any]) -> None:
    path = INTEL_DIR / "protocols.yaml"
    data = _read_yaml(path, out)
    if data is None:
        return
    if data.get("schema_version") != 1:
        _finding(out, "technical-consistency", "ERROR", "PROTOCOL_SCHEMA_VERSION", path,
                 "protocols.yaml schema_version must be 1.")
    policy = data.get("coverage_policy", {})
    if not isinstance(policy, dict) or policy.get("exhaustive_claim") is not False:
        _finding(out, "technical-consistency", "ERROR", "PROTOCOL_EXHAUSTIVENESS", path,
                 "The protocol catalog must explicitly state that it is not exhaustive.")
    if not isinstance(policy, dict) or policy.get("port_match_confirms_vulnerability") is not False:
        _finding(out, "technical-consistency", "ERROR", "PROTOCOL_PORT_INFERENCE", path,
                 "A protocol/port match must never be presented as proof of vulnerability.")
    if not isinstance(policy, dict) or policy.get("authorizes_active_testing") is not False:
        _finding(out, "ot-safety", "ERROR", "PROTOCOL_ACTIVE_TEST_AUTHORITY", path,
                 "Protocol catalog entries must not authorize active testing.")
    protocols = data.get("protocols")
    if not isinstance(protocols, list) or not protocols:
        _finding(out, "technical-consistency", "ERROR", "PROTOCOL_LIST", path,
                 "protocols must be a non-empty list.")
        return
    seen: set[str] = set()
    for index, item in enumerate(protocols):
        label = f"protocols[{index}]"
        if not isinstance(item, dict):
            _finding(out, "technical-consistency", "ERROR", "PROTOCOL_RECORD", path,
                     f"{label} must be a mapping.")
            continue
        protocol_id = item.get("id")
        if not isinstance(protocol_id, str) or not re.fullmatch(r"[A-Z0-9][A-Z0-9-]{1,63}", protocol_id):
            _finding(out, "technical-consistency", "ERROR", "PROTOCOL_ID", path,
                     f"{label}.id must be a normalized uppercase identifier.")
        elif protocol_id in seen:
            _finding(out, "technical-consistency", "ERROR", "PROTOCOL_DUPLICATE", path,
                     f"Duplicate protocol id {protocol_id}.")
        else:
            seen.add(protocol_id)
        for field in ("name", "transport", "assessment"):
            if not isinstance(item.get(field), str) or not item[field].strip():
                _finding(out, "technical-consistency", "ERROR", "PROTOCOL_REQUIRED_FIELD", path,
                         f"{protocol_id or label}: {field} must be a non-empty string.")
        reference = item.get("reference")
        if not isinstance(reference, str) or not reference.startswith("https://"):
            _finding(out, "source-verifier", "ERROR", "PROTOCOL_REFERENCE", path,
                     f"{protocol_id or label}: reference must use HTTPS.")
        source_ids = item.get("source_ids")
        if not isinstance(source_ids, list) or not source_ids:
            _finding(out, "source-verifier", "ERROR", "PROTOCOL_SOURCE_IDS", path,
                     f"{protocol_id or label}: source_ids must be a non-empty list.")
        else:
            for source_id in source_ids:
                if not isinstance(source_id, str) or source_id not in source_registry:
                    _finding(out, "source-verifier", "ERROR", "PROTOCOL_UNKNOWN_SOURCE", path,
                             f"{protocol_id or label}: unknown source id {source_id!r}.")
        ports = item.get("default_ports", [])
        if not isinstance(ports, list) or any(type(port) is not int or not 1 <= port <= 65535 for port in ports):
            _finding(out, "technical-consistency", "ERROR", "PROTOCOL_PORT_RANGE", path,
                     f"{protocol_id or label}: default_ports must contain only integer ports in 1..65535.")
        if item.get("layer") in {"ethernet_l2", "serial"} and ports:
            _finding(out, "technical-consistency", "ERROR", "PROTOCOL_LAYER_PORT_MISMATCH", path,
                     f"{protocol_id or label}: layer {item['layer']} must not claim TCP/UDP default ports.")


def _coverage_reviewer(out: list[Finding], source_registry: dict[str, Any]) -> None:
    path = INTEL_DIR / "coverage.yaml"
    data = _read_yaml(path, out)
    if data is None:
        return
    if data.get("schema_version") != 1:
        _finding(out, "technical-consistency", "ERROR", "COVERAGE_SCHEMA_VERSION", path,
                 "coverage.yaml schema_version must be 1.")
    if not _date_ok(data.get("reviewed_at")):
        _finding(out, "source-verifier", "ERROR", "COVERAGE_REVIEW_DATE", path,
                 "coverage.yaml reviewed_at must be YYYY-MM-DD.")
    if data.get("exhaustive_claim") is not False:
        _finding(out, "technical-consistency", "ERROR", "COVERAGE_EXHAUSTIVENESS", path,
                 "The catalog must explicitly avoid claiming exhaustive global coverage.")
    records = data.get("domains")
    if not isinstance(records, list) or not records:
        _finding(out, "technical-consistency", "ERROR", "COVERAGE_DOMAINS", path,
                 "domains must be a non-empty list.")
        return
    allowed_categories = {
        "operating_system", "plc_language", "logic_format",
        "control_architecture", "engineering_platform", "vendor_platform", "sector",
    }
    seen: set[str] = set()
    for index, item in enumerate(records):
        label = f"domains[{index}]"
        if not isinstance(item, dict):
            _finding(out, "technical-consistency", "ERROR", "COVERAGE_RECORD", path,
                     f"{label} must be a mapping.")
            continue
        record_id = item.get("id")
        if not isinstance(record_id, str) or not re.fullmatch(r"[A-Z0-9][A-Z0-9-]{1,63}", record_id):
            _finding(out, "technical-consistency", "ERROR", "COVERAGE_ID", path,
                     f"{label}.id must be a normalized uppercase identifier.")
        elif record_id in seen:
            _finding(out, "technical-consistency", "ERROR", "COVERAGE_DUPLICATE", path,
                     f"Duplicate coverage id {record_id}.")
        else:
            seen.add(record_id)
        for field in ("name", "scope", "reference"):
            value = item.get(field)
            if not isinstance(value, str) or not value.strip():
                _finding(out, "technical-consistency", "ERROR", "COVERAGE_REQUIRED_FIELD", path,
                         f"{record_id or label}: {field} must be a non-empty string.")
        if isinstance(item.get("reference"), str) and not item["reference"].startswith("https://"):
            _finding(out, "source-verifier", "ERROR", "COVERAGE_REFERENCE", path,
                     f"{record_id or label}: reference must use HTTPS.")
        if item.get("category") not in allowed_categories:
            _finding(out, "technical-consistency", "ERROR", "COVERAGE_CATEGORY", path,
                     f"{record_id or label}: category must be one of {sorted(allowed_categories)}.")
        if item.get("status") not in {"documented", "partial", "needs_review"}:
            _finding(out, "technical-consistency", "ERROR", "COVERAGE_STATUS", path,
                     f"{record_id or label}: status must be documented, partial or needs_review.")
        if item.get("automatic_testing") is not False:
            _finding(out, "ot-safety", "ERROR", "COVERAGE_AUTOMATIC_TESTING", path,
                     f"{record_id or label}: catalog entries must not authorize automatic testing.")
        source_ids = item.get("source_ids")
        if not isinstance(source_ids, list) or not source_ids:
            _finding(out, "source-verifier", "ERROR", "COVERAGE_SOURCE_IDS", path,
                     f"{record_id or label}: source_ids must be a non-empty list.")
        else:
            for source_id in source_ids:
                if not isinstance(source_id, str) or source_id not in source_registry:
                    _finding(out, "source-verifier", "ERROR", "COVERAGE_UNKNOWN_SOURCE", path,
                             f"{record_id or label}: unknown source id {source_id!r}.")
    found_categories = {item.get("category") for item in records if isinstance(item, dict)}
    missing_categories = allowed_categories - found_categories
    if missing_categories:
        _finding(out, "technical-consistency", "ERROR", "COVERAGE_MISSING_CATEGORY", path,
                 f"Coverage inventory is missing categories: {sorted(missing_categories)}.")


def _product_reviewer(out: list[Finding], known_cves: set[str]) -> None:
    path = INTEL_DIR / "products.yaml"
    data = _read_yaml(path, out)
    if data is None:
        return
    policy = data.get("identity_policy", {})
    required = set(policy.get("required_for_vulnerability_match", []))
    expected = {"vendor", "product_family", "exact_model_or_catalog_number",
                "firmware_or_software_version"}
    if not expected <= required:
        _finding(out, "product-applicability", "ERROR", "PRODUCT_IDENTITY_POLICY", path,
                 f"required_for_vulnerability_match must include {sorted(expected)}.")
    for index, family in enumerate(data.get("families", []) or []):
        location = f"families[{index}]"
        if not family.get("vendor") or not family.get("products") or not family.get("identity_fields"):
            _finding(out, "product-applicability", "ERROR", "PRODUCT_FAMILY_FIELDS", path,
                     f"{location} must identify vendor, products and identity_fields.")
        for cve in family.get("advisories", []) or []:
            if cve not in known_cves:
                _finding(out, "cross-reference", "WARNING", "PRODUCT_CVE_NOT_CURATED", path,
                         f"{location} references {cve}, not yet represented as a curated CVE record.")


def _review_technology_taxonomy_header(
    out: list[Finding], path: Path, data: dict[str, Any]
) -> None:
    if type(data.get("schema_version")) is not int or data["schema_version"] != 1:
        _finding(out, "technical-consistency", "ERROR", "TECH_DOMAIN_SCHEMA_VERSION", path,
                 "schema_version must be the integer 1.")
    if not _date_ok(data.get("reviewed_at")):
        _finding(out, "source-verifier", "ERROR", "TECH_DOMAIN_REVIEW_DATE", path,
                 "reviewed_at must be YYYY-MM-DD.")
    _review_technology_taxonomy_policy(out, path, data.get("policy"))


def _review_technology_taxonomy_policy(
    out: list[Finding], path: Path, policy: Any
) -> None:
    if not isinstance(policy, dict) or policy.get("descriptive_only") is not True:
        _finding(out, "ot-safety", "ERROR", "TECH_DOMAIN_DESCRIPTIVE_POLICY", path,
                 "policy.descriptive_only must be true.")
        return
    for field in (
        "automatic_product_matching", "automatic_vulnerability_matching",
        "automatic_technique_applicability", "automatic_testing",
        "assessment_authorization", "asset_identity_evidence",
    ):
        if policy.get(field) is not False:
            _finding(out, "ot-safety", "ERROR", "TECH_DOMAIN_AUTHORITY_POLICY", path,
                     f"policy.{field} must be false.")
    rules = policy.get("rules")
    if not isinstance(rules, list) or not rules or any(
        not isinstance(rule, str) or not rule.strip() for rule in rules
    ):
        _finding(out, "ot-safety", "ERROR", "TECH_DOMAIN_POLICY_RULES", path,
                 "policy.rules must be a non-empty list of explanatory strings.")


def _technology_family_ids(out: list[Finding]) -> set[str]:
    product_path = INTEL_DIR / "products.yaml"
    product_data = _read_yaml(product_path, out)
    if product_data is None:
        return set()
    families = product_data.get("families")
    if not isinstance(families, list):
        _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_PRODUCT_CATALOG", product_path,
                 "families must be a list.")
        return set()
    return _collect_technology_family_ids(families, product_path, out)


def _collect_technology_family_ids(
    families: list[Any], path: Path, out: list[Finding]
) -> set[str]:
    family_ids: set[str] = set()
    for index, family in enumerate(families):
        family_id = family.get("id") if isinstance(family, dict) else None
        if not isinstance(family_id, str) or not re.fullmatch(
            r"[A-Za-z][A-Za-z0-9-]{1,63}", family_id
        ):
            _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_PRODUCT_ID", path,
                     f"families[{index}].id must be a normalized identifier.")
        elif family_id in family_ids:
            _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_DUPLICATE_PRODUCT_ID", path,
                     f"Duplicate product-family id {family_id}.")
        else:
            family_ids.add(family_id)
    return family_ids


def _review_technology_domain_record(
    out: list[Finding], record: Any, index: int, path: Path,
    source_registry: dict[str, Any], family_ids: set[str],
    seen: dict[str, dict[str, Any]],
) -> None:
    label = f"domains[{index}]"
    if not isinstance(record, dict):
        _finding(out, "technical-consistency", "ERROR", "TECH_DOMAIN_RECORD", path,
                 f"{label} must be a mapping.")
        return
    domain_id = _review_technology_domain_identity(out, record, label, path, seen)
    display = domain_id or label
    _review_technology_domain_text(out, record, domain_id, path)
    _review_technology_domain_parent(out, record, display, path)
    _review_technology_domain_sources(out, record, display, source_registry, path)
    _review_technology_domain_products(out, record, display, family_ids, path)


def _review_technology_domain_identity(
    out: list[Finding], record: dict[str, Any], label: str, path: Path,
    seen: dict[str, dict[str, Any]],
) -> str | None:
    domain_id = record.get("id")
    if not isinstance(domain_id, str) or not re.fullmatch(
        r"[A-Z][A-Z0-9-]{1,63}", domain_id
    ):
        _finding(out, "technical-consistency", "ERROR", "TECH_DOMAIN_ID", path,
                 f"{label}.id must be a normalized uppercase identifier.")
        return None
    if domain_id in seen:
        _finding(out, "technical-consistency", "ERROR", "TECH_DOMAIN_DUPLICATE_ID", path,
                 f"Duplicate technology-domain id {domain_id}.")
    else:
        seen[domain_id] = record
    return domain_id


def _review_technology_domain_text(
    out: list[Finding], record: dict[str, Any], domain_id: str | None, path: Path
) -> None:
    if domain_id is None:
        return
    for field, limit in (("name", 120), ("scope", 500)):
        value = record.get(field)
        if not isinstance(value, str) or not value.strip() or len(value) > limit:
            _finding(out, "technical-consistency", "ERROR", "TECH_DOMAIN_TEXT", path,
                     f"{domain_id}: {field} must be non-empty and at most {limit} characters.")
    if not isinstance(record.get("status"), str) or record["status"] not in {
        "documented", "partial"
    }:
        _finding(out, "technical-consistency", "ERROR", "TECH_DOMAIN_STATUS", path,
                 f"{domain_id}: status must be documented or partial.")


def _review_technology_domain_parent(
    out: list[Finding], record: dict[str, Any], display: str, path: Path
) -> None:
    parent_id = record.get("parent_id")
    if parent_id is not None and (
        not isinstance(parent_id, str)
        or not re.fullmatch(r"[A-Z][A-Z0-9-]{1,63}", parent_id)
    ):
        _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_PARENT_ID", path,
                 f"{display}: parent_id must be null or a normalized domain id.")


def _review_technology_domain_sources(
    out: list[Finding], record: dict[str, Any], display: str,
    source_registry: dict[str, Any], path: Path,
) -> None:
    source_ids = record.get("source_ids")
    if not isinstance(source_ids, list) or not 1 <= len(source_ids) <= 8:
        _finding(out, "source-verifier", "ERROR", "TECH_DOMAIN_SOURCE_IDS", path,
                 f"{display}: source_ids must contain 1 to 8 source ids.")
        return
    if any(not isinstance(source_id, str) for source_id in source_ids):
        _finding(out, "source-verifier", "ERROR", "TECH_DOMAIN_SOURCE_ID_TYPE", path,
                 f"{display}: source_ids must contain strings.")
        return
    if len(set(source_ids)) != len(source_ids):
        _finding(out, "source-verifier", "ERROR", "TECH_DOMAIN_DUPLICATE_SOURCE", path,
                 f"{display}: source_ids must be unique.")
    for source_id in source_ids:
        if source_id not in source_registry:
            _finding(out, "source-verifier", "ERROR", "TECH_DOMAIN_UNKNOWN_SOURCE", path,
                     f"{display}: unknown source id {source_id!r}.")


def _review_technology_domain_products(
    out: list[Finding], record: dict[str, Any], display: str,
    family_ids: set[str], path: Path,
) -> None:
    links = record.get("product_family_ids")
    if not isinstance(links, list) or len(links) > 64:
        _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_PRODUCT_LINKS", path,
                 f"{display}: product_family_ids must be a list of at most 64 ids.")
        return
    if any(not isinstance(item, str) or not re.fullmatch(
        r"[A-Za-z][A-Za-z0-9-]{1,63}", item
    ) for item in links):
        _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_PRODUCT_LINK_ID", path,
                 f"{display}: product_family_ids must contain normalized ids.")
        return
    if len(set(links)) != len(links):
        _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_DUPLICATE_PRODUCT_LINK", path,
                 f"{display}: product_family_ids must be unique.")
    for family_id in links:
        if family_id not in family_ids:
            _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_UNKNOWN_PRODUCT", path,
                     f"{display}: unknown product-family id {family_id!r}.")


def _review_technology_domain_hierarchy(
    out: list[Finding], path: Path, seen: dict[str, dict[str, Any]]
) -> None:
    for domain_id, record in seen.items():
        parent_id = record.get("parent_id")
        if parent_id is not None and parent_id not in seen:
            _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_UNKNOWN_PARENT", path,
                     f"{domain_id} references unknown parent {parent_id!r}.")
            continue
        _review_technology_domain_ancestors(out, path, domain_id, seen)


def _review_technology_domain_ancestors(
    out: list[Finding], path: Path, domain_id: str,
    seen: dict[str, dict[str, Any]],
) -> None:
    visited: set[str] = set()
    current: str | None = domain_id
    while current is not None and current in seen:
        if current in visited:
            _finding(out, "cross-reference", "ERROR", "TECH_DOMAIN_CYCLE", path,
                     f"Technology-domain hierarchy contains a cycle at {current}.")
            return
        visited.add(current)
        parent = seen[current].get("parent_id")
        current = parent if isinstance(parent, str) else None


def _review_technology_taxonomy_records(
    out: list[Finding], path: Path, records: list[Any],
    source_registry: dict[str, Any], family_ids: set[str],
) -> None:
    if not 1 <= len(records) <= 128:
        _finding(out, "technical-consistency", "ERROR", "TECH_DOMAIN_RECORDS", path,
                 "domains must contain between 1 and 128 records.")
        return
    seen: dict[str, dict[str, Any]] = {}
    for index, record in enumerate(records):
        _review_technology_domain_record(
            out, record, index, path, source_registry, family_ids, seen
        )
    _review_technology_domain_hierarchy(out, path, seen)


def _technology_taxonomy_reviewer(
    out: list[Finding], source_registry: dict[str, Any]
) -> None:
    path = INTEL_DIR / "technology-domains.yaml"
    if not path.is_file():
        return
    data = _read_yaml(path, out)
    if data is None:
        return
    _review_technology_taxonomy_header(out, path, data)
    family_ids = _technology_family_ids(out)
    records = data.get("domains")
    if not isinstance(records, list):
        _finding(out, "technical-consistency", "ERROR", "TECH_DOMAIN_RECORDS", path,
                 "domains must contain between 1 and 128 records.")
        return
    _review_technology_taxonomy_records(
        out, path, records, source_registry, family_ids
    )



def _advisory_reviewer(out: list[Finding], source_registry: dict[str, Any]) -> None:
    path = INTEL_DIR / "advisories.yaml"
    data = _read_yaml(path, out)
    if data is None:
        return
    if data.get("schema_version") != 1:
        _finding(out, "source-verifier", "ERROR", "ADVISORY_SCHEMA_VERSION", path,
                 "advisories.yaml schema_version must be 1.")
    records = data.get("advisories")
    if not isinstance(records, list) or not records:
        _finding(out, "source-verifier", "ERROR", "ADVISORY_LIST", path,
                 "advisories must be a non-empty list.")
        return
    product_data = _read_yaml(INTEL_DIR / "products.yaml", out)
    family_records = {
        item.get("id"): item for item in (product_data or {}).get("families", [])
        if isinstance(item, dict) and isinstance(item.get("id"), str)
    }
    seen: set[str] = set()
    for index, item in enumerate(records):
        label = f"advisories[{index}]"
        if not isinstance(item, dict):
            _finding(out, "source-verifier", "ERROR", "ADVISORY_RECORD", path,
                     f"{label} must be a mapping.")
            continue
        advisory_id = item.get("id")
        if not isinstance(advisory_id, str) or not re.fullmatch(r"ICSA-[0-9]{2}-[0-9]{3}-[0-9]{2}", advisory_id):
            _finding(out, "source-verifier", "ERROR", "ADVISORY_ID", path,
                     f"{label}.id must use ICSA-YY-NNN-NN format.")
        elif advisory_id in seen:
            _finding(out, "source-verifier", "ERROR", "ADVISORY_DUPLICATE", path,
                     f"Duplicate advisory id {advisory_id}.")
        else:
            seen.add(advisory_id)
        for required in ("title", "published_at", "product_family_id", "source_url",
                         "source_ids", "applicability_status", "version_matrix_status",
                         "automatic_applicability", "cve_ids"):
            if required not in item:
                _finding(out, "source-verifier", "ERROR", "ADVISORY_REQUIRED_FIELD", path,
                         f"{advisory_id or label}: missing {required}.")
        if not _date_ok(item.get("published_at")):
            _finding(out, "source-verifier", "ERROR", "ADVISORY_DATE", path,
                     f"{advisory_id or label}: published_at must be YYYY-MM-DD.")
        if item.get("product_family_id") not in family_records:
            _finding(out, "product-applicability", "ERROR", "ADVISORY_PRODUCT_FAMILY", path,
                     f"{advisory_id or label}: product_family_id is not present in products.yaml.")
        else:
            # #141 item 8: every advisory CVE must be reachable from the
            # product registry through the family's advisories list.
            family = family_records[item.get("product_family_id")]
            declared = family.get("advisories") or []
            for cve in item.get("cve_ids") or []:
                if cve not in declared:
                    _finding(out, "cross-reference", "ERROR", "ADVISORY_CVE_UNREACHABLE", path,
                             f"{advisory_id or label}: {cve} is not reachable from the product "
                             f"registry - family {family.get('id')} does not list it under "
                             f"advisories.")
        if not isinstance(item.get("source_url"), str) or not item["source_url"].startswith("https://"):
            _finding(out, "source-verifier", "ERROR", "ADVISORY_SOURCE_URL", path,
                     f"{advisory_id or label}: source_url must use HTTPS.")
        source_ids = item.get("source_ids")
        if not isinstance(source_ids, list) or not source_ids:
            _finding(out, "source-verifier", "ERROR", "ADVISORY_SOURCE_IDS", path,
                     f"{advisory_id or label}: source_ids must be a non-empty list.")
        else:
            for sid in source_ids:
                if not isinstance(sid, str) or sid not in source_registry:
                    _finding(out, "source-verifier", "ERROR", "ADVISORY_UNKNOWN_SOURCE", path,
                             f"{advisory_id or label}: unknown source id {sid!r}.")
        if item.get("applicability_status") not in {
            "UNKNOWN", "POTENTIALLY_AFFECTED", "AFFECTED", "FIXED", "NOT_AFFECTED"
        }:
            _finding(out, "product-applicability", "ERROR", "ADVISORY_APPLICABILITY", path,
                     f"{advisory_id or label}: unsupported applicability_status.")
        if item.get("version_matrix_status") not in {
            "PENDING_VENDOR_VALIDATION", "VERIFIED", "NOT_APPLICABLE"
        }:
            _finding(out, "product-applicability", "ERROR", "ADVISORY_VERSION_MATRIX", path,
                     f"{advisory_id or label}: unsupported version_matrix_status.")
        if type(item.get("automatic_applicability")) is not bool:
            _finding(out, "product-applicability", "ERROR", "ADVISORY_AUTO_TYPE", path,
                     f"{advisory_id or label}: automatic_applicability must be a boolean.")
        elif item["automatic_applicability"] and (
            item.get("applicability_status") != "AFFECTED"
            or item.get("version_matrix_status") != "VERIFIED"
        ):
            _finding(out, "product-applicability", "ERROR", "ADVISORY_AUTO_UNVERIFIED", path,
                     f"{advisory_id or label}: automatic applicability requires AFFECTED plus a VERIFIED version matrix.")
        cve_ids = item.get("cve_ids")
        if not isinstance(cve_ids, list) or any(
            not isinstance(cve, str) or not CVE_RE.fullmatch(cve) for cve in cve_ids
        ):
            _finding(out, "source-verifier", "ERROR", "ADVISORY_CVE_IDS", path,
                     f"{advisory_id or label}: cve_ids must be a list of canonical CVE IDs.")


def _threat_reviewer(out: list[Finding], source_registry: dict[str, Any]) -> None:
    folder = INTEL_DIR / "threats"
    for path in sorted(folder.glob("*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        record_id = record.get("record_id")
        label = record_id or path.stem
        if not isinstance(record_id, str) or not record_id.strip():
            _finding(out, "source-verifier", "ERROR", "THREAT_RECORD_ID", path,
                     "Threat record_id must be a non-empty string.")
        elif path.stem != record_id:
            _finding(out, "source-verifier", "ERROR", "THREAT_FILENAME", path,
                     f"Filename {path.stem!r} does not match record_id {record_id!r}.")
        for required in ("title", "record_type", "published", "reviewed_at", "summary", "references"):
            if not record.get(required):
                _finding(out, "source-verifier", "ERROR", "THREAT_REQUIRED_FIELD", path,
                         f"{label}: missing {required}.")
        for field in ("published", "reviewed_at"):
            if not _date_ok(record.get(field)):
                _finding(out, "source-verifier", "ERROR", "THREAT_DATE", path,
                         f"{label}: {field} must be YYYY-MM-DD.")
        references = record.get("references")
        if not isinstance(references, list) or not references or any(
            not isinstance(url, str) or not url.startswith("https://") for url in references
        ):
            _finding(out, "source-verifier", "ERROR", "THREAT_REFERENCES", path,
                     f"{label}: references must be a non-empty list of HTTPS URLs.")
        source_ids = record.get("source_ids")
        if not isinstance(source_ids, list) or not source_ids:
            _finding(out, "source-verifier", "ERROR", "THREAT_SOURCE_IDS", path,
                     f"{label}: source_ids must link the record to sources.yaml.")
        else:
            for source_id in source_ids:
                if not isinstance(source_id, str) or source_id not in source_registry:
                    _finding(out, "source-verifier", "ERROR", "THREAT_UNKNOWN_SOURCE", path,
                             f"{label}: source id {source_id!r} is absent from sources.yaml.")
        review = record.get("review")
        if not isinstance(review, dict) or review.get("status") not in ALLOWED_REVIEW_STATES:
            _finding(out, "source-verifier", "ERROR", "THREAT_REVIEW_STATUS", path,
                     f"{label}: review.status must be one of {sorted(ALLOWED_REVIEW_STATES)}.")
        if not isinstance(review, dict) or review.get("confidence") not in ALLOWED_CONFIDENCE:
            _finding(out, "source-verifier", "ERROR", "THREAT_REVIEW_CONFIDENCE", path,
                     f"{label}: review.confidence must be high, medium or low.")
        if not isinstance(review, dict) or not isinstance(review.get("caveats"), list):
            _finding(out, "source-verifier", "ERROR", "THREAT_REVIEW_CAVEATS", path,
                     f"{label}: review.caveats must be a list.")
        if not isinstance(record.get("publisher"), (str, list)):
            _finding(out, "source-verifier", "ERROR", "THREAT_PUBLISHER", path,
                     f"{label}: publisher must be a string or list of strings.")


def _safety_reviewer(out: list[Finding]) -> None:
    path = INTEL_DIR / "tools.yaml"
    data = _read_yaml(path, out)
    if data is None:
        return
    contract = data.get("execution_contract", {})
    if contract.get("automatically_executed_by_current_runtime") is not False:
        _finding(out, "ot-safety", "ERROR", "TOOL_CATALOG_EXECUTION", path,
                 "Tool catalog must state that the current runtime does not automatically execute it.")
    if contract.get("never_interpolate_untrusted_model_text") is not True:
        _finding(out, "ot-safety", "ERROR", "UNTRUSTED_COMMAND_INPUT", path,
                 "Command templates must never interpolate untrusted model text.")
    for tool_index, tool in enumerate(data.get("tools", []) or []):
        if not tool.get("official_docs"):
            _finding(out, "source-verifier", "ERROR", "TOOL_DOCUMENTATION", path,
                     f"tools[{tool_index}] has no official documentation URL.")
        for _profile_index, profile in enumerate(tool.get("profiles", []) or []):
            mode = profile.get("mode")
            if mode != "offline_analysis" and profile.get("default_enabled") is not False:
                _finding(out, "ot-safety", "ERROR", "ACTIVE_PROFILE_ENABLED", path,
                         f"{tool.get('id')}/{profile.get('id')}: non-offline profiles must be disabled by default.")
            if mode != "offline_analysis" and not profile.get("prerequisites"):
                _finding(out, "ot-safety", "ERROR", "ACTIVE_PROFILE_PREREQUISITES", path,
                         f"{tool.get('id')}/{profile.get('id')}: prerequisites are mandatory.")
            if mode != "offline_analysis" and not profile.get("effect"):
                _finding(out, "ot-safety", "ERROR", "ACTIVE_PROFILE_IMPACT", path,
                         f"{tool.get('id')}/{profile.get('id')}: impact/effect must be documented.")
            if profile.get("command_template") and mode != "offline_analysis":
                _finding(out, "ot-safety", "WARNING", "ACTIVE_COMMAND_TEMPLATE", path,
                         f"{tool.get('id')}/{profile.get('id')}: active command template is inert reference data; require a reviewed typed adapter.")


def _os_lifecycle_reviewer(out: list[Finding]) -> None:
    lifecycle_dir = KB_DIR / "os_lifecycle"
    # Isolated reviewer-fixture trees may deliberately omit this independent
    # catalog; the real repository root must always carry the versioned files.
    if not lifecycle_dir.exists() and ROOT.resolve() != DEFAULT_ROOT:
        return
    for level, code, message in validate_os_lifecycle(ROOT):
        _finding(out, "source-verifier", level, code, lifecycle_dir, message)


def _normalized_software_name(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return re.sub(r"[^a-z0-9]+", "", value.casefold())


def _attack_software_reviewer(out: list[Finding]) -> None:
    """Validate every ATT&CK Software URL in knowledge/ against reviewed IDs.

    The gate is offline and deterministic. It validates an explicit citation
    label when one exists, otherwise the owning YAML record's name/aliases.
    New identifiers fail closed until their upstream identity is reviewed.
    """
    for path in sorted(KB_DIR.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".yaml", ".yml", ".md"}:
            continue
        try:
            content = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError) as exc:
            _finding(
                out, "source-verifier", "ERROR", "ATTACK_SOFTWARE_READ", path,
                f"Cannot inspect ATT&CK Software citations: {type(exc).__name__}.",
            )
            continue

        if "attack.mitre.org/software/" not in content.casefold():
            continue

        record: dict[str, Any] = {}
        if path.suffix.lower() in {".yaml", ".yml"}:
            try:
                parsed = load_yaml_text(content, source=str(path))
            except (yaml.YAMLError, ValueError):
                # The regular YAML review reports malformed records separately.
                continue
            if isinstance(parsed, dict):
                record = parsed

        record_names = {
            _normalized_software_name(record.get("name")),
            _normalized_software_name(record.get("title")),
            *(
                _normalized_software_name(alias)
                for alias in _as_strings(record.get("aliases"))
            ),
        }
        record_names.discard("")

        for match in _ATTACK_SOFTWARE_URL.finditer(content):
            software_id = match.group("software_id").upper()
            identity = _ATTACK_SOFTWARE_IDENTITIES.get(software_id)
            if identity is None:
                _finding(
                    out, "source-verifier", "ERROR", "ATTACK_SOFTWARE_ID_UNKNOWN", path,
                    f"ATT&CK Software ID {software_id} has no reviewed identity mapping; "
                    "verify the upstream Software entry before citing it.",
                )
                continue

            canonical_name, aliases = identity
            accepted_names = {
                _normalized_software_name(canonical_name),
                *(_normalized_software_name(alias) for alias in aliases),
            }

            if software_id in _DEPRECATED_ATTACK_SOFTWARE_IDS:
                _finding(
                    out, "source-verifier", "ERROR", "ATTACK_SOFTWARE_ID_DEPRECATED", path,
                    f"ATT&CK Software ID {software_id} is deprecated for Enterprise; "
                    "use the current ATT&CK for ICS Software identifier instead.",
                )
                continue

            if (
                path == KB_DIR / "intelligence" / "sources.yaml"
                and isinstance(record.get("sources"), list)
            ):
                source_rows = [
                    item for item in record["sources"]
                    if isinstance(item, dict) and item.get("url") == match.group(0)
                ]
                if source_rows:
                    expected_source_id = f"MITRE-ATTACK-{software_id}"
                    if any(
                        item.get("id") == expected_source_id
                        and item.get("type") == "malware_profile"
                        for item in source_rows
                    ):
                        continue
                    _finding(
                        out, "source-verifier", "ERROR", "ATTACK_SOFTWARE_SOURCE_MISMATCH", path,
                        f"ATT&CK Software URL for {software_id} is not paired with "
                        f"the expected {expected_source_id} malware_profile source record.",
                    )
                    continue

            line_start = content.rfind("\n", 0, match.start()) + 1
            line_end = content.find("\n", match.end())
            if line_end < 0:
                line_end = len(content)
            line = content[line_start:line_end]
            label = _ATTACK_SOFTWARE_LABEL.search(line)
            if label:
                label_id = label.group("software_id").upper()
                label_name = _normalized_software_name(label.group("name"))
                if (
                    label_id != software_id
                    or not any(name and name in label_name for name in accepted_names)
                ):
                    _finding(
                        out, "source-verifier", "ERROR", "ATTACK_SOFTWARE_LABEL_MISMATCH", path,
                        f"ATT&CK Software citation {software_id} has label "
                        f"{label.group('software_id')} ({label.group('name')}); "
                        f"expected {software_id} ({canonical_name}) or a reviewed alias.",
                    )
            elif not any(
                accepted in record_name
                for record_name in record_names
                for accepted in accepted_names
                if accepted
            ):
                _finding(
                    out, "source-verifier", "ERROR", "ATTACK_SOFTWARE_RECORD_MISMATCH", path,
                    f"ATT&CK Software ID {software_id} resolves to {canonical_name}, "
                    "but the owning record name/aliases do not match that software entry.",
                )


def _cross_reference_reviewer(out: list[Finding]) -> None:
    try:
        KnowledgeBase.load(KB_DIR)
    except (KBError, ValueError, OSError) as exc:
        _finding(out, "cross-reference", "ERROR", "KB_LOAD", KB_DIR, str(exc))

    for path in sorted((KB_DIR / "vulns").glob("VUL-*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        if record.get("kind") not in ALLOWED_VULN_KINDS:
            _finding(out, "cross-reference", "ERROR", "VULN_KIND", path,
                     f"kind must be one of {sorted(ALLOWED_VULN_KINDS)}.")
        if record.get("severity") not in ALLOWED_SEVERITIES:
            _finding(out, "cross-reference", "ERROR", "VULN_SEVERITY", path,
                     f"severity must be one of {sorted(ALLOWED_SEVERITIES)}.")


def _technique_effects_reviewer(out: list[Finding]) -> None:
    """#108: technique state effects must fit the runtime model clamps.

    The state engine fails closed on invalid effect parameters
    (``twin.state`` raises ``StateOperationError``) and the orchestrator
    applies effects unguarded, so one out-of-range data value aborts a whole
    assessment. This gate validates every declared effect against the same
    clamps the runtime enforces, via the shared validator, keeping one
    source of truth.
    """
    from twin.state import OP_APPLICABILITY, STATE_OPS, validate_state_effect

    for path in sorted((KB_DIR / "attack-techniques").glob("*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        tech_id = record.get("id") or path.stem
        effects = record.get("state_effects") or []
        if not isinstance(effects, list):
            _finding(out, "technical-consistency", "ERROR", "STATE_EFFECTS_SHAPE",
                     path, f"{tech_id}: state_effects must be a list.")
            continue
        for index, effect in enumerate(effects):
            if not isinstance(effect, dict) or not isinstance(effect.get("op"), str):
                _finding(out, "technical-consistency", "ERROR", "STATE_EFFECT_SHAPE",
                         path, f"{tech_id}: state_effects[{index}] must be a mapping with an op.")
                continue
            op = effect["op"]
            if op not in STATE_OPS:
                _finding(out, "technical-consistency", "ERROR", "STATE_EFFECT_OP",
                         path, f"{tech_id}: state_effects[{index}] op {op!r} "
                               f"is not a modeled op (allowed: {', '.join(STATE_OPS)}).")
                continue
            problem = validate_state_effect(op, effect.get("params"))
            if problem:
                _finding(out, "technical-consistency", "ERROR", "STATE_EFFECT_BOUNDS",
                         path, f"{tech_id}: state_effects[{index}] ({op}) can never apply "
                               f"cleanly at runtime: {problem}")
            if not OP_APPLICABILITY.get(op):
                _finding(out, "ot-safety", "ERROR", "STATE_EFFECT_APPLICABILITY",
                         path, f"{tech_id}: state_effects[{index}] op {op!r} has no "
                               f"applicable asset types in the runtime model.")


IMPACT_VOCABULARY = frozenset({
    "Loss of View",
    "Loss of Control",
    "Loss of Safety",
    "Loss of Productivity and Revenue",
    "Damage to Property and Environment",
})

CHAIN_ENTRY_TACTICS = frozenset({"Initial Access"})
CHAIN_IMPACT_TACTICS = frozenset({
    "Impact", "Inhibit Response Function", "Impair Process Control",
})
CHAIN_ENTRY_SESSION_OP = "establish_session"


def _expected_chain_role(tactic: str, state_ops: list[str],
                         impact_categories: list[Any]) -> str:
    """(#141 item 5) Derive ``chain_role`` from the technique record.

    ``engine/orchestrator/chains.py`` builds entry -> movement -> impact
    chains directly from ``chain_role``, so identical upstream tactics must
    not split across roles. The derivation every technique must follow:

    - ``entry`` - the technique mints the adversary foothold: an
      Initial Access technique, or a Persistence technique whose modeled
      state establishes a session (credential and artifact footholds such
      as T0859, T1694, T0873).
    - ``impact`` - the first-listed tactic is an impact-tier tactic
      (Impact / Inhibit Response Function / Impair Process Control) and the
      record declares terminal loss categories: a chain end. An impact-tier
      tactic alone is not enough (T0882 models theft without a declared
      loss and travels as ``movement``).
    - ``movement`` - everything else traverses the path between foothold
      and chain end (collection, discovery, execution, C2, evasion,
      lateral movement, alter-logic persistence such as T0851/T0889/T1693).
    """
    first = tactic.split(",")[0].strip() if isinstance(tactic, str) else ""
    if first in CHAIN_ENTRY_TACTICS or (
        first == "Persistence" and CHAIN_ENTRY_SESSION_OP in state_ops
    ):
        return "entry"
    if first in CHAIN_IMPACT_TACTICS and impact_categories:
        return "impact"
    return "movement"


def _chain_role_reviewer(out: list[Finding]) -> None:
    """(#141 item 5) technique chain_role must follow the documented
    tactic/state-effect derivation, so chains are reproducible from data."""
    for path in sorted((KB_DIR / "attack-techniques").glob("*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        tech_id = record.get("id") or path.stem
        tactic = record.get("tactic")
        if not isinstance(tactic, str) or not tactic.strip():
            _finding(out, "technical-consistency", "ERROR", "CHAIN_ROLE_TACTIC",
                     path, f"{tech_id}: tactic must be a non-empty comma "
                           "separated string for chain-role derivation.")
            continue
        ops = [effect["op"] for effect in record.get("state_effects") or []
               if isinstance(effect, dict) and isinstance(effect.get("op"), str)]
        categories = record.get("impact_categories") or []
        if not isinstance(categories, list):
            categories = []
        expected = _expected_chain_role(tactic, ops, categories)
        declared = record.get("chain_role")
        if declared != expected:
            _finding(out, "technical-consistency", "ERROR", "CHAIN_ROLE_DERIVATION",
                     path, f"{tech_id}: chain_role {declared!r} does not follow the "
                           f"documented derivation (expected {expected!r} from "
                           f"tactic {tactic!r}, state ops {ops or ['none']}, "
                           f"{len(categories)} impact categories); see "
                           "scripts/review_knowledge.py::_expected_chain_role.")


PROTOCOL_DOMAIN_VOCABULARY = frozenset({
    "telecontrol", "substation", "industrial_ethernet",
    "process_instrumentation", "building_automation",
    "industrial_messaging", "fieldbus",
})


def _knowledge_quality_reviewer(out: list[Finding]) -> None:
    """#141 deliverable 2: deterministic checks for the remaining mechanical
    knowledge defects - protocol profile filenames must match their ids,
    malware behaviors must use the closed impact vocabulary, and every
    protocol-index domain must come from the declared vocabulary."""
    for path in sorted((KB_DIR / "protocols").glob("*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        record_id = record.get("id")
        if isinstance(record_id, str) and record_id and path.stem != record_id:
            _finding(out, "technical-consistency", "ERROR", "PROTOCOL_FILENAME",
                     path, f"Filename {path.stem!r} does not match id {record_id!r}.")
    for path in sorted((KB_DIR / "malware-pathology").glob("*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        label = record.get("id") or path.stem
        for index, behavior in enumerate(record.get("behaviors", []) or []):
            if not isinstance(behavior, dict):
                continue
            impact = behavior.get("impact")
            if impact is None:
                continue
            if not isinstance(impact, list):
                _finding(out, "technical-consistency", "ERROR", "MALWARE_IMPACT_SHAPE",
                         path, f"{label}: behaviors[{index}].impact must be a list.")
                continue
            bad = [value for value in impact if value not in IMPACT_VOCABULARY]
            if bad:
                _finding(out, "technical-consistency", "ERROR", "MALWARE_IMPACT_VOCABULARY",
                         path, f"{label}: behaviors[{index}].impact uses values outside the "
                               f"closed vocabulary: {sorted(bad)} "
                               f"(allowed: {sorted(IMPACT_VOCABULARY)}).")
    index_path = INTEL_DIR / "protocols.yaml"
    protocol_index = _read_yaml(index_path, out)
    if protocol_index is not None:
        for entry in protocol_index.get("protocols", []) or []:
            if not isinstance(entry, dict):
                continue
            domain = entry.get("domain")
            if domain not in PROTOCOL_DOMAIN_VOCABULARY:
                _finding(out, "technical-consistency", "ERROR", "PROTOCOL_DOMAIN_VOCABULARY",
                         index_path, f"{entry.get('id') or 'protocol'}: domain {domain!r} is "
                                     f"outside the declared vocabulary.")


# Profile shortname (uppercased protocol: field) -> canonical intelligence index
# id where the common shortname differs from the full standard designation.
# IEC 104 is the industry shortname for IEC 60870-5-104; the profile uses
# ``protocol: iec-104`` while the intelligence index carries ``IEC-60870-5-104``.
_PROTOCOL_INDEX_ID_ALIAS = {
    "IEC-104": "IEC-60870-5-104",
}


def _protocol_port_symmetry_reviewer(out: list[Finding]) -> None:
    """(#141 item 9) protocol-index ``default_ports`` must mirror every
    protocol profile's ``default_port`` declaration.

    The intelligence index's own coverage rule (``protocols.yaml``) states
    *"Record only port values verified against an authoritative source;
    otherwise omit default_ports."* The protocol profiles in
    ``knowledge/protocols/`` are that authoritative source — each cites the
    standard or specification that establishes the port. A profile that
    declares ``default_port: P`` must find its corresponding index entry
    carrying P in ``default_ports``; an index that silently omits a sourced
    port (the audit's #141 item 9 defect) regresses.

    The check runs profile -> index (the direction the issue describes): if
    no profile directory exists (test fixtures), the gate passes trivially.
    """
    index_path = INTEL_DIR / "protocols.yaml"
    index_data = _read_yaml(index_path, out)
    if index_data is None:
        return
    index_ports: dict[str, set[int]] = {}
    for entry in index_data.get("protocols", []) or []:
        if isinstance(entry, dict) and isinstance(entry.get("id"), str):
            ports = entry.get("default_ports") or []
            if isinstance(ports, list):
                index_ports[entry["id"]] = {p for p in ports if isinstance(p, int)}

    profiles_dir = KB_DIR / "protocols"
    for path in sorted(profiles_dir.glob("PROTO-*.yaml")):
        record = _read_yaml(path, out)
        if record is None:
            continue
        proto = record.get("protocol")
        if not isinstance(proto, str) or not proto.strip():
            continue
        index_id = _PROTOCOL_INDEX_ID_ALIAS.get(proto.upper(), proto.upper())
        port = record.get("default_port")
        if port is None:
            continue
        if not isinstance(port, int) or not 1 <= port <= 65535:
            # Shape/range validation belongs to the profile loader
            # (engine/kb.py); skip here to avoid duplicate findings.
            continue
        if index_id not in index_ports:
            _finding(out, "technical-consistency", "ERROR", "PROTOCOL_PORT_SYMMETRY",
                     path, f"profile protocol {proto!r} (expected index id "
                           f"{index_id}) declares default_port {port} but has no "
                           "matching entry in knowledge/intelligence/protocols.yaml.")
            continue
        if port not in index_ports[index_id]:
            _finding(out, "technical-consistency", "ERROR", "PROTOCOL_PORT_SYMMETRY",
                     path, f"profile protocol {proto!r} declares default_port {port} "
                           f"but the intelligence index entry {index_id} omits it "
                           f"(index default_ports: {sorted(index_ports[index_id])}).")


def run_review(root: Path = ROOT) -> list[Finding]:
    global ROOT, KB_DIR, INTEL_DIR
    old_root, old_kb, old_intel = ROOT, KB_DIR, INTEL_DIR
    ROOT = Path(os.path.abspath(root))
    KB_DIR = ROOT / "knowledge"
    INTEL_DIR = KB_DIR / "intelligence"
    findings: list[Finding] = []
    try:
        registry = _source_reviewer(findings)
        cve_ids = _review_cve_records(findings, registry)
        _protocol_reviewer(findings, registry)
        _coverage_reviewer(findings, registry)
        _product_reviewer(findings, cve_ids)
        _technology_taxonomy_reviewer(findings, registry)
        _advisory_reviewer(findings, registry)
        _threat_reviewer(findings, registry)
        _attack_software_reviewer(findings)
        _predicate_reviewer(findings)
        _technique_effects_reviewer(findings)
        _chain_role_reviewer(findings)
        _knowledge_quality_reviewer(findings)
        _protocol_port_symmetry_reviewer(findings)
        _safety_reviewer(findings)
        _os_lifecycle_reviewer(findings)
        _cross_reference_reviewer(findings)
    finally:
        ROOT, KB_DIR, INTEL_DIR = old_root, old_kb, old_intel
    return findings


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    args = parser.parse_args(argv)
    findings = run_review()
    errors = [finding for finding in findings if finding.level == "ERROR"]
    warnings = [finding for finding in findings if finding.level == "WARNING"]
    if args.format == "json":
        print(json.dumps({
            "status": "FAIL" if errors else "PASS",
            "error_count": len(errors),
            "warning_count": len(warnings),
            "findings": [asdict(item) for item in findings],
        }, indent=2, ensure_ascii=False))
    else:
        for item in findings:
            print(f"[{item.level}] [{item.reviewer}] {item.path} ({item.code}): {item.message}")
        print(f"Knowledge review: {'FAIL' if errors else 'PASS'} — {len(errors)} errors, {len(warnings)} warnings.")
    return 1 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
