"""Deterministic, offline importer for CSAF 2.0 JSON documents.

The complete source document is preserved. Indexes are convenience views only
and never promote product status into confirmed asset applicability.
"""
from __future__ import annotations

import json
import math
import re
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from typing import Any

CSAF_VERSION = "2.0"
IMPORT_SCHEMA_VERSION = 1
IMPORT_FORMAT = "cyber-defense-skills-csaf-import"
CSAF_MAX_SOURCE_BYTES = 10 * 1024 * 1024
# OASIS CSAF 2.0 FAQ documents a maximum of 25 nested product-tree branches.
CSAF_MAX_BRANCH_DEPTH = 25
CSAF_DOCUMENT_CATEGORY_PATTERN = re.compile(r"^[^\s\-_\.](.*[^\s\-_\.])?$")
CSAF_PUBLISHER_CATEGORIES = {"coordinator", "discoverer", "other", "translator", "user", "vendor"}
CSAF_TRACKING_STATUSES = {"draft", "final", "interim"}
RFC3339_DATETIME_PATTERN = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$"
)
CSAF_PRODUCT_STATUS_FIELDS = (
    "first_affected", "first_fixed", "fixed", "known_affected",
    "known_not_affected", "last_affected", "recommended", "under_investigation",
)
CSAF_CONTRADICTION_GROUPS = {
    "affected": ("first_affected", "known_affected", "last_affected"),
    "not_affected": ("known_not_affected",),
    "fixed": ("first_fixed", "fixed"),
    "under_investigation": ("under_investigation",),
}


class CSAFImportError(ValueError):
    """Raised when a CSAF document cannot be safely indexed."""


def _mapping(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise CSAFImportError(f"{path} must be an object")
    return value


def _array(value: Any, path: str) -> list[Any]:
    if not isinstance(value, list):
        raise CSAFImportError(f"{path} must be an array")
    return value


def _optional_array(parent: dict[str, Any], key: str, path: str) -> list[Any]:
    return _array(parent[key], f"{path}.{key}") if key in parent else []


def _text(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CSAFImportError(f"{path} must be a non-empty string")
    return value


def _string_array(value: Any, path: str) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(_array(value, path)):
        item = _text(item, f"{path}[{index}]")
        if item in seen:
            raise CSAFImportError(f"{path} contains duplicate value {item!r}")
        seen.add(item)
        result.append(item)
    return result


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise CSAFImportError(f"duplicate JSON object key: {key!r}")
        result[key] = value
    return result


def _reject_non_json_constant(value: str) -> None:
    raise CSAFImportError(f"non-JSON numeric constant is not allowed: {value}")


def _parse_finite_float(value: str) -> float:
    parsed = float(value)
    if not math.isfinite(parsed):
        raise CSAFImportError(f"non-finite JSON number is not allowed: {value}")
    return parsed


def _validate_finite_numbers(value: Any, path: str = "document root") -> None:
    pending: list[tuple[Any, str]] = [(value, path)]
    while pending:
        current, current_path = pending.pop()
        if isinstance(current, float) and not math.isfinite(current):
            raise CSAFImportError(f"{current_path} contains a non-finite number")
        if isinstance(current, dict):
            pending.extend(
                (item, f"{current_path}.{key}") for key, item in current.items()
            )
        elif isinstance(current, list):
            pending.extend(
                (item, f"{current_path}[{index}]")
                for index, item in enumerate(current)
            )


def _date_time(value: Any, path: str) -> str:
    text = _text(value, path)
    if not RFC3339_DATETIME_PATTERN.fullmatch(text):
        raise CSAFImportError(f"{path} must be an RFC 3339 date-time with a timezone")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CSAFImportError(f"{path} is not a valid RFC 3339 date-time: {text!r}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise CSAFImportError(f"{path} must include a timezone")
    return text


def load_csaf_json_bytes(raw: bytes, source: str = "<bytes>") -> dict[str, Any]:
    """Parse bounded UTF-8 CSAF JSON bytes without normalizing the captured input."""
    if not isinstance(raw, bytes):
        raise CSAFImportError(f"{source}: source content must be bytes")
    if len(raw) > CSAF_MAX_SOURCE_BYTES:
        raise CSAFImportError(
            f"{source}: source document exceeds the {CSAF_MAX_SOURCE_BYTES}-byte limit"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise CSAFImportError(f"{source}: source document must be UTF-8: {exc}") from exc
    try:
        data = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_non_json_constant,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, CSAFImportError, RecursionError) as exc:
        raise CSAFImportError(f"{source}: invalid JSON: {exc}") from exc
    _validate_finite_numbers(data, str(source))
    return _mapping(data, str(source))


def load_csaf_json(path: str | Path) -> dict[str, Any]:
    """Read one bounded local UTF-8 CSAF JSON file without network access."""
    source = Path(path)
    try:
        with source.open("rb") as stream:
            raw = stream.read(CSAF_MAX_SOURCE_BYTES + 1)
    except OSError as exc:
        raise CSAFImportError(f"cannot read {source}: {exc}") from exc
    return load_csaf_json_bytes(raw, str(source))


def _register_product(
    raw_product: Any,
    source_path: str,
    branch_path: list[dict[str, str]],
    products: dict[str, dict[str, Any]],
) -> str:
    product = _mapping(raw_product, source_path)
    product_id = _text(product.get("product_id"), f"{source_path}.product_id")
    name = _text(product.get("name"), f"{source_path}.name")
    if product_id in products:
        previous = products[product_id]["source_path"]
        raise CSAFImportError(
            f"product_id {product_id!r} is defined more than once: {previous} and {source_path}"
        )
    products[product_id] = {
        "product_id": product_id,
        "name": name,
        "product_identification_helper": deepcopy(product.get("product_identification_helper")),
        "branch_path": deepcopy(branch_path),
        "source_path": source_path,
        "source": deepcopy(product),
    }
    return product_id


def _walk_branches(
    branches: Any,
    source_path: str,
    parent_path: list[dict[str, str]],
    products: dict[str, dict[str, Any]],
    depth: int = 1,
) -> None:
    if depth > CSAF_MAX_BRANCH_DEPTH:
        raise CSAFImportError(
            f"{source_path} exceeds the CSAF product-tree branch depth limit "
            f"of {CSAF_MAX_BRANCH_DEPTH}"
        )
    for index, raw_branch in enumerate(_array(branches, source_path)):
        path = f"{source_path}[{index}]"
        branch = _mapping(raw_branch, path)
        category = _text(branch.get("category"), f"{path}.category")
        name = _text(branch.get("name"), f"{path}.name")
        current_path = [*parent_path, {"category": category, "name": name}]
        if "product" in branch:
            _register_product(branch["product"], f"{path}.product", current_path, products)
        if "branches" in branch:
            _walk_branches(
                branch["branches"], f"{path}.branches", current_path, products, depth + 1
            )


def _check_relationship_cycles(dependencies: dict[str, list[str]]) -> None:
    """Detect cycles iteratively so long valid product chains cannot exhaust recursion."""
    states: dict[str, int] = {}  # 0/unseen, 1/visiting, 2/complete

    for start in dependencies:
        if states.get(start, 0) == 2:
            continue
        states[start] = 1
        stack: list[tuple[str, Any]] = [(start, iter(dependencies.get(start, [])))]

        while stack:
            product_id, children = stack[-1]
            try:
                dependency = next(children)
            except StopIteration:
                stack.pop()
                states[product_id] = 2
                continue

            state = states.get(dependency, 0)
            if state == 1:
                raise CSAFImportError(
                    f"circular product relationship detected at {dependency!r}"
                )
            if state == 0:
                states[dependency] = 1
                stack.append((dependency, iter(dependencies.get(dependency, []))))


def _index_product_tree(
    value: Any,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]], list[dict[str, Any]]]:
    tree = _mapping(value, "product_tree")
    products: dict[str, dict[str, Any]] = {}
    if "branches" in tree:
        _walk_branches(tree["branches"], "product_tree.branches", [], products)
    for index, product in enumerate(_optional_array(tree, "full_product_names", "product_tree")):
        _register_product(product, f"product_tree.full_product_names[{index}]", [], products)

    relationships: list[dict[str, Any]] = []
    dependencies: dict[str, list[str]] = {}
    for index, raw in enumerate(_optional_array(tree, "relationships", "product_tree")):
        path = f"product_tree.relationships[{index}]"
        relation = _mapping(raw, path)
        category = _text(relation.get("category"), f"{path}.category")
        product_ref = _text(relation.get("product_reference"), f"{path}.product_reference")
        related_ref = _text(relation.get("relates_to_product_reference"), f"{path}.relates_to_product_reference")
        derived_id = _register_product(
            relation.get("full_product_name"), f"{path}.full_product_name", [], products
        )
        dependencies[derived_id] = [product_ref, related_ref]
        relationships.append({
            "category": category,
            "product_id": derived_id,
            "product_reference": product_ref,
            "relates_to_product_reference": related_ref,
            "source_path": path,
            "source": deepcopy(relation),
        })

    for relation in relationships:
        for key in ("product_reference", "relates_to_product_reference"):
            product_id = relation[key]
            if product_id not in products:
                raise CSAFImportError(
                    f"{relation['source_path']}.{key} references undefined product_id {product_id!r}"
                )
    _check_relationship_cycles(dependencies)

    groups: dict[str, dict[str, Any]] = {}
    for index, raw in enumerate(_optional_array(tree, "product_groups", "product_tree")):
        path = f"product_tree.product_groups[{index}]"
        group = _mapping(raw, path)
        group_id = _text(group.get("group_id"), f"{path}.group_id")
        if group_id in groups:
            raise CSAFImportError(f"product group_id {group_id!r} is defined more than once")
        product_ids = _string_array(group.get("product_ids"), f"{path}.product_ids")
        for product_id in product_ids:
            if product_id not in products:
                raise CSAFImportError(f"{path}.product_ids references undefined product_id {product_id!r}")
        groups[group_id] = {
            "group_id": group_id,
            "product_ids": product_ids,
            "name": group.get("name"),
            "source_path": path,
            "source": deepcopy(group),
        }
    return products, groups, relationships


def _validate_references(
    items: Any,
    field: str,
    path: str,
    products: dict[str, dict[str, Any]],
    groups: dict[str, dict[str, Any]],
) -> None:
    for index, raw in enumerate(_array(items, path)):
        item_path = f"{path}[{index}]"
        item = _mapping(raw, item_path)
        if field in item:
            for product_id in _string_array(item[field], f"{item_path}.{field}"):
                if product_id not in products:
                    raise CSAFImportError(
                        f"{item_path}.{field} references undefined product_id {product_id!r}"
                    )
        if "group_ids" in item:
            for group_id in _string_array(item["group_ids"], f"{item_path}.group_ids"):
                if group_id not in groups:
                    raise CSAFImportError(
                        f"{item_path}.group_ids references undefined group_id {group_id!r}"
                    )


def _index_vulnerability(
    value: Any,
    index: int,
    category: str,
    products: dict[str, dict[str, Any]],
    groups: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    path = f"vulnerabilities[{index}]"
    vulnerability = _mapping(value, path)
    product_status = vulnerability.get("product_status")
    if category == "csaf_security_advisory" and product_status is None:
        raise CSAFImportError(f"{path}.product_status is required for csaf_security_advisory")
    if category == "csaf_vex":
        required_vex_statuses = {"fixed", "known_affected", "known_not_affected", "under_investigation"}
        if not isinstance(product_status, dict) or not required_vex_statuses.intersection(product_status):
            raise CSAFImportError(f"{path}.product_status must include a VEX status")
    status_links: dict[str, list[dict[str, Any]]] = {}
    extension_fields: list[str] = []

    if product_status is not None:
        status = _mapping(product_status, f"{path}.product_status")
        for field in CSAF_PRODUCT_STATUS_FIELDS:
            if field not in status:
                continue
            linked: list[dict[str, Any]] = []
            for product_id in _string_array(status[field], f"{path}.product_status.{field}"):
                if product_id not in products:
                    raise CSAFImportError(
                        f"{path}.product_status.{field} references undefined product_id {product_id!r}"
                    )
                linked.append({"product_id": product_id, "product": deepcopy(products[product_id])})
            status_links[field] = linked
        extension_fields = sorted(key for key in status if key not in CSAF_PRODUCT_STATUS_FIELDS)

        status_sets = {
            group: {
                product_id
                for field in fields
                for product_id in status.get(field, [])
            }
            for group, fields in CSAF_CONTRADICTION_GROUPS.items()
        }
        names = list(status_sets)
        for left_index, left in enumerate(names):
            for right in names[left_index + 1:]:
                overlap = status_sets[left] & status_sets[right]
                if overlap:
                    raise CSAFImportError(
                        f"{path}.product_status contradicts {left} and {right} "
                        f"for product_id(s): {', '.join(sorted(overlap))}"
                    )

    scores = vulnerability.get("scores", [])
    _validate_references(scores, "products", f"{path}.scores", products, groups)
    score_versions: set[tuple[str, str, str]] = set()
    for score_index, raw_score in enumerate(scores):
        score_path = f"{path}.scores[{score_index}]"
        score = _mapping(raw_score, score_path)
        score_products = (
            _string_array(score["products"], f"{score_path}.products")
            if "products" in score else []
        )
        for cvss_field in ("cvss_v2", "cvss_v3"):
            if cvss_field not in score:
                continue
            cvss = _mapping(score[cvss_field], f"{score_path}.{cvss_field}")
            cvss_version = _text(cvss.get("version"), f"{score_path}.{cvss_field}.version")
            for product_id in score_products:
                key = (cvss_field, cvss_version, product_id)
                if key in score_versions:
                    raise CSAFImportError(
                        f"{score_path} repeats {cvss_field} version {cvss_version} for product_id {product_id!r}"
                    )
                score_versions.add(key)
    _validate_references(
        vulnerability.get("remediations", []), "product_ids",
        f"{path}.remediations", products, groups,
    )
    _validate_references(
        vulnerability.get("threats", []), "product_ids",
        f"{path}.threats", products, groups,
    )
    _validate_references(
        vulnerability.get("flags", []), "product_ids", f"{path}.flags", products, groups
    )

    for date_field in ("discovery_date", "release_date"):
        if vulnerability.get(date_field) is not None:
            _date_time(vulnerability[date_field], f"{path}.{date_field}")

    ids = deepcopy(vulnerability.get("ids", []))
    cve = vulnerability.get("cve")
    stable_id = cve or (ids[0].get("text") if ids and isinstance(ids[0], dict) else None)
    stable_id = stable_id or f"VULNERABILITY-{index + 1:04d}"
    copied = deepcopy(vulnerability)
    return {
        "index": index,
        "record_id": stable_id,
        "cve": deepcopy(cve),
        "ids": ids,
        "title": deepcopy(vulnerability.get("title")),
        "cwe": deepcopy(vulnerability.get("cwe")),
        "acknowledgments": deepcopy(vulnerability.get("acknowledgments", [])),
        "involvements": deepcopy(vulnerability.get("involvements", [])),
        "discovery_date": deepcopy(vulnerability.get("discovery_date")),
        "release_date": deepcopy(vulnerability.get("release_date")),
        "product_status": deepcopy(product_status),
        "product_status_product_links": status_links,
        "product_status_extension_fields": extension_fields,
        "scores": deepcopy(vulnerability.get("scores", [])),
        "notes": deepcopy(vulnerability.get("notes", [])),
        "references": deepcopy(vulnerability.get("references", [])),
        "remediations": deepcopy(vulnerability.get("remediations", [])),
        "threats": deepcopy(vulnerability.get("threats", [])),
        "flags": deepcopy(vulnerability.get("flags", [])),
        "source": copied,
    }


def import_csaf_document(value: Any) -> dict[str, Any]:
    """Validate core CSAF 2.0 integrity rules and create a lossless indexed import."""
    source = _mapping(value, "document root")
    _validate_finite_numbers(source)
    if "document" not in source:
        raise CSAFImportError("document is required")
    document = _mapping(source["document"], "document")
    for field in ("category", "csaf_version", "publisher", "title", "tracking"):
        if field not in document:
            raise CSAFImportError(f"document.{field} is required")
    version = _text(document.get("csaf_version"), "document.csaf_version")
    if version != CSAF_VERSION:
        raise CSAFImportError(f"only CSAF 2.0 is supported; received {version!r}")
    category = _text(document.get("category"), "document.category")
    if not CSAF_DOCUMENT_CATEGORY_PATTERN.fullmatch(category):
        raise CSAFImportError(
            "document.category must not start or end with whitespace, hyphen, underscore or period"
        )
    _text(document.get("title"), "document.title")
    publisher = _mapping(document.get("publisher"), "document.publisher")
    publisher_category = _text(publisher.get("category"), "document.publisher.category")
    if publisher_category not in CSAF_PUBLISHER_CATEGORIES:
        raise CSAFImportError(
            f"document.publisher.category must be one of {sorted(CSAF_PUBLISHER_CATEGORIES)}"
        )
    for field in ("name", "namespace"):
        _text(publisher.get(field), f"document.publisher.{field}")

    tracking = _mapping(document.get("tracking"), "document.tracking")
    for field in (
        "id", "status", "version", "initial_release_date",
        "current_release_date", "revision_history",
    ):
        if field not in tracking:
            raise CSAFImportError(f"document.tracking.{field} is required")
    tracking_id = _text(tracking.get("id"), "document.tracking.id")
    status = _text(tracking.get("status"), "document.tracking.status")
    if status not in CSAF_TRACKING_STATUSES:
        raise CSAFImportError(
            f"document.tracking.status must be one of {sorted(CSAF_TRACKING_STATUSES)}"
        )
    _text(tracking.get("version"), "document.tracking.version")
    _date_time(tracking.get("initial_release_date"), "document.tracking.initial_release_date")
    _date_time(tracking.get("current_release_date"), "document.tracking.current_release_date")
    history = _array(tracking.get("revision_history"), "document.tracking.revision_history")
    if not history:
        raise CSAFImportError("document.tracking.revision_history must not be empty")
    for index, item in enumerate(history):
        path = f"document.tracking.revision_history[{index}]"
        revision = _mapping(item, path)
        _date_time(revision.get("date"), f"{path}.date")
        for field in ("number", "summary"):
            _text(revision.get(field), f"{path}.{field}")
    tracking_version = str(tracking.get("version")).strip()
    latest_revision = str(history[-1].get("number", "")).strip()
    if tracking_version != latest_revision:
        raise CSAFImportError(
            "document.tracking.version must equal the latest "
            f"document.tracking.revision_history number ({tracking_version!r} != {latest_revision!r})"
        )

    products: dict[str, dict[str, Any]] = {}
    groups: dict[str, dict[str, Any]] = {}
    relationships: list[dict[str, Any]] = []
    if "product_tree" in source:
        products, groups, relationships = _index_product_tree(source["product_tree"])

    raw_vulnerabilities = _optional_array(source, "vulnerabilities", "document root")
    category = document["category"]
    vulnerabilities = [
        _index_vulnerability(item, index, category, products, groups)
        for index, item in enumerate(raw_vulnerabilities)
    ]
    return {
        "schema_version": IMPORT_SCHEMA_VERSION,
        "import_format": IMPORT_FORMAT,
        "csaf_version": CSAF_VERSION,
        "advisory_id": tracking_id,
        "title": document["title"],
        "category": document["category"],
        "publisher": deepcopy(document["publisher"]),
        "tracking": deepcopy(tracking),
        "document": deepcopy(document),
        "product_tree": deepcopy(source.get("product_tree")),
        "products": list(products.values()),
        "product_groups": list(groups.values()),
        "relationships": relationships,
        "vulnerabilities": vulnerabilities,
        "source_document": deepcopy(source),
        "import_policy": {
            "offline_only": True,
            "automatic_applicability": False,
            "product_status_is_preserved_not_interpreted_as_asset_finding": True,
            "unknown_source_fields_are_preserved_in_source_document": True,
        },
        "integrity": {
            "product_count": len(products),
            "product_group_count": len(groups),
            "relationship_count": len(relationships),
            "vulnerability_count": len(vulnerabilities),
        },
    }


def serialize_csaf_import(imported: dict[str, Any]) -> str:
    """Serialize an import deterministically for repeatable offline processing."""
    return json.dumps(
        imported, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2
    ) + "\n"
