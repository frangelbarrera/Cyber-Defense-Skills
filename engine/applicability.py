"""Conservative, vendor-neutral product and version applicability matching."""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from fnmatch import fnmatchcase
from typing import Any, Mapping

from engine.cve_matrix import (
    SUPPORTED_VERSION_SCHEMES,
    VERSION_FIELD_VALUES,
    NormalizedProductRow,
    normalize_product_row,
)


class ApplicabilityStatus(str, Enum):
    AFFECTED = "AFFECTED"
    FIXED = "FIXED"
    NOT_AFFECTED = "NOT_AFFECTED"
    POTENTIALLY_AFFECTED = "POTENTIALLY_AFFECTED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True)
class ApplicabilityResult:
    status: ApplicabilityStatus
    reason: str
    matched_identity: bool = False


_VERSION = re.compile(r"^\d+(?:\.\d+){0,5}$")
_SIEMENS_VERSION = re.compile(r"^[Vv]?\d+(?:\.\d+){0,5}(?:-\d+)?$")
_SIEMENS_UPDATE = re.compile(r"^[Vv]?(\d+(?:\.\d+)*)\s+Update\s+(\d+)$", re.IGNORECASE)


def _version(value: Any, scheme: str = "numeric") -> tuple[int, ...] | None:
    if not isinstance(value, str):
        return None
    candidate = value.strip()
    if scheme == "numeric":
        if not _VERSION.fullmatch(candidate):
            return None
        parts = candidate.split(".")
    elif scheme == "siemens-dotted-hyphen":
        if not _SIEMENS_VERSION.fullmatch(candidate):
            return None
        candidate = candidate.lstrip("Vv")
        parts = re.split(r"[.-]", candidate)
    elif scheme == "siemens-update":
        match = _SIEMENS_UPDATE.fullmatch(candidate)
        if match is None:
            return None
        parts = match.group(1).split(".")
        parts.append(match.group(2))
    else:
        return None
    return tuple(int(part) for part in parts)


def _compare(left: tuple[int, ...], right: tuple[int, ...]) -> int:
    width = max(len(left), len(right))
    a, b = left + (0,) * (width - len(left)), right + (0,) * (width - len(right))
    return (a > b) - (a < b)


@dataclass(frozen=True)
class VersionScope:
    """Provable affected-version scope of one normalized CVE product row.

    ``lower``/``upper`` are ``(version_tuple, inclusive)`` pairs; ``None``
    means "unbounded in that direction". The scope is the closed-form
    intersection of the row's declared boundaries: exactly the version set on
    which the comparator can return ``AFFECTED`` (or the attested /
    ``POTENTIALLY_AFFECTED`` cap for open-lower fixed-only rows).
    """

    lower: tuple[tuple[int, ...], bool] | None
    upper: tuple[tuple[int, ...], bool] | None
    version_scheme: str
    version_field: str | None


def row_affected_version_scope(
    norm: NormalizedProductRow,
    *,
    default_version_field: str | None = None,
) -> VersionScope | None:
    """Compute the affected version scope of a canonical row, or ``None``.

    Returns ``None`` (scope unprovable -> treat as overlapping, fail closed)
    for every case where a deterministic scope cannot be derived from the row
    alone: rejected/ambiguous rows, unsupported version schemes, unparsable
    boundaries, empty (contradictory) ranges, ``all_versions_affected`` rows
    and rows without any structured boundary. The function never raises and
    shares the comparator's parser, so a scope proven here is guaranteed to
    agree with the verdicts ``evaluate_normalized_cve_row`` produces.
    """
    if norm.rejected:
        return None
    scope = norm.version_range
    scheme = scope.get("version_scheme", "numeric")
    if not isinstance(scheme, str) or scheme not in SUPPORTED_VERSION_SCHEMES:
        return None
    if scope.get("all_versions_affected") is True:
        return None
    if not norm.has_structured_scope:
        return None
    declared_field = scope.get("version_field")
    if declared_field is None:
        version_field = default_version_field
    elif isinstance(declared_field, str) and declared_field in VERSION_FIELD_VALUES:
        version_field = declared_field
    else:
        return None

    lower: tuple[tuple[int, ...], bool] | None = None
    upper: tuple[tuple[int, ...], bool] | None = None
    for key, inclusive in (
        ("version_start_including", True),
        ("version_start_excluding", False),
    ):
        value = scope.get(key)
        if value is None:
            continue
        parsed = _version(value, scheme)
        if parsed is None:
            return None
        # Use the comparator's zero-padded ordering, not tuple ordering:
        # 1.2 and 1.2.0 are the same version, and an exclusive lower bound
        # must win that tie regardless of how many components were written.
        if lower is None:
            lower = (parsed, inclusive)
        else:
            relation = _compare(parsed, lower[0])
            if relation > 0 or (relation == 0 and lower[1] and not inclusive):
                lower = (parsed, inclusive)
    for key, inclusive in (
        ("version_end_including", True),
        ("version_end_excluding", False),
        # ``fixed_version`` bounds the affected zone from above (versions at
        # or above it are FIXED, never AFFECTED), so it participates in the
        # affected scope as an exclusive upper bound.
        ("fixed_version", False),
    ):
        value = scope.get(key)
        if value is None:
            continue
        parsed = _version(value, scheme)
        if parsed is None:
            return None
        # Most restrictive end wins; an exclusive upper bound wins a semantic
        # tie even when the source wrote a shorter/longer dotted version.
        if upper is None:
            upper = (parsed, inclusive)
        else:
            relation = _compare(parsed, upper[0])
            if relation < 0 or (relation == 0 and upper[1] and not inclusive):
                upper = (parsed, inclusive)
    if lower is not None and upper is not None:
        relation = _compare(lower[0], upper[0])
        empty = relation > 0 or (relation == 0 and (not lower[1] or not upper[1]))
        if empty:
            # The comparator flags such ranges as contradictory/empty and
            # never returns AFFECTED; keep the scope unprovable (conservative).
            return None
    return VersionScope(
        lower=lower,
        upper=upper,
        version_scheme=scheme,
        version_field=version_field,
    )


def version_scopes_comparable(left: VersionScope, right: VersionScope) -> bool:
    """Whether two intervals describe the same version dimension/comparator.

    Numeric intervals from different schemes or different inventory fields
    cannot establish branch disjointness. A missing field means both rows use
    the same asset-dependent default; it is comparable only with another
    unspecified field (or after the assessment gate resolves both defaults).
    """
    return (
        left.version_scheme == right.version_scheme
        and left.version_field == right.version_field
    )


def version_scopes_disjoint(left: VersionScope, right: VersionScope) -> bool:
    """True only when two comparable, proven scopes cannot share a version.

    Deterministic interval algebra over ``(version, inclusive)`` bounds: the
    scopes are disjoint when one ends strictly before the other starts, where
    a shared boundary value keeps the scopes non-disjoint unless at least one
    of the two touching sides is exclusive. Different version schemes or
    inventory fields are not comparable and therefore never prove disjointness.
    """
    if not version_scopes_comparable(left, right):
        return False

    def ends_before(
        upper: tuple[tuple[int, ...], bool] | None,
        lower: tuple[tuple[int, ...], bool] | None,
    ) -> bool:
        if upper is None or lower is None:
            return False
        relation = _compare(upper[0], lower[0])
        return relation < 0 or (relation == 0 and not (upper[1] and lower[1]))

    return ends_before(left.upper, right.lower) or ends_before(right.upper, left.lower)


def evaluate_applicability(asset: Mapping[str, Any],
                           criteria: Mapping[str, Any]) -> ApplicabilityResult:
    """Match explicit identity and vendor-declared version boundaries.

    Catalog patterns are shell-style globs and are honored only when an
    advisory explicitly supplies them. Unknown identity/version syntax fails
    closed; no model, catalog, or firmware value is inferred from banners.
    """
    if not isinstance(asset, Mapping) or not isinstance(criteria, Mapping):
        return ApplicabilityResult(ApplicabilityStatus.UNKNOWN, "asset and criteria must be mappings")
    compared = 0
    for field in ("vendor", "product", "model", "hardware_revision"):
        expected = criteria.get(field)
        if expected is None:
            continue
        actual = asset.get(field)
        if (not isinstance(actual, str) or not actual.strip()
                or actual.casefold() in {"unknown", "n/a", "not specified"}):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
                f"missing asset {field}; identity cannot be confirmed")
        compared += 1
        if actual.casefold() != str(expected).casefold():
            return ApplicabilityResult(ApplicabilityStatus.NOT_AFFECTED,
                f"{field} does not match advisory criteria")
    catalog_numbers = criteria.get("catalog_numbers")
    if catalog_numbers is not None:
        if isinstance(catalog_numbers, str):
            catalog_numbers = [catalog_numbers]
        if not isinstance(catalog_numbers, (list, tuple)) or not catalog_numbers:
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN, "invalid catalog_numbers criteria")
        actual_catalog = asset.get("catalog_number")
        if (not isinstance(actual_catalog, str) or not actual_catalog.strip()
                or actual_catalog.casefold() in {"unknown", "n/a", "not specified"}):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
                "missing asset catalog_number; catalog identity cannot be confirmed")
        if any(not isinstance(item, str) or not item.strip() for item in catalog_numbers):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN, "invalid catalog number entry")
        compared += 1
        if not any(actual_catalog.casefold() == item.casefold() for item in catalog_numbers):
            return ApplicabilityResult(ApplicabilityStatus.NOT_AFFECTED,
                "catalog_number does not match the advisory's exact catalog list")

    catalog_patterns = criteria.get("catalog_number_patterns")
    if catalog_patterns is not None:
        if isinstance(catalog_patterns, str):
            catalog_patterns = [catalog_patterns]
        if not isinstance(catalog_patterns, (list, tuple)) or not catalog_patterns:
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
                "invalid catalog_number_patterns criteria")
        actual_catalog = asset.get("catalog_number")
        if (not isinstance(actual_catalog, str) or not actual_catalog.strip()
                or actual_catalog.casefold() in {"unknown", "n/a", "not specified"}):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
                "missing asset catalog_number; catalog pattern cannot be evaluated")
        if any(not isinstance(pattern, str) or not pattern.strip() for pattern in catalog_patterns):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN, "invalid catalog pattern entry")
        compared += 1
        if not any(fnmatchcase(actual_catalog.casefold(), pattern.casefold())
                   for pattern in catalog_patterns):
            return ApplicabilityResult(ApplicabilityStatus.NOT_AFFECTED,
                "catalog_number does not match declared catalog patterns")

    models = criteria.get("models")
    if models is not None:
        if isinstance(models, str):
            models = [models]
        actual_model = asset.get("model")
        if not isinstance(models, (list, tuple)) or not models:
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN, "invalid models criteria")
        if (not isinstance(actual_model, str) or not actual_model.strip()
                or actual_model.casefold() in {"unknown", "n/a", "not specified"}):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
                "missing asset model; model identity cannot be confirmed")
        if any(not isinstance(item, str) or not item.strip() for item in models):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN, "invalid model entry")
        compared += 1
        if not any(actual_model.casefold() == item.casefold() for item in models):
            return ApplicabilityResult(ApplicabilityStatus.NOT_AFFECTED,
                "model does not match the advisory's explicit model list")

    product_prefix = criteria.get("product_prefix")
    if product_prefix is not None:
        actual_product = asset.get("product")
        if (not isinstance(actual_product, str) or not actual_product.strip()
                or actual_product.casefold() in {"unknown", "n/a", "not specified"}):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
                "missing asset product; product-prefix identity cannot be confirmed")
        if not isinstance(product_prefix, str) or not product_prefix.strip():
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN, "invalid product_prefix criteria")
        compared += 1
        if not actual_product.casefold().startswith(product_prefix.casefold()):
            return ApplicabilityResult(ApplicabilityStatus.NOT_AFFECTED,
                "product does not match the declared product prefix")
    if compared == 0:
        return ApplicabilityResult(ApplicabilityStatus.UNKNOWN, "no product identity discriminator in criteria")

    vendor = criteria.get("vendor")
    if not isinstance(vendor, str) or not vendor.strip():
        return ApplicabilityResult(
            ApplicabilityStatus.UNKNOWN, "explicit vendor identity is required for confirmation"
        )
    product_identity_fields = (
        "product", "product_prefix", "model", "models",
        "catalog_numbers", "catalog_number_patterns",
    )
    if not any(criteria.get(field) for field in product_identity_fields):
        return ApplicabilityResult(
            ApplicabilityStatus.UNKNOWN,
            "vendor match alone cannot identify a specific product",
        )

    all_versions = criteria.get("all_versions_affected")
    if all_versions is not None and type(all_versions) is not bool:
        return ApplicabilityResult(
            ApplicabilityStatus.UNKNOWN, "all_versions_affected must be a boolean", True
        )

    names = ("version_start_including", "version_start_excluding",
             "version_end_including", "version_end_excluding", "fixed_version")
    scheme = criteria.get("version_scheme", "numeric")
    if not isinstance(scheme, str) or scheme not in SUPPORTED_VERSION_SCHEMES:
        return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
            "unsupported vendor version scheme requires a dedicated comparator", True)
    parsed_bounds = {key: _version(criteria[key], scheme) for key in names if criteria.get(key) is not None}
    if any(value is None for value in parsed_bounds.values()):
        return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
            "unsupported advisory version syntax requires vendor-specific comparison", True)
    bounds: dict[str, tuple[int, ...]] = {
        key: value for key, value in parsed_bounds.items() if value is not None
    }

    lower_candidates: list[tuple[tuple[int, ...], bool]] = [
        (bounds[name], name.endswith("excluding"))
        for name in ("version_start_including", "version_start_excluding") if name in bounds
    ]
    upper_candidates = [
        (bounds[name], name.endswith("excluding"))
        for name in ("version_end_including", "version_end_excluding") if name in bounds
    ]
    effective_lower = max(lower_candidates, key=lambda item: (item[0], item[1])) if lower_candidates else None
    effective_upper = min(upper_candidates, key=lambda item: (item[0], not item[1])) if upper_candidates else None
    if effective_lower and effective_upper:
        relation = _compare(effective_lower[0], effective_upper[0])
        if relation > 0 or (relation == 0 and
                (effective_lower[1] or effective_upper[1])):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
                "contradictory or empty advisory version range", True)
    if "fixed_version" in bounds and effective_lower:
        relation = _compare(bounds["fixed_version"], effective_lower[0])
        if relation < 0 or (relation == 0 and effective_lower[1]):
            return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
                "fixed_version precedes the declared affected range", True)

    if all_versions:
        if bounds:
            return ApplicabilityResult(
                ApplicabilityStatus.UNKNOWN,
                "all_versions_affected conflicts with explicit version boundaries",
                True,
            )
        return ApplicabilityResult(ApplicabilityStatus.AFFECTED,
            "specific vendor/product identity matches and advisory declares all versions affected", True)

    if not bounds:
        return ApplicabilityResult(ApplicabilityStatus.POTENTIALLY_AFFECTED,
            "identity matches but no version range is declared", True)

    version_field = criteria.get("version_field", "version")
    if not isinstance(version_field, str) or not version_field.strip():
        return ApplicabilityResult(ApplicabilityStatus.UNKNOWN, "invalid version_field", True)
    current = _version(asset.get(version_field), scheme)
    if current is None:
        return ApplicabilityResult(ApplicabilityStatus.POTENTIALLY_AFFECTED,
            "identity matches but installed version is missing or unsupported", True)
    if "fixed_version" in bounds and _compare(current, bounds["fixed_version"]) >= 0:
        return ApplicabilityResult(ApplicabilityStatus.FIXED,
            "installed version is at or above declared fixed version", True)

    checks = (
        ("version_start_including", lambda comparison: comparison < 0),
        ("version_start_excluding", lambda comparison: comparison <= 0),
        ("version_end_including", lambda comparison: comparison > 0),
        ("version_end_excluding", lambda comparison: comparison >= 0),
    )
    for name, outside in checks:
        if name in bounds and outside(_compare(current, bounds[name])):
            return ApplicabilityResult(ApplicabilityStatus.NOT_AFFECTED,
                f"installed version is outside {name} bound", True)
    return ApplicabilityResult(ApplicabilityStatus.AFFECTED,
        "product identity and declared numeric version range match", True)


def evaluate_twin_asset(asset: Any, criteria: Mapping[str, Any]) -> ApplicabilityResult:
    """Evaluate a typed twin Asset using explicit inventory identity fields.

    Firmware is the version fallback only when software_version is absent or
    unknown. No product-family or banner-based inference is performed.
    """
    requested_version_field = criteria.get("version_field")
    if requested_version_field not in (None, "software_version", "firmware"):
        return ApplicabilityResult(ApplicabilityStatus.UNKNOWN,
            "unsupported typed Asset version_field; use software_version or firmware")
    software_version = getattr(asset, "software_version", "unknown")
    has_software_version = (
        isinstance(software_version, str)
        and software_version.strip().casefold() not in {"", "unknown", "n/a", "not specified"}
    )
    default_field = "software_version" if has_software_version else "firmware"
    version_field = requested_version_field or default_field
    identity = {
        "vendor": getattr(asset, "vendor", "unknown"),
        "product": getattr(asset, "product", "unknown"),
        "model": getattr(asset, "model", "unknown"),
        "hardware_revision": getattr(asset, "hardware_revision", "unknown"),
        "catalog_number": getattr(asset, "catalog_number", "unknown"),
        "version": getattr(asset, version_field, "unknown"),
        "software_version": getattr(asset, "software_version", "unknown"),
        "firmware": getattr(asset, "firmware", "unknown"),
    }
    effective_criteria = dict(criteria)
    effective_criteria.setdefault("version_field", version_field)
    return evaluate_applicability(identity, effective_criteria)


def parse_version(value: Any, scheme: str = "numeric") -> tuple[int, ...] | None:
    """Public comparator parser: parse one version string under a scheme.

    Exposed so promotion gates can verify that every declared boundary is
    interpretable by exactly this comparator (single interpretation contract).
    Returns ``None`` when the value is not parsable under the scheme.
    """
    return _version(value, scheme)


def evaluate_cve_product_applicability(
    asset: Any, product: Mapping[str, Any]
) -> ApplicabilityResult:
    """Evaluate one affected_products row using the canonical Asset matcher.

    The row is first reduced to the canonical normalized object
    (``engine.cve_matrix``); the comparator consumes exactly that object, so
    promotion gates that reuse the same object can never diverge from this
    verdict. Rejected (contradictory/ambiguous) rows fail closed as UNKNOWN.
    """
    norm = normalize_product_row(product)
    return evaluate_normalized_cve_row(asset, norm)


def evaluate_normalized_cve_row(
    asset: Any, norm: NormalizedProductRow
) -> ApplicabilityResult:
    """Evaluate a pre-normalized affected_products row against one asset."""
    if norm.rejected:
        return ApplicabilityResult(
            ApplicabilityStatus.UNKNOWN,
            "CVE affected_products row rejected: " + "; ".join(norm.errors),
            True,
        )
    criteria: dict[str, Any] = dict(norm.identity)
    if criteria.get("product_prefix"):
        criteria.pop("product", None)
    criteria.update(norm.version_range)
    result = evaluate_twin_asset(asset, criteria)
    # Rev1 fixed_version rule: a fixed version alone is a fix boundary, not a
    # vendor assertion that every earlier release is affected. Without an
    # explicit version_start_* bound or an all_earlier_versions_affected
    # attestation, the open lower bound is capped at POTENTIALLY_AFFECTED and
    # can never yield the formal AFFECTED verdict required for promotion.
    if (
        result.status is ApplicabilityStatus.AFFECTED
        and norm.fixed_only_open_lower
        and not norm.earlier_versions_attested
    ):
        return ApplicabilityResult(
            ApplicabilityStatus.POTENTIALLY_AFFECTED,
            result.reason
            + "; fixed_version is the only structured bound: declare "
            "version_start_* or version_range.all_earlier_versions_affected: "
            "true to assert that all earlier versions are affected",
            result.matched_identity,
        )
    return result


def evaluate_cve_applicability(asset: Any, record: Mapping[str, Any]) -> ApplicabilityResult:
    """Evaluate a CVE affected_products matrix against one typed twin asset."""
    products = record.get("affected_products") if isinstance(record, Mapping) else None
    if not isinstance(products, list) or not products:
        return ApplicabilityResult(
            ApplicabilityStatus.UNKNOWN, "CVE record has no affected_products matrix"
        )
    results = [
        evaluate_cve_product_applicability(asset, product)
        for product in products
        if isinstance(product, Mapping)
    ]
    if not results:
        return ApplicabilityResult(
            ApplicabilityStatus.UNKNOWN, "CVE product matrix contains no usable rows"
        )
    for status in (
        ApplicabilityStatus.AFFECTED,
        ApplicabilityStatus.POTENTIALLY_AFFECTED,
        ApplicabilityStatus.UNKNOWN,
        ApplicabilityStatus.FIXED,
    ):
        matches = [result for result in results if result.status is status]
        if matches:
            return matches[0]
    return ApplicabilityResult(
        ApplicabilityStatus.NOT_AFFECTED,
        "asset identity/version does not match any affected product row",
        True,
    )
