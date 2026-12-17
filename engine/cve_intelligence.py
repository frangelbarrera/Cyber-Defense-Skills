"""Deterministic CVE-to-twin assessment with explicit promotion gates.

CVE intelligence remains separate from posture vulnerabilities. Assessments retain
source and asset-identity digests; only records that explicitly opt in and satisfy
all exact-identity/version gates can become ordinary assessment findings.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from fnmatch import fnmatchcase
from typing import Any, Mapping

from engine.applicability import (
    ApplicabilityResult,
    ApplicabilityStatus,
    evaluate_normalized_cve_row,
    parse_version,
    row_affected_version_scope,
    version_scopes_disjoint,
)
from engine.cve_matrix import (
    ALL_VERSIONS_KEY,
    BOUND_KEYS,
    FIXED_BOUND_KEY,
    SUPPORTED_VERSION_SCHEMES,
    VERSION_FIELD_VALUES,
    NormalizedProductRow,
    normalize_product_row,
)
from engine.cve_policy import (
    automatic_applicability_blockers,
    open_lower_bound_blockers,
    row_evidence_blockers,
    row_evidence_substantive_blockers,
)
from engine.probes.base import Finding
from twin.models import Asset, DigitalTwin


@dataclass(frozen=True)
class CveAssessment:
    """One CVE-to-asset evaluation, including provenance and promotion decision."""

    cve_id: str
    title: str
    asset_id: str
    status: str
    reason: str
    source_path: str
    source_sha256: str
    source_ids: tuple[str, ...]
    product_rows: tuple[int, ...]
    record_type: str
    review_status: str
    review_confidence: str
    automatic_applicability: bool | None
    asset_identity: dict[str, str]
    identity_sha256: str
    version_field: str
    installed_version: str
    promotion_eligible: bool
    promotion_blockers: tuple[str, ...]
    source_evidence: tuple[dict[str, Any], ...] = ()
    source_registry_path: str = ""
    source_registry_sha256: str = ""
    source_registry_reviewed_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id,
            "title": self.title,
            "asset_id": self.asset_id,
            "status": self.status,
            "reason": self.reason,
            "source_path": self.source_path,
            "source_sha256": self.source_sha256,
            "source_ids": list(self.source_ids),
            "product_rows": list(self.product_rows),
            "record_type": self.record_type,
            "review_status": self.review_status,
            "review_confidence": self.review_confidence,
            "automatic_applicability": self.automatic_applicability,
            "asset_identity": dict(self.asset_identity),
            "identity_sha256": self.identity_sha256,
            "version_field": self.version_field,
            "installed_version": self.installed_version,
            "promotion_eligible": self.promotion_eligible,
            "promotion_blockers": list(self.promotion_blockers),
            "source_evidence": [dict(item) for item in self.source_evidence],
            "source_registry_path": self.source_registry_path,
            "source_registry_sha256": self.source_registry_sha256,
            "source_registry_reviewed_at": self.source_registry_reviewed_at,
        }


def _asset_identity(asset: Asset) -> dict[str, str]:
    """Return only inventory fields used for product/version identity."""
    return {
        "vendor": str(asset.vendor),
        "product": str(asset.product),
        "model": str(asset.model),
        "hardware_revision": str(asset.hardware_revision),
        "catalog_number": str(asset.catalog_number),
        "software_version": str(asset.software_version),
        "firmware": str(asset.firmware),
    }


def _identity_sha256(asset: Asset) -> str:
    payload = json.dumps(
        _asset_identity(asset),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _has_machine_readable_scope(norm: NormalizedProductRow) -> bool:
    """True only for a canonical, non-rejected row with structured scope.

    Descriptive text (top-level ``fixed_version``/``affected_versions``) is
    never machine-readable scope; only ``version_range`` fields count.
    """
    if norm.rejected:
        return False
    scope = norm.version_range
    return scope.get(ALL_VERSIONS_KEY) is True or any(
        scope.get(key) is not None for key in (*BOUND_KEYS, FIXED_BOUND_KEY)
    )


def _has_exact_identity(norm: NormalizedProductRow) -> bool:
    """Require vendor + exact product + exact model or catalog identifier."""
    identity = norm.identity
    has_exact_model = bool(identity.get("model")) or bool(identity.get("models"))
    has_exact_catalog = bool(identity.get("catalog_numbers"))
    # The applicability adapter deliberately gives product_prefix precedence
    # over product; such a row cannot satisfy this exact-product promotion gate.
    return (
        not identity.get("product_prefix")
        and isinstance(identity.get("vendor"), str)
        and bool(identity["vendor"].strip())
        and isinstance(identity.get("product"), str)
        and bool(identity["product"].strip())
        and (has_exact_model or has_exact_catalog)
    )


def _known_inventory_value(value: Any) -> bool:
    return (
        isinstance(value, str)
        and bool(value.strip())
        and value.strip().casefold() not in {"unknown", "n/a", "not specified"}
    )


def _partial_identity_match(asset: Asset, norm: NormalizedProductRow) -> bool:
    """Retain UNKNOWN only when known inventory fields partially support the row."""
    product = norm.identity
    expected_vendor = product.get("vendor")
    actual_vendor = asset.vendor
    if (
        not isinstance(expected_vendor, str)
        or not expected_vendor.strip()
        or not _known_inventory_value(actual_vendor)
        or actual_vendor.casefold() != expected_vendor.casefold()
    ):
        return False

    expected_product = product.get("product")
    product_prefix = product.get("product_prefix")
    if product_prefix:
        if not isinstance(product_prefix, str) or not product_prefix.strip():
            return False
        expected_product = product_prefix
    if not isinstance(expected_product, str) or not expected_product.strip():
        return False

    actual_product = asset.product
    if _known_inventory_value(actual_product):
        if product_prefix:
            if not actual_product.casefold().startswith(expected_product.casefold()):
                return False
        elif actual_product.casefold() != expected_product.casefold():
            return False

    expected_model = product.get("model")
    expected_models = product.get("models")
    if expected_model is not None or expected_models is not None:
        allowed_models = (
            [expected_model] if expected_model is not None
            else [expected_models] if isinstance(expected_models, str)
            else expected_models
        )
        if not isinstance(allowed_models, (list, tuple)) or not allowed_models:
            return False
        if _known_inventory_value(asset.model) and not any(
            isinstance(value, str) and asset.model.casefold() == value.casefold()
            for value in allowed_models
        ):
            return False

    expected_catalogs = product.get("catalog_numbers")
    if expected_catalogs is not None:
        allowed_catalogs = (
            [expected_catalogs] if isinstance(expected_catalogs, str) else expected_catalogs
        )
        if not isinstance(allowed_catalogs, (list, tuple)) or not allowed_catalogs:
            return False
        if _known_inventory_value(asset.catalog_number) and not any(
            isinstance(value, str) and asset.catalog_number.casefold() == value.casefold()
            for value in allowed_catalogs
        ):
            return False

    expected_patterns = product.get("catalog_number_patterns")
    if expected_patterns is not None:
        allowed_patterns = (
            [expected_patterns] if isinstance(expected_patterns, str) else expected_patterns
        )
        if not isinstance(allowed_patterns, (list, tuple)) or not allowed_patterns:
            return False
        if _known_inventory_value(asset.catalog_number) and not any(
            isinstance(pattern, str)
            and fnmatchcase(asset.catalog_number.casefold(), pattern.casefold())
            for pattern in allowed_patterns
        ):
            return False

    expected_hardware = product.get("hardware_revision")
    if expected_hardware is not None and _known_inventory_value(asset.hardware_revision):
        if not isinstance(expected_hardware, str) or (
            asset.hardware_revision.casefold() != expected_hardware.casefold()
        ):
            return False
    return True


def _effective_version_field(asset: Asset, norm: NormalizedProductRow) -> str:
    scope = norm.version_range
    explicit = scope.get("version_field")
    if explicit in {"software_version", "firmware"}:
        return str(explicit)
    software = asset.software_version
    if isinstance(software, str) and software.strip().casefold() not in {
        "", "unknown", "n/a", "not specified"
    }:
        return "software_version"
    return "firmware"


def _uninterpretable_bounds(norm: NormalizedProductRow) -> list[str]:
    """Declared boundaries the comparator cannot interpret (shared parser)."""
    scope = norm.version_range
    scheme = scope.get("version_scheme", "numeric")
    if not isinstance(scheme, str) or scheme not in SUPPORTED_VERSION_SCHEMES:
        return []
    issues: list[str] = []
    for key in (*BOUND_KEYS, FIXED_BOUND_KEY):
        value = scope.get(key)
        if value is not None and parse_version(value, scheme) is None:
            issues.append(f"{key}={value!r}")
    return issues


def _promotion_blockers(
    *,
    status: ApplicabilityStatus,
    matched_identity: bool,
    product_rows: list[NormalizedProductRow],
    record: Mapping[str, Any],
    posture_exists: bool,
    source_registry: Mapping[str, Any] | None = None,
) -> tuple[str, ...]:
    blockers: list[str] = []
    if status is not ApplicabilityStatus.AFFECTED:
        blockers.append(f"applicability status is {status.value}, not AFFECTED")
    if not matched_identity:
        blockers.append("asset product identity was not confirmed")
    if not product_rows or not any(_has_exact_identity(row) for row in product_rows):
        blockers.append(
            "exact identity requires vendor + product + model/models or catalog_numbers"
        )
    if not product_rows or not any(
        _has_machine_readable_scope(row) for row in product_rows
    ):
        blockers.append(
            "a structured version boundary or all_versions_affected=true is required"
        )
    if not product_rows or not any(
        row.version_range.get("version_field") in VERSION_FIELD_VALUES
        for row in product_rows
    ):
        blockers.append("version_field must explicitly select software_version or firmware")
    if not any(
        _has_exact_identity(row)
        and _has_machine_readable_scope(row)
        and row.version_range.get("version_field") in VERSION_FIELD_VALUES
        for row in product_rows
    ):
        blockers.append(
            "exact identity, structured version scope and explicit version_field "
            "must coexist on the same affected_products row"
        )
    # Canonical normalization rejects contradictory or ambiguous matrices;
    # promotion must mirror that verdict instead of re-interpreting the raw row.
    for row in product_rows:
        if row.rejected:
            blockers.append(
                "affected_products row rejected by canonical normalization: "
                + "; ".join(row.errors)
            )
            continue
        issues = _uninterpretable_bounds(row)
        if issues:
            blockers.append(
                "declared version bound not interpretable by the comparator: "
                + ", ".join(issues)
            )
    # Shared review policy (D-1): opt-in + final review state + confidence.
    blockers.extend(automatic_applicability_blockers(record))
    # Rev1: rows whose only structured bound is fixed_version mirror the
    # comparator cap (POTENTIALLY_AFFECTED) with an explicit promotion blocker.
    blockers.extend(open_lower_bound_blockers(product_rows))
    # Rev1: records that opt into automatic promotion must carry row-level
    # source_refs on every structured row (per-row evidence contract).
    blockers.extend(row_evidence_blockers(record, product_rows))
    # Rev2 (D-7): row-level evidence must be substantive - each cited id has
    # to resolve in sources.yaml with an authorized source type and belong to
    # the record's own source_ids. The loader enforces the same shared
    # contract, so no promotion path can bypass it.
    blockers.extend(
        row_evidence_substantive_blockers(record, product_rows, source_registry)
    )
    if not posture_exists:
        blockers.append("linked posture record is unavailable")
    return tuple(blockers)


def _row_results(
    asset: Asset, products: list[Any]
) -> list[tuple[int, NormalizedProductRow, ApplicabilityResult]]:
    """Normalize every row once; comparator and gates share the same object."""
    results: list[tuple[int, NormalizedProductRow, ApplicabilityResult]] = []
    for index, product in enumerate(products):
        norm = normalize_product_row(product)
        results.append((index, norm, evaluate_normalized_cve_row(asset, norm)))
    return results


def _select_result(
    results: list[tuple[int, NormalizedProductRow, ApplicabilityResult]]
) -> tuple[ApplicabilityStatus, str, bool, list[tuple[int, NormalizedProductRow, ApplicabilityResult]]]:
    if not results:
        return (
            ApplicabilityStatus.UNKNOWN,
            "CVE record has no usable affected_products matrix",
            False,
            [],
        )
    unresolved_unknown: list[tuple[int, NormalizedProductRow, ApplicabilityResult]] = []
    priority = (
        ApplicabilityStatus.AFFECTED,
        ApplicabilityStatus.POTENTIALLY_AFFECTED,
        ApplicabilityStatus.UNKNOWN,
        ApplicabilityStatus.FIXED,
    )
    for status in priority:
        matching = [item for item in results if item[2].status is status]
        if not matching:
            continue
        if status is ApplicabilityStatus.UNKNOWN:
            identity_matched = [item for item in matching if item[2].matched_identity]
            if not identity_matched:
                # Defer unknown rows without identity evidence. A different row
                # may still provide a more useful identity-matched fixed/range result.
                unresolved_unknown = matching
                continue
            matching = identity_matched
        selected = matching[0][2]
        return (
            status,
            selected.reason,
            any(item[2].matched_identity for item in matching),
            matching,
        )

    identity_matched_outside_range = [
        item for item in results
        if item[2].status is ApplicabilityStatus.NOT_AFFECTED
        and item[2].matched_identity
    ]
    if identity_matched_outside_range:
        selected = identity_matched_outside_range[0][2]
        return (
            ApplicabilityStatus.NOT_AFFECTED,
            selected.reason,
            True,
            identity_matched_outside_range,
        )
    if unresolved_unknown:
        selected = unresolved_unknown[0][2]
        return (
            ApplicabilityStatus.UNKNOWN,
            selected.reason,
            False,
            unresolved_unknown,
        )
    return (
        ApplicabilityStatus.NOT_AFFECTED,
        "asset identity/version does not match any affected product row",
        False,
        [],
    )


def _source_evidence(
    record: Mapping[str, Any],
    selected_rows: list[tuple[int, NormalizedProductRow, ApplicabilityResult]],
    source_registry: Mapping[str, Any] | None,
) -> tuple[dict[str, Any], ...]:
    """Resolve advisory- and row-level source ids into reportable provenance."""
    registry = source_registry if isinstance(source_registry, Mapping) else {}
    evidence: list[dict[str, Any]] = []

    def add(source_id: Any, scope: str, product_row: int | None) -> None:
        if not isinstance(source_id, str) or not source_id.strip():
            return
        source = registry.get(source_id)
        if isinstance(source, Mapping):
            organization = source.get("organization")
            source_type = source.get("type")
            url = source.get("url")
            resolved = (
                isinstance(organization, str) and bool(organization.strip())
                and isinstance(source_type, str) and bool(source_type.strip())
                and isinstance(url, str) and url.startswith("https://")
            )
        else:
            organization = source_type = url = None
            resolved = False
        evidence.append({
            "source_id": source_id,
            "scope": scope,
            "product_row": product_row,
            "resolution": "resolved" if resolved else "unresolved",
            "organization": organization if isinstance(organization, str) else "",
            "type": source_type if isinstance(source_type, str) else "",
            "url": url if isinstance(url, str) and url.startswith("https://") else "",
        })

    for source_id in record.get("source_ids", []) if isinstance(record.get("source_ids"), list) else []:
        add(source_id, "record", None)
    products = record.get("affected_products")
    for index, _norm, _result in selected_rows:
        if not isinstance(products, list) or index >= len(products):
            continue
        row = products[index]
        if not isinstance(row, Mapping):
            continue
        refs = row.get("source_refs")
        if isinstance(refs, list):
            for source_id in refs:
                add(source_id, "affected_product_row", index + 1)
    return tuple(evidence)


def assess_cve_intelligence(
    twin: DigitalTwin, kb: Any
) -> tuple[list[CveAssessment], list[Finding]]:
    """Evaluate curated CVE matrices against the declared twin inventory.

    POTENTIALLY_AFFECTED and UNKNOWN remain uncertainty records. AFFECTED is
    promoted to a formal Finding only when the source record explicitly opts in,
    review confidence is high, and exact identity plus structured version gates
    are all satisfied.
    """
    assessments: list[CveAssessment] = []
    promoted: list[Finding] = []
    records = getattr(kb, "cve_intelligence", {})

    for cve_id, entry in sorted(records.items()):
        record = entry.data
        products = record.get("affected_products")
        if not isinstance(products, list):
            products = []
        for asset_id, asset in sorted(twin.assets.items()):
            row_results = _row_results(asset, products)
            status, reason, matched_identity, selected = _select_result(row_results)
            if status is ApplicabilityStatus.AFFECTED:
                # Conflict gate: any other identity-matched row that did not
                # return AFFECTED is contradictory evidence and fails closed
                # to UNKNOWN -- with one deterministic exception. A row whose
                # NOT_AFFECTED verdict comes from version bounds (identity
                # itself matched) and whose affected version scope is
                # PROVABLY DISJOINT from every AFFECTED row's scope is
                # branch-scoped evidence, not a contradiction: vendor matrices
                # partition product lines into version branches (e.g. a
                # "V1.5-V1.25" prefix row next to exact "V1.26"/"V1.27"/
                # "V1.28" rows), so the disjoint row's bounds say nothing
                # about versions living in another row's branch. Disjointness
                # must be provable from the declared boundaries alone; any
                # unprovable scope (rejected row, unparsable bound,
                # all_versions_affected, missing bounds) or any overlap keeps
                # the conservative UNKNOWN outcome. FIXED rows always
                # conflict: a fix boundary extending into another row's
                # affected zone is a genuine contradiction.
                affected_scopes = [
                    row_affected_version_scope(
                        item[1],
                        default_version_field=_effective_version_field(asset, item[1]),
                    )
                    for item in selected
                ]
                scopes_provable = bool(affected_scopes) and all(
                    scope is not None for scope in affected_scopes
                )
                provable_affected_scopes = [
                    scope for scope in affected_scopes if scope is not None
                ]
                conflicting = []
                for item in row_results:
                    result = item[2]
                    if (
                        not result.matched_identity
                        or result.status is ApplicabilityStatus.AFFECTED
                    ):
                        continue
                    if (
                        result.status is ApplicabilityStatus.NOT_AFFECTED
                        and scopes_provable
                    ):
                        candidate_scope = row_affected_version_scope(
                            item[1],
                            default_version_field=_effective_version_field(asset, item[1]),
                        )
                        if candidate_scope is not None and all(
                            version_scopes_disjoint(scope, candidate_scope)
                            for scope in provable_affected_scopes
                        ):
                            continue
                    conflicting.append(item)
                if conflicting:
                    selected = [*selected, *conflicting]
                    status = ApplicabilityStatus.UNKNOWN
                    matched_identity = True
                    conflict_rows = ", ".join(str(item[0] + 1) for item in conflicting)
                    reason = (
                        "conflicting identity-matched affected_products rows; "
                        f"additional row(s) {conflict_rows} did not return AFFECTED"
                    )
            # Do not clutter the report with unrelated vendor/product rows.
            # Fixed or out-of-range matches are retained when identity matched.
            if status is ApplicabilityStatus.NOT_AFFECTED and not matched_identity:
                continue

            if status is ApplicabilityStatus.UNKNOWN and not matched_identity:
                relevant_unknown = [
                    item for item in selected
                    if _partial_identity_match(asset, item[1])
                ]
                if not relevant_unknown:
                    continue
                selected = relevant_unknown

            selected_norms = [item[1] for item in selected]
            primary_norm = selected_norms[0] if selected_norms else normalize_product_row({})
            version_field = _effective_version_field(asset, primary_norm)
            installed_version = getattr(asset, version_field, "unknown")
            blockers = _promotion_blockers(
                status=status,
                matched_identity=matched_identity,
                product_rows=selected_norms,
                record=record,
                posture_exists=(
                    isinstance(record.get("knowledge_links"), Mapping)
                    and record["knowledge_links"].get("posture_record") in kb.vulns
                ),
                source_registry=getattr(kb, "source_registry", None),
            )
            can_promote = not blockers
            source_ids = record.get("source_ids", [])
            assessment = CveAssessment(
                cve_id=cve_id,
                title=str(record.get("title", cve_id)),
                asset_id=asset_id,
                status=status.value,
                reason=reason,
                source_path=entry.source_path,
                source_sha256=entry.source_sha256,
                source_ids=tuple(str(item) for item in source_ids if isinstance(item, str)),
                product_rows=tuple(index + 1 for index, _row, _result in selected),
                record_type=str(record.get("record_type", "")),
                review_status=str(record.get("review", {}).get("status", "unknown")),
                review_confidence=str(record.get("review", {}).get("confidence", "unknown")),
                automatic_applicability=record.get("automatic_applicability"),
                asset_identity=_asset_identity(asset),
                identity_sha256=_identity_sha256(asset),
                version_field=version_field,
                installed_version=str(installed_version),
                promotion_eligible=can_promote,
                promotion_blockers=blockers,
                source_evidence=_source_evidence(
                    record, selected, getattr(kb, "source_registry", None)
                ),
                source_registry_path=getattr(kb, "source_registry_path", ""),
                source_registry_sha256=getattr(kb, "source_registry_sha256", ""),
                source_registry_reviewed_at=getattr(kb, "source_registry_reviewed_at", ""),
            )
            assessments.append(assessment)
            if can_promote:
                promoted.append(_promote_assessment(assessment, record, kb))

    assessments.sort(key=lambda item: (item.cve_id, item.asset_id))
    promoted.sort(key=lambda item: item.id)
    return assessments, promoted


def _promote_assessment(
    assessment: CveAssessment, record: Mapping[str, Any], kb: Any
) -> Finding:
    links = record.get("knowledge_links", {})
    posture_id = links.get("posture_record") if isinstance(links, Mapping) else None
    posture = kb.vulns[posture_id]
    techniques = links.get("attack_techniques", ()) if isinstance(links, Mapping) else ()
    if not techniques:
        techniques = posture.techniques
    mitigations = tuple(
        str(item) for item in record.get("mitigations", []) if isinstance(item, str)
    )
    references = tuple(
        str(item) for item in record.get("references", []) if isinstance(item, str)
    )
    evidence = (
        f"applicability: {assessment.status} — {assessment.reason}",
        f"product matrix row(s): {', '.join(str(row) for row in assessment.product_rows)}",
        f"installed {assessment.version_field}: {assessment.installed_version}",
        f"asset identity SHA-256: {assessment.identity_sha256}",
        f"source record SHA-256: {assessment.source_sha256}",
        f"source record: {assessment.source_path}",
    )
    return Finding(
        id=f"CVE:{assessment.cve_id}:{assessment.asset_id}",
        title=f"{assessment.cve_id}: {assessment.title}",
        severity=posture.severity,
        category="vulnerability",
        description=str(record.get("summary", assessment.title)),
        assets=(assessment.asset_id,),
        evidence=evidence,
        techniques=tuple(str(item) for item in techniques),
        iec62443=tuple(item for item in mitigations if item.startswith("IEC 62443")),
        recommendation=" ".join(mitigations),
        extra={
            "cve_id": assessment.cve_id,
            "source_path": assessment.source_path,
            "source_sha256": assessment.source_sha256,
            "source_ids": list(assessment.source_ids),
            "source_evidence": [dict(item) for item in assessment.source_evidence],
            "source_registry_path": assessment.source_registry_path,
            "source_registry_sha256": assessment.source_registry_sha256,
            "source_registry_reviewed_at": assessment.source_registry_reviewed_at,
            "product_rows": list(assessment.product_rows),
            "identity_sha256": assessment.identity_sha256,
            "posture_record": posture_id,
            "references": list(references),
        },
    )
