"""Input adapters onto the canonical universal asset model (ADR section 10).

Two adapters are shipped with this issue, both reusing existing parsed
representations instead of creating duplicate parsing paths:

- ``from_inventory_v2`` maps an ``cds.asset-inventory/2`` document onto
  canonical assets. The source contract is validated by the shared
  validator that owns the ingestor's rules
  (``engine.ingest.evidence.validate_asset_inventory_v2_document``): a
  declaration cannot become ``declared`` in the canonical model without
  the field-level provenance the V2 contract requires, and no second
  divergent copy of the V2 rules exists here.
- ``from_twin`` maps a loaded ``twin.models.DigitalTwin`` (a simulation
  declaration, never runtime evidence) onto canonical assets.

Deliberately NOT implemented (documented in the ADR):

- V1 inventory conversion: synthesizing the mandatory V2 field provenance
  for a V1 document would fabricate provenance the operator never declared.
  The V1 path stays on the dual-version acceptance pattern in the evidence
  ingestor; this adapter rejects V1 documents with a clear error.
- SBOM/CMDB/cloud/CSV adapters: reserved for follow-up issues once the
  canonical core has consumers that need them.

No adapter contacts the network, opens sockets, or modifies evaluated
systems; every input is an in-memory structure the caller already loaded.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Mapping

from engine.assets.core import (
    IDENTITY_FIELDS,
    CanonicalAsset,
    FieldProvenance,
    FieldValue,
    Identifier,
    Interface,
    ProfileRef,
    Relationship,
    UniversalAssetCollection,
    UniversalAssetModelError,
    canonical_uid,
    usable_text,
)
from engine.assets.paths import CommunicationPath
from engine.assets.profiles import _KNOWN_PROFILE_PAYLOADS_V1
from engine.ingest.evidence import (
    EvidenceIngestionError,
    validate_asset_inventory_v2_document,
)

if TYPE_CHECKING:
    from twin.models import DigitalTwin

_V2_SCHEMA_TAG = "cds.asset-inventory/2"

#: Maps the closed twin/V2 asset-type vocabulary onto canonical kinds.
#: Unknown V2 type strings (V2 preserves them as free text) map to "other"
#: with the original declaration preserved in ``extra["inventory_type"]``.
_INVENTORY_TYPE_TO_KIND = {
    "PLC": "plc",
    "RTU": "rtu",
    "SIS": "specialized_equipment",
    "HMI": "hmi",
    "HISTORIAN": "server",
    "GATEWAY": "hardware_appliance",
    "ENGINEERING_STATION": "endpoint",
    "SERVER": "server",
    "WORKSTATION": "endpoint",
    "DOMAIN_CONTROLLER": "server",
    "FIREWALL": "firewall",
    "SWITCH": "network_device",
    "SENSOR": "sensor",
    "ACTUATOR": "actuator",
    "OTHER": "other",
}

_OT_DEVICE_ROLES = frozenset(_KNOWN_PROFILE_PAYLOADS_V1["ot-device"]["role"][1])


def _validated(collection: UniversalAssetCollection) -> UniversalAssetCollection:
    """Run the FULL collection validation on adapter output.

    Adapters build assets by direct construction, which checks per-asset
    invariants but not collection-level ones. Re-parsing the serialized
    collection routes adapter output through the exact same single
    validation path as the interchange parser: duplicate ids, relationship
    endpoint resolution, DAG-cycle rejection, edge caps, asset caps, path
    endpoint resolution and every field bound. An adapter can therefore
    never produce a collection the model itself would refuse to load.
    """
    return UniversalAssetCollection.from_document(collection.to_dict())


def _identity_field_value(
    asset: Mapping[str, Any],
    field_name: str,
    provenance_by_field: Mapping[str, Mapping[str, Any]],
) -> FieldValue:
    """One identity field, carrying the source's validated provenance.

    The shared V2 validator has already enforced that every declared
    recognized field carries provenance, so a usable value here is always
    a genuinely provenance-backed declaration.
    """
    usable = usable_text(asset.get(field_name))
    if usable is None:
        return FieldValue()
    raw_provenance = provenance_by_field.get(field_name)
    provenance = (
        FieldProvenance.from_dict(
            raw_provenance, f"asset {asset.get('asset_id')!r} field {field_name}"
        ) if raw_provenance is not None else None
    )
    return FieldValue(value=usable, status="declared", provenance=provenance)


def _v2_asset_extra(item: Mapping[str, Any]) -> dict[str, Any]:
    """Bounded extra preservation for one V2 asset record."""
    extra: dict[str, Any] = {}
    protocols = item.get("protocols")
    if isinstance(protocols, list) and protocols:
        # Bounded preservation: extra payloads are capped exactly like
        # every preserved unknown mapping in the core.
        clean_protocols = [
            protocol for protocol in protocols if isinstance(protocol, str)
        ]
        extra["protocols"] = [protocol[:64] for protocol in clean_protocols][:8]
        if len(clean_protocols) > 8 or any(
            len(protocol) > 64 for protocol in clean_protocols
        ):
            extra["protocols_truncated"] = True
    for passthrough in ("role", "process_function", "criticality"):
        value = item.get(passthrough)
        if isinstance(value, (str, int, bool)):
            extra[f"inventory_{passthrough}"] = value
    return extra


def _v2_declared_context(item: Mapping[str, Any]) -> dict[str, Any] | None:
    """Structured V2 context (role, process_function, criticality).

    The shared validator has already validated these objects against the
    twin model's contracts (ProcessFunction/AssetCriticality), so they are
    preserved in the versioned declared-context profile instead of being
    silently dropped (reviewer finding).
    """
    payload: dict[str, Any] = {}
    role = item.get("role")
    if isinstance(role, str) and role.strip():
        payload["role"] = role[:128]
    process_function = item.get("process_function")
    if isinstance(process_function, dict):
        function: dict[str, Any] = {
            key: process_function[key] for key in (
                "process_area", "function", "description", "basis",
            ) if isinstance(process_function.get(key), str)
        }
        for list_field in ("inputs", "outputs"):
            values = process_function.get(list_field)
            if isinstance(values, list):
                clean_values = [value for value in values if isinstance(value, str)]
                function[list_field] = [
                    value[:256] for value in clean_values
                ][:16]
                if len(clean_values) > 16 or any(
                    len(value) > 256 for value in clean_values
                ):
                    function[f"{list_field}_truncated"] = True
        payload["process_function"] = function
    criticality = item.get("criticality")
    if isinstance(criticality, dict):
        payload["criticality"] = _v2_declared_criticality(criticality)
    return payload or None


def _v2_declared_criticality(criticality: Mapping[str, Any]) -> dict[str, Any]:
    """Bounded criticality assessment with explicit truncation markers."""
    assessment: dict[str, Any] = {}
    for key in ("level", "basis", "rationale", "consequence_of_loss"):
        value = criticality.get(key)
        if isinstance(value, str):
            assessment[key] = value[:1024]
            if len(value) > 1024:
                assessment[f"{key}_truncated"] = True
    dimensions = criticality.get("impact_dimensions")
    if isinstance(dimensions, list):
        assessment["impact_dimensions"] = [
            value for value in dimensions if isinstance(value, str)
        ][:6]
    return assessment


def _v2_asset_relationships(item: Mapping[str, Any]) -> list[Relationship]:
    """Typed relationships from depends_on and feedback_dependencies.

    Mirrors the source contract's prerequisite-graph rule: a depends_on
    edge that the source ALSO declares in feedback_dependencies is an
    intentional process loop, not a prerequisite. Emitting it as a
    ``depends_on`` canonical relationship would create a depends_on cycle
    the canonical model rejects, so feedback-marked edges are emitted as
    ``feedback_dependency`` only (the DAG-excluded type), preserving legal
    feedback loops without weakening per-type cycle detection.
    """
    feedback = {
        target for target in (item.get("feedback_dependencies") or [])
        if isinstance(target, str)
    }
    depends_on = [
        target for target in (item.get("depends_on") or [])
        if isinstance(target, str)
    ]
    relationships = [
        Relationship(target_asset_id=target, type="depends_on")
        for target in depends_on if target not in feedback
    ]
    relationships.extend(
        Relationship(target_asset_id=target, type="feedback_dependency")
        for target in sorted(feedback)
    )
    return relationships


def _v2_asset_from_item(
    item: Mapping[str, Any],
    index: int,
    source_label: str,
    provenance_by_field: Mapping[str, Mapping[str, Any]],
) -> CanonicalAsset:
    """Build one canonical asset from one validated V2 inventory record."""
    asset_id = item["asset_id"]
    inventory_type = item.get("type")
    extra = _v2_asset_extra(item)
    if inventory_type is None:
        kind, kind_source = "other", "fallback_unspecified"
    elif isinstance(inventory_type, str) and inventory_type in _INVENTORY_TYPE_TO_KIND:
        kind, kind_source = _INVENTORY_TYPE_TO_KIND[inventory_type], "declared"
    else:
        # V2 preserves unsupported type strings; keep them verbatim in
        # extra instead of coercing (mirrors the ingestor's rule).
        kind, kind_source = "other", "fallback_unspecified"
        extra["inventory_type"] = str(inventory_type)[:64]
    identity = {
        field_name: _identity_field_value(item, field_name, provenance_by_field)
        for field_name in IDENTITY_FIELDS
    }
    catalog = usable_text(item.get("catalog_number"))
    identifiers = (
        [Identifier(type="catalog_number", value=catalog, exactness="exact")]
        if catalog else []
    )
    interfaces: tuple[Interface, ...] = ()
    ip = usable_text(item.get("ip"))
    zone = usable_text(item.get("zone"))
    if ip or zone:
        try:
            interfaces = (Interface(ip=ip or None, zone=zone or None),)
        except UniversalAssetModelError:
            # V2 inventory ips are free text; preserve the declaration
            # instead of failing the whole conversion.
            if ip:
                extra["inventory_ip"] = ip[:256]
            if zone:
                interfaces = (Interface(zone=zone),)
    profiles: list[ProfileRef] = []
    declared_context = _v2_declared_context(item)
    if declared_context is not None:
        profiles.append(ProfileRef(
            name="declared-context", version=1, status="validated",
            payload=declared_context,
        ))
    role = extra.get("inventory_role")
    if isinstance(role, str) and role in _OT_DEVICE_ROLES:
        profiles.append(ProfileRef(
            name="ot-device", version=1, status="validated", payload={"role": role},
        ))
    return CanonicalAsset(
        asset_id=asset_id,
        uid=canonical_uid(source_label, asset_id),
        kind=kind,
        kind_source=kind_source,
        identity=identity,
        identifiers=tuple(identifiers),
        profiles=tuple(profiles),
        interfaces=interfaces,
        relationships=tuple(_v2_asset_relationships(item)),
        name=None,
        description=(usable_text(item.get("description")) or None),
        extra=extra,
    )


def _v2_paths(
    paths: list[dict[str, Any]],
    path_provenance: list[dict[str, dict[str, Any]]],
) -> tuple[CommunicationPath, ...]:
    """Typed communication paths with field-level provenance, in source order."""
    typed = []
    for record, provenance in zip(paths, path_provenance, strict=True):
        payload = dict(record)
        if provenance:
            payload["field_provenance"] = provenance
        typed.append(CommunicationPath.from_dict(
            payload, f"communication_paths[{record.get('path_id')}]"
        ))
    return tuple(typed)


def _path_summary_relationships(
    paths: tuple[CommunicationPath, ...],
) -> dict[str, list[Relationship]]:
    """One synthetic connected_to per adjacent asset pair.

    Directional path evidence lives in the typed path records; the
    relationship graph keeps a single adjacency edge per pair so consumers
    that only walk relationships still see the connection, and duplicate
    relationships can no longer reject legitimate multi-path inventories.
    For ``destination_to_source`` paths the declared flow is destination
    to source, so the edge is synthesized from the destination asset; for
    ``bidirectional`` paths both directions are declared. Paths are NOT
    silently converted: the verbatim direction stays on the typed record.
    """
    replacements: dict[str, list[Relationship]] = {}
    seen_pairs: set[tuple[str, str]] = set()
    for path in paths:
        if path.direction == "destination_to_source":
            candidate_pairs: tuple[tuple[str, str], ...] = (
                (path.destination_asset_id, path.source_asset_id),)
        elif path.direction == "bidirectional":
            candidate_pairs = (
                (path.source_asset_id, path.destination_asset_id),
                (path.destination_asset_id, path.source_asset_id),
            )
        else:
            candidate_pairs = ((path.source_asset_id, path.destination_asset_id),)
        for pair in candidate_pairs:
            if pair in seen_pairs:
                continue
            seen_pairs.add(pair)
            replacements.setdefault(pair[0], []).append(Relationship(
                target_asset_id=pair[1],
                type="connected_to",
                note=None,
            ))
    return replacements


def from_inventory_v2(
    document: Any, source_label: str = "inventory-v2"
) -> UniversalAssetCollection:
    """Map an ``cds.asset-inventory/2`` document onto canonical assets.

    The document is validated against the source contract FIRST by the
    shared validator (``validate_asset_inventory_v2_document``): provenance
    completeness, limits, duplicate ids, dependency-graph rules and path
    validation all run before any canonical record is built, so nothing
    becomes ``declared`` without the provenance the V2 contract requires.
    """
    if not isinstance(document, Mapping):
        raise UniversalAssetModelError("inventory document: must be a mapping")
    if document.get("schema") != _V2_SCHEMA_TAG:
        tag = document.get("schema")
        raise UniversalAssetModelError(
            f"inventory document schema {tag!r} is not supported here; the canonical "
            "adapter accepts cds.asset-inventory/2 only (V1 documents keep their "
            "existing dual-version ingestion path instead of a provenance-fabricating "
            "conversion)"
        )
    try:
        assets_raw, paths_raw, asset_provenance, path_provenance = (
            validate_asset_inventory_v2_document(document)
        )
    except EvidenceIngestionError as exc:
        raise UniversalAssetModelError(
            f"inventory document failed the source cds.asset-inventory/2 contract: {exc}"
        ) from exc
    assets = [
        _v2_asset_from_item(item, index, source_label, provenance)
        for index, (item, provenance) in enumerate(
            zip(assets_raw, asset_provenance, strict=True)
        )
    ]
    paths = _v2_paths(paths_raw, path_provenance)
    # Synthetic connected_to relationships from the path records (one per
    # ordered endpoint pair) are added on top of the declared relationships.
    replacements = _path_summary_relationships(paths)
    final_assets = []
    for asset in assets:
        if asset.asset_id in replacements:
            combined = list(asset.relationships) + replacements[asset.asset_id]
            final_assets.append(_replace_relationships(asset, tuple(combined)))
        else:
            final_assets.append(asset)
    return _validated(UniversalAssetCollection(
        assets=tuple(final_assets),
        source_label=source_label,
        communication_paths=paths,
    ))


def _replace_relationships(
    asset: CanonicalAsset, relationships: tuple[Relationship, ...]
) -> CanonicalAsset:
    """Immutable replacement of one asset's relationships."""
    return CanonicalAsset(
        asset_id=asset.asset_id,
        uid=asset.uid,
        kind=asset.kind,
        kind_source=asset.kind_source,
        identity=dict(asset.identity),
        identifiers=asset.identifiers,
        profiles=asset.profiles,
        interfaces=asset.interfaces,
        relationships=relationships,
        name=asset.name,
        description=asset.description,
        extra=dict(asset.extra),
    )


# ---------------------------------------------------------------------------
# Digital twin adapter
# ---------------------------------------------------------------------------


def _twin_process_function(function: Any) -> dict[str, Any]:
    description = function.description
    payload: dict[str, Any] = {
        "process_area": function.process_area[:128],
        "function": function.function[:128],
        "description": description[:1024],
        "basis": function.basis,
    }
    if len(description) > 1024:
        payload["description_truncated"] = True
    for field_name, values in (("inputs", function.inputs), ("outputs", function.outputs)):
        if values:
            clipped = [value[:256] for value in values][:16]
            payload[field_name] = clipped
            if len(values) > 16 or any(len(value) > 256 for value in values):
                payload[f"{field_name}_truncated"] = True
    return payload


def _twin_criticality(criticality: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "level": criticality.level,
        "basis": criticality.basis,
    }
    if criticality.rationale:
        payload["rationale"] = criticality.rationale[:1024]
        if len(criticality.rationale) > 1024:
            payload["rationale_truncated"] = True
    if criticality.consequence_of_loss:
        payload["consequence_of_loss"] = criticality.consequence_of_loss[:1024]
        if len(criticality.consequence_of_loss) > 1024:
            payload["consequence_of_loss_truncated"] = True
    if criticality.impact_dimensions:
        payload["impact_dimensions"] = list(criticality.impact_dimensions)[:6]
    return payload


def _twin_operating_limits(limits: tuple[Any, ...]) -> list[dict[str, Any]]:
    bounded = []
    for limit in limits[:16]:
        entry: dict[str, Any] = {
            "parameter": limit.parameter, "unit": limit.unit, "basis": limit.basis,
        }
        if limit.minimum is not None:
            entry["minimum"] = limit.minimum
        if limit.maximum is not None:
            entry["maximum"] = limit.maximum
        if limit.description:
            entry["description"] = limit.description[:256]
            if len(limit.description) > 256:
                entry["description_truncated"] = True
        bounded.append(entry)
    return bounded


def _twin_attributes(attributes: Mapping[str, Any]) -> list[str]:
    """Known twin risk attributes, preserved as a bounded flag list.

    The twin contract restricts attributes to the ``KNOWN_ATTRIBUTES``
    vocabulary (validated at twin load time), so a bounded list of true
    flags preserves them without an unbounded mapping.
    """
    return [key for key, value in sorted(attributes.items()) if value][:64]


def _twin_services(services: tuple[Any, ...]) -> list[str]:
    """Bounded one-line service summaries (the twin stays authoritative)."""
    return [
        f"{service.protocol}:{service.port}:{service.direction}:{service.auth}"[:64]
        for service in services
    ][:8]


def _twin_context_payload(asset: Any) -> dict[str, Any]:
    """Structured twin context for the versioned twin-context profile."""
    context_payload: dict[str, Any] = {"zone": asset.zone[:128]}
    if asset.name and asset.name != asset.id:
        context_payload["name"] = asset.name[:256]
    role = getattr(asset, "role", "unknown")
    if isinstance(role, str):
        context_payload["role"] = role[:128]
    if asset.protocols:
        context_payload["protocols"] = [p[:64] for p in asset.protocols][:16]
    process_function = getattr(asset, "process_function", None)
    if process_function is not None:
        context_payload["process_function"] = _twin_process_function(process_function)
    criticality = getattr(asset, "criticality", None)
    if criticality is not None:
        context_payload["criticality"] = _twin_criticality(criticality)
    operating_limits = getattr(asset, "operating_limits", ())
    if operating_limits:
        context_payload["operating_limits"] = _twin_operating_limits(operating_limits)
    _twin_generation_context(asset, context_payload)
    _twin_flag_lists(asset, context_payload)
    return context_payload


def _twin_flag_lists(asset: Any, context_payload: dict[str, Any]) -> None:
    """Bounded risk-attribute and service summaries for the context profile."""
    attributes = getattr(asset, "attributes", None)
    if attributes:
        flags = _twin_attributes(attributes)
        if flags:
            context_payload["attributes"] = flags
    services = getattr(asset, "services", ())
    if services:
        summaries = _twin_services(services)
        if summaries:
            context_payload["services"] = summaries


def _twin_generation_context(asset: Any, context_payload: dict[str, Any]) -> None:
    """Deployment-generation cohort with its declared basis and rationale."""
    generation = getattr(asset, "deployment_generation", "unknown")
    if generation == "unknown":
        return
    context_payload["deployment_generation"] = generation
    context_payload["deployment_generation_basis"] = getattr(
        asset, "deployment_generation_basis", "unknown"
    )
    rationale = getattr(asset, "deployment_generation_rationale", "")
    if rationale:
        context_payload["deployment_generation_rationale"] = rationale[:1024]


def _twin_asset_from_item(asset: Any, label: str) -> CanonicalAsset:
    """Build one canonical asset from one twin asset declaration.

    Every mapped twin value remains a modeled declaration: fields carry no
    provenance because the twin asserts them by construction, not from
    runtime observation. Twin context (zone, name, protocols, process
    function, criticality, operating limits, deployment generation, risk
    attributes, services) is preserved in the versioned twin-context
    profile; the twin manifest stays authoritative.
    """
    identity = {}
    for field_name in ("vendor", "product", "model", "catalog_number",
                       "hardware_revision", "software_version", "firmware"):
        usable = usable_text(getattr(asset, field_name, None))
        identity[field_name] = (
            FieldValue(value=usable, status="declared") if usable else FieldValue()
        )
    identity["hostname"] = FieldValue()
    role = getattr(asset, "role", "unknown")
    profiles = [ProfileRef(
        name="twin-context", version=1, status="validated",
        payload=_twin_context_payload(asset),
    )]
    if isinstance(role, str) and role in _OT_DEVICE_ROLES:
        profiles.append(ProfileRef(
            name="ot-device", version=1, status="validated", payload={"role": role},
        ))
    extra: dict[str, Any] = {}
    raw_ip = usable_text(asset.ip)
    interfaces: tuple[Interface, ...] = ()
    if raw_ip:
        try:
            interfaces = (Interface(ip=raw_ip),)
        except UniversalAssetModelError:
            # Twin ip values are free text; preserve the declaration in
            # extra instead of failing the whole conversion.
            extra["twin_ip"] = raw_ip[:256]
    # Feedback-marked depends_on edges are intentional process loops in the
    # twin contract (excluded from its prerequisite DAG); emit them as
    # feedback_dependency only, exactly like the V2 adapter, so legal
    # declared feedback twins never become depends_on cycles.
    feedback = set(getattr(asset, "feedback_dependencies", ()))
    relationships = [
        Relationship(target_asset_id=target, type="depends_on")
        for target in getattr(asset, "depends_on", ()) if target not in feedback
    ] + [
        Relationship(target_asset_id=target, type="feedback_dependency")
        for target in sorted(feedback)
    ]
    return CanonicalAsset(
        asset_id=asset.id,
        uid=canonical_uid(label, asset.id),
        kind=_INVENTORY_TYPE_TO_KIND.get(asset.type, "other"),
        kind_source="declared" if asset.type in _INVENTORY_TYPE_TO_KIND else "fallback_unspecified",
        identity=identity,
        profiles=tuple(profiles),
        interfaces=interfaces,
        relationships=tuple(relationships),
        name=None,
        description=(usable_text(asset.description) or None),
        extra=extra,
    )


def from_twin(twin: DigitalTwin, source_label: str | None = None) -> UniversalAssetCollection:
    """Map a digital twin (simulation declaration) onto canonical assets.

    Twin data is *modeled*, never observed runtime evidence: fields carry no
    field-level provenance and the collection's source label marks the twin
    so downstream consumers can tell declarations from observations.
    """
    label = source_label or f"twin:{twin.meta.id}"
    assets = [_twin_asset_from_item(asset, label) for asset in twin.assets.values()]
    # Connections become connected_to relationships (second pass, immutable
    # replacement instead of in-place mutation).
    by_id = {asset.asset_id: asset for asset in assets}
    replacements: dict[str, list[Relationship]] = {}
    seen_pairs: set[tuple[str, str]] = set()
    for connection in twin.connections:
        pair = (connection.src, connection.dst)
        # One connected_to record per ordered pair: twin files may declare
        # several connections (ports, protocols) between the same endpoints.
        if pair in seen_pairs:
            continue
        seen_pairs.add(pair)
        if connection.src in by_id and connection.dst in by_id:
            replacements.setdefault(connection.src, []).append(Relationship(
                target_asset_id=connection.dst,
                type="connected_to",
                note=connection.protocol,
            ))
    final_assets = []
    for asset in assets:
        if asset.asset_id in replacements:
            combined = list(asset.relationships) + replacements[asset.asset_id]
            final_assets.append(_replace_relationships(asset, tuple(combined)))
        else:
            final_assets.append(asset)
    return _validated(UniversalAssetCollection(
        assets=tuple(final_assets), source_label=label
    ))
