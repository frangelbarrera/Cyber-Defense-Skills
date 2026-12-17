"""Twin predicate language (v2).

Predicates describe *postures of the twin* in a declarative, non-operational
way. Semantics (explicit, no hidden OR):

- The **top-level list is an AND**: every item must be satisfiable for the
  predicate set to match. This is what stops "one PLC satisfies condition A,
  another PLC satisfies condition B" inflation.
- ``any_asset: <query>``   - matches when *at least one* asset satisfies the query.
- ``all_asset: [queries]`` - matches when *at least one single asset*
  satisfies **every** query in the list (same-asset conjunction).
- ``any_of: [items]``      - explicit alternatives: matches when at least one
  inner item matches. Use this instead of relying on list-OR.

Asset queries support: ``type``, ``protocol``, ``zone_kind``, ``zone``,
``attributes`` (exact-equality subset, AND semantics), ``has_ip``,
``reachable_from_zone_kind`` (graph reachability over allowed connections),
``service_protocol``, ``service_auth``, ``service_port``, ``service_direction``
(service catalog) and ``vendor``/``model`` (exact, case-insensitive).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from twin.models import SERVICE_DIRECTIONS, Asset, DigitalTwin

QUERY_KEYS = {
    "type",
    "protocol",
    "zone_kind",
    "zone",
    "attributes",
    "reachable_from_zone_kind",
    "has_ip",
    "service_protocol",
    "service_auth",
    "service_port",
    "service_direction",
    "vendor",
    "model",
}

PREDICATE_KEYS = {"any_asset", "all_asset", "any_of"}


class PredicateError(ValueError):
    """Raised when a predicate does not follow the documented mini-language."""


@dataclass(frozen=True)
class AssetQuery:
    types: tuple[str, ...]
    protocols: tuple[str, ...]
    zone_kinds: tuple[str, ...]
    zones: tuple[str, ...]
    attributes: dict[str, Any]
    reachable_from_kinds: tuple[str, ...]
    has_ip: bool | None
    service_protocols: tuple[str, ...]
    service_auths: tuple[str, ...]
    service_ports: tuple[int, ...]
    service_directions: tuple[str, ...]
    vendors: tuple[str, ...]
    models: tuple[str, ...]
    source: str


@dataclass(frozen=True)
class GroupMatch:
    """The set of assets satisfying ONE top-level predicate item."""

    index: int
    kind: str                # any_asset | all_asset | any_of
    assets: tuple[str, ...]  # assets satisfying this item (single asset for all_asset groups)


@dataclass(frozen=True)
class Match:
    """Backward-compatible single asset match."""

    asset_id: str
    asset: Asset
    predicate_index: int


def parse_query(query: dict, source: str) -> AssetQuery:
    if not isinstance(query, dict):
        raise PredicateError(f"{source}: asset query must be a mapping")
    unknown = set(query) - QUERY_KEYS
    if unknown:
        raise PredicateError(
            f"{source}: unknown query keys {sorted(unknown)} (allowed: {sorted(QUERY_KEYS)})"
        )
    attributes = query.get("attributes") or {}
    if not isinstance(attributes, dict):
        raise PredicateError(f"{source}: 'attributes' must be a mapping")
    has_ip = query.get("has_ip")
    if has_ip is not None and type(has_ip) is not bool:
        raise PredicateError(f"{source}: has_ip must be a YAML boolean (true/false)")
    ports: tuple[int, ...] = ()
    raw_ports = query.get("service_port")
    if raw_ports is not None:
        values = raw_ports if isinstance(raw_ports, (list, tuple)) else [raw_ports]
        if any(type(port) is not int or not 1 <= port <= 65535 for port in values):
            raise PredicateError(f"{source}: service_port must contain integer ports in 1..65535")
        ports = tuple(values)
    for key in ("service_direction", "vendor", "model"):
        raw = query.get(key)
        if raw is None:
            continue
        values = raw if isinstance(raw, (list, tuple)) else [raw]
        for value in values:
            if not isinstance(value, str) or not value.strip():
                raise PredicateError(f"{source}: {key} must be non-empty string(s)")
        if key == "service_direction":
            for value in values:
                if str(value) not in SERVICE_DIRECTIONS:
                    raise PredicateError(
                        f"{source}: service_direction '{value}' invalid "
                        f"(allowed: {', '.join(SERVICE_DIRECTIONS)})"
                    )
    raw_auth = query.get("service_auth")
    auth_values = raw_auth if isinstance(raw_auth, (list, tuple)) else (
        [raw_auth] if raw_auth is not None else []
    )
    if "unknown" in auth_values:
        raise PredicateError(
            f"{source}: service_auth=unknown cannot activate a predicate; "
            "model unknown evidence separately from confirmed authentication states"
        )
    return AssetQuery(
        types=_to_tuple(query.get("type")),
        protocols=_to_tuple(query.get("protocol")),
        zone_kinds=_to_tuple(query.get("zone_kind")),
        zones=_to_tuple(query.get("zone")),
        attributes=dict(attributes),
        reachable_from_kinds=_to_tuple(query.get("reachable_from_zone_kind")),
        has_ip=has_ip,
        service_protocols=_to_tuple(query.get("service_protocol")),
        service_auths=_to_tuple(query.get("service_auth")),
        service_ports=ports,
        service_directions=_to_tuple(query.get("service_direction")),
        vendors=_to_tuple(query.get("vendor")),
        models=_to_tuple(query.get("model")),
        source=source,
    )


def _to_tuple(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, (list, tuple)):
        return tuple(str(v) for v in value)
    return (str(value),)


def query_matches(query: AssetQuery, asset: Asset, twin: DigitalTwin) -> bool:
    if query.types and asset.type not in query.types:
        return False
    if query.protocols:
        declared = set(asset.protocols) | {s.protocol for s in asset.services}
        if not declared & set(query.protocols):
            return False
    zone = twin.zones[asset.zone]
    if query.zone_kinds and zone.kind not in query.zone_kinds:
        return False
    if query.zones and asset.zone not in query.zones:
        return False
    for key, expected in query.attributes.items():
        if asset.attributes.get(key) != expected:
            return False
    if query.has_ip is not None:
        if bool(asset.ip) is not query.has_ip:
            return False
    if query.reachable_from_kinds:
        if asset.id not in twin.reachable_from(query.reachable_from_kinds):
            return False
    if query.service_protocols:
        have = {s.protocol for s in asset.services}
        if not have & set(query.service_protocols):
            return False
    if query.service_auths:
        have = {s.auth for s in asset.services}
        if not have & set(query.service_auths):
            return False
    if query.service_ports:
        have = {str(s.port) for s in asset.services}
        if not have & set(query.service_ports):
            return False
    if query.service_directions:
        have = {s.direction for s in asset.services}
        if not have & set(query.service_directions):
            return False
    if query.vendors:
        if asset.vendor.lower() not in {v.lower() for v in query.vendors}:
            return False
    if query.models:
        if asset.model.lower() not in {m.lower() for m in query.models}:
            return False
    return True


def _assets_satisfying(query: AssetQuery, twin: DigitalTwin) -> list[str]:
    return [asset.id for asset in twin.assets.values() if query_matches(query, asset, twin)]


def _evaluate_item(item: dict, index: int, twin: DigitalTwin, source: str) -> list[str]:
    """Evaluate ONE top-level predicate item; return the assets that satisfy it."""
    if not isinstance(item, dict):
        raise PredicateError(f"{source}: predicate[{index}] must be a mapping")
    keys = set(item) & PREDICATE_KEYS
    if len(item) != 1 or not keys:
        raise PredicateError(
            f"{source}: predicate[{index}] must be a single-key mapping with one of "
            f"{sorted(PREDICATE_KEYS)} (got keys {sorted(item)})"
        )
    kind = keys.pop()
    if kind == "any_asset":
        query = parse_query(item["any_asset"], f"{source}: predicate[{index}].any_asset")
        return _assets_satisfying(query, twin)
    if kind == "all_asset":
        entries = item["all_asset"]
        if not isinstance(entries, list) or not entries:
            raise PredicateError(
                f"{source}: predicate[{index}].all_asset must be a non-empty list of queries"
            )
        queries = [
            parse_query(q, f"{source}: predicate[{index}].all_asset[{i}]")
            for i, q in enumerate(entries)
        ]
        same_asset: list[str] = []
        for asset in twin.assets.values():
            if all(query_matches(q, asset, twin) for q in queries):
                same_asset.append(asset.id)
        return same_asset
    # any_of: explicit alternatives
    entries = item["any_of"]
    if not isinstance(entries, list) or not entries:
        raise PredicateError(
            f"{source}: predicate[{index}].any_of must be a non-empty list of predicate items"
        )
    matched: list[str] = []
    for sub_index, sub_item in enumerate(entries):
        if not isinstance(sub_item, dict):
            raise PredicateError(
                f"{source}: predicate[{index}].any_of[{sub_index}] must be a mapping"
            )
        sub_keys = set(sub_item) & {"any_asset", "all_asset"}
        if len(sub_item) != 1 or not sub_keys:
            raise PredicateError(
                f"{source}: predicate[{index}].any_of[{sub_index}] must be a single-key "
                f"mapping with key 'any_asset' or 'all_asset'"
            )
        sub_kind = sub_keys.pop()
        if sub_kind == "any_asset":
            query = parse_query(
                sub_item["any_asset"], f"{source}: predicate[{index}].any_of[{sub_index}]"
            )
            matched.extend(_assets_satisfying(query, twin))
        else:
            entries_all = sub_item["all_asset"]
            if not isinstance(entries_all, list) or not entries_all:
                raise PredicateError(
                    f"{source}: predicate[{index}].any_of[{sub_index}].all_asset must be "
                    f"a non-empty list"
                )
            queries = [
                parse_query(q, f"{source}: predicate[{index}].any_of[{sub_index}].all_asset[{i}]")
                for i, q in enumerate(entries_all)
            ]
            for asset in twin.assets.values():
                if all(query_matches(q, asset, twin) for q in queries):
                    matched.append(asset.id)
    return list(dict.fromkeys(matched))


def evaluate_predicates(
    predicates: list[dict] | None,
    twin: DigitalTwin,
    source: str = "<predicate>",
) -> list[GroupMatch]:
    """Evaluate a top-level AND list of predicate items.

    Returns the :class:`GroupMatch` for every item when **all** items are
    satisfiable; returns an empty list when at least one item is not
    satisfiable (the predicate set as a whole fails).
    """
    if not predicates:
        return []
    groups: list[GroupMatch] = []
    for index, item in enumerate(predicates):
        assets = _evaluate_item(item, index, twin, source)
        if not assets:
            return []  # AND semantics: one unsatisfied item fails the whole set
        kind = (set(item) & PREDICATE_KEYS).pop()
        groups.append(GroupMatch(index=index, kind=kind, assets=tuple(assets)))
    return groups


def matched_assets(
    predicates: list[dict] | None,
    twin: DigitalTwin,
    source: str = "<predicate>",
) -> list[str]:
    """Union of assets satisfying an AND-list of predicate items ([] if it fails)."""
    groups = evaluate_predicates(predicates, twin, source)
    union: list[str] = []
    for group in groups:
        for asset_id in group.assets:
            if asset_id not in union:
                union.append(asset_id)
    return union


def predicates_match(predicates: list[dict] | None, twin: DigitalTwin,
                     source: str = "<predicate>") -> bool:
    return bool(evaluate_predicates(predicates, twin, source))
