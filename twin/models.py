"""Digital twin data model for OT attack simulation.

Everything here models a *simulation* environment only. The engine refuses to
operate on a twin whose ``meta.simulation`` flag is not explicitly ``true``:
this is the first hard safety boundary of the platform.

The model is intentionally declarative. Assets carry risk attributes that
describe a *posture* (for example "this simulated PLC accepts unauthenticated
write commands"), a **service catalog** (protocol, port, authentication,
direction) and live inside zones whose **monitoring** declares which sensor
capabilities exist (network IDS, OT-aware protocol logging, program-change
audit, independent process instrumentation, out-of-band SIS monitoring).
No exploit code, no payloads, no packet generation exists anywhere in this
package.
"""

from __future__ import annotations

import math
import re
from collections import deque
from dataclasses import dataclass, field
from typing import Any

ZONE_KINDS = ("IT", "DMZ", "OT", "SAFETY")

# Upper bound on edge expansions for one path-analysis query. Zone-level
# connections expand to complete bipartite graphs, so a depth/max_paths cap
# alone cannot bound the search on dense twins; this global budget does.
# Exhausting it is FAIL-CLOSED: paths() raises TwinComplexityError instead of
# returning a partial list that consumers could mistake for the complete
# enumeration (plan Phase 1).
_PATH_EXPANSION_BUDGET = 10_000

# Upper bound on directed edge writes while BUILDING the adjacency graph
# itself. Path budgets cannot help if constructing the graph is already
# quadratic in the number of assets; this bounds that construction cost and
# fails with an informative error instead of exhausting memory/CPU on a
# pathologically dense twin (plan Phase 1).
_ADJACENCY_EDGE_BUDGET = 200_000

# Global INPUT budget: the total number of declared entities (zones + assets
# + connections) one manifest may carry. The two budgets above only bound
# what happens AFTER loading; without this cap the load itself - and every
# per-connection preprocessing step - would be unbounded. Load-time work is
# therefore O(_TWIN_INPUT_BUDGET) (plan Phase 1).
_TWIN_INPUT_BUDGET = 50_000

# Hard cap on the depth parameter of paths(): the enumeration is recursive,
# so a caller-supplied depth beyond the interpreter recursion limit would
# crash with RecursionError on long chain topologies. Values above the cap
# are REJECTED with ValueError - explicitly, never silently clamped
# (plan Phase 1).
_PATH_DEPTH_CAP = 128

ASSET_TYPES = (
    "PLC",
    "RTU",
    "SIS",
    "HMI",
    "HISTORIAN",
    "GATEWAY",
    "ENGINEERING_STATION",
    "SERVER",
    "WORKSTATION",
    "DOMAIN_CONTROLLER",
    "FIREWALL",
    "SWITCH",
    "SENSOR",
    "ACTUATOR",
    "OTHER",
)

# Asset roles describe the declared function in the modeled site, not a
# product identity or a capability inferred from a port, hostname or banner.
ASSET_ROLES = (
    "process_controller",
    "safety_controller",
    "process_sensor",
    "process_actuator",
    "operator_interface",
    "historian",
    "protocol_gateway",
    "engineering_station",
    "supervisory_server",
    "network_infrastructure",
    "field_device",
    "other",
    "unknown",
)
ROLE_ASSET_TYPES = {
    "process_controller": ("PLC", "RTU"),
    "safety_controller": ("SIS",),
    "process_sensor": ("SENSOR",),
    "process_actuator": ("ACTUATOR",),
    "operator_interface": ("HMI",),
    "historian": ("HISTORIAN",),
    "protocol_gateway": ("GATEWAY",),
    "engineering_station": ("ENGINEERING_STATION", "WORKSTATION"),
    "supervisory_server": ("SERVER",),
    "network_infrastructure": ("FIREWALL", "SWITCH"),
    "field_device": ("PLC", "RTU", "SIS", "SENSOR", "ACTUATOR"),
    "other": ("OTHER",),
}
PROCESS_CONTEXT_ROLES = frozenset({
    "process_controller", "safety_controller", "process_sensor", "process_actuator",
})
DEPLOYMENT_GENERATIONS = ("legacy", "transitional", "modern", "unknown")
CONTEXT_BASES = ("modeled", "inferred", "unknown")
CRITICALITY_LEVELS = ("low", "moderate", "high", "critical", "unknown")
CRITICALITY_DIMENSIONS = (
    "safety", "availability", "integrity", "environment", "production", "quality",
)

KNOWN_ATTRIBUTES = (
    "unauthenticated_write",      # write/command channel accepts ops without authentication
    "preauth_session",            # session establishment possible before authentication
    "default_credentials",        # vendor default credentials still active (simulated)
    "hardcoded_credentials",      # credentials embedded in configuration/code (simulated)
    "firmware_eol",               # firmware unsupported / end of life
    "engineering_access_open",    # engineering protocol reachable without restrictions
    "accepts_remote_logic_download",  # remote program/logic download permitted
    "safety_instrumented",        # part of a Safety Instrumented Function
    "spoofable_display_values",   # HMI can display values decoupled from process (Loss of View)
    "legacy_os",                  # unsupported operating system
    "no_integrity_verification",  # logic/firmware changes are not integrity checked
    "os",                         # operating system posture, e.g. windows-xp-embedded (simulated)
    # CVE flags are set only after exact product/version applicability review.
    "cve_2021_22681_affected",
    "cve_2022_38465_affected",
    "cve_2025_40943_affected",
    "cve_2025_9124_affected",
    "cve_2025_9066_affected",
    "cve_2025_9364_affected",
    "cve_2026_11317_affected",
)

SERVICE_AUTH_MODES = ("none", "password", "certificate", "unknown")
SERVICE_DIRECTIONS = ("listens", "connects")

# Well-known OT/IT service ports, used ONLY when an asset declares `protocols`
# without an explicit `services` catalog (backward compatibility).
DEFAULT_PORTS: dict[str, int] = {
    "modbus-tcp": 502,
    "s7comm": 102,
    "iec-104": 2404,
    "dnp3": 20000,
    "opc-da": 135,
    "opc-ua": 4840,
    "codesys": 1200,
    "sql": 1433,
    "rdp": 3389,
    "ssh": 22,
    "https": 443,
    "ethercat": 8899,
    "ethernet-ip": 44818,
}

SENSOR_CAPABILITIES = (
    "network_ids",          # L3/L4 network intrusion detection (scans, floods, sessions)
    "protocol_logging",     # OT-aware deep inspection: function codes, writes, telecontrol
    "program_change_audit", # engineering/controller event audit: logic download, task change
    "process_anomaly",      # independent process instrumentation / cross-validation
    "sis_monitoring",       # out-of-band monitoring of the Safety Instrumented Function
)


class TwinComplexityError(ValueError):
    """Raised when twin input size, graph construction or path enumeration
    exceeds its declared resource budget."""


class TwinValidationError(ValueError):
    """Raised when a twin definition is invalid or unsafe to load."""


def _require(mapping: dict, key: str, context: str) -> Any:
    if key not in mapping:
        raise TwinValidationError(f"{context}: missing required field '{key}'")
    return mapping[key]


def _slugify(text: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
    return slug or "twin"



def _context_mapping(value: Any, context: str, allowed: set[str]) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise TwinValidationError(f"{context}: must be a mapping")
    unknown = set(value) - allowed
    if unknown:
        raise TwinValidationError(
            f"{context}: unknown fields {sorted(unknown)} (allowed: {sorted(allowed)})"
        )
    return value


def _context_text(value: Any, field_name: str, context: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TwinValidationError(f"{context}.{field_name}: must be a non-empty string")
    return value.strip()


def _context_string_tuple(value: Any, field_name: str, context: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list):
        raise TwinValidationError(f"{context}.{field_name}: must be a list of strings")
    result: list[str] = []
    seen: set[str] = set()
    for index, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise TwinValidationError(
                f"{context}.{field_name}[{index}]: must be a non-empty string"
            )
        item = item.strip()
        if item in seen:
            raise TwinValidationError(
                f"{context}.{field_name}: duplicate value {item!r}"
            )
        seen.add(item)
        result.append(item)
    return tuple(result)


def _context_basis(value: Any, context: str) -> str:
    if not isinstance(value, str) or value not in CONTEXT_BASES:
        raise TwinValidationError(
            f"{context}.basis: must be one of {', '.join(CONTEXT_BASES)}"
        )
    return value


def _optional_finite_number(value: Any, field_name: str, context: str) -> float | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TwinValidationError(f"{context}.{field_name}: must be a finite number or null")
    number = float(value)
    if not math.isfinite(number):
        raise TwinValidationError(f"{context}.{field_name}: must be a finite number")
    return number


def _validated_port(value: Any, context: str, *, allow_none: bool = False) -> int | None:
    """Validate a TCP/UDP port without accepting Python's bool/int coercions."""
    if value is None and allow_none:
        return None
    if isinstance(value, bool) or not isinstance(value, int):
        raise TwinValidationError(
            f"{context}: port must be an integer from 1 through 65535; "
            "booleans and strings are not accepted"
        )
    if not 1 <= value <= 65535:
        raise TwinValidationError(f"{context}: port must be between 1 and 65535")
    return value


def _find_directed_cycle(graph: dict[str, set[str]]) -> list[str] | None:
    """Return one deterministic directed cycle, or None; iterative to avoid recursion."""
    state: dict[str, int] = {}
    path: list[str] = []
    path_positions: dict[str, int] = {}

    for root in sorted(graph):
        if state.get(root, 0):
            continue
        state[root] = 1
        path_positions[root] = 0
        path.append(root)
        stack: list[tuple[str, Any]] = [(root, iter(sorted(graph[root])))]

        while stack:
            node, children = stack[-1]
            try:
                child = next(children)
            except StopIteration:
                stack.pop()
                state[node] = 2
                path.pop()
                path_positions.pop(node)
                continue

            child_state = state.get(child, 0)
            if child_state == 0:
                state[child] = 1
                path_positions[child] = len(path)
                path.append(child)
                stack.append((child, iter(sorted(graph[child]))))
            elif child_state == 1:
                return path[path_positions[child]:] + [child]
    return None


def _dependency_component_ids(graph: dict[str, set[str]]) -> dict[str, int]:
    """Compute directed strongly connected components using iterative Kosaraju."""
    reverse: dict[str, set[str]] = {node: set() for node in graph}
    for source, targets in graph.items():
        for target in targets:
            reverse[target].add(source)

    visited: set[str] = set()
    finish_order: list[str] = []
    for root in sorted(graph):
        if root in visited:
            continue
        visited.add(root)
        stack: list[tuple[str, Any]] = [(root, iter(sorted(graph[root])))]
        while stack:
            node, children = stack[-1]
            try:
                child = next(children)
            except StopIteration:
                finish_order.append(node)
                stack.pop()
                continue
            if child not in visited:
                visited.add(child)
                stack.append((child, iter(sorted(graph[child]))))

    component_ids: dict[str, int] = {}
    component = 0
    for root in reversed(finish_order):
        if root in component_ids:
            continue
        component_ids[root] = component
        stack_nodes = [root]
        while stack_nodes:
            node = stack_nodes.pop()
            for child in sorted(reverse[node], reverse=True):
                if child not in component_ids:
                    component_ids[child] = component
                    stack_nodes.append(child)
        component += 1
    return component_ids


@dataclass(frozen=True)
class ProcessFunction:
    """Declared process purpose; basis distinguishes model declarations from inference."""

    process_area: str
    function: str
    description: str
    inputs: tuple[str, ...] = ()
    outputs: tuple[str, ...] = ()
    basis: str = "modeled"

    @classmethod
    def from_dict(cls, data: Any, context: str) -> ProcessFunction:
        data = _context_mapping(
            data, context,
            {"process_area", "function", "description", "inputs", "outputs", "basis"},
        )
        if "basis" not in data:
            raise TwinValidationError(
                f"{context}.basis: is required; declare modeled, inferred or unknown"
            )
        basis = _context_basis(data.get("basis"), context)
        return cls(
            process_area=_context_text(data.get("process_area"), "process_area", context),
            function=_context_text(data.get("function"), "function", context),
            description=_context_text(data.get("description"), "description", context),
            inputs=_context_string_tuple(data.get("inputs", []), "inputs", context),
            outputs=_context_string_tuple(data.get("outputs", []), "outputs", context),
            basis=basis,
        )


@dataclass(frozen=True)
class AssetCriticality:
    """Contextual operational criticality; deliberately not a numeric risk score."""

    level: str
    basis: str
    rationale: str = ""
    consequence_of_loss: str = ""
    impact_dimensions: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: Any, context: str) -> AssetCriticality:
        data = _context_mapping(
            data, context,
            {"level", "basis", "rationale", "consequence_of_loss", "impact_dimensions"},
        )
        level = data.get("level")
        if not isinstance(level, str) or level not in CRITICALITY_LEVELS:
            raise TwinValidationError(
                f"{context}.level: must be one of {', '.join(CRITICALITY_LEVELS)}"
            )
        basis = _context_basis(data.get("basis"), context)
        rationale = data.get("rationale", "")
        consequence = data.get("consequence_of_loss", "")
        if not isinstance(rationale, str) or not isinstance(consequence, str):
            raise TwinValidationError(
                f"{context}: rationale and consequence_of_loss must be strings"
            )
        rationale = rationale.strip()
        consequence = consequence.strip()
        dimensions = _context_string_tuple(
            data.get("impact_dimensions", []), "impact_dimensions", context
        )
        invalid_dimensions = set(dimensions) - set(CRITICALITY_DIMENSIONS)
        if invalid_dimensions:
            raise TwinValidationError(
                f"{context}.impact_dimensions: unknown dimensions "
                f"{sorted(invalid_dimensions)} (allowed: {', '.join(CRITICALITY_DIMENSIONS)})"
            )
        if level == "unknown":
            if basis != "unknown":
                raise TwinValidationError(
                    f"{context}: level 'unknown' requires basis 'unknown'"
                )
            if consequence:
                raise TwinValidationError(
                    f"{context}: consequence_of_loss cannot be asserted when level is unknown"
                )
        else:
            if basis not in {"modeled", "inferred"}:
                raise TwinValidationError(
                    f"{context}: a known level requires basis 'modeled' or 'inferred'"
                )
            if not rationale or not consequence:
                raise TwinValidationError(
                    f"{context}: a known level requires rationale and consequence_of_loss"
                )
        return cls(
            level=level,
            basis=basis,
            rationale=rationale,
            consequence_of_loss=consequence,
            impact_dimensions=dimensions,
        )


@dataclass(frozen=True)
class OperatingLimit:
    """One declared process boundary, with explicit units and evidence semantics."""

    parameter: str
    unit: str
    basis: str
    minimum: float | None = None
    maximum: float | None = None
    description: str = ""

    @classmethod
    def from_dict(cls, data: Any, context: str) -> OperatingLimit:
        data = _context_mapping(
            data, context, {"parameter", "unit", "basis", "minimum", "maximum", "description"}
        )
        parameter = _context_text(data.get("parameter"), "parameter", context)
        unit = _context_text(data.get("unit"), "unit", context)
        basis = _context_basis(data.get("basis"), context)
        minimum = _optional_finite_number(data.get("minimum"), "minimum", context)
        maximum = _optional_finite_number(data.get("maximum"), "maximum", context)
        description = data.get("description", "")
        if not isinstance(description, str):
            raise TwinValidationError(f"{context}.description: must be a string")
        if basis == "unknown":
            if minimum is not None or maximum is not None:
                raise TwinValidationError(
                    f"{context}: basis 'unknown' cannot include numeric limits"
                )
        else:
            if minimum is None and maximum is None:
                raise TwinValidationError(
                    f"{context}: modeled/inferred limits require minimum or maximum"
                )
            if unit.casefold() == "unknown":
                raise TwinValidationError(
                    f"{context}.unit: a modeled/inferred limit requires a known unit"
                )
            if minimum is not None and maximum is not None and minimum > maximum:
                raise TwinValidationError(
                    f"{context}: minimum cannot exceed maximum"
                )
        return cls(
            parameter=parameter,
            unit=unit,
            basis=basis,
            minimum=minimum,
            maximum=maximum,
            description=description.strip(),
        )


@dataclass(frozen=True)
class TwinQualityIssue:
    """Non-fatal model-quality finding; incomplete optional context never blocks loading."""

    code: str
    severity: str
    asset_id: str
    message: str


@dataclass(frozen=True)
class Monitoring:
    """Sensor capabilities configured on a zone (simulated posture).

    Each flag means a *different* sensor class; a generic network IDS does not
    see a PLC logic download and an OT protocol logger does not see a scan of
    IT ports. Techniques declare which sensors would observe them and the
    engine intersects that with the zone's declared capabilities.
    """

    network_ids: bool = False
    protocol_logging: bool = False
    program_change_audit: bool = False
    process_anomaly: bool = False
    sis_monitoring: bool = False

    @classmethod
    def from_dict(cls, data: dict | None) -> Monitoring:
        if data is None:
            data = {}
        if not isinstance(data, dict):
            raise TwinValidationError("monitoring: must be a mapping")
        unknown = set(data) - set(SENSOR_CAPABILITIES)
        if unknown:
            raise TwinValidationError(
                f"monitoring: unknown sensor capability {sorted(unknown)} "
                f"(allowed: {', '.join(SENSOR_CAPABILITIES)})"
            )
        values: dict[str, bool] = {}
        for capability in SENSOR_CAPABILITIES:
            value = data.get(capability, False)
            if not isinstance(value, bool):
                raise TwinValidationError(
                    f"monitoring.{capability}: must be a boolean"
                )
            values[capability] = value
        return cls(**values)

    def enabled_sensors(self) -> tuple[str, ...]:
        return tuple(s for s in SENSOR_CAPABILITIES if getattr(self, s))

    def covers(self) -> bool:
        return bool(self.enabled_sensors())


@dataclass(frozen=True)
class Service:
    """A network service exposed (or originated) by an asset."""

    protocol: str
    port: int
    auth: str = "unknown"        # none | password | certificate | unknown
    direction: str = "listens"   # listens | connects

    def __post_init__(self) -> None:
        _validated_port(self.port, f"service {self.protocol}.port")
        if not isinstance(self.auth, str) or self.auth not in SERVICE_AUTH_MODES:
            raise TwinValidationError(
                f"service {self.protocol}: auth '{self.auth}' invalid "
                f"(allowed: {', '.join(SERVICE_AUTH_MODES)})"
            )
        if not isinstance(self.direction, str) or self.direction not in SERVICE_DIRECTIONS:
            raise TwinValidationError(
                f"service {self.protocol}: direction '{self.direction}' invalid "
                f"(allowed: {', '.join(SERVICE_DIRECTIONS)})"
            )

    def endpoint(self, ip: str) -> str:
        host = ip or "<twin-asset>"
        return f"{host}:{self.port}"

    @classmethod
    def from_dict(cls, data: dict, context: str) -> Service:
        if not isinstance(data, dict):
            raise TwinValidationError(f"{context}: service must be a mapping")
        protocol = _require(data, "protocol", context)
        if not isinstance(protocol, str) or not protocol.strip():
            raise TwinValidationError(f"{context}.protocol: must be a non-empty string")
        port = _validated_port(_require(data, "port", context), f"{context}.port")
        if port is None:
            raise TwinValidationError(f"{context}.port: must be an integer from 1 through 65535")
        auth = data.get("auth", "unknown")
        direction = data.get("direction", "listens")
        if not isinstance(auth, str):
            raise TwinValidationError(f"{context}.auth: must be a string")
        if not isinstance(direction, str):
            raise TwinValidationError(f"{context}.direction: must be a string")
        return cls(
            protocol=protocol.strip(),
            port=port,
            auth=auth,
            direction=direction,
        )

    def to_dict(self) -> dict[str, Any]:
        return {"protocol": self.protocol, "port": self.port, "auth": self.auth,
                "direction": self.direction}


def _derive_services(protocols: tuple[str, ...]) -> tuple[Service, ...]:
    """Backward compatibility: derive a minimal service catalog from protocols."""
    services: list[Service] = []
    for protocol in protocols:
        port = DEFAULT_PORTS.get(protocol)
        if port is not None:
            services.append(Service(protocol=protocol, port=port, auth="unknown"))
    return tuple(services)


@dataclass(frozen=True)
class Zone:
    id: str
    name: str
    kind: str
    trust: int = 0
    monitoring: Monitoring = field(default_factory=Monitoring)
    description: str = ""

    @classmethod
    def from_dict(cls, data: dict, index: int) -> Zone:
        ctx = f"zones[{index}]"
        zone_id = str(_require(data, "id", ctx))
        kind = str(_require(data, "kind", ctx))
        if kind not in ZONE_KINDS:
            raise TwinValidationError(
                f"{ctx}: unknown zone kind '{kind}' (allowed: {', '.join(ZONE_KINDS)})"
            )
        trust = data.get("trust", 0)
        if isinstance(trust, bool) or not isinstance(trust, int):
            raise TwinValidationError(f"{ctx}: trust must be an integer between 0 and 5")
        if not 0 <= trust <= 5:
            raise TwinValidationError(f"{ctx}: trust must be between 0 and 5")
        return cls(
            id=zone_id,
            name=str(data.get("name", zone_id)),
            kind=kind,
            trust=trust,
            monitoring=Monitoring.from_dict(data.get("monitoring")),
            description=str(data.get("description", "")),
        )


@dataclass(frozen=True)
class Asset:
    id: str
    name: str
    type: str
    zone: str
    vendor: str = "unknown"
    model: str = "unknown"
    firmware: str = "unknown"
    product: str = "unknown"
    hardware_revision: str = "unknown"
    software_version: str = "unknown"
    ip: str = ""
    protocols: tuple[str, ...] = ()
    services: tuple[Service, ...] = ()
    attributes: dict[str, Any] = field(default_factory=dict)
    description: str = ""
    # Appended to preserve positional-constructor compatibility.
    catalog_number: str = "unknown"
    # Directed functional process dependency metadata, separate from network
    # adjacency. Unmarked depends_on edges are prerequisite relations and must
    # form a DAG. Intentional process feedback loops are permitted only when
    # at least one edge in each loop is repeated in feedback_dependencies.
    # Those feedback edges are excluded when checking the prerequisite DAG.
    # Neither field contributes to adjacency()/reachable_from()/paths(), which
    # are derived exclusively from connections.
    depends_on: tuple[str, ...] = ()
    # Optional Phase 4 context. Defaults preserve every pre-existing manifest
    # and positional Asset constructor; explicit values are never inferred
    # from hostnames, ports, protocols or product families.
    role: str = "unknown"
    process_function: ProcessFunction | None = None
    criticality: AssetCriticality | None = None
    operating_limits: tuple[OperatingLimit, ...] = ()
    # Site deployment cohort, not a manufacturer hardware/product generation.
    deployment_generation: str = "unknown"
    deployment_generation_basis: str = "unknown"
    deployment_generation_rationale: str = ""
    # Explicit subset of depends_on edges that participate in process feedback.
    # Kept separate so existing consumers still receive depends_on as asset ids.
    feedback_dependencies: tuple[str, ...] = ()
    # Optional author-declared taxonomy labels. These are reference context,
    # not observed identity, product matching, or applicability evidence.
    technology_domain_ids: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, data: dict, index: int) -> Asset:
        ctx = f"assets[{index}]"
        asset_id = str(_require(data, "id", ctx))
        asset_type = str(_require(data, "type", ctx))
        if asset_type not in ASSET_TYPES:
            raise TwinValidationError(
                f"{ctx}: unknown asset type '{asset_type}' (allowed: {', '.join(ASSET_TYPES)})"
            )
        protocols = tuple(str(p) for p in (data.get("protocols", []) or []))
        attributes = data.get("attributes", {}) or {}
        for attr in attributes:
            if attr not in KNOWN_ATTRIBUTES:
                raise TwinValidationError(
                    f"{ctx} ({asset_id}): unknown risk attribute '{attr}' "
                    f"(allowed: {', '.join(KNOWN_ATTRIBUTES)})"
                )
        raw_depends_on = data.get("depends_on")
        if raw_depends_on is None:
            depends_on: tuple[str, ...] = ()
        else:
            if not isinstance(raw_depends_on, list):
                raise TwinValidationError(
                    f"{ctx} ({asset_id}): depends_on must be a list of asset "
                    f"ids, got {type(raw_depends_on).__name__}"
                )
            seen_deps: set[str] = set()
            deps: list[str] = []
            for j, dep in enumerate(raw_depends_on):
                if not isinstance(dep, str) or not dep.strip():
                    raise TwinValidationError(
                        f"{ctx} ({asset_id}): depends_on[{j}] must be a "
                        f"non-empty string asset id, got {dep!r}"
                    )
                if dep == asset_id:
                    raise TwinValidationError(
                        f"{ctx} ({asset_id}): depends_on[{j}] must not "
                        "reference the asset itself"
                    )
                if dep in seen_deps:
                    raise TwinValidationError(
                        f"{ctx} ({asset_id}): depends_on lists asset "
                        f"'{dep}' more than once"
                    )
                seen_deps.add(dep)
                deps.append(dep)
            depends_on = tuple(deps)

        raw_feedback = data.get("feedback_dependencies")
        if raw_feedback is None:
            feedback_dependencies: tuple[str, ...] = ()
        else:
            if not isinstance(raw_feedback, list):
                raise TwinValidationError(
                    f"{ctx} ({asset_id}): feedback_dependencies must be a list of "
                    "asset ids"
                )
            seen_feedback: set[str] = set()
            feedback: list[str] = []
            for j, dep in enumerate(raw_feedback):
                if not isinstance(dep, str) or not dep.strip():
                    raise TwinValidationError(
                        f"{ctx} ({asset_id}): feedback_dependencies[{j}] must be a "
                        f"non-empty string asset id, got {dep!r}"
                    )
                if dep in seen_feedback:
                    raise TwinValidationError(
                        f"{ctx} ({asset_id}): feedback_dependencies lists asset "
                        f"'{dep}' more than once"
                    )
                if dep not in depends_on:
                    raise TwinValidationError(
                        f"{ctx} ({asset_id}): feedback_dependencies entry '{dep}' "
                        "must also appear in depends_on"
                    )
                seen_feedback.add(dep)
                feedback.append(dep)
            feedback_dependencies = tuple(feedback)

        raw_role = data.get("role", "unknown")
        if not isinstance(raw_role, str) or raw_role not in ASSET_ROLES:
            raise TwinValidationError(
                f"{ctx} ({asset_id}): role must be one of {', '.join(ASSET_ROLES)}"
            )
        compatible_types = ROLE_ASSET_TYPES.get(raw_role)
        if compatible_types and asset_type not in compatible_types:
            raise TwinValidationError(
                f"{ctx} ({asset_id}): role '{raw_role}' is inconsistent with asset "
                f"type '{asset_type}' (expected: {', '.join(compatible_types)})"
            )

        raw_function = data.get("process_function")
        process_function = (
            None if raw_function is None
            else ProcessFunction.from_dict(raw_function, f"{ctx} ({asset_id}).process_function")
        )
        raw_criticality = data.get("criticality")
        criticality = (
            None if raw_criticality is None
            else AssetCriticality.from_dict(raw_criticality, f"{ctx} ({asset_id}).criticality")
        )

        raw_limits = data.get("operating_limits", [])
        if raw_limits is None:
            raw_limits = []
        if not isinstance(raw_limits, list):
            raise TwinValidationError(
                f"{ctx} ({asset_id}): operating_limits must be a list"
            )
        operating_limits = tuple(
            OperatingLimit.from_dict(
                item, f"{ctx} ({asset_id}).operating_limits[{limit_index}]"
            )
            for limit_index, item in enumerate(raw_limits)
        )
        seen_limit_parameters: set[str] = set()
        for limit in operating_limits:
            signature = limit.parameter.casefold()
            if signature in seen_limit_parameters:
                raise TwinValidationError(
                    f"{ctx} ({asset_id}): duplicate operating limit parameter "
                    f"'{limit.parameter}'"
                )
            seen_limit_parameters.add(signature)

        generation = data.get("deployment_generation", "unknown")
        generation_basis = data.get("deployment_generation_basis", "unknown")
        generation_rationale = data.get("deployment_generation_rationale", "")
        if not isinstance(generation, str) or generation not in DEPLOYMENT_GENERATIONS:
            raise TwinValidationError(
                f"{ctx} ({asset_id}): deployment_generation must be one of "
                f"{', '.join(DEPLOYMENT_GENERATIONS)}"
            )
        if not isinstance(generation_basis, str) or generation_basis not in CONTEXT_BASES:
            raise TwinValidationError(
                f"{ctx} ({asset_id}): deployment_generation_basis must be one of "
                f"{', '.join(CONTEXT_BASES)}"
            )
        if not isinstance(generation_rationale, str):
            raise TwinValidationError(
                f"{ctx} ({asset_id}): deployment_generation_rationale must be a string"
            )
        if generation == "unknown":
            if generation_basis != "unknown":
                raise TwinValidationError(
                    f"{ctx} ({asset_id}): unknown deployment_generation requires "
                    "deployment_generation_basis 'unknown'"
                )
        elif generation_basis not in {"modeled", "inferred"} or not generation_rationale.strip():
            raise TwinValidationError(
                f"{ctx} ({asset_id}): a classified deployment_generation requires "
                "basis 'modeled' or 'inferred' and a non-empty rationale"
            )

        raw_domain_ids = data.get("technology_domain_ids", [])
        if not isinstance(raw_domain_ids, list):
            raise TwinValidationError(
                f"{ctx} ({asset_id}): technology_domain_ids must be a list"
            )
        if len(raw_domain_ids) > 32:
            raise TwinValidationError(
                f"{ctx} ({asset_id}): technology_domain_ids exceeds the 32-label limit"
            )
        domain_ids: list[str] = []
        seen_domain_ids: set[str] = set()
        for domain_index, domain_id in enumerate(raw_domain_ids):
            if (not isinstance(domain_id, str)
                    or not re.fullmatch(r"[A-Z][A-Z0-9-]{1,63}", domain_id)):
                raise TwinValidationError(
                    f"{ctx} ({asset_id}): technology_domain_ids[{domain_index}] "
                    "must be an uppercase taxonomy id"
                )
            if domain_id in seen_domain_ids:
                raise TwinValidationError(
                    f"{ctx} ({asset_id}): duplicate technology domain id '{domain_id}'"
                )
            seen_domain_ids.add(domain_id)
            domain_ids.append(domain_id)

        raw_services = data.get("services", None)
        if raw_services:
            services = tuple(
                Service.from_dict(s, f"{ctx} ({asset_id}).services[{i}]")
                for i, s in enumerate(raw_services)
            )
        else:
            services = _derive_services(protocols)
        return cls(
            id=asset_id,
            name=str(data.get("name", asset_id)),
            type=asset_type,
            zone=str(_require(data, "zone", ctx)),
            vendor=str(data.get("vendor", "unknown")),
            model=str(data.get("model", "unknown")),
            firmware=str(data.get("firmware", "unknown")),
            product=str(data.get("product", "unknown")),
            hardware_revision=str(data.get("hardware_revision", "unknown")),
            software_version=str(data.get("software_version", "unknown")),
            ip=str(data.get("ip", "")),
            protocols=protocols,
            services=services,
            attributes=dict(attributes),
            description=str(data.get("description", "")),
            catalog_number=str(data.get("catalog_number", "unknown")),
            depends_on=depends_on,
            role=raw_role,
            process_function=process_function,
            criticality=criticality,
            operating_limits=operating_limits,
            deployment_generation=generation,
            deployment_generation_basis=generation_basis,
            deployment_generation_rationale=generation_rationale.strip(),
            feedback_dependencies=feedback_dependencies,
            technology_domain_ids=tuple(domain_ids),
        )

    # ------------------------------------------------------------- services
    def services_for_protocol(self, protocol: str) -> tuple[Service, ...]:
        return tuple(s for s in self.services if s.protocol == protocol)

    def primary_service(self, protocol: str | None = None) -> Service | None:
        candidates = self.services_for_protocol(protocol) if protocol else self.services
        return candidates[0] if candidates else None

    def endpoint(self, protocol: str | None = None) -> str:
        service = self.primary_service(protocol)
        if service is not None:
            return service.endpoint(self.ip)
        return self.ip or "<twin-asset>"

    def service_summary(self) -> str:
        if not self.services:
            return "no declared services"
        return "; ".join(
            f"{s.protocol}/{s.port} auth={s.auth} ({s.direction})" for s in self.services
        )


@dataclass(frozen=True)
class Connection:
    """A communication path between two endpoints (zone ids or asset ids)."""

    src: str
    dst: str
    protocol: str
    port: int | None = None
    allowed: bool = True
    bidirectional: bool = True
    description: str = ""

    def __post_init__(self) -> None:
        _validated_port(self.port, "connection.port", allow_none=True)
        if not isinstance(self.allowed, bool):
            raise TwinValidationError("connection.allowed: must be a boolean")
        if not isinstance(self.bidirectional, bool):
            raise TwinValidationError("connection.bidirectional: must be a boolean")

    @classmethod
    def from_dict(cls, data: dict, index: int) -> Connection:
        ctx = f"connections[{index}]"
        if not isinstance(data, dict):
            raise TwinValidationError(f"{ctx}: connection must be a mapping")
        port = _validated_port(data.get("port"), f"{ctx}.port", allow_none=True)
        allowed = data.get("allowed", True)
        bidirectional = data.get("bidirectional", True)
        if not isinstance(allowed, bool):
            raise TwinValidationError(f"{ctx}.allowed: must be a boolean")
        if not isinstance(bidirectional, bool):
            raise TwinValidationError(f"{ctx}.bidirectional: must be a boolean")
        return cls(
            src=str(_require(data, "src", ctx)),
            dst=str(_require(data, "dst", ctx)),
            protocol=str(_require(data, "protocol", ctx)),
            port=port,
            allowed=allowed,
            bidirectional=bidirectional,
            description=str(data.get("description", "")),
        )

    def render(self) -> str:
        port = f":{self.port}" if self.port else ""
        return f"{self.src} -> {self.dst} [{self.protocol}{port}]"


@dataclass(frozen=True)
class TwinMeta:
    id: str
    name: str
    industry: str
    version: str
    simulation: bool
    description: str = ""

    @classmethod
    def from_dict(cls, data: dict) -> TwinMeta:
        if not isinstance(data, dict):
            raise TwinValidationError("meta: must be a mapping")
        name = str(_require(data, "name", "meta"))
        simulation = data.get("simulation", False)
        if simulation is not True:
            raise TwinValidationError(
                "meta: refusing to load - 'simulation: true' is MANDATORY. "
                "This platform operates exclusively on digital twins and isolated labs."
            )
        twin_id = str(data.get("id") or _slugify(name))
        return cls(
            id=twin_id,
            name=name,
            industry=str(data.get("industry", "generic")),
            version=str(data.get("version", "0.0.0")),
            simulation=True,
            description=str(data.get("description", "")),
        )


@dataclass(frozen=True)
class DigitalTwin:
    meta: TwinMeta
    zones: dict[str, Zone]
    assets: dict[str, Asset]
    connections: tuple[Connection, ...]

    # ------------------------------------------------------------------ load
    @classmethod
    def from_dict(cls, data: dict, *, enforce_endpoint_services: bool = False) -> DigitalTwin:
        """Load a twin definition.

        ``enforce_endpoint_services``: when set, every connection must
        be declared by the endpoints' services — the source asset needs a
        matching ``connects`` service and the destination asset a matching
        ``listens`` service, so the model cannot describe a network that
        cannot exist. The file loader (``load_twin``) always enforces this:
        file twins are user-facing models. Pure topological in-memory graphs
        (synthetic test fixtures, graph generators) leave it off because
        they intentionally model connectivity without service declarations.
        """
        if not isinstance(data, dict):
            raise TwinValidationError("twin definition must be a YAML/JSON mapping")
        meta = TwinMeta.from_dict(data.get("meta") or {})
        zones_raw = data.get("zones", []) or []
        assets_raw = data.get("assets", []) or []
        connections_raw = data.get("connections", []) or []
        input_size = len(zones_raw) + len(assets_raw) + len(connections_raw)
        if input_size > _TWIN_INPUT_BUDGET:
            raise TwinComplexityError(
                f"twin input size {input_size} (zones+assets+connections) exceeds "
                f"the {_TWIN_INPUT_BUDGET}-entity budget; split the twin into "
                "smaller manifests"
            )
        zones: dict[str, Zone] = {}
        for i, raw in enumerate(zones_raw):
            zone = Zone.from_dict(raw, i)
            if zone.id in zones:
                raise TwinValidationError(f"duplicate zone id '{zone.id}'")
            zones[zone.id] = zone
        if not zones:
            raise TwinValidationError("twin must define at least one zone")

        assets: dict[str, Asset] = {}
        for i, raw in enumerate(assets_raw):
            asset = Asset.from_dict(raw, i)
            if asset.id in assets:
                raise TwinValidationError(f"duplicate asset id '{asset.id}'")
            if asset.zone not in zones:
                raise TwinValidationError(
                    f"asset '{asset.id}' references unknown zone '{asset.zone}'"
                )
            assets[asset.id] = asset
        if not assets:
            raise TwinValidationError("twin must define at least one asset")

        # Cross-asset process dependency integrity. References are checked
        # after loading all assets, so forward declarations remain supported.
        for asset in assets.values():
            for dep in asset.depends_on:
                if dep not in assets:
                    raise TwinValidationError(
                        f"asset '{asset.id}': depends_on references unknown "
                        f"asset '{dep}'"
                    )

        # All directed dependency cycles must include an explicitly declared
        # process-feedback edge. Removing feedback_dependencies must leave a
        # DAG; this rejects accidental prerequisite cycles deterministically.
        prerequisite_graph = {
            asset.id: set(asset.depends_on) - set(asset.feedback_dependencies)
            for asset in assets.values()
        }
        cycle = _find_directed_cycle(prerequisite_graph)
        if cycle:
            raise TwinValidationError(
                "depends_on contains an undeclared process dependency cycle: "
                f"{' -> '.join(cycle)}. Mark intentional feedback edge(s) in "
                "feedback_dependencies; unmarked prerequisite edges must form a DAG"
            )

        # A feedback marker is meaningful only when that edge is part of an
        # actual directed cycle in the complete process dependency graph.
        full_dependency_graph = {
            asset.id: set(asset.depends_on) for asset in assets.values()
        }
        if any(asset.feedback_dependencies for asset in assets.values()):
            component_ids = _dependency_component_ids(full_dependency_graph)
            for asset in assets.values():
                for dep in asset.feedback_dependencies:
                    if component_ids[asset.id] != component_ids[dep]:
                        raise TwinValidationError(
                            f"asset '{asset.id}': feedback_dependencies entry "
                            f"'{dep}' does not participate in a directed process cycle"
                        )

        # Process-function input completeness (#133 deliverable 3): an input
        # signal that another asset declares in its outputs must be sourced
        # from a declared depends_on provider. Signals nobody produces are
        # ambient/operator inputs and stay exempt.
        producers: dict[str, list[str]] = {}
        for asset in assets.values():
            if asset.process_function is None:
                continue
            for signal in asset.process_function.outputs:
                producers.setdefault(signal, []).append(asset.id)
        for asset in assets.values():
            if asset.process_function is None:
                continue
            for signal in asset.process_function.inputs:
                sources = producers.get(signal)
                if not sources:
                    continue  # ambient / operator-provided input
                if not any(source in asset.depends_on for source in sources):
                    raise TwinValidationError(
                        f"asset '{asset.id}': process_function input '{signal}' "
                        f"is produced by {sorted(sources)} but none of them is "
                        f"declared in depends_on "
                        f"({sorted(asset.depends_on)})"
                    )

        # Connection/endpoint agreement (#133 deliverable 1): a connection
        # must not assert a protocol the endpoint does not expose. An asset
        # endpoint acting as the connection source must declare a matching
        # `connects` service; a destination asset must declare a matching
        # `listens` service. Zone endpoints carry no service declarations
        # and are exempt.
        connections: list[Connection] = []
        known = set(zones) | set(assets)
        for i, raw in enumerate(connections_raw):
            conn = Connection.from_dict(raw, i)
            for side in (conn.src, conn.dst):
                if side not in known:
                    raise TwinValidationError(
                        f"connections[{i}] references unknown endpoint '{side}'"
                    )
            if not enforce_endpoint_services:
                connections.append(conn)
                continue
            for endpoint, role in ((conn.src, "connects"), (conn.dst, "listens")):
                endpoint_asset = assets.get(endpoint)
                if endpoint_asset is None:
                    continue  # zone endpoint: no services to reconcile
                declared = sorted(
                    f"{svc.protocol}:{svc.port}:{svc.direction}"
                    for svc in endpoint_asset.services
                )
                matched = any(
                    svc.protocol == conn.protocol
                    and svc.direction == role
                    and (conn.port is None or svc.port == conn.port)
                    for svc in endpoint_asset.services
                )
                if not matched:
                    wanted = (
                        f"{conn.protocol}:{conn.port}" if conn.port is not None
                        else conn.protocol
                    )
                    raise TwinValidationError(
                        f"connections[{i}] ({conn.src} -> {conn.dst}): "
                        f"{role}-side endpoint asset '{endpoint}' declares no "
                        f"'{wanted}' service with direction '{role}' "
                        f"(declared: {declared or 'nothing'}); the model "
                        f"describes a network that cannot exist"
                    )
            connections.append(conn)
        return cls(meta=meta, zones=zones, assets=assets, connections=tuple(connections))

    # --------------------------------------------------------------- helpers
    def zone_of(self, asset: Asset) -> Zone:
        return self.zones[asset.zone]

    def assets_in_zone(self, zone_id: str) -> list[Asset]:
        return [a for a in self.assets.values() if a.zone == zone_id]

    def assets_in_kinds(self, kinds: tuple[str, ...] | list[str]) -> list[Asset]:
        kinds_set = set(kinds)
        return [a for a in self.assets.values() if self.zones[a.zone].kind in kinds_set]

    def quality_issues(self) -> tuple[TwinQualityIssue, ...]:
        """Return non-fatal completeness warnings for optional Phase 4 context.

        Legacy twins remain loadable. These warnings identify missing context;
        they do not assign a universal risk score or imply physical validation.
        """
        issues: list[TwinQualityIssue] = []

        def add(asset: Asset, code: str, message: str) -> None:
            issues.append(TwinQualityIssue(
                code=code, severity="WARNING", asset_id=asset.id, message=message
            ))

        for asset in self.assets.values():
            if asset.role == "unknown":
                add(
                    asset, "ASSET_ROLE_UNKNOWN",
                    "Asset role is UNKNOWN; declare its site function rather than "
                    "inferring it from the asset type or network service.",
                )
            if asset.role in PROCESS_CONTEXT_ROLES:
                if asset.process_function is None:
                    add(
                        asset, "PROCESS_FUNCTION_MISSING",
                        f"Role '{asset.role}' has no process_function declaration.",
                    )
                elif asset.process_function.basis in {"inferred", "unknown"}:
                    code = (
                        "PROCESS_FUNCTION_INFERRED"
                        if asset.process_function.basis == "inferred"
                        else "PROCESS_FUNCTION_UNKNOWN"
                    )
                    label = (
                        "inferred from partial context"
                        if asset.process_function.basis == "inferred"
                        else "not established"
                    )
                    add(
                        asset, code,
                        f"Process function is {label}; it is not an observed process fact.",
                    )
                if asset.criticality is None or asset.criticality.level == "unknown":
                    add(
                        asset, "CRITICALITY_UNASSESSED",
                        "Operational criticality is UNKNOWN; add a contextual rationale "
                        "and consequence of loss, or retain UNKNOWN explicitly.",
                    )
                elif asset.criticality.basis == "inferred":
                    add(
                        asset, "CRITICALITY_INFERRED",
                        "Criticality and consequence of loss are inferred from the model, "
                        "not established physical consequences.",
                    )
                if asset.role in {"process_controller", "process_sensor", "process_actuator"}:
                    if not asset.operating_limits:
                        add(
                            asset, "OPERATING_LIMITS_MISSING",
                            f"Role '{asset.role}' has no declared operating_limits.",
                        )
            if asset.deployment_generation == "unknown":
                add(
                    asset, "DEPLOYMENT_GENERATION_UNKNOWN",
                    "Site deployment cohort is UNKNOWN; do not infer it from vendor, "
                    "model, hostname, protocol, port or firmware.",
                )
            else:
                if asset.deployment_generation_basis == "inferred":
                    add(
                        asset, "DEPLOYMENT_GENERATION_INFERRED",
                        "Deployment cohort is inferred; it is not a manufacturer "
                        "hardware-generation or firmware identification.",
                    )

            unknown_versions = {"", "unknown", "n/a"}
            if (
                asset.firmware.strip().casefold() in unknown_versions
                and asset.software_version.strip().casefold() in unknown_versions
            ):
                add(
                    asset, "VERSION_EVIDENCE_UNKNOWN",
                    "Exact firmware and software versions are UNKNOWN; no version "
                    "is derived from hostname, protocol, port or product family.",
                )
            for index, limit in enumerate(asset.operating_limits):
                if limit.basis in {"inferred", "unknown"}:
                    code = (
                        "OPERATING_LIMIT_INFERRED"
                        if limit.basis == "inferred"
                        else "OPERATING_LIMIT_UNKNOWN"
                    )
                    label = "inferred" if limit.basis == "inferred" else "UNKNOWN"
                    add(
                        asset, code,
                        f"Operating limit '{limit.parameter}' is {label} "
                        f"(entry {index}); it is not a measured process boundary.",
                    )
        return tuple(issues)

    def _endpoint_assets(self, endpoint: str) -> set[str]:
        if endpoint in self.assets:
            return {endpoint}
        return {a.id for a in self.assets_in_zone(endpoint)}

    def adjacency(self, allowed_only: bool = True) -> dict[str, set[str]]:
        """Asset-level adjacency graph derived from connections.

        Total construction cost is bounded by the two explicit budgets:
        ``_TWIN_INPUT_BUDGET`` on the declared input (enforced at load time)
        and ``_ADJACENCY_EDGE_BUDGET`` on directed edge expansions here.
        Zone endpoints are resolved through a zone->assets index built in ONE
        pass over the assets; the previous implementation re-scanned every
        asset for every zone-level connection, an
        O(connections x assets) preprocessing cost that no expansion budget
        could observe. A pathologically dense twin fails fast with
        :class:`TwinComplexityError` instead of silently consuming unbounded
        time and memory.
        """
        graph: dict[str, set[str]] = {aid: set() for aid in self.assets}
        zone_assets: dict[str, set[str]] = {}
        for asset in self.assets.values():
            zone_assets.setdefault(asset.zone, set()).add(asset.id)

        def resolve(endpoint: str) -> set[str]:
            if endpoint in self.assets:
                return {endpoint}
            return zone_assets.get(endpoint, set())

        expansions = 0
        for conn in self.connections:
            if allowed_only and not conn.allowed:
                continue
            for src in resolve(conn.src):
                for dst in resolve(conn.dst):
                    if src == dst:
                        continue
                    expansions += 1
                    if expansions > _ADJACENCY_EDGE_BUDGET:
                        raise TwinComplexityError(
                            f"adjacency construction exceeded the "
                            f"{_ADJACENCY_EDGE_BUDGET}-edge budget while expanding "
                            f"connection '{conn.src}' -> '{conn.dst}'; model direct "
                            "asset-to-asset connections or split the twin into "
                            "smaller manifests"
                        )
                    graph[src].add(dst)
                    if conn.bidirectional:
                        graph[dst].add(src)
        return graph

    def reachable_from(self, zone_kinds: tuple[str, ...] | list[str]) -> set[str]:
        """Asset ids reachable (over allowed connections) from the given zone kinds."""
        starts = {a.id for a in self.assets_in_kinds(tuple(zone_kinds))}
        graph = self.adjacency(allowed_only=True)
        seen: set[str] = set()
        queue = list(starts - seen)
        seen.update(starts)
        while queue:
            node = queue.pop()
            for nxt in graph.get(node, ()):
                if nxt not in seen:
                    seen.add(nxt)
                    queue.append(nxt)
        return seen

    def asset_path_between(self, src: str, dst: str, max_depth: int = 8) -> list[str] | None:
        """Shortest simple asset path between two assets over allowed edges.

        Breadth-first search with a visited set: the first arrival at each node
        is via a shortest simple path, so the search is bounded by the number
        of assets even when the connection graph is dense (zone-level
        connections expand to complete bipartite graphs, which made the
        previous trail-based queue explode combinatorially). The frontier is
        a deque: FIFO order identical to the previous list ``pop(0)`` but
        O(1) per pop, so the whole search is O(V + E) with E already bounded
        by ``_ADJACENCY_EDGE_BUDGET``. There is no recursion here, so no
        depth cap beyond ``max_depth >= 1`` is required.
        """
        if max_depth < 1:
            raise ValueError(f"max_depth must be >= 1, got {max_depth}")
        graph = self.adjacency(allowed_only=True)
        if src not in graph or dst not in graph:
            return None
        parents: dict[str, str] = {src: src}
        depth: dict[str, int] = {src: 0}
        frontier: deque[str] = deque([src])
        while frontier:
            node = frontier.popleft()
            if depth[node] >= max_depth:
                continue
            for nxt in sorted(graph.get(node, ())):
                if nxt in parents:
                    continue
                parents[nxt] = node
                depth[nxt] = depth[node] + 1
                if nxt == dst:
                    path = [nxt]
                    while path[-1] != src:
                        path.append(parents[path[-1]])
                    path.reverse()
                    return path
                frontier.append(nxt)
        return None

    def paths(
        self,
        from_kinds: tuple[str, ...] | list[str],
        to_kinds: tuple[str, ...] | list[str],
        max_paths: int = 10,
        max_depth: int = 8,
    ) -> list[list[str]]:
        """Enumerate simple asset paths from zone kinds into other zone kinds.

        The enumeration is bounded by three explicit, verifiable limits:
        ``max_paths`` results, ``_PATH_DEPTH_CAP`` recursion depth, and
        ``_PATH_EXPANSION_BUDGET`` total edge expansions. No limit is ever
        hidden: exhausting the expansion budget raises
        :class:`TwinComplexityError` (fail closed) instead of returning a
        partial list that consumers could mistake for the complete
        enumeration, and a ``max_depth`` beyond ``_PATH_DEPTH_CAP`` is
        rejected with ``ValueError`` instead of being silently clamped
        (the DFS recurses one frame per hop, so an unbounded depth would
        crash with RecursionError on long chain topologies). Zone-level
        connections expand to complete bipartite graphs, and without a
        global budget a twin that models no asset of the target kind (empty
        goal set) would walk that entire product graph.
        """
        if max_paths < 1:
            raise ValueError(f"max_paths must be >= 1, got {max_paths}")
        if max_depth < 1:
            raise ValueError(f"max_depth must be >= 1, got {max_depth}")
        if max_depth > _PATH_DEPTH_CAP:
            raise ValueError(
                f"max_depth {max_depth} exceeds the hard cap {_PATH_DEPTH_CAP}: "
                "the enumeration is recursive and an unbounded depth would "
                "crash with RecursionError on long chain topologies"
            )
        starts = sorted(a.id for a in self.assets_in_kinds(tuple(from_kinds)))
        goals = {a.id for a in self.assets_in_kinds(tuple(to_kinds))}
        if not starts or not goals:
            # Nothing to enumerate: return early BEFORE building adjacency so
            # an unanswerable query cannot even pay the graph-construction
            # cost on a (possibly complete-bipartite) dense twin.
            return []
        graph = self.adjacency(allowed_only=True)
        found: list[list[str]] = []
        seen_signatures: set[tuple[str, ...]] = set()

        expansions = 0

        def dfs(node: str, trail: list[str]) -> None:
            nonlocal expansions
            if len(found) >= max_paths or len(trail) > max_depth:
                return
            for nxt in sorted(graph.get(node, ())):
                if len(found) >= max_paths:
                    # Re-check inside the loop: parent frames resume after a
                    # budget return and would otherwise append one extra goal
                    # path per frame before any other guard ran.
                    return
                if nxt in trail:
                    continue
                expansions += 1
                if expansions > _PATH_EXPANSION_BUDGET:
                    raise TwinComplexityError(
                        f"path enumeration exceeded the {_PATH_EXPANSION_BUDGET}-expansion "
                        f"budget while walking from '{node}' toward '{nxt}'; refusing to "
                        "return a partial path list - lower max_paths/max_depth, raise "
                        "the budget, or split the twin into smaller manifests"
                    )
                path = trail + [nxt]
                if nxt in goals:
                    sig = tuple(path)
                    if sig not in seen_signatures:
                        seen_signatures.add(sig)
                        found.append(path)
                    if len(found) >= max_paths:
                        return
                dfs(nxt, path)

        for start in starts:
            if len(found) >= max_paths:
                break
            dfs(start, [start])
        return found

    def summary(self) -> dict[str, Any]:
        by_type: dict[str, int] = {}
        by_kind: dict[str, int] = {}
        service_count = 0
        for asset in self.assets.values():
            by_type[asset.type] = by_type.get(asset.type, 0) + 1
            service_count += len(asset.services)
        for zone in self.zones.values():
            by_kind[zone.kind] = by_kind.get(zone.kind, 0) + 1
        return {
            "id": self.meta.id,
            "name": self.meta.name,
            "simulation": self.meta.simulation,
            "zones": len(self.zones),
            "assets": len(self.assets),
            "connections": len(self.connections),
            "services": service_count,
            "assets_by_type": dict(sorted(by_type.items())),
            "zones_by_kind": dict(sorted(by_kind.items())),
        }
