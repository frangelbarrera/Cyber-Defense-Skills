"""Detection validation: compare a lab's ground-truth log against the twin.

The Docker lab (``lab/``) emits a JSONL ground-truth log of everything that
happened to the Modbus slave. This module closes the loop the assessment
engine alone cannot: it reads that log (a plain file - it never opens any
network connection itself) and answers three questions an assessor cares
about:

1. **Coverage** - which modeled behaviors did the lab actually exercise
   (writes, reads, mode probes), and which mapped to NO modeled technique
   (model gap)?
2. **Prediction** - for each exercised behavior, which techniques the twin's
   postures would have triggered, and whether the zone's declared sensors
   would have detected them (same per-sensor logic as the assessment).
3. **Misses** - behaviors that WERE exercised against zones lacking the
   sensor classes that could observe them: if that traffic had been an
   attack, this is the detection that would have been missing.

Everything here is declarative and model-level: no packets are generated,
no attack commands are produced, and the lab log is treated strictly as
evidence of what the USER chose to run in their isolated container.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from engine.kb import KnowledgeBase
from engine.orchestrator.simulate import DetectionOutcome, evaluate_detection
from engine.predicates import matched_assets
from engine.reporting.escaping import escape_markdown_text, markdown_code
from twin.models import DigitalTwin

_MAX_LAB_LOG_BYTES = 20 * 1024 * 1024
FLOOD_CONNECT_THRESHOLD = 20  # connect events from one client before calling it a flood pattern


class LabCheckError(ValueError):
    """Raised when the lab log cannot be parsed or compared."""


@dataclass(frozen=True)
class LabEvent:
    ts: str
    event: str
    client: str = ""
    function_code: int | None = None
    is_write: bool = False
    unit_id: int | None = None
    healthcheck: bool = False


@dataclass
class BehaviorCount:
    event: str
    behavior: str
    function_codes: tuple[int, ...]
    count: int
    techniques: tuple[str, ...]


@dataclass
class PredictedDetection:
    technique_id: str
    behavior: str
    assets: tuple[str, ...]
    outcomes: tuple[DetectionOutcome, ...]

    @property
    def detected_count(self) -> int:
        return sum(1 for o in self.outcomes if o.detected)

    @property
    def gap_count(self) -> int:
        return sum(1 for o in self.outcomes if not o.detected)


@dataclass
class LabCheckReport:
    log_path: str
    events_total: int
    connect_events: int
    healthcheck_connect_events: int
    flood_observed: bool
    flood_clients: tuple[str, ...]
    behaviors: tuple[BehaviorCount, ...]
    unmodeled_events: tuple[str, ...]
    detections: tuple[PredictedDetection, ...]
    misses: tuple[str, ...]
    validated: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "log_path": self.log_path,
            "events_total": self.events_total,
            "connect_events": self.connect_events,
            "healthcheck_connect_events": self.healthcheck_connect_events,
            "flood_observed": self.flood_observed,
            "flood_clients": list(self.flood_clients),
            "behaviors_exercised": [
                {"event": b.event, "behavior": b.behavior, "count": b.count,
                 "function_codes": list(b.function_codes), "techniques": list(b.techniques)}
                for b in self.behaviors
            ],
            "unmodeled_events": list(self.unmodeled_events),
            "detections": [
                {
                    "technique_id": d.technique_id,
                    "behavior": d.behavior,
                    "assets": list(d.assets),
                    "detected": d.detected_count,
                    "gaps": d.gap_count,
                    "outcomes": [
                        {
                            "asset": o.asset_id,
                            "zone": o.zone_id,
                            "detected": o.detected,
                            "sensors_needed": list(o.sensors_needed),
                            "sensors_available": list(o.sensors_available),
                            "missing_sensors": list(o.missing_sensors),
                        }
                        for o in d.outcomes
                    ],
                }
                for d in self.detections
            ],
            "missed_detections": list(self.misses),
            "validated_detections": list(self.validated),
        }


def parse_lab_log(path: str | Path) -> list[LabEvent]:
    """Parse the lab's JSONL ground-truth log into events."""
    path = Path(path)
    if not path.exists():
        raise LabCheckError(f"lab log not found: {path}")
    if path.stat().st_size > _MAX_LAB_LOG_BYTES:
        raise LabCheckError(f"lab log exceeds the {_MAX_LAB_LOG_BYTES}-byte limit: {path}")
    events: list[LabEvent] = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            raw = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as exc:
            raise LabCheckError(f"lab log line {line_no}: invalid JSON ({exc})") from exc
        if not isinstance(raw, dict) or raw.get("event") not in ("request", "connect", "disconnect", "listening"):
            continue
        healthcheck = raw.get("healthcheck", False)
        if type(healthcheck) is not bool:
            raise LabCheckError(
                f"lab log line {line_no}: healthcheck must be a JSON boolean when present"
            )
        events.append(
            LabEvent(
                ts=str(raw.get("ts", "")),
                event=str(raw.get("event")),
                client=str(raw.get("client", "")),
                function_code=int(raw["function_code"]) if "function_code" in raw else None,
                is_write=bool(raw.get("is_write", False)),
                unit_id=int(raw["unit_id"]) if "unit_id" in raw else None,
                healthcheck=healthcheck,
            )
        )
    if not events:
        raise LabCheckError(
            f"lab log contains no recognizable events: {path} "
            "(expected JSONL from `docker compose logs modbus-slave`)"
        )
    return events


def _event_to_behavior(kb: KnowledgeBase, protocol: str, function_code: int | None) -> tuple[str, tuple[str, ...]] | None:
    """Map a lab event to (behavior, techniques) via the protocol catalog."""
    entry = kb.protocol_for(protocol)
    if entry is None:
        return None
    for mapping in entry.lab_event_map:
        if function_code in mapping.function_codes:
            return mapping.behavior, mapping.techniques
    return None


def run_lab_check(
    log_path: str | Path,
    twin: DigitalTwin,
    kb: KnowledgeBase,
    protocol: str = "modbus-tcp",
    flood_threshold: int = FLOOD_CONNECT_THRESHOLD,
) -> LabCheckReport:
    """Compare a lab JSONL log against what the twin's postures predict."""
    events = parse_lab_log(log_path)

    connect_clients: dict[str, int] = {}
    healthcheck_connects = 0
    for ev in events:
        if ev.event != "connect" or not ev.client:
            continue
        # Healthcheck probes are simulator-generated noise, not analyst or
        # test-client traffic: they are counted separately and can never
        # trigger the connection-flood pattern (plan Phase 1).
        if ev.healthcheck:
            healthcheck_connects += 1
            continue
        connect_clients[ev.client] = connect_clients.get(ev.client, 0) + 1
    flood_clients = tuple(
        c for c, n in sorted(connect_clients.items()) if n >= flood_threshold
    )

    # 1. Classify request events through the protocol catalog's lab_event_map.
    by_behavior: dict[str, BehaviorCount] = {}
    unmodeled: dict[str, int] = {}
    request_count = 0
    for ev in events:
        if ev.event != "request":
            continue
        request_count += 1
        mapping = _event_to_behavior(kb, protocol, ev.function_code)
        if mapping is None:
            key = f"function_code={ev.function_code if ev.function_code is not None else 'n/a'}"
            unmodeled[key] = unmodeled.get(key, 0) + 1
            continue
        behavior, techniques = mapping
        entry = kb.protocol_for(protocol)
        label = next(
            (m.event for m in entry.lab_event_map if ev.function_code in m.function_codes),
            behavior,
        ) if entry is not None else behavior
        existing = by_behavior.get(behavior)
        if existing is None:
            by_behavior[behavior] = BehaviorCount(
                event=label, behavior=behavior,
                function_codes=(ev.function_code,) if ev.function_code is not None else (),
                count=1, techniques=techniques,
            )
        else:
            by_behavior[behavior] = BehaviorCount(
                event=existing.event, behavior=existing.behavior,
                function_codes=tuple(dict.fromkeys(
                    (*existing.function_codes, ev.function_code)
                    if ev.function_code is not None else existing.function_codes
                )),
                count=existing.count + 1,
                techniques=tuple(dict.fromkeys((*existing.techniques, *techniques))),
            )

    # 2. For each exercised behavior, evaluate the techniques that MATCH the
    #    twin (same preconditions as the assessment planner) and their
    #    per-asset, per-sensor detection outcomes.
    detections: list[PredictedDetection] = []
    misses: list[str] = []
    validated: list[str] = []
    for behavior_count in by_behavior.values():
        for tech_id in behavior_count.techniques:
            technique = kb.technique(tech_id)
            if technique is None:
                continue
            assets = matched_assets(
                technique.preconditions, twin, source=f"labcheck:{tech_id}"
            )
            if not assets:
                continue
            # Same per-asset detection semantics as the assessment (single
            # shared implementation - see evaluate_detection).
            outcomes = [
                evaluate_detection(technique, asset_id, twin)
                for asset_id in assets
            ]
            detection = PredictedDetection(
                technique_id=tech_id,
                behavior=behavior_count.behavior,
                assets=tuple(dict.fromkeys(assets)),
                outcomes=tuple(outcomes),
            )
            detections.append(detection)
            for outcome in outcomes:
                if outcome.detected:
                    validated.append(
                        f"{tech_id} ({behavior_count.behavior}) on {outcome.asset_id} "
                        f"[{outcome.zone_id}]: sensor {', '.join(outcome.detected_by)} "
                        f"declared - this lab traffic was covered by the model's "
                        f"prediction; confirm your sensor actually logged it"
                    )
                else:
                    misses.append(
                        f"{tech_id} ({behavior_count.behavior}) on {outcome.asset_id} "
                        f"[{outcome.zone_id}]: behavior WAS exercised in the lab but "
                        f"zone lacks {', '.join(outcome.missing_sensors)} - this "
                        f"detection would have been MISSED"
                    )

    return LabCheckReport(
        log_path=str(log_path),
        events_total=len(events),
        connect_events=sum(connect_clients.values()),
        healthcheck_connect_events=healthcheck_connects,
        flood_observed=bool(flood_clients),
        flood_clients=flood_clients,
        behaviors=tuple(by_behavior.values()),
        unmodeled_events=tuple(
            f"{key} x{count}" for key, count in sorted(unmodeled.items())
        ),
        detections=tuple(detections),
        misses=tuple(misses),
        validated=tuple(validated),
    )


def render_lab_check_markdown(report: LabCheckReport, twin_name: str) -> str:
    """Render the lab-check verdict as a Markdown document."""
    lines: list[str] = []
    lines += [
        "# Cyber Defense Skills - Detection validation (lab vs twin)",
        "",
        "> **SIMULATION-ONLY.** This compares a lab ground-truth JSONL log against the",
        "> twin's predicted detections. The checker opens no network connections; it",
        "> reads the log file the lab produced inside the isolated container network.",
        "",
        f"- **Twin**: {escape_markdown_text(twin_name)}",
        f"- **Lab log**: {markdown_code(report.log_path)} ({report.events_total} events, "
        f"{report.connect_events} connects"
        + (f"; {report.healthcheck_connect_events} healthcheck probes excluded" if report.healthcheck_connect_events else "")
        + ")",
        "",
    ]
    if report.flood_observed:
        lines += [
            f"- **Connection flood pattern observed** from: {', '.join(escape_markdown_text(client) for client in report.flood_clients)} "
            "(exercises availability-loss behavior; see T0814 posture below)",
            "",
        ]

    lines += ["## Behaviors exercised in the lab", ""]
    if not report.behaviors:
        lines += ["No request events mapped to modeled behaviors.", ""]
    lines += [
        "| Lab event | Modeled behavior | Function codes | Events | Techniques |",
        "|---|---|---|---|---|",
    ]
    for b in report.behaviors:
        lines.append(
            f"| {escape_markdown_text(b.event)} | {escape_markdown_text(b.behavior)} | {', '.join(escape_markdown_text(code) for code in b.function_codes) or '-'} "
            f"| {escape_markdown_text(b.count)} | {', '.join(escape_markdown_text(technique) for technique in b.techniques) or '-'} |"
        )
    lines += [""]
    if report.unmodeled_events:
        lines += [
            "## Unmodeled lab activity (model gap)",
            "",
            "The lab produced traffic the protocol catalog does not map to a modeled "
            "behavior. Extend `knowledge/protocols/` or the twin model if this matters:",
            "",
        ]
        lines += [f"- {markdown_code(u)}" for u in report.unmodeled_events]
        lines += [""]

    lines += ["## Predicted detections for the exercised behaviors", ""]
    if not report.detections:
        lines += [
            "No exercised behavior matched a technique precondition on this twin.",
            "",
        ]
    for d in report.detections:
        lines += [
            f"### {escape_markdown_text(d.technique_id)} ({escape_markdown_text(d.behavior)}) on {', '.join(escape_markdown_text(asset) for asset in d.assets)}",
            "",
            f"- detected by declared sensors: **{d.detected_count}** asset(s)",
            f"- detection gaps: **{d.gap_count}** asset(s)",
            "",
            "| Asset | Zone | Detected | Sensors needed | Present | Missing |",
            "|---|---|---|---|---|---|",
        ]
        for o in d.outcomes:
            lines.append(
                f"| {escape_markdown_text(o.asset_id)} | {escape_markdown_text(o.zone_id)} | {'YES' if o.detected else 'NO (gap)'} "
                f"| {', '.join(escape_markdown_text(sensor) for sensor in o.sensors_needed)} "
                f"| {', '.join(escape_markdown_text(sensor) for sensor in o.sensors_available) or 'none'} "
                f"| {', '.join(escape_markdown_text(sensor) for sensor in o.missing_sensors) or '-'} |"
            )
        lines += [""]

    lines += ["## What detection was missing", ""]
    if report.misses:
        lines += [f"- {escape_markdown_text(m)}" for m in report.misses]
    else:
        lines += ["None: every exercised behavior was covered by a declared sensor class."]
    lines += [""]

    lines += ["## What was validated", ""]
    if report.validated:
        lines += [f"- {escape_markdown_text(v)}" for v in report.validated]
    else:
        lines += ["Nothing validated: no exercised behavior landed in a monitored zone."]
    lines += [""]

    lines += [
        "## Verdict",
        "",
        f"- Behaviors exercised: {len(report.behaviors)}; "
        f"unmodeled event classes: {len(report.unmodeled_events)}",
        f"- Techniques predicted and evaluated: {len(report.detections)}",
        f"- Validated detections: {len(report.validated)}; "
        f"**missed detections: {len(report.misses)}**",
        "",
        "A miss means: the lab exercised a behavior the model predicts, in a zone "
        "without the sensor class that could observe it. That is exactly the gap an "
        "attacker would drive through - close it with the sensor classes listed above.",
    ]
    return "\n".join(lines) + "\n"
