"""Read-only digital-twin and offline JSONL lab telemetry adapters."""
from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Mapping

from engine.agent.runtime import ActionResult
from engine.agent.safe_file import read_regular_file_bytes
from engine.agent.telemetry import read_suricata_eve, read_zeek_json
from twin.models import DigitalTwin

_EVENTS = frozenset({"request", "connect", "disconnect", "listening", "alert"})
_MAX_BYTES = 20 * 1024 * 1024
_MAX_EVENTS = 100_000
_PROTOCOL_NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")


class TwinScenarioAdapter:
    """Read a declared simulation twin and optional exported JSONL; never opens sockets."""
    def __init__(self, twin: DigitalTwin, *, telemetry_jsonl: str | Path | None = None,
                 protocol: str = "modbus-tcp", telemetry_format: str = "normalized-jsonl") -> None:
        if twin.meta.simulation is not True:
            raise ValueError("scenario adapter refuses a twin without simulation=true")
        if not isinstance(protocol, str) or not protocol:
            raise ValueError("protocol must be a non-empty string")
        self.twin, self.protocol = twin, protocol
        self.telemetry_path = Path(telemetry_jsonl) if telemetry_jsonl is not None else None
        loaders = {"normalized-jsonl": self._read_log, "suricata-eve": read_suricata_eve,
                   "zeek-json": read_zeek_json}
        if telemetry_format not in loaders:
            raise ValueError("telemetry_format must be normalized-jsonl, suricata-eve or zeek-json")
        self.telemetry_format = telemetry_format
        self.events = loaders[telemetry_format](self.telemetry_path) if self.telemetry_path else []
        if telemetry_format == "normalized-jsonl":
            # The bundled Modbus demo logs function_code but no generic protocol
            # field. Attribute only its supported function codes to the explicit
            # protocol selected by the caller; leave all other events untouched.
            for _line_no, event in self.events:
                if (
                    event.get("event") == "request"
                    and event.get("function_code") in {3, 6, 16}
                    and "protocol" not in event
                ):
                    event["protocol"] = self.protocol
        self._recovered = False

    @staticmethod
    def _read_log(path: Path) -> list[tuple[int, dict[str, Any]]]:
        if not path.exists():
            raise FileNotFoundError(f"telemetry JSONL not found: {path}")
        payload = read_regular_file_bytes(
            path, max_bytes=_MAX_BYTES, label="telemetry JSONL"
        )
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("telemetry JSONL is not valid UTF-8") from exc
        result = []
        for line_no, line in enumerate(text.splitlines(), 1):
            if not line.strip():
                continue
            try:
                event = json.loads(line)
            except (json.JSONDecodeError, RecursionError) as exc:
                raise ValueError(
                    f"telemetry line {line_no}: invalid JSON"
                    + (f" ({exc.msg})" if isinstance(exc, json.JSONDecodeError) else " (document nested too deeply)")
                ) from exc
            if not isinstance(event, dict):
                raise ValueError(f"telemetry line {line_no}: expected object")
            if event.get("event") in _EVENTS:
                protocol = event.get("protocol")
                if protocol is not None and (
                    not isinstance(protocol, str) or not _PROTOCOL_NAME.fullmatch(protocol)
                ):
                    raise ValueError(f"telemetry line {line_no}: protocol must be a normalized protocol id")
                if "is_write" in event and type(event["is_write"]) is not bool:
                    raise ValueError(f"telemetry line {line_no}: is_write must be a JSON boolean")
                if "alert_signature" in event and not isinstance(event["alert_signature"], str):
                    raise ValueError(f"telemetry line {line_no}: alert_signature must be a string")
                if "alert_signature_id" in event and (
                    type(event["alert_signature_id"]) is not int or event["alert_signature_id"] < 0
                ):
                    raise ValueError(f"telemetry line {line_no}: alert_signature_id must be a non-negative integer")
                for endpoint in ("source", "destination"):
                    if endpoint in event and not isinstance(event[endpoint], str):
                        raise ValueError(f"telemetry line {line_no}: {endpoint} must be a string")
                if "function_code" in event and (
                    type(event["function_code"]) is not int or not 1 <= event["function_code"] <= 255
                ):
                    raise ValueError(f"telemetry line {line_no}: function_code must be an integer in 1..255")
                if "ts" in event:
                    ts = event["ts"]
                    if isinstance(ts, bool) or not isinstance(ts, (str, int, float)):
                        raise ValueError(f"telemetry line {line_no}: ts must be a string or finite number")
                    if isinstance(ts, float) and not math.isfinite(ts):
                        raise ValueError(f"telemetry line {line_no}: ts must be finite")
                result.append((line_no, event))
                if len(result) > _MAX_EVENTS:
                    raise ValueError(f"telemetry JSONL exceeds {_MAX_EVENTS} recognized events")
        if not result:
            raise ValueError("telemetry JSONL contains no recognizable lab events")
        return result

    def observe(self, params: Mapping[str, Any]) -> ActionResult:
        del params
        protocols = sorted({s.protocol for a in self.twin.assets.values() for s in a.services})
        requests = [(line, event) for line, event in self.events if event.get("event") == "request"]
        attributed_requests = [(line, event) for line, event in requests
                               if event.get("protocol") in protocols]
        facts = {
            "twin_id": self.twin.meta.id, "simulation": True, "asset_count": len(self.twin.assets),
            "service_count": sum(len(a.services) for a in self.twin.assets.values()),
            "protocol": self.protocol if self.protocol in protocols else (protocols[0] if protocols else None),
            "protocols": protocols,
            "telemetry_loaded": self.telemetry_path is not None, "telemetry_events": len(self.events),
            "request_events": len(requests),
            "attributed_request_events": len(attributed_requests),
            "unattributed_request_events": len(requests) - len(attributed_requests),
            "connect_events": sum(1 for _line, e in self.events if e.get("event") == "connect"),
            "alert_events": sum(1 for _line, e in self.events if e.get("event") == "alert"),
            "alert_signatures": sorted({e["alert_signature"] for _line, e in self.events
                                         if e.get("event") == "alert" and e.get("alert_signature")}),
            "alert_signature_ids": sorted({e["alert_signature_id"] for _line, e in self.events
                                            if e.get("event") == "alert"
                                            and type(e.get("alert_signature_id")) is int}),
        }
        evidence = []
        for asset in self.twin.assets.values():
            for service in asset.services:
                evidence.append({"source": "digital_twin", "asset_id": asset.id,
                    "asset_type": asset.type, "protocol": service.protocol, "port": service.port,
                    "auth": service.auth, "direction": service.direction})
                if len(evidence) >= 12:
                    break
            if len(evidence) >= 12:
                break
        evidence.extend({"source": "lab_jsonl", "line": line, "ts": str(e.get("ts", ""))[:80],
            "event": e.get("event"), "function_code": e.get("function_code"),
            "is_write": bool(e.get("is_write", False))} for line, e in requests[:13])
        evidence.extend([{"source": "lab_jsonl", "line": line, "ts": str(e.get("ts", ""))[:80],
            "event": "alert", "alert_signature": e.get("alert_signature"),
            "alert_signature_id": e.get("alert_signature_id")}
            for line, e in self.events if e.get("event") == "alert"][:max(0, 25-len(evidence))])
        return ActionResult("ok", facts, tuple(evidence[:25]),
            f"Observed simulation twin {self.twin.meta.id}: {len(self.twin.assets)} assets; {len(requests)} lab requests.")

    def execute(self, action: str, params: Mapping[str, Any]) -> ActionResult:
        if action != "check":
            return ActionResult("blocked", summary="Only registered read-only checks are available.")
        check_name = params.get("check")
        if check_name == "asset_inventory":
            assets = []
            evidence = []
            for asset_id, asset in sorted(self.twin.assets.items()):
                protocols = sorted({service.protocol for service in asset.services})
                inventory_services: list[dict[str, Any]] = [{"protocol": service.protocol, "port": service.port,
                             "auth": service.auth, "direction": service.direction}
                            for service in asset.services]
                item = {"asset_id": asset_id, "name": asset.name, "type": asset.type,
                        "zone": asset.zone, "ip": asset.ip, "protocols": protocols,
                        "services": inventory_services}
                assets.append(item)
                evidence.append({"kind": "simulated_asset_inventory", **item})
            return ActionResult("ok", {"asset_count": len(assets), "assets": assets},
                                tuple(evidence), "Read-only inventory of declared twin assets and services.")
        if check_name == "product_identity":
            identities: list[dict[str, Any]] = []
            complete: list[str] = []
            for asset_id, asset in sorted(self.twin.assets.items()):
                product_item: dict[str, Any] = {"asset_id": asset_id, "vendor": asset.vendor, "product": asset.product,
                        "model": asset.model, "hardware_revision": asset.hardware_revision,
                        "firmware": asset.firmware, "software_version": asset.software_version}
                identities.append(product_item)
                identity_values = (asset.vendor, asset.product, asset.model)
                known = all(isinstance(value, str) and value.strip()
                            and value.casefold() not in {"unknown", "n/a", "not specified"}
                            for value in identity_values)
                if known:
                    complete.append(asset_id)
            return ActionResult("ok", {"asset_count": len(identities), "identities": identities,
                                         "identified_assets": complete,
                                         "identity_gaps": [item["asset_id"] for item in identities
                                                           if item["asset_id"] not in complete],
                                         "identity_status": "complete" if len(complete) == len(identities) else "inconclusive"},
                                tuple({"kind": "simulated_product_identity", **item}
                                      for item in identities),
                                "Identity is reported only from explicitly declared twin inventory fields.")
        if check_name == "protocol_exposure":
            protocol = params.get("protocol")
            if not isinstance(protocol, str) or not _PROTOCOL_NAME.fullmatch(protocol):
                return ActionResult("error", summary="protocol_exposure requires a normalized protocol id.")
            exposed_services: list[dict[str, Any]] = []
            for asset_id, asset in sorted(self.twin.assets.items()):
                for service in asset.services:
                    if service.protocol == protocol:
                        exposed_services.append({"asset_id": asset_id, "protocol": service.protocol,
                                         "port": service.port, "auth": service.auth,
                                         "direction": service.direction})
            alerts = [(line, event) for line, event in self.events
                      if event.get("event") == "alert" and event.get("protocol") == protocol]
            exposure_facts: dict[str, Any] = {"protocol": protocol, "service_count": len(exposed_services), "services": exposed_services,
                     "posture": "present" if exposed_services else "not_observed",
                     "posture_status": "confirmed" if exposed_services else "unknown",
                     "lab_alert_events": len(alerts),
                     "lab_alert_signatures": sorted({event["alert_signature"] for _line, event in alerts
                                                     if event.get("alert_signature")}),
                     "lab_alert_signature_ids": sorted({event["alert_signature_id"] for _line, event in alerts
                                                        if type(event.get("alert_signature_id")) is int})}
            exposure_evidence: list[dict[str, Any]] = [{"kind": "simulated_protocol_service", **item} for item in exposed_services]
            exposure_evidence.extend([{"source": "lab_jsonl", "line": line, "event": "alert",
                              "alert_signature": event.get("alert_signature"),
                              "alert_signature_id": event.get("alert_signature_id")}
                             for line, event in alerts[:max(0, 25-len(exposure_evidence))]])
            return ActionResult("ok", exposure_facts, tuple(exposure_evidence),
                                f"Declared twin service inventory for {protocol}; "
                                f"{len(alerts)} offline alert(s) observed; no live traffic was generated.")
        if check_name == "declared_process_dependencies":
            # Report ONLY the asset-to-asset process dependencies explicitly
            # declared in the twin manifest (Asset.depends_on). Nothing is
            # inferred from network connections, protocols, zones, telemetry
            # or vendor knowledge; dependencies are never treated as network
            # reachability and no impact/propagation is calculated here.
            declared = [{"asset_id": asset_id,
                         "depends_on": list(asset.depends_on),
                         "provenance": "declared in digital twin"}
                        for asset_id, asset in sorted(self.twin.assets.items())
                        if asset.depends_on]
            dependency_facts: dict[str, Any] = {"declared_dependencies": declared,
                     "declared_dependency_count": len(declared),
                     "dependency_status": "declared" if declared else "none_declared"}
            dependency_evidence = tuple({"kind": "simulated_declared_process_dependency",
                              "source": "digital_twin", **item} for item in declared)
            return ActionResult("ok", dependency_facts, dependency_evidence,
                                "Process dependencies reported exactly as declared in the "
                                "digital twin; they are modeled declarations, not observed "
                                "facts, and do not represent network reachability.")
        if check_name != "modbus_read_only_posture":
            return ActionResult("blocked", summary="Requested check is not in the read-only allowlist.")
        matches: list[dict[str, Any]] = [{"asset_id": asset.id, "asset_type": asset.type, "port": service.port,
                    "auth": service.auth, "direction": service.direction}
                   for asset in self.twin.assets.values()
                   for service in asset.services_for_protocol(self.protocol)]
        requests = [(line, event) for line, event in self.events
                    if event.get("event") == "request" and event.get("protocol") == self.protocol]
        alerts = [(line, event) for line, event in self.events
                  if event.get("event") == "alert" and event.get("protocol") == self.protocol]
        codes = sorted({event["function_code"] for _line, event in requests
                        if type(event.get("function_code")) is int})
        writes = sum(1 for _line, event in requests if event.get("is_write", False) is True)
        posture_facts: dict[str, Any] = {"protocol": self.protocol,
                 "matching_assets": sorted({item["asset_id"] for item in matches}),
                 "service_matches": len(matches),
                 "unauthenticated_services": sum(item["auth"] == "none" for item in matches),
                 "lab_request_events": len(requests), "lab_write_events": writes,
                 "lab_function_codes": codes, "lab_alert_events": len(alerts),
                 "lab_alert_signatures": sorted({event["alert_signature"] for _line, event in alerts
                                                 if event.get("alert_signature")}),
                 "lab_alert_signature_ids": sorted({event["alert_signature_id"] for _line, event in alerts
                                                    if type(event.get("alert_signature_id")) is int}),
                 "posture": "present" if matches else "unknown"}
        posture_evidence: list[dict[str, Any]] = [{"source": "digital_twin", **item} for item in matches[:25]]
        posture_evidence.extend({"source": "lab_jsonl", "line": line,
                         "function_code": event.get("function_code"),
                         "is_write": event.get("is_write", False)}
                        for line, event in requests[:max(0, 25-len(posture_evidence))])
        posture_evidence.extend({"source": "lab_jsonl", "line": line, "event": "alert",
                         "alert_signature": event.get("alert_signature"),
                         "alert_signature_id": event.get("alert_signature_id")}
                        for line, event in alerts[:max(0, 25-len(posture_evidence))])
        posture_facts["posture_status"] = "confirmed" if matches else "unknown"
        return ActionResult("ok", posture_facts, tuple(posture_evidence),
                            f"{self.protocol}: {len(matches)} declared service match(es), "
                            f"{len(requests)} explicitly attributed lab request(s).")

    def recover(self) -> bool:
        self._recovered = True
        return True

    def verify_baseline(self) -> bool:
        return self._recovered and self.twin.meta.simulation is True
