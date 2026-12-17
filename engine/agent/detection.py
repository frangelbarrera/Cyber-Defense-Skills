"""Explicit, evidence-backed correlation of IDS alerts to simulation assets and ATT&CK.

Rules are user-authored exact matches. This module never infers a technique from
ports, free-text similarity, or ordinary connection/request telemetry.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable, Mapping

_MAX_RULE_BYTES = 1_000_000
_MAX_RULES = 500
_RULE_ID = re.compile(r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")
_TECHNIQUE_ID = re.compile(r"^T[0-9]{4}(?:\.[0-9]{3})?$")


def _rule_matches_event(rule: Mapping[str, Any], event: Mapping[str, Any]) -> bool:
    return not (
        ("signature" in rule and event.get("alert_signature") != rule["signature"])
        or ("signature_id" in rule and event.get("alert_signature_id") != rule["signature_id"])
        or ("protocol" in rule and event.get("protocol") != rule["protocol"])
    )


def _linked_endpoints(event: Mapping[str, Any], ip_to_assets: Mapping[str, list[str]]) -> tuple[list[dict[str, Any]], list[str]]:
    endpoint_matches = []
    linked_ids: set[str] = set()
    for endpoint_name in ("source", "destination"):
        endpoint = event.get(endpoint_name)
        endpoint_assets = ip_to_assets.get(endpoint) if isinstance(endpoint, str) else None
        linked_endpoint = sorted(asset_id for asset_id in endpoint_assets or [] if isinstance(asset_id, str))
        if linked_endpoint:
            endpoint_matches.append({"endpoint": endpoint_name, "ip": endpoint, "asset_ids": linked_endpoint})
            linked_ids.update(linked_endpoint)
    return endpoint_matches, sorted(linked_ids)


def load_detection_rules(path: str | Path) -> list[dict[str, Any]]:
    """Load a bounded JSON rule file and validate its closed schema."""
    source = Path(path)
    if source.stat().st_size > _MAX_RULE_BYTES:
        raise ValueError(f"detection rules exceed {_MAX_RULE_BYTES} bytes")
    try:
        payload = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ValueError(f"cannot read detection rules JSON: {exc}") from exc
    if not isinstance(payload, dict) or set(payload) != {"version", "rules"}:
        raise ValueError("detection rules root requires only version and rules")
    if type(payload["version"]) is not int or payload["version"] != 1:
        raise ValueError("detection rules version must be integer 1")
    rules = payload["rules"]
    if not isinstance(rules, list) or not rules or len(rules) > _MAX_RULES:
        raise ValueError(f"detection rules must contain 1..{_MAX_RULES} rules")
    seen: set[str] = set()
    validated = []
    for index, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise ValueError(f"rule {index} must be an object")
        allowed = {"id", "signature", "signature_id", "protocol", "technique_id"}
        if set(rule) - allowed:
            raise ValueError(f"rule {index} has unknown fields: {', '.join(sorted(set(rule) - allowed))}")
        rule_id = rule.get("id")
        if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id) or rule_id in seen:
            raise ValueError(f"rule {index} has invalid or duplicate id")
        seen.add(rule_id)
        signature = rule.get("signature")
        signature_id = rule.get("signature_id")
        has_signature = isinstance(signature, str) and bool(signature.strip())
        has_signature_id = type(signature_id) is int and signature_id >= 0
        if has_signature == has_signature_id:
            raise ValueError(f"rule {rule_id} requires exactly one non-empty signature or non-negative signature_id")
        if "signature" in rule and not has_signature:
            raise ValueError(f"rule {rule_id} signature must be a non-empty string")
        if "signature_id" in rule and not has_signature_id:
            raise ValueError(f"rule {rule_id} signature_id must be a non-negative integer")
        protocol = rule.get("protocol")
        if protocol is not None and (
            not isinstance(protocol, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,63}", protocol)
        ):
            raise ValueError(f"rule {rule_id} has invalid protocol")
        technique_id = rule.get("technique_id")
        if not isinstance(technique_id, str) or not _TECHNIQUE_ID.fullmatch(technique_id):
            raise ValueError(f"rule {rule_id} requires a valid ATT&CK technique_id")
        item: dict[str, Any] = {"id": rule_id, "technique_id": technique_id}
        if has_signature:
            item["signature"] = signature
        if has_signature_id:
            item["signature_id"] = signature_id
        if protocol is not None:
            item["protocol"] = protocol
        validated.append(item)
    return validated


def correlate_alerts(
    twin: Any,
    events: Iterable[tuple[int, Mapping[str, Any]]],
    rules: list[dict[str, Any]] | None,
    *,
    telemetry_loaded: bool,
) -> dict[str, Any]:
    """Correlate actual alert records with exact rules and declared twin IPs."""
    if not rules:
        return {
            "status": "inconclusive",
            "reason": "No explicit detection rules were supplied; no ATT&CK attribution was attempted.",
            "rules_evaluated": 0,
            "alerts_observed": sum(1 for _, event in events if event.get("event") == "alert"),
            "rules": [],
            "unmatched_alerts": [],
        }

    event_list = list(events)
    alerts = [(line, event) for line, event in event_list if event.get("event") == "alert"]
    if not telemetry_loaded or not event_list:
        return {
            "status": "inconclusive",
            "reason": "No offline telemetry was loaded; absence of alerts cannot be interpreted as not observed.",
            "rules_evaluated": len(rules),
            "alerts_observed": 0,
            "rules": [
                {"rule_id": rule["id"], "technique_id": rule["technique_id"],
                 "status": "inconclusive", "matched_alerts": 0, "asset_ids": []}
                for rule in rules
            ],
            "unmatched_alerts": [],
        }

    ip_to_assets: dict[str, list[str]] = {}
    for asset_id, asset in getattr(twin, "assets", {}).items():
        address = getattr(asset, "ip", None)
        if isinstance(address, str) and address.strip():
            ip_to_assets.setdefault(address.strip(), []).append(asset_id)

    evaluated = []
    matched_alert_lines: set[int] = set()
    for rule in rules:
        matched = []
        asset_ids: set[str] = set()
        for line, event in alerts:
            if not _rule_matches_event(rule, event):
                continue
            matched_alert_lines.add(line)
            endpoint_matches, linked = _linked_endpoints(event, ip_to_assets)
            asset_ids.update(linked)
            matched.append({
                "line": line,
                "timestamp": event.get("ts"),
                "signature": event.get("alert_signature"),
                "signature_id": event.get("alert_signature_id"),
                "protocol": event.get("protocol"),
                "asset_ids": linked,
                "asset_endpoints": endpoint_matches,
            })
        status = "not_observed" if not matched else ("confirmed" if asset_ids else "partial")
        evaluated.append({
            "rule_id": rule["id"],
            "technique_id": rule["technique_id"],
            "status": status,
            "matched_alerts": len(matched),
            "asset_ids": sorted(asset_ids),
            "evidence": matched,
        })

    unmatched = [
        {"line": line, "signature": event.get("alert_signature"),
         "signature_id": event.get("alert_signature_id"), "protocol": event.get("protocol")}
        for line, event in alerts if line not in matched_alert_lines
    ]
    statuses = [item["status"] for item in evaluated]
    if all(status == "confirmed" for status in statuses):
        overall = "confirmed"
    elif any(status in {"confirmed", "partial"} for status in statuses):
        overall = "partial"
    else:
        overall = "not_observed"
    return {
        "status": overall,
        "reason": {
            "confirmed": "Every configured rule matched observed alerts that were linked to declared twin assets.",
            "partial": "Some configured detections matched, but at least one rule or asset attribution remains incomplete.",
            "not_observed": "Telemetry was loaded, but no configured detection rule matched an observed alert.",
        }[overall],
        "rules_evaluated": len(rules),
        "alerts_observed": len(alerts),
        "correlated_alerts": len(matched_alert_lines),
        "unmatched_alerts": unmatched,
        "rules": evaluated,
    }


def render_detection_markdown(correlation: Mapping[str, Any]) -> str:
    """Render a concise human-readable detection-correlation section."""
    lines = [
        "## Detection correlation (observed offline evidence)",
        "",
        f"**Status:** {correlation.get('status', 'inconclusive')}",
        "",
        str(correlation.get("reason", "No correlation reason supplied.")),
        "",
        f"- Rules evaluated: {correlation.get('rules_evaluated', 0)}",
        f"- Alerts observed: {correlation.get('alerts_observed', 0)}",
        f"- Correlated alerts: {correlation.get('correlated_alerts', 0)}",
        "",
        "| Rule | ATT&CK for ICS | Status | Alerts | Twin assets |",
        "|---|---|---|---:|---|",
    ]
    for rule in correlation.get("rules", []):
        lines.append(
            f"| {rule['rule_id']} | {rule['technique_id']} | {rule['status']} "
            f"| {rule['matched_alerts']} | {', '.join(rule['asset_ids']) or 'unlinked'} |"
        )
    if correlation.get("unmatched_alerts"):
        lines += ["", "Unmatched observed alerts:", ""]
        for alert in correlation["unmatched_alerts"]:
            lines.append(
                f"- Line {alert['line']}: {alert.get('signature') or alert.get('signature_id') or 'signature unavailable'}"
            )
    lines += [
        "",
        "This section reports only exact matches to explicitly configured rules. "
        "It does not infer detections from traffic, ports, or signature text similarity.",
        "",
    ]
    return "\n".join(lines)
