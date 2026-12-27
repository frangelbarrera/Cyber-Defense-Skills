"""Capability registry for technology-specific defensive connectors.

This registry is descriptive and grants no access. Physical adapters must be
implemented separately and use the interactive operator workflow before any
connection. Offline evidence analysis remains available through existing tools.
"""
from __future__ import annotations

from typing import Any

_CONNECTORS: tuple[dict[str, Any], ...] = (
    {
        "id": "android",
        "name": "Android device",
        "transport": ["usb-adb", "offline-export"],
        "implemented": ["offline-evidence", "adb-read-only"],
        "planned": ["full-device-inventory", "malware-analysis"],
        "prohibited": ["write-device", "install-app", "unlock-bypass"],
    },
    {
        "id": "ios",
        "name": "iPhone/iPad",
        "transport": ["usb-ios", "offline-export"],
        "implemented": ["offline-evidence"],
        "planned": ["device-inventory", "backup-metadata", "app-manifest", "diagnostics"],
        "prohibited": ["write-device", "jailbreak", "unlock-bypass"],
    },
    {
        "id": "wifi",
        "name": "Wi-Fi/LAN inventory",
        "transport": ["local-interface", "router-api", "offline-export"],
        "implemented": ["bounded-tcp-discovery", "offline-evidence"],
        "planned": ["arp-inventory", "router-inventory", "device-firmware-metadata"],
        "prohibited": ["deauth", "credential-guessing", "packet-injection"],
    },
    {
        "id": "scada-ot",
        "name": "SCADA/ICS/industrial plant",
        "transport": ["passive-sensor", "read-only-gateway", "offline-export"],
        "implemented": ["simulation-twin", "offline-evidence", "bounded-tcp-discovery"],
        "planned": ["asset-inventory", "protocol-metadata", "firmware-lifecycle", "read-only-diagnostics"],
        "prohibited": ["write-register", "control-command", "firmware-upload", "active-fuzzing"],
    },
    {
        "id": "drone",
        "name": "Drone/autopilot",
        "transport": ["telemetry-export", "read-only-ground-station"],
        "implemented": ["offline-evidence"],
        "planned": ["flight-controller-version", "parameter-export", "event-log", "firmware-metadata"],
        "prohibited": ["arm", "takeoff", "mission-write", "firmware-upload"],
    },
    {
        "id": "endpoint",
        "name": "Computer/server endpoint",
        "transport": ["offline-export", "read-only-agent", "ssh-no-shell"],
        "implemented": ["offline-evidence", "bounded-tcp-discovery"],
        "planned": ["software-inventory", "security-log", "endpoint-health", "sbom"],
        "prohibited": ["remote-shell", "persistence", "configuration-write"],
    },
    {
        "id": "threat-intelligence",
        "name": "Hash-only threat intelligence",
        "transport": ["https-api"],
        "implemented": ["virustotal-hash-lookup"],
        "planned": [],
        "prohibited": ["sample-upload", "file-download", "arbitrary-url-fetch"],
    },
)


def list_connector_capabilities() -> dict[str, Any]:
    """Return a bounded, non-authorizing view of connector maturity."""
    return {
        "schema": "cds.connector-capabilities/1",
        "authorization": "descriptive_only",
        "interactive_rule": (
            "Any physical or live connector must first create per-target questions "
            "and consume an exact operator approval."
        ),
        "connectors": [dict(item) for item in _CONNECTORS],
    }


def get_connector_capability(connector_id: str) -> dict[str, Any]:
    for item in _CONNECTORS:
        if item["id"] == connector_id:
            return dict(item)
    raise ValueError(f"unknown connector: {connector_id}")
