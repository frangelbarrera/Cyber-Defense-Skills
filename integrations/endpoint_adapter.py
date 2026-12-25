"""Read-only facts from the endpoint running Cyber Defense Skills.

This adapter intentionally uses Python and bounded local files only. It does
not invoke a shell, spawn a process, contact a remote host or change state.
"""
from __future__ import annotations

import os
import platform
import stat
from pathlib import Path
from typing import Any

from engine.redaction import redact_structure

_MAX_OS_RELEASE_BYTES = 16 * 1024


def _read_os_release() -> dict[str, str]:
    path = Path("/etc/os-release")
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_OS_RELEASE_BYTES:
            return {}
        result: dict[str, str] = {}
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.isidentifier() and len(value) <= 512:
                result[key] = value.strip().strip('"')
        return result
    except OSError:
        return {}


def collect_local_endpoint_facts() -> dict[str, Any]:
    uname = platform.uname()
    return redact_structure({
        "status": "ok",
        "connector_id": "endpoint",
        "operation": "local-inventory",
        "transport": "local-read-only",
        "live_connection": False,
        "device_write": False,
        "facts": {
            "system": platform.system(),
            "release": platform.release(),
            "version": platform.version(),
            "machine": platform.machine(),
            "architecture": platform.architecture()[0],
            "python_version": platform.python_version(),
            "kernel_node": uname.node,
            "os_release": _read_os_release(),
            "cpu_count": os.cpu_count(),
        },
        "evidence_class": "observed_local_endpoint_facts",
        "limitations": [
            "This is the endpoint running the MCP, not a remote host inventory.",
            "No shell, subprocess, network connection, package-manager query or filesystem traversal was used.",
            "Application inventory, process inspection, malware scanning and security-log collection require a separate reviewed agent.",
        ],
    })
