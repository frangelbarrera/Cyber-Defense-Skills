"""Bounded read-only runners for reviewed local security tools.

The runner accepts operation metadata, never a shell command. Every adapter
constructs a fixed argv allowlist, validates its input, bounds timeout and
output, and returns evidence with explicit provenance. CI can inject a fake
executor; production uses ``subprocess.run`` with ``shell=False``.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

_MAX_OUTPUT_BYTES = 512 * 1024
_MAX_TIMEOUT_SECONDS = 300
_MAX_PATH_BYTES = 4096


class OperationError(ValueError):
    """Typed, fail-closed operation error."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class ProcessResult:
    returncode: int
    stdout: bytes = b""
    stderr: bytes = b""
    timed_out: bool = False


Executor = Callable[[Sequence[str], float, int], ProcessResult]


def _default_executor(argv: Sequence[str], timeout: float, output_limit: int) -> ProcessResult:
    try:
        completed = subprocess.run(  # noqa: S603 - caller-built argv executed without shell; bounded by timeout/output limits
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            shell=False,
            check=False,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        return ProcessResult(
            returncode=124,
            stdout=(exc.stdout or b"")[:output_limit],
            stderr=(exc.stderr or b"")[:output_limit],
            timed_out=True,
        )
    return ProcessResult(
        returncode=completed.returncode,
        stdout=completed.stdout[:output_limit],
        stderr=completed.stderr[:output_limit],
    )


def _bounded_text(value: bytes) -> str:
    return value[:_MAX_OUTPUT_BYTES].decode("utf-8", errors="replace")


def _safe_path(value: Any, *, kind: str) -> Path:
    if not isinstance(value, str) or not value or len(value.encode("utf-8")) > _MAX_PATH_BYTES:
        raise OperationError("OPERATION_PATH_INVALID", f"{kind} must be a bounded path")
    path = Path(value).expanduser()
    if not path.is_absolute():
        raise OperationError("OPERATION_PATH_INVALID", f"{kind} must be absolute")
    try:
        resolved = path.resolve(strict=True)
    except OSError as exc:
        raise OperationError("OPERATION_PATH_INVALID", f"{kind} does not exist") from exc
    if resolved == Path(resolved.anchor):
        raise OperationError("OPERATION_PATH_INVALID", "filesystem root is not an allowed scan path")
    return resolved


def _safe_timeout(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise OperationError("OPERATION_TIMEOUT_INVALID", "timeout_seconds must be numeric")
    if not 1 <= float(value) <= _MAX_TIMEOUT_SECONDS:
        raise OperationError("OPERATION_TIMEOUT_INVALID", "timeout_seconds is outside the bounded range")
    return float(value)


def _tool_path(tool: str) -> str:
    path = shutil.which(tool)
    if not path:
        raise OperationError("TOOL_NOT_INSTALLED", f"required tool is not installed: {tool}")
    return path


def _evidence(
    *, tool_id: str, argv: Sequence[str], result: ProcessResult, input_ref: Mapping[str, Any]
) -> dict[str, Any]:
    return {
        "schema": "cds.operation-result/1",
        "status": "timeout" if result.timed_out else ("ok" if result.returncode == 0 else "tool_error"),
        "tool_id": tool_id,
        "execution": "performed",
        "argv_digest": hashlib.sha256(json.dumps(list(argv), separators=(",", ":")).encode()).hexdigest(),
        "input": dict(input_ref),
        "evidence": {
            "stdout": _bounded_text(result.stdout),
            "stderr": _bounded_text(result.stderr),
            "returncode": result.returncode,
        },
        "provenance": {"source": "local_process", "shell": False, "network_access": tool_id == "nmap-safe-profile"},
        "limitations": [
            "A tool result is evidence, not proof of absence of vulnerabilities.",
            "The adapter does not perform remediation, quarantine, autofix, image pulls or credential use.",
        ],
    }


def _run(
    tool_id: str,
    argv: Sequence[str],
    *,
    timeout: float,
    input_ref: Mapping[str, Any],
    executor: Executor | None,
) -> dict[str, Any]:
    result = (executor or _default_executor)(argv, timeout, _MAX_OUTPUT_BYTES)
    return _evidence(tool_id=tool_id, argv=argv, result=result, input_ref=input_ref)


def run_nmap_safe_profile(target: Mapping[str, Any], *, executor: Executor | None = None) -> dict[str, Any]:
    """Run a fixed Nmap service/version-safe profile for an exact target.

    This adapter is active network collection and must be protected by the
    caller's policy, scope and single-use approval before invocation.
    """
    host = target.get("host")
    ports = target.get("ports")
    if not isinstance(host, str) or not host or any(ch in host for ch in " ;|&\n\r\t"):
        raise OperationError("NMAP_TARGET_INVALID", "host must be a single literal target")
    if not isinstance(ports, list) or not ports or len(ports) > 64 or any(
        isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535 for port in ports
    ):
        raise OperationError("NMAP_PORTS_INVALID", "ports must contain 1..64 TCP port numbers")
    timeout = _safe_timeout(target.get("timeout_seconds", 60))
    port_list = ",".join(str(port) for port in sorted(set(ports)))
    argv = (
        _tool_path("nmap"), "-Pn", "-n", "-sT", "-sV", "--version-light",
        "--max-retries", "1", "--host-timeout", f"{int(timeout)}s", "-p", port_list, host,
    )
    return _run("nmap-safe-profile", argv, timeout=timeout, input_ref={"host": host, "ports": sorted(set(ports))}, executor=executor)


def run_clamav_file_scan(target: Mapping[str, Any], *, executor: Executor | None = None) -> dict[str, Any]:
    path = _safe_path(target.get("path"), kind="path")
    timeout = _safe_timeout(target.get("timeout_seconds", 120))
    argv = (_tool_path("clamscan"), "--stdout", "--no-summary", "--infected", "--recursive=no", "--", str(path))
    return _run("clamav-file-scan", argv, timeout=timeout, input_ref={"path": str(path)}, executor=executor)


def run_semgrep_sast(target: Mapping[str, Any], *, executor: Executor | None = None) -> dict[str, Any]:
    path = _safe_path(target.get("path"), kind="path")
    timeout = _safe_timeout(target.get("timeout_seconds", 180))
    config = target.get("config", "auto")
    if not isinstance(config, str) or config not in {"auto", "p/security-audit", "p/ci"}:
        raise OperationError("SEMGREP_CONFIG_INVALID", "config must be one of the reviewed rulesets")
    argv = (_tool_path("semgrep"), "scan", "--json", "--quiet", "--error", "--config", config, "--no-autofix", "--", str(path))
    return _run("semgrep-sast", argv, timeout=timeout, input_ref={"path": str(path), "config": config}, executor=executor)


def run_trivy_filesystem_scan(target: Mapping[str, Any], *, executor: Executor | None = None) -> dict[str, Any]:
    path = _safe_path(target.get("path"), kind="path")
    timeout = _safe_timeout(target.get("timeout_seconds", 180))
    argv = (
        _tool_path("trivy"), "fs", "--format", "json", "--scanners", "vuln,secret,misconfig",
        "--skip-dirs", "/proc", "--skip-dirs", "/sys", "--skip-dirs", "/dev", "--", str(path),
    )
    return _run("trivy-image-fs", argv, timeout=timeout, input_ref={"path": str(path)}, executor=executor)


_ADAPTERS: dict[str, Callable[..., dict[str, Any]]] = {
    "nmap-safe-profile": run_nmap_safe_profile,
    "clamav-file-scan": run_clamav_file_scan,
    "semgrep-sast": run_semgrep_sast,
    "trivy-image-fs": run_trivy_filesystem_scan,
}


def run_reviewed_local_operation(tool_id: str, target: Mapping[str, Any], *, executor: Executor | None = None) -> dict[str, Any]:
    """Dispatch one fixed local adapter; no arbitrary executable is accepted."""
    adapter = _ADAPTERS.get(tool_id)
    if adapter is None:
        raise OperationError("OPERATION_NOT_IMPLEMENTED", f"no reviewed local adapter exists for {tool_id}")
    return adapter(target, executor=executor)
