"""Sandboxed offline TShark runner for untrusted PCAP/PCAPNG files.

This module is an isolated parser primitive only. It is deliberately not
registered as an ingest format or MCP tool until the packet-to-claim adapter
and its fixtures have passed the full acceptance gate.
"""
from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import math
import os
import platform
import secrets
import selectors
import signal
import stat
import subprocess  # noqa: S404 - execution uses a fixed argv and a trusted cgroup join/exec shim
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from engine.ingest.pcap_flows import FlowAggregationResult

MAX_CAPTURE_BYTES = 50 * 1024 * 1024
MAX_PACKETS = 100_000
MAX_PARSER_STDOUT_BYTES = 48 * 1024 * 1024
MAX_PARSER_STDERR_BYTES = 16 * 1024
MAX_PARSER_WALL_SECONDS = 15.0
MAX_PARSER_VERSION_SECONDS = 3.0
MAX_PARSER_ADDRESS_SPACE_BYTES = 512 * 1024 * 1024
MAX_PARSER_CPU_SECONDS = 16
MAX_PARSER_TMPFS_BYTES = 16 * 1024 * 1024
MAX_PARSER_OPEN_FILES = 64
MAX_PARSER_CGROUP_MEMORY_BYTES = 512 * 1024 * 1024
MAX_PARSER_CGROUP_SWAP_BYTES = 0
MAX_PARSER_CGROUP_TASKS = 64
MAX_PARSER_CGROUP_CLEANUP_SECONDS = 2.0
PARSER_CGROUP_ROOT_ENV = "CDS_PCAP_CGROUP_ROOT"

_ALLOWED_CAPTURE_MAGIC_HEADERS = frozenset({
    b"\xd4\xc3\xb2\xa1",  # PCAP, little-endian microsecond timestamps
    b"\xa1\xb2\xc3\xd4",  # PCAP, big-endian microsecond timestamps
    b"\x4d\x3c\xb2\xa1",  # PCAP, little-endian nanosecond timestamps
    b"\xa1\xb2\x3c\x4d",  # PCAP, big-endian nanosecond timestamps
    b"\x0a\x0d\x0d\x0a",  # PCAPNG section header block
})

# Output is metadata only. Never request data.data, raw payloads, hex dumps,
# packet comments, or display-filter text supplied by a caller.
TSHARK_FIELDS = (
    "frame.number",
    "frame.time_epoch",
    "frame.len",
    "frame.protocols",
    "eth.src",
    "eth.dst",
    "ip.src",
    "ip.dst",
    "ipv6.src",
    "ipv6.dst",
    "tcp.srcport",
    "tcp.dstport",
    "udp.srcport",
    "udp.dstport",
)

_SYSTEM_MOUNT_POINTS = ("/usr", "/lib", "/lib64", "/bin", "/sbin")
_ALLOWED_LIBRARY_ROOTS = (Path("/usr"), Path("/lib"), Path("/lib64"))


class OfflineCaptureError(ValueError):
    """Base exception for fail-closed offline capture parsing."""

    # Aggregated secondary cleanup failures (see _record_secondary_failure):
    # ExceptionGroup is unavailable on the supported Python 3.10, so a
    # multi-failure cleanup diagnostic travels on the error object itself.
    secondary_failures: tuple[BaseException, ...] = ()


def _linker_cache_bind_command() -> list[str]:
    """Expose only a regular, non-symlink dynamic-linker cache from /etc."""
    linker_cache = Path("/etc/ld.so.cache")
    try:
        cache_info = linker_cache.lstat()
    except FileNotFoundError:
        return []
    if not stat.S_ISREG(cache_info.st_mode):
        raise OfflineCaptureUnavailable("the host dynamic-linker cache is not a regular file")
    try:
        cache_path = linker_cache.resolve(strict=True)
    except OSError as exc:
        raise OfflineCaptureUnavailable(
            "the host dynamic-linker cache disappeared while preparing the sandbox"
        ) from exc
    if cache_path != linker_cache:
        raise OfflineCaptureUnavailable(
            "the host dynamic-linker cache resolves through a symlink"
        )
    return ["--ro-bind", str(cache_path), "/etc/ld.so.cache"]


def _staged_input_bind_command(staged_directory: Path) -> list[str]:
    """Bind the staged capture directory read-only at /input."""
    try:
        staged_info = staged_directory.lstat()
    except OSError as exc:
        raise OfflineCaptureUnavailable(
            "the staged capture directory disappeared while preparing the sandbox"
        ) from exc
    if not stat.S_ISDIR(staged_info.st_mode):
        # resolve() below would follow a swapped symlink; the bind must only
        # ever name the real staging directory this invocation staged.
        raise OfflineCaptureRejected(
            "the staged capture directory was altered while preparing the sandbox"
        )
    try:
        staged_source = staged_directory.resolve(strict=True)
    except OSError as exc:
        raise OfflineCaptureUnavailable(
            "the staged capture directory disappeared while preparing the sandbox"
        ) from exc
    return ["--dir", "/input", "--ro-bind", str(staged_source), "/input"]


class OfflineCaptureUnavailable(OfflineCaptureError):
    """Raised when the required Linux sandbox or parser is unavailable."""


class OfflineCaptureRejected(OfflineCaptureError):
    """Raised when the source capture cannot be safely acquired."""


class OfflineCaptureTimeout(OfflineCaptureError):
    """Raised when the isolated parser exceeds its wall-clock deadline."""


class OfflineCaptureOutputLimit(OfflineCaptureError):
    """Raised when the parser exceeds its bounded stdout/stderr allowance."""


class OfflineCaptureParserError(OfflineCaptureError):
    """Raised when TShark or the sandbox exits unsuccessfully."""


@dataclass(frozen=True)
class CaptureSandboxStatus:
    available: bool
    reason: str
    bubblewrap_version: str | None = None
    prlimit_version: str | None = None
    tshark_version: str | None = None
    network_isolated: bool = False
    user_namespace_required: bool = False
    capabilities_dropped: bool = False
    input_read_only: bool = False
    address_space_limit_bytes: int = MAX_PARSER_ADDRESS_SPACE_BYTES
    cpu_limit_seconds: int = MAX_PARSER_CPU_SECONDS
    wall_limit_seconds: float = MAX_PARSER_WALL_SECONDS
    cgroup_v2_enforced: bool = False
    memory_limit_bytes: int = MAX_PARSER_CGROUP_MEMORY_BYTES
    memory_swap_limit_bytes: int = MAX_PARSER_CGROUP_SWAP_BYTES
    task_limit_count: int = MAX_PARSER_CGROUP_TASKS


@dataclass(frozen=True)
class OfflineCaptureResult:
    status: str
    capture_sha256: str
    capture_size_bytes: int
    parser: str
    parser_version: str
    sandbox_version: str
    prlimit_version: str
    sandbox_network_isolated: bool
    sandbox_user_namespace_required: bool
    sandbox_capabilities_dropped: bool
    sandbox_input_read_only: bool
    sandbox_address_space_limit_bytes: int
    sandbox_cpu_limit_seconds: int
    sandbox_wall_limit_seconds: float
    fields_version: str
    packets: tuple[dict[str, Any], ...]
    packets_emitted: int
    packet_limit: int
    truncation_causes: tuple[str, ...]
    complete: bool
    cgroup_v2_enforced: bool = False
    memory_limit_bytes: int = MAX_PARSER_CGROUP_MEMORY_BYTES
    memory_swap_limit_bytes: int = MAX_PARSER_CGROUP_SWAP_BYTES
    task_limit_count: int = MAX_PARSER_CGROUP_TASKS


@dataclass(frozen=True)
class OfflineCaptureAnalysisResult:
    """Combined parser and deterministic flow aggregation result."""

    parser_result: OfflineCaptureResult
    flow_result: FlowAggregationResult
    complete: bool
    truncation_causes: tuple[str, ...]

    def to_document(self) -> dict[str, Any]:
        """Serialize this analysis into the versioned, source-attributed PCAP contract."""
        parser = self.parser_result
        flows = self.flow_result
        return {
            "schema": "cds.pcap.analysis/1",
            "source": {
                "kind": "operator_supplied_offline_capture",
                "sha256": parser.capture_sha256,
                "size_bytes": parser.capture_size_bytes,
            },
            "parser": {
                "id": parser.parser,
                "version": parser.parser_version,
                "fields_schema": parser.fields_version,
            },
            "sandbox": {
                "id": "bubblewrap+prlimit+cgroupv2",
                "version": parser.sandbox_version,
                "resource_limiter_version": parser.prlimit_version,
                "network_isolated": parser.sandbox_network_isolated,
                "user_namespace_required": parser.sandbox_user_namespace_required,
                "capabilities_dropped": parser.sandbox_capabilities_dropped,
                "input_read_only": parser.sandbox_input_read_only,
                "address_space_limit_bytes": parser.sandbox_address_space_limit_bytes,
                "cpu_limit_seconds": parser.sandbox_cpu_limit_seconds,
                "wall_limit_seconds": parser.sandbox_wall_limit_seconds,
                "cgroup_v2_enforced": parser.cgroup_v2_enforced,
                "memory_limit_bytes": parser.memory_limit_bytes,
                "memory_swap_limit_bytes": parser.memory_swap_limit_bytes,
                "task_limit_count": parser.task_limit_count,
            },
            "field_occurrence_policy": "all_tshark_occurrences_with_comma_aggregator",
            "completeness": {
                "complete": self.complete,
                "parser_complete": parser.complete,
                "flow_aggregation_complete": flows.complete,
                "packet_limit": parser.packet_limit,
                "flow_limit": flows.flow_limit,
                "packets_emitted": parser.packets_emitted,
                "packets_seen": flows.packets_seen,
                "packets_aggregated": flows.packets_aggregated,
                "ungroupable_packets": flows.ungroupable_packets,
                "flows_emitted": flows.flows_emitted,
                "truncation_causes": list(self.truncation_causes),
            },
            "packets": list(parser.packets),
            "flows": list(flows.flows),
        }


@dataclass(frozen=True)
class _ProcessOutput:
    returncode: int
    stdout: bytes
    stderr: bytes
    # True when the child wrote more stderr than the retained budget; the
    # retained bytes are a partial preview. Consumed by parse_capture to mark
    # parser-failure diagnostics whose stderr detail is incomplete.
    stderr_truncated: bool


def _write_all(descriptor: int, chunk: bytes) -> None:
    view = memoryview(chunk)
    while view:
        written = os.write(descriptor, view)
        if written <= 0:
            raise OSError("short write while staging capture")
        view = view[written:]


def _copy_capture_stream(
    source_descriptor: int,
    output_descriptor: int,
    before: os.stat_result,
    identity: tuple[int, int],
) -> tuple[str, int]:
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(source_descriptor, 1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_CAPTURE_BYTES:
            raise OfflineCaptureRejected(
                f"capture exceeds the {MAX_CAPTURE_BYTES}-byte input limit"
            )
        digest.update(chunk)
        _write_all(output_descriptor, chunk)

    after = os.fstat(source_descriptor)
    if (
        (after.st_dev, after.st_ino) != identity
        or after.st_size != before.st_size
        or after.st_mtime_ns != before.st_mtime_ns
        or after.st_ctime_ns != before.st_ctime_ns
        or total != before.st_size
    ):
        raise OfflineCaptureRejected("capture changed while it was being staged")
    return digest.hexdigest(), total


def _field_occurrences(value: str) -> list[str]:
    if not value:
        return []
    return value.split(",")


def _parse_ip_fields(row: list[str]) -> dict[str, Any]:
    addresses: dict[str, Any] = {}
    ambiguous = False
    for field_name, value, expected_version in (
        ("ipv4_source", row[6], 4),
        ("ipv4_destination", row[7], 4),
        ("ipv6_source", row[8], 6),
        ("ipv6_destination", row[9], 6),
    ):
        parsed_values: list[str] = []
        for occurrence in _field_occurrences(value):
            try:
                parsed_address = ipaddress.ip_address(occurrence)
            except ValueError as exc:
                raise OfflineCaptureParserError(
                    "TShark returned an invalid IP address field"
                ) from exc
            if parsed_address.version != expected_version:
                raise OfflineCaptureParserError(
                    f"TShark returned an invalid IPv{expected_version} field"
                )
            parsed_values.append(str(parsed_address))
        addresses[f"{field_name}_occurrences"] = parsed_values
        addresses[field_name] = parsed_values[0] if len(parsed_values) == 1 else None
        ambiguous = ambiguous or len(parsed_values) > 1
    addresses["ambiguous_ip_occurrences"] = ambiguous
    return addresses


def _parse_port(value: str) -> int:
    try:
        number = int(value)
    except ValueError as exc:
        raise OfflineCaptureParserError("TShark returned an invalid transport port") from exc
    if not 0 <= number <= 65535:
        raise OfflineCaptureParserError("TShark returned an out-of-range transport port")
    return number


def _parse_port_occurrences(value: str) -> list[int]:
    return [_parse_port(item) for item in _field_occurrences(value)]


def _select_transport(
    tcp_present: bool,
    udp_present: bool,
    ambiguous: bool,
    tcp_source: int | None,
    tcp_destination: int | None,
    udp_source: int | None,
    udp_destination: int | None,
) -> tuple[str | None, int | None, int | None]:
    if ambiguous or (tcp_present and udp_present):
        return "multiple", None, None
    if tcp_present:
        return "tcp", tcp_source, tcp_destination
    if udp_present:
        return "udp", udp_source, udp_destination
    return None, None, None


def _parse_transport_fields(row: list[str]) -> dict[str, Any]:
    tcp_source_values = _parse_port_occurrences(row[10])
    tcp_destination_values = _parse_port_occurrences(row[11])
    udp_source_values = _parse_port_occurrences(row[12])
    udp_destination_values = _parse_port_occurrences(row[13])
    values = (
        tcp_source_values,
        tcp_destination_values,
        udp_source_values,
        udp_destination_values,
    )
    tcp_present = bool(tcp_source_values or tcp_destination_values)
    udp_present = bool(udp_source_values or udp_destination_values)
    ambiguous = any(len(field_values) > 1 for field_values in values)
    tcp_source = tcp_source_values[0] if len(tcp_source_values) == 1 else None
    tcp_destination = (
        tcp_destination_values[0] if len(tcp_destination_values) == 1 else None
    )
    udp_source = udp_source_values[0] if len(udp_source_values) == 1 else None
    udp_destination = (
        udp_destination_values[0] if len(udp_destination_values) == 1 else None
    )
    transport, source_port, destination_port = _select_transport(
        tcp_present,
        udp_present,
        ambiguous,
        tcp_source,
        tcp_destination,
        udp_source,
        udp_destination,
    )
    return {
        "transport": transport,
        "source_port": source_port,
        "destination_port": destination_port,
        "tcp_source_port": tcp_source,
        "tcp_destination_port": tcp_destination,
        "udp_source_port": udp_source,
        "udp_destination_port": udp_destination,
        "tcp_source_port_occurrences": tcp_source_values,
        "tcp_destination_port_occurrences": tcp_destination_values,
        "udp_source_port_occurrences": udp_source_values,
        "udp_destination_port_occurrences": udp_destination_values,
        "ambiguous_transport_occurrences": ambiguous,
    }

def _parse_packet_row(row: list[str], previous_number: int) -> dict[str, Any]:
    try:
        packet_number = int(row[0])
        timestamp = float(row[1])
        frame_length = int(row[2])
    except (ValueError, OverflowError) as exc:
        raise OfflineCaptureParserError("TShark returned invalid packet metadata") from exc
    dissector_stack = row[3].split(":") if row[3] else []
    if any(not token for token in dissector_stack):
        raise OfflineCaptureParserError("TShark returned an empty protocol stack token")
    if (
        packet_number <= previous_number
        or not math.isfinite(timestamp)
        or timestamp < 0
        or frame_length < 0
    ):
        raise OfflineCaptureParserError("TShark returned invalid packet ordering or values")
    return {
        "packet_number": packet_number,
        "field_occurrence_policy": "all_tshark_occurrences_with_comma_aggregator",
        "timestamp_epoch": row[1],
        "frame_length_bytes": frame_length,
        "dissector_protocol_stack": dissector_stack,
        "ethernet_source": row[4] or None,
        "ethernet_destination": row[5] or None,
        **_parse_ip_fields(row),
        **_parse_transport_fields(row),
    }

def _validate_capture_stat(
    before: os.stat_result,
    path_identity: tuple[int, int],
    expected_file_identity: tuple[int, int] | None,
) -> tuple[int, int]:
    if not stat.S_ISREG(before.st_mode):
        raise OfflineCaptureRejected("capture input must be a regular file")
    identity = (before.st_dev, before.st_ino)
    if identity != path_identity:
        raise OfflineCaptureRejected("capture file changed between path check and open")
    if expected_file_identity is not None and identity != expected_file_identity:
        raise OfflineCaptureRejected("capture file changed after workspace resolution")
    if before.st_size <= 0:
        raise OfflineCaptureRejected("capture file is empty")
    if before.st_size > MAX_CAPTURE_BYTES:
        raise OfflineCaptureRejected(
            f"capture exceeds the {MAX_CAPTURE_BYTES}-byte input limit"
        )
    return identity


def _validate_capture_header(descriptor: int) -> None:
    magic = os.read(descriptor, 4)
    if magic not in _ALLOWED_CAPTURE_MAGIC_HEADERS:
        raise OfflineCaptureRejected(
            "capture is not a supported uncompressed PCAP or PCAPNG file"
        )
    os.lseek(descriptor, 0, os.SEEK_SET)


def _open_capture_source(
    capture_path: Path,
    expected_file_identity: tuple[int, int] | None,
) -> tuple[int, os.stat_result]:
    descriptor = -1
    try:
        candidate = capture_path.absolute()
        path_info = candidate.lstat()
        if stat.S_ISLNK(path_info.st_mode):
            raise OfflineCaptureRejected("capture input must not be a symbolic link")
        if not stat.S_ISREG(path_info.st_mode):
            raise OfflineCaptureRejected("capture input must be a regular file")
        path_identity = (path_info.st_dev, path_info.st_ino)
        descriptor = os.open(
            candidate,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        before = os.fstat(descriptor)
        identity = _validate_capture_stat(before, path_identity, expected_file_identity)
        _validate_capture_header(descriptor)
        if identity != (path_info.st_dev, path_info.st_ino):
            raise OfflineCaptureRejected("capture file changed during acquisition")
        return descriptor, before
    except OfflineCaptureRejected:
        if descriptor >= 0:
            os.close(descriptor)
        raise
    except (OSError, RuntimeError, ValueError) as exc:
        if descriptor >= 0:
            os.close(descriptor)
        raise OfflineCaptureRejected("capture file cannot be opened safely") from exc


def _resolve_system_executable(name: str) -> Path | None:
    """Resolve only package-managed system executable locations, not caller PATH."""
    for directory in (Path("/usr/bin"), Path("/bin")):
        candidate = directory / name
        try:
            resolved = candidate.resolve(strict=True)
            if (
                resolved.is_file()
                and os.access(resolved, os.X_OK)
                and any(resolved.is_relative_to(root) for root in _ALLOWED_LIBRARY_ROOTS)
            ):
                return resolved
        except OSError:
            continue
    return None


def _kill_process_group(process: subprocess.Popen[bytes]) -> None:
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    except OSError:
        try:
            process.kill()
        except OSError:
            pass


def _record_secondary_failure(
    primary: OfflineCaptureError,
    *failures: BaseException,
) -> OfflineCaptureError:
    """Record secondary cleanup failures on the primary error (Python >= 3.10).

    ExceptionGroup is not available on the supported Python 3.10, so the
    aggregate travels on the error object itself: ``secondary_failures``
    holds every recorded failure, in order, and is the AUTHORITATIVE
    structure — every recorded failure is reachable through it.

    The cause chain is best-effort visibility, never the source of truth:
    the first recorded failure is linked as ``__cause__`` (any previous
    cause of the primary, such as the ``OSError`` behind a failed launch,
    stays reachable as ``__context__`` but is not shown in default
    tracebacks anymore), and each recorded failure keeps its own cause when
    it already has one (the termination diagnostic keeps its real
    ``TimeoutExpired``), so a later failure may be reachable only through
    ``secondary_failures``. The primary's message is never rewritten (no
    duplicated diagnostics) and the primary object stays the one that
    propagates.
    """
    recorded = (*primary.secondary_failures, *failures)
    primary.secondary_failures = recorded
    if recorded:
        primary.__cause__ = recorded[0]
        for earlier, later in zip(recorded, recorded[1:], strict=False):
            if earlier.__cause__ is None:
                earlier.__cause__ = later
    return primary


def _stop_process_group(process: subprocess.Popen[bytes]) -> OfflineCaptureError | None:
    """SIGKILL the parser's process group, then reap the direct child, twice.

    Three different facts must not be conflated here:

    - ``os.killpg`` DELIVERS SIGKILL to the processes currently in the
      group. It cannot reach anything that escaped the group via ``setsid``
      or a second ``fork`` that changed its process group; such escapees are
      contained by the Bubblewrap PID namespace and the delegated cgroup v2
      job, never by this helper.
    - ``process.wait()`` confirms the termination of the DIRECT child only
      (``Popen`` reaps exactly that PID). It is not, by itself, a
      certification that every group member exited.
    - Descendants that stayed in the group are covered by the test suite (a
      grandchild is proven dead after the timeout kill). When a cgroup v2
      job exists, the ``cgroup.events`` read-back and the job removal in
      ``_CgroupV2Job.close()`` are the authoritative proof that no task
      remains; without a job, this helper is a best-effort group
      termination, not a universal guarantee.

    No ``/proc`` group-membership scan is attempted here: polling it would
    invite zombie and PID-reuse false positives. Returns ``None`` when the
    direct child's exit was confirmed within the retry budget; when even the
    second wait times out, termination cannot be proven and the returned
    diagnostic carries the ``TimeoutExpired`` as its cause. This function
    never raises.
    """
    _kill_process_group(process)
    try:
        process.wait(timeout=2.0)
        return None
    except subprocess.TimeoutExpired:
        pass
    _kill_process_group(process)
    try:
        process.wait(timeout=2.0)
    except subprocess.TimeoutExpired as exc:
        # The reap is delegated to subprocess internals, but the
        # unconfirmable termination itself must stay observable.
        diagnostic = OfflineCaptureUnavailable(
            "the parser process group termination could not be confirmed"
        )
        diagnostic.__cause__ = exc
        return diagnostic
    return None


def _cleanup_process(process: subprocess.Popen[bytes]) -> OfflineCaptureError | None:
    """Close pipes and stop a still-running group (best-effort, never raises).

    The SIGKILL reaches the whole process group, but the confirmation from
    ``wait()`` covers the direct child only; group-staying descendants are
    pinned by the tests and, when a cgroup v2 job exists, by the job's
    ``cgroup.events`` bookkeeping and removal. Returns the
    unconfirmed-termination diagnostic when the direct child's exit could
    not be confirmed, or ``None`` when no stop was needed or the exit was
    confirmed. Callers decide how to keep a returned diagnostic observable;
    nothing is raised here so cleanup never masks a primary failure.
    """
    for stream in (process.stdout, process.stderr):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
    if process.poll() is None:
        return _stop_process_group(process)
    return None


@runtime_checkable
class _ReadablePipe(Protocol):
    """Shape of the pipe objects registered on the parser selector."""

    def fileno(self) -> int: ...

    def close(self) -> None: ...


def _consume_process_pipe(
    key: selectors.SelectorKey,
    selector: selectors.BaseSelector,
    stdout: bytearray,
    stderr: bytearray,
    *,
    stdout_limit: int,
    stderr_limit: int,
) -> bool:
    """Read one ready pipe; return whether stderr exceeded its retained preview."""
    fileobj = key.fileobj
    if not isinstance(fileobj, _ReadablePipe):
        # selectors permits raw descriptors; only pipe objects are registered here.
        raise OfflineCaptureParserError("registered parser output is not a file object")
    try:
        chunk = os.read(fileobj.fileno(), 64 * 1024)
    except OSError as exc:
        raise OfflineCaptureParserError("failed while reading parser output") from exc
    if not chunk:
        selector.unregister(key.fileobj)
        try:
            fileobj.close()
        except OSError as exc:
            raise OfflineCaptureParserError("failed while closing the parser pipe") from exc
        return False
    if key.data == "stdout":
        if len(stdout) + len(chunk) > stdout_limit:
            raise OfflineCaptureOutputLimit(
                "isolated parser exceeded its stdout byte limit"
            )
        stdout.extend(chunk)
        return False
    remaining_stderr = stderr_limit - len(stderr)
    if remaining_stderr > 0:
        stderr.extend(chunk[:remaining_stderr])
    return len(chunk) > remaining_stderr


def _collect_process_output(
    process: subprocess.Popen[bytes],
    *,
    timeout_seconds: float,
    stdout_limit: int,
    stderr_limit: int,
) -> _ProcessOutput:
    """Drain both bounded pipes until EOF or the process deadline."""
    if process.stdout is None or process.stderr is None:
        raise OfflineCaptureParserError("sandbox process pipes were not created")
    selector = selectors.DefaultSelector()
    stdout = bytearray()
    stderr = bytearray()
    stderr_truncated = False
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    deadline = time.monotonic() + timeout_seconds
    try:
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise OfflineCaptureTimeout(
                    "the isolated parser exceeded its wall-clock limit"
                )
            events = selector.select(min(0.1, remaining))
            for key, _mask in events:
                stderr_truncated = (
                    _consume_process_pipe(
                        key,
                        selector,
                        stdout,
                        stderr,
                        stdout_limit=stdout_limit,
                        stderr_limit=stderr_limit,
                    )
                    or stderr_truncated
                )
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise OfflineCaptureTimeout(
                "the isolated parser exceeded its wall-clock limit"
            )
        try:
            returncode = process.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            raise OfflineCaptureTimeout(
                "the isolated parser exceeded its wall-clock limit"
            ) from exc
        return _ProcessOutput(
            returncode=returncode,
            stdout=bytes(stdout),
            stderr=bytes(stderr),
            stderr_truncated=stderr_truncated,
        )
    finally:
        selector.close()


def _close_job_after_early_failure(
    cgroup_job: "_CgroupV2Job",
    launch_error: OfflineCaptureError | None,
    stop_error: OfflineCaptureError | None,
) -> None:
    """Close an owned job after a pre-reap failure, keeping every failure visible.

    Popen failed or the membership proof failed after a successful launch:
    the reaping helper never ran, so the job must be closed here to avoid
    leaking a cgroup directory. Neither cleanup failure is discarded: the
    original launch/membership error stays the primary failure and BOTH
    secondary failures (an unconfirmed group termination and a failed job
    close, each when it occurred) are recorded on it, so the run still fails
    closed with every failure reachable for logs and callers.

    Raises the launch/membership error (with the recorded secondaries) when
    one exists, otherwise the close failure; raises nothing when the close
    succeeded and there is no launch error to re-raise.
    """
    secondaries: list[BaseException] = []
    if stop_error is not None:
        secondaries.append(stop_error)
    cleanup_failure: OfflineCaptureError | None = None
    try:
        cgroup_job.close()
    except OfflineCaptureError as close_exc:
        cleanup_failure = close_exc
    if cleanup_failure is not None:
        secondaries.append(cleanup_failure)
    if launch_error is not None:
        if secondaries:
            _record_secondary_failure(launch_error, *secondaries)
        raise launch_error
    if cleanup_failure is not None:
        raise cleanup_failure


def _run_bounded_process(
    command: list[str],
    *,
    timeout_seconds: float,
    stdout_limit: int,
    stderr_limit: int,
    cwd: Path,
    cgroup_root: Path | None = None,
) -> _ProcessOutput:
    """Run a fixed argv command with bounded pipes, deadline and group kill.

    The SIGKILL goes to the whole process group, but only the direct child's
    exit is confirmed by ``wait()``; containing every descendant is the
    delegated cgroup v2 job's responsibility (together with the Bubblewrap
    PID namespace), not this helper's certification.
    """
    if not command or any(not isinstance(item, str) for item in command):
        raise OfflineCaptureParserError("parser command must be a non-empty string argv")
    if timeout_seconds <= 0 or stdout_limit < 1 or stderr_limit < 1:
        raise OfflineCaptureParserError("invalid parser execution budget")

    env = {
        "PATH": "/usr/bin:/bin",
        "LANG": "C",
        "LC_ALL": "C",
    }
    cgroup_job = _CgroupV2Job.create(cgroup_root) if cgroup_root is not None else None
    process: subprocess.Popen[bytes] | None = None
    reaped = False
    launch_error: OfflineCaptureError | None = None
    launch_command = list(command)
    if cgroup_job is not None:
        launch_command = _with_cgroup_launcher(command, cgroup_job)
    try:
        try:
            try:
                process = subprocess.Popen(  # noqa: S603 - fixed internal argv, never shell
                    launch_command,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    cwd=cwd,
                    env=env,
                    close_fds=True,
                    shell=False,
                    start_new_session=True,
                )
            except (OSError, ValueError) as exc:
                raise OfflineCaptureUnavailable(
                    f"the sandbox process could not be started: {exc}"
                ) from exc

            if cgroup_job is not None:
                _await_job_membership(cgroup_job, process)
        except OfflineCaptureError as exc:
            # Every failure before the reaping helper runs is recorded here so
            # the finally block can keep it as the primary error even when
            # the job cleanup below fails as well.
            launch_error = exc
            raise

        # _collect_and_reap always closes the job in its own finally, on
        # success and on failure; every earlier exit path closes it below.
        reaped = True
        output = _collect_and_reap(
            process,
            cgroup_job,
            timeout_seconds=timeout_seconds,
            stdout_limit=stdout_limit,
            stderr_limit=stderr_limit,
        )
        return output
    finally:
        stop_error: OfflineCaptureError | None = None
        if process is not None:
            stop_error = _cleanup_process(process)
        if cgroup_job is not None and not reaped:
            # The close result is captured and handled inside
            # _close_job_after_early_failure so the re-raise stays a plain
            # raise and the cause chain stays owned by
            # _record_secondary_failure, not by a `from` clause.
            _close_job_after_early_failure(cgroup_job, launch_error, stop_error)


def _await_job_membership(job: "_CgroupV2Job", process: subprocess.Popen[bytes]) -> None:
    """Prove the launcher joined the delegated cgroup before trusting the run.

    The service and the launcher share the same namespace view, so reading
    ``cgroup.procs`` back through the job directory is authoritative. The
    launcher PID stays listed for as long as the parser lives; if it is never
    observed (and the process has not exited yet within the deadline), the
    membership cannot be proven and the run fails closed. A guest that
    already completed is accepted only through the launcher's reserved
    exit-code contract: output is reachable exclusively through execv,
    which the launcher's own join write gates, while a reaped PID is no
    longer listed in ``cgroup.procs``; deaths before the write produce no
    output and fail closed later on their non-zero exit code.
    """
    deadline = time.monotonic() + 1.5
    expected = str(process.pid).encode("ascii")
    while time.monotonic() < deadline:
        try:
            listed = (job.path / "cgroup.procs").read_bytes().split()
        except OSError:
            listed = []
        if expected in listed:
            return
        if process.poll() is not None:
            # A fast guest can join the job and finish between two polls; a
            # reaped PID no longer appears in cgroup.procs, so no further
            # read can observe it. Parser output is only reachable through
            # execv, which the fixed launcher gates behind its own successful
            # cgroup.procs write (join failure exits 125, exec failure 126),
            # so a completed handover proves the guest started inside the
            # job, and a death before the write yields no output and fails
            # closed on its exit code. 125/126 stay fail-closed here; when
            # membership was observed first, the reaping helper re-maps them
            # with the launcher's stderr detail.
            if process.returncode in (125, 126):
                break
            return
        time.sleep(0.01)
    raise OfflineCaptureUnavailable(
        "the parser launcher did not appear in the delegated cgroup v2 job"
    )


def _collect_and_reap(
    process: subprocess.Popen[bytes],
    cgroup_job: "_CgroupV2Job | None",
    *,
    timeout_seconds: float,
    stdout_limit: int,
    stderr_limit: int,
) -> _ProcessOutput:
    """Collect bounded output, stop the group on failure and close the job.

    A cleanup failure never masks the real outcome and never swallows a
    second cleanup failure: when the body already failed, the original error
    stays the primary failure and every cleanup failure (unconfirmed group
    termination, job close) is recorded on it; when the body succeeded, a
    cleanup that cannot be proven destroys the result instead of reporting
    it (fail closed).
    """
    body_error: OfflineCaptureError | None = None
    try:
        try:
            output = _collect_process_output(
                process,
                timeout_seconds=timeout_seconds,
                stdout_limit=stdout_limit,
                stderr_limit=stderr_limit,
            )
            if cgroup_job is not None:
                _raise_on_launcher_handover_failure(output)
            return output
        except OfflineCaptureError as exc:
            body_error = exc
            stop_error = _stop_process_group(process)
            if stop_error is not None:
                # The original timeout/output-limit/parser error stays the
                # primary failure; the unconfirmed group termination is
                # recorded on it without replacing anything. The bare raise
                # re-raises the same object (body_error is exc) with the
                # aggregate attached.
                _record_secondary_failure(body_error, stop_error)
            raise
        finally:
            if cgroup_job is not None:
                cleanup_failure: OfflineCaptureError | None = None
                try:
                    cgroup_job.close()
                except OfflineCaptureError as close_exc:
                    cleanup_failure = close_exc
                if cleanup_failure is not None:
                    if body_error is not None:
                        # Recording appends: a previously recorded group
                        # termination stays reachable, the close failure is
                        # added to it, and no success is invented. The
                        # re-raise happens outside the handler so the cause
                        # chain stays owned by _record_secondary_failure.
                        _record_secondary_failure(body_error, cleanup_failure)
                        raise body_error
                    raise cleanup_failure
    finally:
        _cleanup_process(process)


def _with_cgroup_launcher(command: list[str], job: "_CgroupV2Job") -> list[str]:
    """Prefix the command with the trusted launcher that joins the job first."""
    if not sys.executable or not Path(sys.executable).is_absolute():
        error = OfflineCaptureUnavailable(
            "an absolute Python launcher is required for cgroup attachment"
        )
        try:
            job.close()
        except OfflineCaptureError as exc:
            # The best-effort close is not allowed to fail silently either.
            # `from exc` re-states the same cause the helper already recorded
            # (recorded[0] is exc here), keeping B904 satisfied.
            raise _record_secondary_failure(error, exc) from exc
        raise error
    # A small trusted launcher joins the already-limited cgroup before
    # exec'ing Bubblewrap. This avoids preexec_fn in the multithreaded
    # service process; the parser and every descendant inherit membership.
    return [
        sys.executable,
        "-I",
        "-S",
        "-c",
        _CGROUP_JOIN_AND_EXEC,
        str(job.path / "cgroup.procs"),
        *command,
    ]


def _raise_on_launcher_handover_failure(output: _ProcessOutput) -> None:
    """Map launcher exit codes 125/126 to an unavailability error.

    125 is reserved for the trusted launcher failing to join the cgroup (or
    to verify that membership) before exec, and 126 for its fixed-message
    exec failure; in both cases the guest never produced parser output.
    """
    if output.returncode not in (125, 126):
        return
    detail = " ".join(output.stderr.decode("utf-8", errors="replace").split())[:300]
    raise OfflineCaptureUnavailable(
        "the parser launcher could not hand the sandbox over to the kernel"
        + (f": {detail}" if detail else "")
    )


_CGROUP_JOIN_AND_EXEC = (
    # The launcher only writes its own PID into cgroup.procs and then execs.
    # Membership is proven by the service reading cgroup.procs back (same
    # namespace view as the writer); a /proc/self/cgroup string comparison is
    # NOT usable here because that file reports hierarchy-relative paths, not
    # filesystem mount paths.
    "import os,sys\n"
    "try:\n"
    " fd=os.open(sys.argv[1],os.O_WRONLY|os.O_CLOEXEC)\n"
    " payload=str(os.getpid()).encode('ascii')\n"
    " try:\n"
    "  if os.write(fd,payload)!=len(payload): raise OSError('short join write')\n"
    " finally: os.close(fd)\n"
    "except OSError:\n"
    " try: os.write(2,b'failed to join required cgroup v2 job\\n')\n"
    " except OSError: pass\n"
    " raise SystemExit(125)\n"
    "try: os.execv(sys.argv[2],sys.argv[2:])\n"
    "except OSError:\n"
    " try: os.write(2,b'failed to exec the sandbox loader\\n')\n"
    " except OSError: pass\n"
    " raise SystemExit(126)"
)


def _decode_mountinfo_path(value: str) -> str:
    return (
        value.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
    )


def _find_cgroup2_mount(path: Path) -> Path | None:
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    candidates: list[Path] = []
    for line in lines:
        try:
            left, right = line.split(" - ", 1)
            fields = left.split()
            filesystem = right.split()[0]
            if filesystem != "cgroup2" or len(fields) < 5:
                continue
            mount_point = Path(_decode_mountinfo_path(fields[4]))
            if path == mount_point or path.is_relative_to(mount_point):
                candidates.append(mount_point)
        except (IndexError, ValueError):
            continue
    return max(candidates, key=lambda item: len(item.parts)) if candidates else None


def _validate_cgroup_v2_root(root: Path | None) -> Path:
    if root is None:
        raise OfflineCaptureUnavailable(
            f"delegated cgroup v2 root is not configured ({PARSER_CGROUP_ROOT_ENV})"
        )
    configured = Path(os.path.abspath(os.fspath(root)))
    try:
        resolved = configured.resolve(strict=True)
    except OSError as exc:
        raise OfflineCaptureUnavailable("the delegated cgroup v2 root is unavailable") from exc
    if resolved != configured or not configured.is_dir():
        raise OfflineCaptureUnavailable("the delegated cgroup v2 root must be a real directory")
    mount_point = _find_cgroup2_mount(configured)
    if mount_point is None:
        raise OfflineCaptureUnavailable("the configured resource root is not on a cgroup v2 mount")
    if configured == mount_point:
        raise OfflineCaptureUnavailable(
            "the cgroup v2 mount root itself cannot be used as the delegated job root"
        )
    current = mount_point
    try:
        for component in configured.relative_to(mount_point).parts:
            current = current / component
            if stat.S_ISLNK(current.lstat().st_mode):
                raise OfflineCaptureUnavailable(
                    "the delegated cgroup v2 path contains a symbolic link"
                )
    except OSError as exc:
        raise OfflineCaptureUnavailable("the delegated cgroup v2 path cannot be inspected") from exc

    try:
        controllers = set((configured / "cgroup.controllers").read_text(encoding="ascii").split())
        subtree = set((configured / "cgroup.subtree_control").read_text(encoding="ascii").split())
    except OSError as exc:
        raise OfflineCaptureUnavailable("cgroup v2 controller metadata is unreadable") from exc
    required = {"memory", "pids"}
    if not required.issubset(controllers) or not required.issubset(subtree):
        raise OfflineCaptureUnavailable(
            "delegated cgroup v2 root must expose and enable memory and pids controllers"
        )
    if not os.access(configured, os.W_OK):
        raise OfflineCaptureUnavailable("delegated cgroup v2 root is not writable")
    return configured


class _CgroupV2Job:
    """One short-lived delegated cgroup that owns the whole Bubblewrap process tree."""

    def __init__(self, path: Path, *, created_here: bool = False):
        self.path = path
        # True only when THIS invocation created the directory (create()).
        # A job that cannot prove ownership is never inspected, killed or
        # removed: close() refuses to touch directories it did not create.
        self.created_here = created_here
        self._closed = False

    @classmethod
    def create(cls, root: Path) -> "_CgroupV2Job":
        validated_root = _validate_cgroup_v2_root(root)
        path = validated_root / f"htm-pcap-{os.getpid()}-{secrets.token_hex(8)}"
        try:
            path.mkdir(mode=0o700)
        except FileExistsError as exc:
            # The random name collided with a directory this invocation did
            # NOT create: it is never inspected, never killed and never
            # removed (its cgroup.kill is never written).
            raise OfflineCaptureUnavailable(
                "the delegated cgroup v2 job directory name already exists"
            ) from exc
        except OSError as exc:
            raise OfflineCaptureUnavailable(
                "the delegated cgroup v2 job directory could not be created"
            ) from exc
        # mkdir() succeeded: the directory is owned by this invocation from
        # here on, so every later failure cleans it up.
        job = cls(path, created_here=True)
        try:
            cls._configure_job(path)
        except Exception as exc:
            cleanup_error = cls._cleanup_owned_directory(path)
            if isinstance(exc, OfflineCaptureUnavailable):
                if cleanup_error is not None:
                    # The original configure error stays the primary failure
                    # (re-raised unchanged) and the cleanup failure travels
                    # on it; nothing is discarded.
                    _record_secondary_failure(exc, cleanup_error)
                raise
            primary = OfflineCaptureUnavailable(
                "delegated cgroup v2 limits could not be created safely"
            )
            if cleanup_error is not None:
                _record_secondary_failure(primary, exc, cleanup_error)
            raise primary from exc
        return job

    @classmethod
    def _configure_job(cls, path: Path) -> None:
        """Write and verify the resource limits of an owned job directory.

        Every failure here is raised before the job is handed out: the
        caller cleans the owned directory up and no instance escapes with
        unproven limits.
        """
        controls = {
            "memory.max": str(MAX_PARSER_CGROUP_MEMORY_BYTES),
            "memory.swap.max": str(MAX_PARSER_CGROUP_SWAP_BYTES),
            "pids.max": str(MAX_PARSER_CGROUP_TASKS),
            "memory.oom.group": "1",
        }
        required_files = (*controls, "cgroup.procs", "cgroup.events", "cgroup.kill")
        if any(not (path / name).is_file() for name in required_files):
            raise OfflineCaptureUnavailable(
                "delegated cgroup v2 job does not expose all required resource controls"
            )
        for name, value in controls.items():
            cls._write_control(path / name, value)
            actual = (path / name).read_text(encoding="ascii").strip()
            if actual != value:
                raise OfflineCaptureUnavailable(
                    f"cgroup v2 did not apply the requested {name} limit"
                )
        if cls._populated(path):
            raise OfflineCaptureUnavailable("new cgroup v2 job unexpectedly contains tasks")

    @classmethod
    def _cleanup_owned_directory(cls, path: Path) -> OfflineCaptureError | None:
        """Best-effort kill-and-remove of a directory THIS invocation created.

        Returns ``None`` only when the directory is provably gone: a
        successful ``rmdir`` (which on a real kernel also proves no task
        remained, because the kernel refuses to remove a populated cgroup).
        A kill or wait failure whose directory is nevertheless removed
        successfully is therefore not reported separately: the successful
        ``rmdir`` already proves the job emptied and vanished. When the
        removal itself fails, every failure is recorded on the returned
        diagnostic and the residual path is named WITHOUT claiming that
        anything was removed.
        """
        failures: list[BaseException] = []
        try:
            if (path / "cgroup.events").is_file() and cls._populated(path):
                cls._write_control(path / "cgroup.kill", "1")
                deadline = time.monotonic() + MAX_PARSER_CGROUP_CLEANUP_SECONDS
                while cls._populated(path):
                    if time.monotonic() >= deadline:
                        raise OfflineCaptureUnavailable(
                            "cgroup v2 parser tasks did not exit after cgroup.kill"
                        )
                    time.sleep(0.01)
        except (OSError, OfflineCaptureError) as exc:
            failures.append(exc)
        try:
            path.rmdir()
        except OSError as exc:
            failures.append(exc)
            error = OfflineCaptureUnavailable(
                "the cgroup v2 job directory created by this invocation could "
                f"not be removed and may still exist at {path}"
            )
            return _record_secondary_failure(error, *failures)
        return None

    @staticmethod
    def _write_control(path: Path, value: str) -> None:
        descriptor = os.open(path, os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
        try:
            payload = value.encode("ascii")
            written = os.write(descriptor, payload)
            if written != len(payload):
                raise OSError("short cgroup control write")
        finally:
            os.close(descriptor)

    @staticmethod
    def _populated(path: Path) -> bool:
        values = {}
        for line in (path / "cgroup.events").read_text(encoding="ascii").splitlines():
            parts = line.split()
            if len(parts) == 2:
                values[parts[0]] = parts[1]
        if values.get("populated") not in {"0", "1"}:
            raise OfflineCaptureUnavailable("cgroup v2 populated state is unavailable")
        return values["populated"] == "1"

    def close(self) -> None:
        if self._closed:
            return
        if not self.created_here:
            # Ownership guard: a job that cannot prove this invocation
            # created its directory is never inspected, killed or removed.
            # Failing closed beats guessing at a foreign directory.
            raise OfflineCaptureError(
                f"refusing to clean up the cgroup v2 job directory at {self.path}: "
                "it was not created by this invocation"
            )
        try:
            deadline = time.monotonic() + MAX_PARSER_CGROUP_CLEANUP_SECONDS
            if self._populated(self.path):
                self._write_control(self.path / "cgroup.kill", "1")
            while self._populated(self.path):
                if time.monotonic() >= deadline:
                    raise OfflineCaptureUnavailable(
                        "cgroup v2 parser tasks did not exit after cgroup.kill"
                    )
                time.sleep(0.01)
            self.path.rmdir()
            self._closed = True
        except OfflineCaptureError:
            raise
        except OSError as exc:
            raise OfflineCaptureUnavailable(
                "cgroup v2 parser job could not be cleaned up safely"
            ) from exc


class OfflinePcapSandbox:
    """Execute a fixed, offline-only TShark field extraction inside Bubblewrap.

    No caller-controlled TShark arguments, display filters, fields, paths inside
    the sandbox, or output files are accepted. The input is copied once into a
    private staging directory and mounted read-only.
    """

    def __init__(self, cgroup_root: Path | None = None) -> None:
        configured_root = cgroup_root
        if configured_root is None:
            configured_value = os.environ.get(PARSER_CGROUP_ROOT_ENV)
            configured_root = Path(configured_value) if configured_value else None
        self._cgroup_root = configured_root
        self._bwrap = _resolve_system_executable("bwrap")
        self._prlimit = _resolve_system_executable("prlimit")
        self._tshark = _resolve_system_executable("tshark")
        self._true = _resolve_system_executable("true")

    @staticmethod
    def _system_mounts() -> list[tuple[str, str]]:
        mounts: list[tuple[str, str]] = []
        for mount_point in _SYSTEM_MOUNT_POINTS:
            candidate = Path(mount_point)
            try:
                source = candidate.resolve(strict=True)
                if not source.is_dir():
                    continue
                if not any(source == root or source.is_relative_to(root) for root in _ALLOWED_LIBRARY_ROOTS):
                    raise OfflineCaptureUnavailable(
                        "a system runtime mount resolves outside the permitted OS library roots"
                    )
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise OfflineCaptureUnavailable("a required system runtime mount is unavailable") from exc
            mounts.append((str(source), mount_point))
        if not any(destination == "/usr" for _source, destination in mounts):
            raise OfflineCaptureUnavailable("the /usr runtime mount is unavailable")
        return mounts

    def _sandbox_command(
        self,
        guest_argv: list[str],
        *,
        staged_directory: Path | None,
    ) -> list[str]:
        if self._bwrap is None or self._prlimit is None:
            raise OfflineCaptureUnavailable("Bubblewrap and util-linux prlimit are required")
        if self._tshark is None or self._true is None:
            raise OfflineCaptureUnavailable("system TShark and /usr/bin/true are required")

        command = [
            str(self._bwrap),
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-net",
            "--unshare-uts",
            "--disable-userns",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--dir",
            "/tmp",  # noqa: S108 - guest-internal private tmpfs path
            "--size",
            str(MAX_PARSER_TMPFS_BYTES),
            "--tmpfs",
            "/tmp",  # noqa: S108 - guest-internal private tmpfs path
            "--dir",
            "/tmp/config",  # noqa: S108 - guest-internal empty config dir
        ]
        for source, destination in self._system_mounts():
            command.extend(["--dir", destination, "--ro-bind", source, destination])

        # Only a regular, non-symlink dynamic-linker cache is exposed from
        # /etc. Host home, root, credentials, /run, /var, /opt and the rest
        # of /etc are absent.
        command.extend(["--dir", "/etc"])
        command.extend(_linker_cache_bind_command())
        if staged_directory is not None:
            command.extend(_staged_input_bind_command(staged_directory))

        command.extend(
            [
                "--chdir",
                "/tmp",  # noqa: S108 - guest cwd inside the private tmpfs
                "--clearenv",
                "--setenv",
                "HOME",
                "/tmp",  # noqa: S108 - guest HOME inside the private tmpfs
                "--setenv",
                "TMPDIR",
                "/tmp",  # noqa: S108 - guest TMPDIR inside the private tmpfs
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--setenv",
                "LANG",
                "C",
                "--setenv",
                "LC_ALL",
                "C",
                "--setenv",
                "XDG_CONFIG_HOME",
                "/tmp/config",  # noqa: S108 - guest-internal empty config dir
                # Prevent TShark from discovering host-installed plugins or
                # extcap executables through the read-only /usr mount.
                "--setenv",
                "WIRESHARK_PLUGIN_DIR",
                "/nonexistent",
                "--setenv",
                "WIRESHARK_PLUGIN_PATH",
                "/nonexistent",
                "--setenv",
                "WIRESHARK_EXTCAP_DIR",
                "/nonexistent",
                "--",
                str(self._prlimit),
                f"--as={MAX_PARSER_ADDRESS_SPACE_BYTES}",
                f"--cpu={MAX_PARSER_CPU_SECONDS}:{MAX_PARSER_CPU_SECONDS + 1}",
                "--fsize=0",
                "--core=0",
                f"--nofile={MAX_PARSER_OPEN_FILES}",
                "--",
                *guest_argv,
            ]
        )
        return command

    @staticmethod
    def _stage_capture(
        capture_path: Path,
        staging_directory: Path,
        *,
        expected_file_identity: tuple[int, int] | None,
    ) -> tuple[str, int]:
        """Copy and hash the exact bounded bytes that will be mounted into the sandbox."""
        descriptor, before = _open_capture_source(
            capture_path, expected_file_identity
        )
        output_descriptor = -1
        try:
            output_descriptor = os.open(
                staging_directory / "capture.pcapng",
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_CLOEXEC", 0),
                0o400,
            )
            digest, total = _copy_capture_stream(
                descriptor,
                output_descriptor,
                before,
                (before.st_dev, before.st_ino),
            )
            os.fchmod(output_descriptor, 0o400)
            return digest, total
        except OSError as exc:
            raise OfflineCaptureRejected("capture staging failed") from exc
        finally:
            if output_descriptor >= 0:
                os.close(output_descriptor)
            os.close(descriptor)

    @staticmethod
    def _parse_fields(
        payload: bytes, *, max_packets: int
    ) -> tuple[tuple[dict[str, Any], ...], bool]:
        """Parse the fixed TShark TSV schema and stop once the packet budget is crossed."""
        try:
            text = payload.decode("utf-8", errors="strict")
            reader = csv.reader(io.StringIO(text), delimiter="\t", quotechar='"', strict=True)
            packets: list[dict[str, Any]] = []
            previous_number = 0
            for row in reader:
                if not row:
                    continue
                if len(packets) >= max_packets:
                    return tuple(packets), True
                if len(row) != len(TSHARK_FIELDS):
                    raise OfflineCaptureParserError("TShark returned an unexpected field count")
                packet = _parse_packet_row(row, previous_number)
                previous_number = packet["packet_number"]
                packets.append(packet)
            return tuple(packets), False
        except (csv.Error, UnicodeError) as exc:
            raise OfflineCaptureParserError("TShark output is not valid bounded UTF-8 TSV") from exc

    def _run_inside_sandbox(
        self,
        guest_argv: list[str],
        *,
        staged_directory: Path | None,
        timeout_seconds: float,
        stdout_limit: int,
    ) -> _ProcessOutput:
        if self._bwrap is None:
            raise OfflineCaptureUnavailable("Bubblewrap is not installed")
        command = self._sandbox_command(guest_argv, staged_directory=staged_directory)
        return _run_bounded_process(
            command,
            timeout_seconds=timeout_seconds,
            stdout_limit=stdout_limit,
            stderr_limit=MAX_PARSER_STDERR_BYTES,
            cwd=Path("/"),
            cgroup_root=self._cgroup_root,
        )

    def _probe_bubblewrap_version(self) -> str:
        if self._bwrap is None:
            raise OfflineCaptureUnavailable("Bubblewrap is not installed")
        result = _run_bounded_process(
            [str(self._bwrap), "--version"],
            timeout_seconds=MAX_PARSER_VERSION_SECONDS,
            stdout_limit=4096,
            stderr_limit=4096,
            cwd=Path("/"),
        )
        if result.returncode != 0:
            raise OfflineCaptureUnavailable("Bubblewrap version probe failed")
        lines = result.stdout.decode("utf-8", errors="replace").splitlines()
        if not lines or "bubblewrap" not in lines[0].casefold():
            raise OfflineCaptureUnavailable("Bubblewrap version probe returned an unexpected result")
        return lines[0][:200]

    def _probe_prlimit_version(self) -> str:
        if self._prlimit is None:
            raise OfflineCaptureUnavailable("util-linux prlimit is not installed")
        result = _run_bounded_process(
            [str(self._prlimit), "--version"],
            timeout_seconds=MAX_PARSER_VERSION_SECONDS,
            stdout_limit=4096,
            stderr_limit=4096,
            cwd=Path("/"),
        )
        if result.returncode != 0:
            raise OfflineCaptureUnavailable("prlimit version probe failed")
        lines = result.stdout.decode("utf-8", errors="replace").splitlines()
        if not lines or "prlimit" not in lines[0].casefold():
            raise OfflineCaptureUnavailable("prlimit version probe returned an unexpected result")
        return lines[0][:200]

    def _probe_namespace_canary(self) -> None:
        if self._true is None:
            raise OfflineCaptureUnavailable("the system true executable is unavailable")
        result = self._run_inside_sandbox(
            [str(self._true)],
            staged_directory=None,
            timeout_seconds=MAX_PARSER_VERSION_SECONDS,
            stdout_limit=4096,
        )
        if result.returncode != 0:
            raise OfflineCaptureUnavailable(
                "Bubblewrap could not establish all required namespaces"
            )

    def _probe_tshark_version(self) -> str:
        if self._tshark is None:
            raise OfflineCaptureUnavailable("TShark is not installed")
        result = self._run_inside_sandbox(
            [str(self._tshark), "--version"],
            staged_directory=None,
            timeout_seconds=MAX_PARSER_VERSION_SECONDS,
            stdout_limit=65536,
        )
        if result.returncode != 0:
            raise OfflineCaptureUnavailable("TShark could not run inside the sandbox")
        lines = result.stdout.decode("utf-8", errors="replace").splitlines()
        if not lines or "tshark" not in lines[0].casefold():
            raise OfflineCaptureUnavailable("TShark version probe returned an unexpected result")
        return lines[0][:200]

    def probe(self) -> CaptureSandboxStatus:
        """Prove that required binaries and hard namespace options are available."""
        if platform.system() != "Linux":
            return CaptureSandboxStatus(False, "offline PCAP sandbox currently requires Linux")
        missing = (
            (self._bwrap, "Bubblewrap is not installed"),
            (self._prlimit, "util-linux prlimit is not installed"),
            (self._tshark, "TShark is not installed"),
            (self._true, "the system true executable is unavailable"),
        )
        for executable, reason in missing:
            if executable is None:
                return CaptureSandboxStatus(False, reason)
        try:
            # A throwaway job proves the delegated cgroup path end to end
            # before any claim about enforcement is reported: the controls
            # are written, read back from the kernel and the job is removed.
            validated_root = _validate_cgroup_v2_root(self._cgroup_root)
            _CgroupV2Job.create(validated_root).close()
            self._system_mounts()
            bubblewrap_version = self._probe_bubblewrap_version()
            prlimit_version = self._probe_prlimit_version()
            # A successful canary proves that the required namespaces and
            # capability-drop flags can be established by this host kernel.
            self._probe_namespace_canary()
            tshark_version = self._probe_tshark_version()
            return CaptureSandboxStatus(
                True,
                "sandbox_available",
                bubblewrap_version=bubblewrap_version,
                prlimit_version=prlimit_version,
                tshark_version=tshark_version,
                network_isolated=True,
                user_namespace_required=True,
                capabilities_dropped=True,
                input_read_only=True,
                cgroup_v2_enforced=True,
                memory_limit_bytes=MAX_PARSER_CGROUP_MEMORY_BYTES,
                memory_swap_limit_bytes=MAX_PARSER_CGROUP_SWAP_BYTES,
                task_limit_count=MAX_PARSER_CGROUP_TASKS,
            )
        except OfflineCaptureError as exc:
            return CaptureSandboxStatus(False, str(exc)[:200])
        except OSError:
            return CaptureSandboxStatus(False, "sandbox runtime could not be prepared safely")

    def analyze_capture(
        self,
        capture_path: str | Path,
        *,
        expected_file_identity: tuple[int, int] | None = None,
        max_packets: int = MAX_PACKETS,
        max_flows: int = 20_000,
    ) -> OfflineCaptureAnalysisResult:
        """Parse a local capture and aggregate only complete, unambiguous flows."""
        from engine.ingest import pcap_flows

        if isinstance(max_flows, bool) or not isinstance(max_flows, int) or not 1 <= max_flows <= pcap_flows.MAX_FLOWS:
            raise pcap_flows.FlowAggregationError(
                f"max_flows must be between 1 and {pcap_flows.MAX_FLOWS}"
            )
        parser_result = self.parse_capture(
            capture_path,
            expected_file_identity=expected_file_identity,
            max_packets=max_packets,
        )
        flow_result = pcap_flows.aggregate_packet_flows(
            parser_result.packets,
            capture_sha256=parser_result.capture_sha256,
            max_flows=max_flows,
            max_packets=max_packets,
        )
        causes = tuple(
            dict.fromkeys(
                (*parser_result.truncation_causes, *flow_result.truncation_causes)
            )
        )
        return OfflineCaptureAnalysisResult(
            parser_result=parser_result,
            flow_result=flow_result,
            complete=parser_result.complete and flow_result.complete,
            truncation_causes=causes,
        )


    def parse_capture(
        self,
        capture_path: str | Path,
        *,
        expected_file_identity: tuple[int, int] | None = None,
        max_packets: int = MAX_PACKETS,
    ) -> OfflineCaptureResult:
        """Extract bounded packet metadata from a supplied local capture offline.

        Internal prototype seam, not a product capability: callers supply the
        operator's own capture file and should bind it with
        ``expected_file_identity`` (the workspace ``(st_dev, st_ino)``
        mechanism) instead of passing raw user-controlled paths, so any
        future exposure keeps the file-identity and confinement guarantees
        the evidence tools already enforce.
        """
        if isinstance(max_packets, bool) or not isinstance(max_packets, int) or not 1 <= max_packets <= MAX_PACKETS:
            raise OfflineCaptureRejected(f"max_packets must be between 1 and {MAX_PACKETS}")
        status = self.probe()
        if not status.available:
            raise OfflineCaptureUnavailable(status.reason)

        with tempfile.TemporaryDirectory(prefix="htm-pcap-input-") as directory:
            staging_directory = Path(directory)
            os.chmod(staging_directory, 0o700)
            capture_digest, capture_size = self._stage_capture(
                Path(capture_path),
                staging_directory,
                expected_file_identity=expected_file_identity,
            )
            argv = [
                str(self._tshark),
                "-r",
                "/input/capture.pcapng",
                "-n",
                "-c",
                str(max_packets + 1),
                "-T",
                "fields",
                "-E",
                "header=n",
                "-E",
                "separator=/t",
                "-E",
                "quote=d",
                "-E",
                "escape=y",
                "-E",
                "aggregator=,",
                "-E",
                "occurrence=a",
            ]
            for field in TSHARK_FIELDS:
                argv.extend(["-e", field])
            # Defense in depth: re-verify the staged capture metadata
            # (regular file, mode 0400, exact staged size) immediately before
            # it is bound into the sandbox. This narrows the staging-to-exec
            # window; a same-uid same-size content swap remains outside the
            # input threat model and is not detectable from metadata alone.
            staged_capture = staging_directory / "capture.pcapng"
            try:
                staged_info = staged_capture.lstat()
            except OSError as exc:
                raise OfflineCaptureRejected(
                    "the staged capture disappeared before the sandbox run"
                ) from exc
            if (
                not stat.S_ISREG(staged_info.st_mode)
                or stat.S_IMODE(staged_info.st_mode) != 0o400
                or staged_info.st_size != capture_size
            ):
                raise OfflineCaptureRejected(
                    "the staged capture was altered before the sandbox run"
                )
            output = self._run_inside_sandbox(
                argv,
                staged_directory=staging_directory,
                timeout_seconds=MAX_PARSER_WALL_SECONDS,
                stdout_limit=MAX_PARSER_STDOUT_BYTES,
            )
            if output.returncode != 0:
                detail = output.stderr.decode("utf-8", errors="replace").strip()
                detail = " ".join(detail.split())[:300]
                raise OfflineCaptureParserError(
                    "TShark failed while parsing the supplied capture"
                    + (f": {detail}" if detail else "")
                    + (" (stderr preview truncated)" if output.stderr_truncated else "")
                )
            packets, packet_limit_reached = self._parse_fields(
                output.stdout,
                max_packets=max_packets,
            )
            causes = ("packet_limit_exceeded",) if packet_limit_reached else ()
            return OfflineCaptureResult(
                status="truncated" if causes else "complete",
                capture_sha256=capture_digest,
                capture_size_bytes=capture_size,
                parser="tshark_offline_fields",
                parser_version=status.tshark_version or "unknown",
                sandbox_version=status.bubblewrap_version or "unknown",
                prlimit_version=status.prlimit_version or "unknown",
                sandbox_network_isolated=status.network_isolated,
                sandbox_user_namespace_required=status.user_namespace_required,
                sandbox_capabilities_dropped=status.capabilities_dropped,
                sandbox_input_read_only=status.input_read_only,
                sandbox_address_space_limit_bytes=status.address_space_limit_bytes,
                sandbox_cpu_limit_seconds=status.cpu_limit_seconds,
                sandbox_wall_limit_seconds=status.wall_limit_seconds,
                fields_version="cds.pcap.fields/1",
                packets=packets,
                packets_emitted=len(packets),
                packet_limit=max_packets,
                truncation_causes=causes,
                complete=not causes,
                cgroup_v2_enforced=status.cgroup_v2_enforced,
                memory_limit_bytes=status.memory_limit_bytes,
                memory_swap_limit_bytes=status.memory_swap_limit_bytes,
                task_limit_count=status.task_limit_count,
            )
