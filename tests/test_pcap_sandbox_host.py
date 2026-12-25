"""Real-host integration tests for the offline PCAP sandbox primitive.

These tests execute real kernel and binary behavior. They are separated from
the simulated unit tests in test_pcap_sandbox.py and from the cgroup v2 tests
in test_pcap_sandbox_cgroup.py.

Environment categories used below:

* "prlimit layer": util-linux prlimit enforces the runner's exact resource
  ceilings directly on real child processes. This proves the kernel-enforced
  RLIMIT layer of the runner on any Linux host with prlimit.
* "real TShark": the installed TShark parses the deterministic synthetic
  fixtures and the parsed values are asserted against the builder's intent.
  This proves parser semantics, not sandbox isolation.
* "full sandbox": requires Bubblewrap to establish user+PID namespaces and to
  mount /proc. Hosts whose kernel denies proc mounts for a new PID namespace
  (recorded during the 2026-11-21 validation on kernel 5.10.134-013.15
  dragonball: "bwrap: Can't mount proc on /proc: Operation not permitted")
  skip these tests with that reason; they run on capable hosts.
* "supplementary isolation": Bubblewrap with the runner's namespace and mount
  flags minus --unshare-pid/--proc (denied on proc-locked hosts, documented
  per test). It proves network, capability and read-only-filesystem
  properties on the real kernel with the same flag set the runner uses.
"""
from __future__ import annotations

import hashlib
import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pcap_fixture_builder as fb
import pytest

from engine.ingest import pcap_flows, pcap_sandbox

REPO_ROOT = Path(__file__).resolve().parents[1]
TSHARK_FIELDS = list(pcap_sandbox.TSHARK_FIELDS)


def _resolve(name: str) -> Path | None:
    return pcap_sandbox._resolve_system_executable(name)


def _tshark_argv(capture_path: Path, max_packets: int) -> list[str]:
    """The runner's fixed offline TShark invocation (no sandbox wrapper)."""
    argv = [
        str(_resolve("tshark")),
        "-r", str(capture_path),
        "-n", "-c", str(max_packets + 1), "-T", "fields",
        "-E", "header=n", "-E", "separator=/t", "-E", "quote=d",
        "-E", "escape=y", "-E", "aggregator=,", "-E", "occurrence=a",
    ]
    for field_name in TSHARK_FIELDS:
        argv.extend(["-e", field_name])
    return argv


def _parse_tshark_output(payload: bytes, max_packets: int):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._cgroup_root = None
    return sandbox._parse_fields(payload, max_packets=max_packets)


@pytest.fixture(scope="module")
def bwrap_canary():
    """Return ("ok"|"proc-denied"|"unavailable", detail) for the full sandbox."""
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._bwrap = _resolve("bwrap")
    sandbox._prlimit = _resolve("prlimit")
    sandbox._tshark = _resolve("tshark")
    sandbox._true = _resolve("true")
    sandbox._cgroup_root = None
    if sandbox._bwrap is None:
        return "unavailable", "Bubblewrap is not installed"
    try:
        result = sandbox._run_inside_sandbox(
            [str(sandbox._true)],
            staged_directory=None,
            timeout_seconds=10,
            stdout_limit=4096,
        )
    except pcap_sandbox.OfflineCaptureError as exc:
        return "unavailable", str(exc)
    if result.returncode == 0:
        return "ok", "canary exited successfully inside the sandbox"
    stderr = result.stderr.decode(errors="replace").strip()
    if "Can't mount proc" in stderr:
        return "proc-denied", stderr
    return "unavailable", stderr or f"canary exited {result.returncode}"


def _skip_unless_canary(capable_of: str, canary) -> None:
    status, detail = canary
    if status == "unavailable":
        pytest.skip(f"sandbox unavailable on this host: {detail}")
    if capable_of == "full" and status == "proc-denied":
        pytest.skip(f"host kernel denies proc mounts for a new PID namespace: {detail}")


# ---------------------------------------------------------------------------
# Fail-closed runner behavior on the real host
# ---------------------------------------------------------------------------


def test_probe_fails_closed_without_delegated_cgroup_root(monkeypatch):
    monkeypatch.delenv(pcap_sandbox.PARSER_CGROUP_ROOT_ENV, raising=False)
    sandbox = pcap_sandbox.OfflinePcapSandbox()
    status = sandbox.probe()
    assert status.available is False
    assert status.cgroup_v2_enforced is False
    assert status.network_isolated is False
    expected_reasons = (
        "Bubblewrap is not installed",
        "util-linux prlimit is not installed",
        "TShark is not installed",
        "the system true executable is unavailable",
        "delegated cgroup v2 root is not configured",
        "offline PCAP sandbox currently requires Linux",
    )
    assert status.reason in expected_reasons or status.reason.startswith(
        "delegated cgroup v2 root is not configured"
    )


def test_probe_rejects_a_real_directory_that_is_not_on_cgroup_v2(tmp_path, monkeypatch):
    for name in ("bwrap", "prlimit", "tshark", "true"):
        if _resolve(name) is None:
            pytest.skip(f"{name} is not installed under /usr/bin on this host")
    monkeypatch.setenv(pcap_sandbox.PARSER_CGROUP_ROOT_ENV, str(tmp_path))
    sandbox = pcap_sandbox.OfflinePcapSandbox()
    status = sandbox.probe()
    assert status.available is False
    assert "not on a cgroup v2 mount" in status.reason


# ---------------------------------------------------------------------------
# prlimit layer: kernel-enforced resource ceilings used by the runner
# ---------------------------------------------------------------------------


def _prlimit_run(
    limits: list[str],
    code: str,
    timeout: float = 30.0,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess:
    prlimit = _resolve("prlimit")
    assert prlimit is not None, "prlimit must be installed for the limit tests"
    argv = [str(prlimit), *limits, "--", sys.executable, "-S", "-c", code]
    return subprocess.run(  # noqa: S603 - fixed prlimit argv, child code is a constant
        argv, capture_output=True, timeout=timeout, check=False, cwd=cwd
    )


def test_rlimit_as_512mib_is_enforced_by_the_kernel():
    """The runner's --as=536870912 ceiling is kernel-enforced.

    A child that reserves and touches ~600 MiB fails; a child that touches
    256 MiB completes. Python surfaces the allocation failure as MemoryError,
    which is the RLIMIT_AS behavior (mmap/brk refused), not a cgroup OOM.
    """
    overshoot = _prlimit_run(
        [f"--as={pcap_sandbox.MAX_PARSER_ADDRESS_SPACE_BYTES}"],
        "b = bytearray(600 * 1024 * 1024)\n"
        "for i in range(0, len(b), 4096): b[i] = 1\n"
        "print('TOUCHED-600MB')",
    )
    assert overshoot.returncode != 0
    assert b"TOUCHED-600MB" not in overshoot.stdout
    assert b"MemoryError" in overshoot.stderr or overshoot.returncode < 0

    within = _prlimit_run(
        [f"--as={pcap_sandbox.MAX_PARSER_ADDRESS_SPACE_BYTES}"],
        "b = bytearray(256 * 1024 * 1024)\n"
        "for i in range(0, len(b), 4096): b[i] = 1\n"
        "print('TOUCHED-256MB')",
    )
    assert within.returncode == 0
    assert b"TOUCHED-256MB" in within.stdout


def test_rlimit_cpu_16s_terminates_a_busy_loop():
    started = time.monotonic()
    result = _prlimit_run(
        [
            f"--cpu={pcap_sandbox.MAX_PARSER_CPU_SECONDS}:{pcap_sandbox.MAX_PARSER_CPU_SECONDS + 1}",
            "--core=0",  # mirrors the runner: no core dumps from killed children
        ],
        "while True: pass",
        timeout=45,
    )
    elapsed = time.monotonic() - started
    assert result.returncode != 0
    # Soft limit 16s sends SIGXCPU; the process must not run to the timeout.
    assert elapsed < 40
    assert b"finished" not in result.stdout


def test_rlimit_fsize_0_rejects_writes(tmp_path):
    result = _prlimit_run(
        ["--fsize=0"],
        "with open('out.bin', 'wb') as handle:\n"
        "    handle.write(b'x' * 16)\n"
        "print('WROTE')",
        cwd=tmp_path,
    )
    assert result.returncode != 0
    assert b"WROTE" not in result.stdout
    assert b"EFBIG" in result.stderr or b"File too large" in result.stderr or result.returncode < 0
    assert not (tmp_path / "out.bin").exists() or (tmp_path / "out.bin").stat().st_size == 0


def test_rlimit_nofile_64_bounds_open_files(tmp_path):
    """RLIMIT_NOFILE=64: the child must fail to open beyond the ceiling."""
    code = (
        "import os\n"
        "count = 0\n"
        "try:\n"
        "    while True:\n"
        "        os.open('/dev/null', os.O_RDONLY)\n"
        "        count += 1\n"
        "except OSError:\n"
        "    print('LIMIT', count)\n"
    )
    result = _prlimit_run(
        [f"--nofile={pcap_sandbox.MAX_PARSER_OPEN_FILES}"], code
    )
    assert result.returncode == 0
    assert b"LIMIT" in result.stdout
    opened = int(result.stdout.split()[-1])
    assert opened < pcap_sandbox.MAX_PARSER_OPEN_FILES + 8  # std fds + slack
    assert opened > 10  # the loop really ran and really hit the ceiling


# ---------------------------------------------------------------------------
# Real TShark against the deterministic synthetic fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def tshark_available():
    tshark = _resolve("tshark")
    if tshark is None:
        pytest.skip("TShark is not installed under /usr/bin on this host")
    version = subprocess.run(  # noqa: S603 - version probe with a fixed argv
        [str(tshark), "--version"], capture_output=True, timeout=20, check=False
    )
    assert version.returncode == 0
    return version.stdout.decode(errors="replace").splitlines()[0]


def _run_tshark_fixture(scenario: fb.FixtureScenario, tmp_path: Path, max_packets: int):
    capture = tmp_path / f"{scenario.name}.capture"
    capture.write_bytes(scenario.build())
    proc = subprocess.run(  # noqa: S603 - fixed allowlisted TShark argv, no caller input
        _tshark_argv(capture, max_packets), capture_output=True, timeout=60, check=False
    )
    return capture, proc


@pytest.mark.parametrize(
    "scenario", [item for item in fb.SCENARIOS if not item.tshark_fails],
    ids=lambda scenario: scenario.name,
)
def test_tshark_parses_synthetic_fixture_as_constructed(scenario, tmp_path, tshark_available):
    _capture, proc = _run_tshark_fixture(scenario, tmp_path, 30)
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")[:200]
    packets, truncated = _parse_tshark_output(proc.stdout, max_packets=30)
    assert truncated is False
    assert len(packets) == scenario.expected_packet_count
    if packets:
        packet = packets[0]
        for key, value in scenario.expected_first_packet.items():
            assert packet[key] == value, f"{scenario.name}: {key}={packet[key]!r} != {value!r}"
        # The parser must never invent an application protocol from a port.
        assert not any("application" in key for key in packet)


@pytest.mark.parametrize(
    "scenario", [item for item in fb.SCENARIOS if item.tshark_fails],
    ids=lambda scenario: scenario.name,
)
def test_tshark_fails_closed_on_broken_fixtures(scenario, tmp_path, tshark_available):
    _capture, proc = _run_tshark_fixture(scenario, tmp_path, 30)
    assert proc.returncode != 0
    assert proc.stderr.strip() != b""
    # A non-zero TShark exit must never become a parsed result: the runner
    # maps it to OfflineCaptureParserError (asserted by the unit suite).


def test_tcp_flow_fixture_aggregates_bidirectionally(tmp_path, tshark_available):
    _capture, proc = _run_tshark_fixture(fb.scenario_by_name("pcap_tcp_flow_le_usec"), tmp_path, 30)
    packets, _truncated = _parse_tshark_output(proc.stdout, max_packets=30)
    flow_result = pcap_flows.aggregate_packet_flows(
        packets, capture_sha256="a" * 64, max_flows=10, max_packets=30
    )
    assert flow_result.complete is True
    assert flow_result.flows_emitted == 1
    flow = flow_result.flows[0]
    assert flow["endpoint_a"]["address"] == "192.0.2.10"
    assert flow["endpoint_a"]["port"] == 502
    assert flow["endpoint_b"]["address"] == "192.0.2.20"
    assert flow["endpoint_b"]["port"] == 41000
    assert flow["packets_a_to_b"] == 3
    assert flow["packets_b_to_a"] == 2
    assert flow["bytes_a_to_b"] > flow["bytes_b_to_a"]
    assert flow["first_timestamp_epoch"] < flow["last_timestamp_epoch"]
    second = pcap_flows.aggregate_packet_flows(
        packets, capture_sha256="a" * 64, max_flows=10, max_packets=30
    )
    assert second.flows[0]["flow_id"] == flow["flow_id"]  # deterministic IDs


def test_udp_port_does_not_create_protocol_identity(tmp_path, tshark_available):
    """Ports 47808 (BACnet) and 53 (DNS) must not become protocol claims."""
    _capture, proc = _run_tshark_fixture(fb.scenario_by_name("pcap_udp_flows_le_usec"), tmp_path, 30)
    packets, _truncated = _parse_tshark_output(proc.stdout, max_packets=30)
    for packet in packets:
        assert packet["transport"] == "udp"
        # The parser emits no application-protocol fields at all; the only
        # protocol metadata is the TShark-dissected stack (parser-derived).
        assert not any("application" in key for key in packet)
        assert packet["dissector_protocol_stack"][0] == "eth"
    flow_result = pcap_flows.aggregate_packet_flows(
        packets, capture_sha256="e" * 64, max_flows=10, max_packets=30
    )
    for flow in flow_result.flows:
        protocol_keys = {key for key in flow if "protocol" in key}
        assert protocol_keys <= {
            "transport",
            "first_dissector_protocol_stack",
            "packets_with_different_protocol_stack",
        }
        assert not any("application" in key for key in flow)
        assert set(flow["endpoint_a"]) == {"address", "ip_version", "port"}


def test_encapsulated_packets_stay_ungroupable_but_preserved(tmp_path, tshark_available):
    _capture, proc = _run_tshark_fixture(fb.scenario_by_name("pcap_encapsulated_and_vlan"), tmp_path, 30)
    packets, _truncated = _parse_tshark_output(proc.stdout, max_packets=30)
    tunnel = packets[0]
    assert tunnel["ipv4_source_occurrences"] == ["192.0.2.1", "10.0.0.1"]
    assert tunnel["ipv4_destination_occurrences"] == ["192.0.2.2", "10.0.0.2"]
    assert tunnel["ipv4_source"] is None
    assert tunnel["ambiguous_ip_occurrences"] is True
    # Transport ports are single-occurrence, so transport is tcp; the packet
    # stays ungroupable because the IP endpoints are ambiguous.
    assert tunnel["transport"] == "tcp"
    flow_result = pcap_flows.aggregate_packet_flows(
        packets, capture_sha256="b" * 64, max_flows=10, max_packets=30
    )
    assert flow_result.ungroupable_packets == 1
    assert flow_result.flows_emitted == 1  # only the VLAN-tagged flow aggregates


def test_packet_budget_truncates_with_explicit_cause(tmp_path, tshark_available):
    scenario = fb.scenario_by_name("pcap_oversized_packets")
    capture, proc = _run_tshark_fixture(scenario, tmp_path, 11)
    assert proc.returncode == 0
    # Parser budget: 10 allowed, 11 fetched: the extra row marks truncation.
    packets, truncated = _parse_tshark_output(proc.stdout, max_packets=10)
    assert truncated is True
    assert len(packets) == 10
    flow_result = pcap_flows.aggregate_packet_flows(
        packets, capture_sha256="c" * 64, max_flows=10, max_packets=10
    )
    assert flow_result.complete is True
    # Aggregation budget: feed 11 parsed packets against a 10-packet budget.
    all_packets, _truncated = _parse_tshark_output(proc.stdout, max_packets=11)
    assert len(all_packets) == 11
    truncated_flow = pcap_flows.aggregate_packet_flows(
        all_packets, capture_sha256="c" * 64, max_flows=10, max_packets=10
    )
    assert truncated_flow.complete is False
    assert "packet_limit_exceeded" in truncated_flow.truncation_causes


def test_unenforced_cgroup_document_is_rejected_by_analysis_schema(tmp_path, tshark_available):
    """A host result without cgroup enforcement is not a promotable analysis."""
    jsonschema = pytest.importorskip("jsonschema")
    _capture, proc = _run_tshark_fixture(fb.scenario_by_name("pcap_tcp_flow_le_usec"), tmp_path, 30)
    packets, _truncated = _parse_tshark_output(proc.stdout, max_packets=30)
    digest = "d" * 64
    flow_result = pcap_flows.aggregate_packet_flows(
        packets, capture_sha256=digest, max_flows=10, max_packets=30
    )
    parser_result = pcap_sandbox.OfflineCaptureResult(
        status="complete",
        capture_sha256=digest,
        capture_size_bytes=_capture.stat().st_size,
        parser="tshark_offline_fields",
        parser_version=tshark_available[:200],
        sandbox_version="bubblewrap 0.12.0",
        prlimit_version="prlimit from util-linux 2.41.5",
        sandbox_network_isolated=True,
        sandbox_user_namespace_required=True,
        sandbox_capabilities_dropped=True,
        sandbox_input_read_only=True,
        sandbox_address_space_limit_bytes=pcap_sandbox.MAX_PARSER_ADDRESS_SPACE_BYTES,
        sandbox_cpu_limit_seconds=pcap_sandbox.MAX_PARSER_CPU_SECONDS,
        sandbox_wall_limit_seconds=pcap_sandbox.MAX_PARSER_WALL_SECONDS,
        fields_version="cds.pcap.fields/1",
        packets=packets,
        packets_emitted=len(packets),
        packet_limit=30,
        truncation_causes=(),
        complete=True,
        cgroup_v2_enforced=False,  # honest: this host has no delegated cgroup v2
        memory_limit_bytes=pcap_sandbox.MAX_PARSER_CGROUP_MEMORY_BYTES,
        memory_swap_limit_bytes=pcap_sandbox.MAX_PARSER_CGROUP_SWAP_BYTES,
        task_limit_count=pcap_sandbox.MAX_PARSER_CGROUP_TASKS,
    )
    analysis = pcap_sandbox.OfflineCaptureAnalysisResult(
        parser_result=parser_result,
        flow_result=flow_result,
        complete=True,
        truncation_causes=(),
    )
    document = analysis.to_document()
    schema = json.loads(
        (REPO_ROOT / "schemas" / "cds.pcap-analysis-1.schema.json").read_text(encoding="utf-8")
    )
    errors = list(jsonschema.Draft202012Validator(schema).iter_errors(document))
    assert any(
        list(error.absolute_path) == ["sandbox", "cgroup_v2_enforced"]
        for error in errors
    ), "; ".join(
        f"{list(error.absolute_path)}: {error.message}" for error in errors[:8]
    )
    assert document["sandbox"]["cgroup_v2_enforced"] is False
    assert document["completeness"]["packets_emitted"] == 5


# ---------------------------------------------------------------------------
# Supplementary Bubblewrap isolation probes (runner flags minus pidns/proc)
# ---------------------------------------------------------------------------


def _supplementary_sandbox_command(probe_path: Path, staging: Path | None) -> list[str]:
    """Runner-equivalent Bubblewrap flags without --unshare-pid/--proc/--disable-userns.

    This host's kernel denies proc mounts for a new PID namespace, so the
    runner's exact command cannot start here, and --disable-userns itself
    requires a proc mount (it locks /proc to prevent nested user namespaces).
    These probes therefore keep the network, user, IPC, UTS namespace, mount,
    capability-drop, new-session and die-with-parent flags identical to the
    runner and document the two omitted flags. The runner's own canary (probe)
    still exercises --disable-userns and --proc on capable hosts.
    """
    command = [
        str(_resolve("bwrap")),
        "--unshare-user",
        "--unshare-ipc",
        "--unshare-net",
        "--unshare-uts",
        "--die-with-parent",
        "--new-session",
        "--cap-drop", "ALL",
        "--dev", "/dev",
        "--dir", "/tmp",  # noqa: S108 - guest-internal private tmpfs path
        "--size", str(pcap_sandbox.MAX_PARSER_TMPFS_BYTES),
        "--tmpfs", "/tmp",  # noqa: S108 - guest-internal private tmpfs path
        "--dir", "/etc",
        "--ro-bind", "/proc", "/hostproc",
        "--ro-bind", "/usr", "/usr",
        "--dir", "/bin", "--ro-bind", "/usr/bin", "/bin",
        "--dir", "/lib", "--ro-bind", "/usr/lib", "/lib",
        "--dir", "/lib64", "--ro-bind", "/usr/lib64", "/lib64",
        "--ro-bind", str(probe_path), "/sandbox_probe",
        "--dir", "/input",
    ]
    if staging is not None:
        command.extend(["--ro-bind", str(staging), "/input"])
    command.extend([
        "--chdir", "/tmp",  # noqa: S108 - guest cwd inside the tmpfs
        "--clearenv",
        "--setenv", "PATH", "/usr/bin:/bin",
        "--setenv", "HOME", "/tmp",  # noqa: S108 - guest HOME inside the tmpfs
        "--setenv", "PROBE_PROC", "/hostproc",
        "--",
        "/sandbox_probe",
    ])
    return command


@pytest.fixture(scope="module")
def probe_binary(tmp_path_factory):
    """Compile the static probe, or use the preinstalled one."""
    preinstalled = Path("/usr/bin/sandbox_probe")
    if preinstalled.is_file() and os.access(preinstalled, os.X_OK):
        return preinstalled
    source = REPO_ROOT / "tests" / "fixtures" / "pcap" / "sandbox_probe.c"
    compiler = None
    for candidate in ("cc", "gcc"):
        found = subprocess.run(  # noqa: S603 - fixed probe of the compiler path
        ["/bin/sh", "-c", f"command -v {candidate}"], capture_output=True
    )
        if found.returncode == 0 and found.stdout.strip():
            compiler = found.stdout.decode().strip()
            break
    if compiler is None:
        pytest.skip("no C compiler and no preinstalled sandbox_probe binary")
    build_dir = tmp_path_factory.mktemp("probe-build")
    binary = build_dir / "sandbox_probe"
    subprocess.run(  # noqa: S603 - compiles the repo-owned probe source
        [compiler, "-static", "-O2", "-o", str(binary), str(source)], check=True
    )
    return binary


def _probe_inside_sandbox(probe_path: Path, arguments: list[str], staging: Path | None = None):
    command = _supplementary_sandbox_command(probe_path, staging)
    result = subprocess.run(  # noqa: S603 - fixed bwrap argv with a static probe
        command + arguments, capture_output=True, timeout=30, check=False
    )
    assert result.returncode == 0, result.stderr.decode(errors="replace")[:200]
    probe_name, outcome, detail = result.stdout.decode().strip().split("\t")
    return probe_name, outcome, detail


def test_sandbox_drops_all_capabilities(probe_binary):
    if _resolve("bwrap") is None:
        pytest.skip("Bubblewrap is not installed on this host")
    _probe, outcome, detail = _probe_inside_sandbox(probe_binary, ["identity"])
    assert outcome == "OK"
    assert "CapEff=0" in detail
    assert "euid=0" in detail  # mapped root inside the user namespace


def test_sandbox_rejects_raw_packet_sockets(probe_binary):
    if _resolve("bwrap") is None:
        pytest.skip("Bubblewrap is not installed on this host")
    _probe, outcome, detail = _probe_inside_sandbox(probe_binary, ["rawsock"])
    assert outcome == "ERRNO"
    assert "BREACH" not in outcome
    assert "errno=1" in detail  # EPERM after --cap-drop ALL


def test_sandbox_network_namespace_has_no_connectivity(probe_binary):
    if _resolve("bwrap") is None:
        pytest.skip("Bubblewrap is not installed on this host")
    _probe, outcome, detail = _probe_inside_sandbox(probe_binary, ["inetconn"])
    assert outcome == "ERRNO"
    assert "errno=" in detail


def test_sandbox_sees_only_loopback_interface(probe_binary):
    if _resolve("bwrap") is None:
        pytest.skip("Bubblewrap is not installed on this host")
    _probe, outcome, detail = _probe_inside_sandbox(probe_binary, ["ifs"])
    assert outcome == "OK"
    interfaces = {name for name in detail.strip(",").split(",") if name}
    assert interfaces == {"lo"}  # no capture interfaces inside --unshare-net


def test_sandbox_system_mounts_are_read_only(probe_binary):
    if _resolve("bwrap") is None:
        pytest.skip("Bubblewrap is not installed on this host")
    _probe, outcome, _detail = _probe_inside_sandbox(probe_binary, ["write", "/usr/bin/zzz-probe"])
    assert outcome == "ERRNO"
    _probe, outcome, _detail = _probe_inside_sandbox(
        probe_binary, ["write", "/tmp/probe-allow.txt"]  # noqa: S108 - guest tmpfs
    )
    assert outcome == "OK"  # positive control: private tmpfs is writable


def test_sandbox_hides_host_home_and_credentials(probe_binary):
    if _resolve("bwrap") is None:
        pytest.skip("Bubblewrap is not installed on this host")
    for path in ("/etc/shadow", "/home", "/var", "/run"):
        _probe, outcome, _detail = _probe_inside_sandbox(probe_binary, ["read", path])
        assert outcome == "ERRNO", f"{path} must be absent inside the sandbox"


def test_staged_capture_is_readable_but_not_writable(probe_binary, tmp_path):
    if _resolve("bwrap") is None:
        pytest.skip("Bubblewrap is not installed on this host")
    staging = tmp_path / "staging"
    staging.mkdir()
    staged_capture = staging / "capture.pcapng"
    payload = fb.build_classic_pcap(fb.tcp_flow_frames())
    staged_capture.write_bytes(payload)
    os.chmod(staging, 0o700)
    os.chmod(staged_capture, 0o400)

    _probe, outcome, _detail = _probe_inside_sandbox(
        probe_binary, ["read", "/input/capture.pcapng"], staging=staging
    )
    assert outcome == "OK"
    _probe, outcome, detail = _probe_inside_sandbox(
        probe_binary, ["write", "/input/capture.pcapng"], staging=staging
    )
    assert outcome == "ERRNO"
    assert staged_capture.read_bytes() == payload  # untouched after the attempt


def test_die_with_parent_terminates_the_tree():
    """--die-with-parent: killing the launcher reaps Bubblewrap and its child."""
    bwrap = _resolve("bwrap")
    if bwrap is None:
        pytest.skip("Bubblewrap is not installed on this host")
    sleep = _resolve("sleep")
    if sleep is None:
        pytest.skip("sleep is not installed under /usr/bin on this host")

    def _spawn(die_with_parent: bool):
        # No PID namespace here: with --unshare-pid, bwrap is the PID-namespace
        # init and the kernel reaps the child on init death regardless of
        # --die-with-parent, which would make the negative control meaningless.
        command = [
            str(bwrap),
            "--unshare-user",
            "--unshare-net",
            "--unshare-uts",
            "--cap-drop", "ALL",
            "--dev", "/dev",
            *(["--die-with-parent"] if die_with_parent else []),
            "--ro-bind", "/usr", "/usr",
            "--dir", "/bin", "--ro-bind", "/usr/bin", "/bin",
            "--dir", "/lib", "--ro-bind", "/usr/lib", "/lib",
            "--dir", "/lib64", "--ro-bind", "/usr/lib64", "/lib64",
            "--",
            str(sleep), "30",
        ]
        return subprocess.Popen(  # noqa: S603 - fixed bwrap argv, guest sleep only
            command,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )

    def _children_of(pid: int) -> list[int]:
        children_file = Path(f"/proc/{pid}/task/{pid}/children")
        try:
            return [int(value) for value in children_file.read_text().split()]
        except (OSError, ValueError):
            return []

    # Negative control: without --die-with-parent the child survives the parent.
    process = _spawn(die_with_parent=False)
    try:
        time.sleep(0.4)
        survivors = _children_of(process.pid)
        assert survivors, "expected the sleep child to exist without die-with-parent"
        os.kill(process.pid, signal.SIGKILL)
        process.wait(timeout=5)
        time.sleep(0.4)
        assert all(
            Path(f"/proc/{child}").exists() for child in survivors
        ), "sleep must survive without --die-with-parent"
        for child in survivors:
            os.kill(child, signal.SIGKILL)
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)

    # Real behavior: with --die-with-parent the whole tree is reaped.
    process = _spawn(die_with_parent=True)
    try:
        time.sleep(0.4)
        assert _children_of(process.pid), "expected the sleep child to exist"
        os.kill(process.pid, signal.SIGKILL)
        process.wait(timeout=5)
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline and _children_of(process.pid):
            time.sleep(0.05)
        assert _children_of(process.pid) == [], "die-with-parent must reap the sandbox tree"
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


# ---------------------------------------------------------------------------
# Bubblewrap command path without cgroup attachment (cgroup tested separately)
# ---------------------------------------------------------------------------


def test_runner_bubblewrap_path_parses_fixture_without_cgroup_attachment(
    tmp_path, bwrap_canary, monkeypatch
):
    """Exercise the exact Bubblewrap argv and TShark parsing without cgroup.

    This composes the runner's Bubblewrap command with a real offline TShark
    parse, but deliberately bypasses the cgroup launcher. Delegated cgroup
    enforcement is covered separately by test_pcap_sandbox_cgroup.py; the
    production parse_capture path requires both controls and fails closed
    when either prerequisite is unavailable.
    """
    _skip_unless_canary("full", bwrap_canary)
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._bwrap = _resolve("bwrap")
    sandbox._prlimit = _resolve("prlimit")
    sandbox._tshark = _resolve("tshark")
    sandbox._true = _resolve("true")
    sandbox._cgroup_root = None
    scenario = fb.scenario_by_name("pcap_tcp_flow_le_usec")
    source = tmp_path / "source.pcap"
    source.write_bytes(scenario.build())
    staging = tmp_path / "staging"
    staging.mkdir(mode=0o700)
    digest, size = pcap_sandbox.OfflinePcapSandbox._stage_capture(
        source, staging, expected_file_identity=None
    )
    assert digest == hashlib.sha256(source.read_bytes()).hexdigest()
    assert size == source.stat().st_size
    assert stat.S_IMODE((staging / "capture.pcapng").stat().st_mode) == 0o400
    argv = [
        str(sandbox._tshark),
        "-r", "/input/capture.pcapng",
        "-n", "-c", "6", "-T", "fields",
        "-E", "header=n", "-E", "separator=/t", "-E", "quote=d",
        "-E", "escape=y", "-E", "aggregator=,", "-E", "occurrence=a",
    ]
    for field_name in TSHARK_FIELDS:
        argv.extend(["-e", field_name])
    output = sandbox._run_inside_sandbox(
        argv, staged_directory=staging, timeout_seconds=15, stdout_limit=48 * 1024 * 1024
    )
    assert output.returncode == 0, output.stderr.decode(errors="replace")[:200]
    packets, truncated = sandbox._parse_fields(output.stdout, max_packets=5)
    assert truncated is False
    assert len(packets) == 5
    assert packets[0]["ipv4_source"] == "192.0.2.10"
    assert packets[0]["tcp_source_port"] == 502
