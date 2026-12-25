from __future__ import annotations

import csv
import hashlib
import json
import os
import selectors
import signal
import stat
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from engine.ingest import pcap_sandbox


def _packet_row(
    number: int,
    *,
    timestamp: str = "1700000000.125",
    frame_len: str = "96",
    protocols: str = "eth:ethertype:ip:tcp",
    ip_src: str = "192.0.2.10",
    ip_dst: str = "192.0.2.20",
    tcp_src: str = "502",
    tcp_dst: str = "41000",
    udp_src: str = "",
    udp_dst: str = "",
) -> list[str]:
    return [
        str(number),
        timestamp,
        frame_len,
        protocols,
        "00:11:22:33:44:55",
        "00:aa:bb:cc:dd:ee",
        ip_src,
        ip_dst,
        "",
        "",
        tcp_src,
        tcp_dst,
        udp_src,
        udp_dst,
    ]


def _tsv(*rows: list[str]) -> bytes:
    from io import StringIO

    stream = StringIO()
    writer = csv.writer(stream, delimiter="\t", quotechar='"', lineterminator="\n")
    writer.writerows(rows)
    return stream.getvalue().encode("utf-8")


def test_stage_capture_hashes_exact_bytes_and_enforces_file_identity(tmp_path):
    source = tmp_path / "input.pcap"
    payload = b"\xd4\xc3\xb2\xa1" + b"\x00" * 32
    source.write_bytes(payload)
    stat_result = source.stat()
    staging = tmp_path / "staging"
    staging.mkdir(mode=0o700)

    digest, size = pcap_sandbox.OfflinePcapSandbox._stage_capture(
        source,
        staging,
        expected_file_identity=(stat_result.st_dev, stat_result.st_ino),
    )

    staged = staging / "capture.pcapng"
    assert staged.read_bytes() == payload
    assert stat.S_IMODE(staged.stat().st_mode) == 0o400
    assert digest == hashlib.sha256(payload).hexdigest()
    assert size == len(payload)

    with pytest.raises(pcap_sandbox.OfflineCaptureRejected, match="changed"):
        pcap_sandbox.OfflinePcapSandbox._stage_capture(
            source,
            staging,
            expected_file_identity=(stat_result.st_dev + 1, stat_result.st_ino),
        )


@pytest.mark.parametrize(
    "magic",
    [
        b"\xd4\xc3\xb2\xa1",
        b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1",
        b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",
    ],
)
def test_stage_capture_accepts_supported_uncompressed_capture_signatures(tmp_path, magic):
    source = tmp_path / "capture.bin"
    source.write_bytes(magic + b"\x00" * 32)
    staging = tmp_path / "stage"
    staging.mkdir()

    digest, size = pcap_sandbox.OfflinePcapSandbox._stage_capture(
        source, staging, expected_file_identity=None
    )
    assert digest == hashlib.sha256(source.read_bytes()).hexdigest()
    assert size == source.stat().st_size


@pytest.mark.parametrize(
    "payload",
    [
        b"\x1f\x8b\x08\x00" + b"\x00" * 16,
        b"not-a-capture",
        b"\x00\x01",
    ],
)
def test_stage_capture_rejects_compressed_or_unknown_file_signatures(tmp_path, payload):
    source = tmp_path / "unsupported.capture"
    source.write_bytes(payload)
    staging = tmp_path / "stage"
    staging.mkdir()

    with pytest.raises(pcap_sandbox.OfflineCaptureRejected, match="uncompressed PCAP or PCAPNG"):
        pcap_sandbox.OfflinePcapSandbox._stage_capture(
            source, staging, expected_file_identity=None
        )


def test_stage_capture_rejects_symbolic_link_even_when_target_is_inside_workspace(tmp_path):
    target = tmp_path / "real.pcap"
    target.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    alias = tmp_path / "alias.pcap"
    alias.symlink_to(target)
    staging = tmp_path / "stage"
    staging.mkdir()

    target_stat = target.stat()
    with pytest.raises(pcap_sandbox.OfflineCaptureRejected, match="symbolic link"):
        pcap_sandbox.OfflinePcapSandbox._stage_capture(
            alias,
            staging,
            expected_file_identity=(target_stat.st_dev, target_stat.st_ino),
        )


def test_stage_capture_rejects_empty_non_regular_and_over_limit_inputs(tmp_path, monkeypatch):
    empty = tmp_path / "empty.pcap"
    empty.write_bytes(b"")
    staging = tmp_path / "stage-empty"
    staging.mkdir()
    with pytest.raises(pcap_sandbox.OfflineCaptureRejected, match="empty"):
        pcap_sandbox.OfflinePcapSandbox._stage_capture(
            empty, staging, expected_file_identity=None
        )

    non_regular = tmp_path / "not-a-file"
    non_regular.mkdir()
    staging_non_regular = tmp_path / "stage-non-regular"
    staging_non_regular.mkdir()
    with pytest.raises(pcap_sandbox.OfflineCaptureRejected, match="regular file"):
        pcap_sandbox.OfflinePcapSandbox._stage_capture(
            non_regular, staging_non_regular, expected_file_identity=None
        )

    capture = tmp_path / "large.pcap"
    capture.write_bytes(b"12345")
    monkeypatch.setattr(pcap_sandbox, "MAX_CAPTURE_BYTES", 4)
    staging_large = tmp_path / "stage-large"
    staging_large.mkdir()
    with pytest.raises(pcap_sandbox.OfflineCaptureRejected, match="input limit"):
        pcap_sandbox.OfflinePcapSandbox._stage_capture(
            capture, staging_large, expected_file_identity=None
        )


def test_sandbox_argv_requires_all_namespaces_and_never_accepts_host_paths(tmp_path, monkeypatch):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._bwrap = Path("/usr/bin/bwrap")
    sandbox._prlimit = Path("/usr/bin/prlimit")
    sandbox._tshark = Path("/usr/bin/tshark")
    sandbox._true = Path("/usr/bin/true")
    monkeypatch.setattr(sandbox, "_system_mounts", lambda: [("/usr", "/usr")])

    command = sandbox._sandbox_command(
        [
            "/usr/bin/tshark",
            "-r",
            "/input/capture.pcapng",
            "-n",
            "-T",
            "fields",
        ],
        staged_directory=tmp_path,
    )
    assert "--unshare-user" in command
    assert "--unshare-pid" in command
    assert "--unshare-ipc" in command
    assert "--unshare-net" in command
    assert "--unshare-uts" in command
    assert "--disable-userns" in command
    assert "--die-with-parent" in command
    assert "--new-session" in command
    assert command[command.index("--cap-drop") + 1] == "ALL"
    assert "--clearenv" in command
    assert "--share-net" not in command
    assert "--bind" not in command
    assert "--ro-bind" in command
    readonly_pairs = [
        (command[index + 1], command[index + 2])
        for index, value in enumerate(command[:-2])
        if value == "--ro-bind"
    ]
    assert (str(tmp_path.resolve()), "/input") in readonly_pairs
    assert "--tmpfs" in command and command[command.index("--tmpfs") + 1] == "/tmp"  # noqa: S108 - guest-internal tmpfs path in the sandbox argv
    assert str(tmp_path.resolve()) in command
    assert "/home" not in command
    assert "/root" not in command
    assert "/etc/shadow" not in command
    assert "/run" not in command
    assert "/var" not in command
    assert str(Path.home()) not in command
    assert "shell" not in command
    assert "-i" not in command
    assert "-w" not in command
    assert "--fsize=0" in command
    assert f"--as={pcap_sandbox.MAX_PARSER_ADDRESS_SPACE_BYTES}" in command


def test_packet_field_parser_preserves_packet_metadata_and_marks_limit():
    packets, truncated = pcap_sandbox.OfflinePcapSandbox._parse_fields(
        _tsv(_packet_row(1), _packet_row(2, ip_src="2001:db8::1", ip_dst="2001:db8::2")),
        max_packets=1,
    )
    assert truncated is True
    assert len(packets) == 1
    assert packets[0] == {
        "packet_number": 1,
        "field_occurrence_policy": "all_tshark_occurrences_with_comma_aggregator",
        "timestamp_epoch": "1700000000.125",
        "frame_length_bytes": 96,
        "dissector_protocol_stack": ["eth", "ethertype", "ip", "tcp"],
        "ethernet_source": "00:11:22:33:44:55",
        "ethernet_destination": "00:aa:bb:cc:dd:ee",
        "ipv4_source": "192.0.2.10",
        "ipv4_source_occurrences": ["192.0.2.10"],
        "ipv4_destination": "192.0.2.20",
        "ipv4_destination_occurrences": ["192.0.2.20"],
        "ipv6_source": None,
        "ipv6_source_occurrences": [],
        "ipv6_destination": None,
        "ipv6_destination_occurrences": [],
        "ambiguous_ip_occurrences": False,
        "transport": "tcp",
        "source_port": 502,
        "destination_port": 41000,
        "tcp_source_port": 502,
        "tcp_source_port_occurrences": [502],
        "tcp_destination_port": 41000,
        "tcp_destination_port_occurrences": [41000],
        "udp_source_port": None,
        "udp_source_port_occurrences": [],
        "udp_destination_port": None,
        "udp_destination_port_occurrences": [],
        "ambiguous_transport_occurrences": False,
    }


def test_packet_field_parser_does_not_infer_transport_or_application_protocol():
    row = _packet_row(
        1,
        protocols="eth:ethertype:ip",
        tcp_src="",
        tcp_dst="",
        udp_src="",
        udp_dst="",
    )
    packets, truncated = pcap_sandbox.OfflinePcapSandbox._parse_fields(
        _tsv(row), max_packets=10
    )
    assert truncated is False
    assert packets[0]["transport"] is None
    assert packets[0]["source_port"] is None
    assert packets[0]["destination_port"] is None
    assert packets[0]["dissector_protocol_stack"] == ["eth", "ethertype", "ip"]
    assert "application_protocol" not in packets[0]


def test_packet_field_parser_does_not_collapse_tunneled_tcp_and_udp_fields():
    row = _packet_row(
        1,
        protocols="eth:ip:udp:gtp:ip:tcp",
        tcp_src="502",
        tcp_dst="41000",
        udp_src="2152",
        udp_dst="2152",
    )
    packets, truncated = pcap_sandbox.OfflinePcapSandbox._parse_fields(
        _tsv(row), max_packets=10
    )
    assert truncated is False
    assert packets[0]["transport"] == "multiple"
    assert packets[0]["source_port"] is None
    assert packets[0]["destination_port"] is None
    assert packets[0]["tcp_source_port"] == 502
    assert packets[0]["tcp_destination_port"] == 41000
    assert packets[0]["udp_source_port"] == 2152
    assert packets[0]["udp_destination_port"] == 2152


def test_packet_field_parser_preserves_and_marks_repeated_ip_occurrences():
    row = _packet_row(1, ip_src="192.0.2.10,192.0.2.11")
    packets, truncated = pcap_sandbox.OfflinePcapSandbox._parse_fields(
        _tsv(row), max_packets=10
    )
    assert truncated is False
    packet = packets[0]
    assert packet["ipv4_source"] is None
    assert packet["ipv4_source_occurrences"] == ["192.0.2.10", "192.0.2.11"]
    assert packet["ambiguous_ip_occurrences"] is True


def test_packet_field_parser_preserves_and_marks_repeated_transport_occurrences():
    row = _packet_row(1, tcp_src="502,503")
    packets, truncated = pcap_sandbox.OfflinePcapSandbox._parse_fields(
        _tsv(row), max_packets=10
    )
    assert truncated is False
    packet = packets[0]
    assert packet["transport"] == "multiple"
    assert packet["source_port"] is None
    assert packet["tcp_source_port_occurrences"] == [502, 503]
    assert packet["ambiguous_transport_occurrences"] is True


@pytest.mark.parametrize(
    "row",
    [
        _packet_row(1, timestamp="nan"),
        _packet_row(1, timestamp="-1"),
        _packet_row(1, frame_len="-1"),
        _packet_row(1, ip_src="not-an-ip"),
        _packet_row(1, tcp_src="65536"),
    ],
)
def test_packet_field_parser_rejects_invalid_values(row):
    with pytest.raises(pcap_sandbox.OfflineCaptureParserError):
        pcap_sandbox.OfflinePcapSandbox._parse_fields(_tsv(row), max_packets=10)


def test_packet_field_parser_rejects_duplicate_or_out_of_order_packet_numbers():
    with pytest.raises(pcap_sandbox.OfflineCaptureParserError, match="ordering"):
        pcap_sandbox.OfflinePcapSandbox._parse_fields(
            _tsv(_packet_row(2), _packet_row(2)), max_packets=10
        )


def test_packet_field_parser_rejects_bad_shape_and_malformed_tsv():
    with pytest.raises(pcap_sandbox.OfflineCaptureParserError, match="field count"):
        pcap_sandbox.OfflinePcapSandbox._parse_fields(b"1\t2\n", max_packets=10)
    with pytest.raises(pcap_sandbox.OfflineCaptureParserError, match="valid bounded"):
        pcap_sandbox.OfflinePcapSandbox._parse_fields(b'"unterminated', max_packets=10)


def test_bounded_process_times_out_and_kills_process_group(tmp_path):
    pid_file = tmp_path / "bounded-child.pid"
    with pytest.raises(pcap_sandbox.OfflineCaptureTimeout):
        pcap_sandbox._run_bounded_process(
            [
                sys.executable,
                "-c",
                "import sys, os, time, pathlib;"
                " pathlib.Path(sys.argv[1]).write_text(str(os.getpid()));"
                " time.sleep(5)",
                str(pid_file),
            ],
            timeout_seconds=0.5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
        )
    # The kill must be real: no survivor of the timed-out run may remain
    # (previously the test only checked that the exception was raised).
    child_pid = int(pid_file.read_text(encoding="ascii"))
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and Path(f"/proc/{child_pid}").exists():
        time.sleep(0.05)
    assert not Path(f"/proc/{child_pid}").exists()


def test_bounded_process_timeout_kills_descendants_staying_in_the_group(tmp_path):
    """Descendant proof (real processes, unit level): a child that forks a
    grandchild which stays in the same process group is killed together with
    the whole group by the bounded runner's killpg on timeout.

    Scope limit, deliberately pinned: this covers only group members.
    Processes that abandon the group or start another session are NOT
    contained by killpg; containing them requires the cgroup v2 job
    (cgroup.kill) and the PID-namespace sandbox safeguards.
    """
    child_pid_file = tmp_path / "child.pid"
    grandchild_pid_file = tmp_path / "grandchild.pid"
    script = (
        "import os, sys, time, pathlib\n"
        "pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    pathlib.Path(sys.argv[2]).write_text(str(os.getpid()))\n"
        "    time.sleep(30)\n"
        "    os._exit(0)\n"
        "time.sleep(30)\n"
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureTimeout):
        pcap_sandbox._run_bounded_process(
            [
                sys.executable,
                "-c",
                script,
                str(child_pid_file),
                str(grandchild_pid_file),
            ],
            timeout_seconds=0.5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
        )
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not (
        child_pid_file.exists() and grandchild_pid_file.exists()
    ):
        time.sleep(0.05)
    child_pid = int(child_pid_file.read_text(encoding="ascii"))
    grandchild_pid = int(grandchild_pid_file.read_text(encoding="ascii"))
    assert child_pid != grandchild_pid

    def gone(pid: int) -> bool:
        return not Path(f"/proc/{pid}").exists()

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not (gone(child_pid) and gone(grandchild_pid)):
        time.sleep(0.05)
    assert gone(child_pid)
    assert gone(grandchild_pid)


def test_process_group_kill_does_not_reach_processes_that_leave_the_group(tmp_path):
    """Boundary proof: killpg contains only members of its process group.

    A grandchild that calls setsid() forms a new session and survives the
    group kill. Containment of such escapees is the job of the cgroup v2 job
    (cgroup.kill) and the PID-namespace sandbox, never of killpg; no
    containment claim may be made for them. The test cleans up the escapee
    it creates.
    """
    escapee_pid_file = tmp_path / "escapee.pid"
    child_pid_file = tmp_path / "child.pid"
    script = (
        "import os, sys, time, pathlib\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    os.setsid()\n"
        "    pathlib.Path(sys.argv[1]).write_text(str(os.getpid()))\n"
        "    time.sleep(30)\n"
        "    os._exit(0)\n"
        "pathlib.Path(sys.argv[2]).write_text(str(os.getpid()))\n"
        "time.sleep(30)\n"
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureTimeout):
        pcap_sandbox._run_bounded_process(
            [
                sys.executable,
                "-c",
                script,
                str(escapee_pid_file),
                str(child_pid_file),
            ],
            timeout_seconds=0.5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
        )
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and not (
        escapee_pid_file.exists() and child_pid_file.exists()
    ):
        time.sleep(0.05)
    escapee_pid = int(escapee_pid_file.read_text(encoding="ascii"))
    child_pid = int(child_pid_file.read_text(encoding="ascii"))
    assert escapee_pid != child_pid
    # The in-group child is reaped by the bounded runner's killpg.
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and Path(f"/proc/{child_pid}").exists():
        time.sleep(0.05)
    assert not Path(f"/proc/{child_pid}").exists()
    # The setsid escapee is still alive: killpg never contained it.
    assert Path(f"/proc/{escapee_pid}").exists()
    # The test kills the escapee it created; no orphans are left behind.
    os.kill(escapee_pid, signal.SIGKILL)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and Path(f"/proc/{escapee_pid}").exists():
        time.sleep(0.05)
    assert not Path(f"/proc/{escapee_pid}").exists()


class _StuckProcess:
    """Duck-typed Popen whose waits never succeed (unit-level simulation).

    A real kernel cannot be forced to survive two SIGKILL passes, so the
    unconfirmed-termination path is exercised with a stub instead; these are
    unit tests of the diagnostic wiring, not kernel integration tests.
    """

    pid = 2**28  # not a real process group id
    stdout = None
    stderr = None

    def poll(self):
        return None

    def wait(self, timeout=None):
        raise pcap_sandbox.subprocess.TimeoutExpired(cmd="stuck", timeout=timeout)


def test_stop_process_group_returns_diagnostic_when_termination_unconfirmed(monkeypatch):
    """When both waits time out, _stop_process_group must not raise and must
    not silently pass: it returns an observable diagnostic carrying the
    TimeoutExpired as its cause."""
    monkeypatch.setattr(pcap_sandbox.os, "killpg", lambda pgid, sig: None)
    diagnostic = pcap_sandbox._stop_process_group(_StuckProcess())
    assert diagnostic is not None
    assert "could not be confirmed" in str(diagnostic)
    assert isinstance(diagnostic.__cause__, pcap_sandbox.subprocess.TimeoutExpired)


def test_cleanup_process_surfaces_unconfirmed_termination_diagnostic():
    """_cleanup_process returns the diagnostic for a stuck group and returns
    None for an already-exited process, without raising in either case."""
    stuck_diagnostic = pcap_sandbox._cleanup_process(_StuckProcess())
    assert stuck_diagnostic is not None
    assert "could not be confirmed" in str(stuck_diagnostic)

    class ExitedProcess:
        pid = 2**28
        stdout = None
        stderr = None

        def poll(self):
            return 0

    assert pcap_sandbox._cleanup_process(ExitedProcess()) is None


def test_timeout_keeps_primary_error_when_group_termination_unconfirmed(
    tmp_path, monkeypatch
):
    """Wiring test: on the timeout path the OfflineCaptureTimeout stays the
    primary error and the unconfirmed-termination diagnostic is attached as
    its cause. The real kill still runs so nothing leaks; only the returned
    diagnostic is simulated, because a live kernel cannot be made to survive
    two SIGKILL passes."""
    diagnostic = pcap_sandbox.OfflineCaptureUnavailable(
        "the parser process group termination could not be confirmed"
    )
    real_stop = pcap_sandbox._stop_process_group
    seen = {"calls": 0}

    def stop_and_simulate_unconfirmed(process):
        seen["calls"] += 1
        real_stop(process)  # kill the group for real; nothing survives
        return diagnostic

    monkeypatch.setattr(pcap_sandbox, "_stop_process_group", stop_and_simulate_unconfirmed)
    with pytest.raises(pcap_sandbox.OfflineCaptureTimeout) as excinfo:
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            timeout_seconds=0.5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
        )
    assert "wall-clock limit" in str(excinfo.value)
    assert excinfo.value.__cause__ is diagnostic
    assert seen["calls"] >= 1


def test_bounded_process_rejects_stdout_overflow(tmp_path):
    with pytest.raises(pcap_sandbox.OfflineCaptureOutputLimit):
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "import sys; sys.stdout.write('x' * 8192)"],
            timeout_seconds=2,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
        )


def test_consume_process_pipe_rejects_a_selector_entry_without_a_file_object():
    """A bare descriptor cannot be the registered parser pipe (fail-closed guard)."""
    key = selectors.SelectorKey(
        fileobj=17, fd=17, events=selectors.EVENT_READ, data="stdout"
    )
    with pytest.raises(
        pcap_sandbox.OfflineCaptureParserError, match="not a file object"
    ):
        pcap_sandbox._consume_process_pipe(
            key,
            selectors.DefaultSelector(),
            bytearray(),
            bytearray(),
            stdout_limit=8,
            stderr_limit=8,
        )


def test_prlimit_version_probe_records_installed_util_linux_version(monkeypatch):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._prlimit = Path("/usr/bin/prlimit")
    monkeypatch.setattr(
        pcap_sandbox,
        "_run_bounded_process",
        lambda *_args, **_kwargs: pcap_sandbox._ProcessOutput(
            returncode=0,
            stdout=b"prlimit from util-linux 2.40\n",
            stderr=b"",
            stderr_truncated=False,
        ),
    )
    assert sandbox._probe_prlimit_version() == "prlimit from util-linux 2.40"


def test_prlimit_version_probe_fails_closed_on_nonzero_exit(monkeypatch):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._prlimit = Path("/usr/bin/prlimit")
    monkeypatch.setattr(
        pcap_sandbox,
        "_run_bounded_process",
        lambda *_args, **_kwargs: pcap_sandbox._ProcessOutput(
            returncode=1,
            stdout=b"",
            stderr=b"failure",
            stderr_truncated=False,
        ),
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable, match="prlimit version"):
        sandbox._probe_prlimit_version()


def test_parse_capture_uses_only_fixed_offline_read_only_tshark_arguments(
    tmp_path, monkeypatch
):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._tshark = Path("/usr/bin/tshark")
    sandbox._bwrap = Path("/usr/bin/bwrap")
    sandbox._prlimit = Path("/usr/bin/prlimit")
    sandbox._true = Path("/usr/bin/true")
    monkeypatch.setattr(
        sandbox,
        "probe",
        lambda: pcap_sandbox.CaptureSandboxStatus(
            True,
            "sandbox_available",
            bubblewrap_version="bubblewrap 0.9",
            prlimit_version="prlimit from util-linux 2.40",
            tshark_version="TShark (Wireshark) 4.4",
            network_isolated=True,
            user_namespace_required=True,
            capabilities_dropped=True,
            input_read_only=True,
            cgroup_v2_enforced=True,
            memory_limit_bytes=pcap_sandbox.MAX_PARSER_CGROUP_MEMORY_BYTES,
            memory_swap_limit_bytes=pcap_sandbox.MAX_PARSER_CGROUP_SWAP_BYTES,
            task_limit_count=pcap_sandbox.MAX_PARSER_CGROUP_TASKS,
        ),
    )
    seen = {}

    def fake_run(argv, **kwargs):
        seen["argv"] = argv
        staged_directory = kwargs["staged_directory"]
        staged_file = staged_directory / "capture.pcapng"
        seen["staged_file_exists"] = staged_file.is_file()
        seen["staged_file_mode"] = stat.S_IMODE(staged_file.stat().st_mode)
        return pcap_sandbox._ProcessOutput(
            returncode=0,
            stdout=_tsv(_packet_row(1)),
            stderr=b"",
            stderr_truncated=False,
        )

    monkeypatch.setattr(sandbox, "_run_inside_sandbox", fake_run)
    capture = tmp_path / "fixture.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    file_stat = capture.stat()

    result = sandbox.parse_capture(
        capture,
        expected_file_identity=(file_stat.st_dev, file_stat.st_ino),
        max_packets=20,
    )

    argv = seen["argv"]
    assert argv[0] == "/usr/bin/tshark"
    assert argv[1:4] == ["-r", "/input/capture.pcapng", "-n"]
    assert argv[argv.index("-c") + 1] == "21"
    assert "-i" not in argv
    assert "-w" not in argv
    assert "-x" not in argv
    assert "data.data" not in argv
    assert "separator=/t" in argv
    assert "escape=y" in argv
    assert "aggregator=," in argv
    assert "occurrence=a" in argv
    assert all(field in argv for field in pcap_sandbox.TSHARK_FIELDS)
    assert seen["staged_file_exists"] is True
    assert seen["staged_file_mode"] == 0o400
    assert result.status == "complete"
    assert result.complete is True
    assert result.packets_emitted == 1
    assert result.parser_version == "TShark (Wireshark) 4.4"
    assert result.sandbox_version == "bubblewrap 0.9"
    assert result.capture_sha256 == hashlib.sha256(capture.read_bytes()).hexdigest()


def test_analyze_capture_combines_parser_provenance_and_flow_results(tmp_path, monkeypatch):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    packets, truncated = pcap_sandbox.OfflinePcapSandbox._parse_fields(
        _tsv(_packet_row(1)), max_packets=10
    )
    assert truncated is False
    parser_result = pcap_sandbox.OfflineCaptureResult(
        status="complete",
        capture_sha256="a" * 64,
        capture_size_bytes=36,
        parser="tshark_offline_fields",
        parser_version="TShark 4.4",
        sandbox_version="bubblewrap 0.9",
        prlimit_version="prlimit from util-linux 2.40",
        sandbox_network_isolated=True,
        sandbox_user_namespace_required=True,
        sandbox_capabilities_dropped=True,
        sandbox_input_read_only=True,
        sandbox_address_space_limit_bytes=512 * 1024 * 1024,
        sandbox_cpu_limit_seconds=16,
        sandbox_wall_limit_seconds=15.0,
        fields_version="cds.pcap.fields/1",
        packets=packets,
        packets_emitted=len(packets),
        packet_limit=10,
        truncation_causes=(),
        complete=True,
        cgroup_v2_enforced=True,
        memory_limit_bytes=pcap_sandbox.MAX_PARSER_CGROUP_MEMORY_BYTES,
        memory_swap_limit_bytes=pcap_sandbox.MAX_PARSER_CGROUP_SWAP_BYTES,
        task_limit_count=pcap_sandbox.MAX_PARSER_CGROUP_TASKS,
    )
    seen = {}

    def fake_parse(path, **kwargs):
        seen["path"] = path
        seen["kwargs"] = kwargs
        return parser_result

    monkeypatch.setattr(sandbox, "parse_capture", fake_parse)
    result = sandbox.analyze_capture(
        "workspace/capture.pcap", max_packets=10, max_flows=5
    )

    assert seen["path"] == "workspace/capture.pcap"
    assert seen["kwargs"]["max_packets"] == 10
    assert result.complete is True
    assert result.truncation_causes == ()
    assert result.parser_result.capture_sha256 == "a" * 64
    assert result.flow_result.flows_emitted == 1
    assert result.flow_result.packets_aggregated == 1
    document = result.to_document()
    assert document["schema"] == "cds.pcap.analysis/1"
    assert document["source"]["sha256"] == "a" * 64
    assert document["sandbox"]["network_isolated"] is True
    assert document["sandbox"]["resource_limiter_version"] == "prlimit from util-linux 2.40"
    assert document["sandbox"]["input_read_only"] is True
    assert document["sandbox"]["address_space_limit_bytes"] == 512 * 1024 * 1024
    assert document["sandbox"]["cpu_limit_seconds"] == 16
    assert document["sandbox"]["wall_limit_seconds"] == 15.0
    assert document["sandbox"]["id"] == "bubblewrap+prlimit+cgroupv2"
    assert document["sandbox"]["cgroup_v2_enforced"] is True
    assert document["sandbox"]["memory_limit_bytes"] == 512 * 1024 * 1024
    assert document["sandbox"]["memory_swap_limit_bytes"] == 0
    assert document["sandbox"]["task_limit_count"] == 64
    assert document["completeness"]["complete"] is True
    assert len(document["packets"]) == 1
    assert len(document["flows"]) == 1
    jsonschema = pytest.importorskip("jsonschema")
    schema_path = Path(__file__).resolve().parents[1] / "schemas" / "cds.pcap-analysis-1.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    errors = list(jsonschema.Draft202012Validator(schema).iter_errors(document))
    assert not errors, "; ".join(
        f"{list(error.absolute_path)}: {error.message}" for error in errors[:8]
    )


def test_analyze_capture_propagates_parser_and_flow_truncation(tmp_path, monkeypatch):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    packets, _ = pcap_sandbox.OfflinePcapSandbox._parse_fields(
        _tsv(
            _packet_row(1),
            _packet_row(2, ip_src="192.0.2.30", ip_dst="192.0.2.40", tcp_src="503", tcp_dst="41001"),
        ),
        max_packets=10,
    )
    parser_result = pcap_sandbox.OfflineCaptureResult(
        status="truncated",
        capture_sha256="b" * 64,
        capture_size_bytes=72,
        parser="tshark_offline_fields",
        parser_version="TShark 4.4",
        sandbox_version="bubblewrap 0.9",
        prlimit_version="prlimit from util-linux 2.40",
        sandbox_network_isolated=True,
        sandbox_user_namespace_required=True,
        sandbox_capabilities_dropped=True,
        sandbox_input_read_only=True,
        sandbox_address_space_limit_bytes=512 * 1024 * 1024,
        sandbox_cpu_limit_seconds=16,
        sandbox_wall_limit_seconds=15.0,
        fields_version="cds.pcap.fields/1",
        packets=packets,
        packets_emitted=len(packets),
        packet_limit=10,
        truncation_causes=("packet_limit_exceeded",),
        complete=False,
        cgroup_v2_enforced=True,
        memory_limit_bytes=pcap_sandbox.MAX_PARSER_CGROUP_MEMORY_BYTES,
        memory_swap_limit_bytes=pcap_sandbox.MAX_PARSER_CGROUP_SWAP_BYTES,
        task_limit_count=pcap_sandbox.MAX_PARSER_CGROUP_TASKS,
    )
    monkeypatch.setattr(sandbox, "parse_capture", lambda *_args, **_kwargs: parser_result)

    result = sandbox.analyze_capture("capture.pcap", max_packets=10, max_flows=1)
    assert result.complete is False
    assert result.truncation_causes == (
        "packet_limit_exceeded",
        "flow_limit_exceeded",
    )
    assert result.parser_result.complete is False
    assert result.flow_result.complete is False


def test_analyze_capture_rejects_invalid_flow_budget_before_parser_start(monkeypatch):
    from engine.ingest.pcap_flows import FlowAggregationError

    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    monkeypatch.setattr(
        sandbox,
        "parse_capture",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            AssertionError("parser must not start for an invalid flow budget")
        ),
    )
    with pytest.raises(FlowAggregationError, match="max_flows"):
        sandbox.analyze_capture("capture.pcap", max_flows=0)


def test_pcap_sandbox_primitive_does_not_enable_ingestion_or_mcp_format():
    from engine.ingest.evidence import EVIDENCE_CAPABILITY_REGISTRY, SUPPORTED_FORMATS

    pcap_entry = next(
        entry for entry in EVIDENCE_CAPABILITY_REGISTRY
        if entry["format"] == "pcap-pcapng"
    )
    assert pcap_entry["status"] == "not_implemented"
    assert "pcap-pcapng" not in SUPPORTED_FORMATS


def test_probe_fails_closed_when_bubblewrap_is_missing(monkeypatch):
    monkeypatch.setattr(pcap_sandbox.platform, "system", lambda: "Linux")
    monkeypatch.setattr(pcap_sandbox, "_resolve_system_executable", lambda _name: None)
    status = pcap_sandbox.OfflinePcapSandbox().probe()
    assert status.available is False
    assert status.reason == "Bubblewrap is not installed"
    assert status.network_isolated is False


def _fake_cgroup_root(root: Path) -> Path:
    delegated = root / "delegated-cgroup"
    delegated.mkdir()
    (delegated / "cgroup.controllers").write_text("memory pids", encoding="ascii")
    (delegated / "cgroup.subtree_control").write_text("memory pids", encoding="ascii")
    return delegated


def test_cgroup_root_requires_delegated_memory_and_pids_controllers(tmp_path, monkeypatch):
    delegated = _fake_cgroup_root(tmp_path)
    monkeypatch.setattr(pcap_sandbox, "_find_cgroup2_mount", lambda _path: tmp_path)
    assert pcap_sandbox._validate_cgroup_v2_root(delegated) == delegated

    (delegated / "cgroup.subtree_control").write_text("memory", encoding="ascii")
    with pytest.raises(
        pcap_sandbox.OfflineCaptureUnavailable,
        match="must expose and enable memory and pids",
    ):
        pcap_sandbox._validate_cgroup_v2_root(delegated)


def test_cgroup_root_rejects_non_cgroup2_paths(tmp_path, monkeypatch):
    delegated = _fake_cgroup_root(tmp_path)
    monkeypatch.setattr(pcap_sandbox, "_find_cgroup2_mount", lambda _path: None)
    with pytest.raises(
        pcap_sandbox.OfflineCaptureUnavailable,
        match="not on a cgroup v2 mount",
    ):
        pcap_sandbox._validate_cgroup_v2_root(delegated)


def test_bounded_process_proves_membership_service_side(tmp_path, monkeypatch):
    """The launcher writes its PID and the service proves membership by
    reading cgroup.procs back; the guest then runs inside the job."""
    job_path = tmp_path / "job"
    job_path.mkdir()
    procs_file = job_path / "cgroup.procs"
    procs_file.write_text("", encoding="ascii")

    class FakeJob:
        path = job_path
        closed = False

        def close(self):
            self.closed = True

    job = FakeJob()
    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: job),
    )
    result = pcap_sandbox._run_bounded_process(
        [sys.executable, "-c", "print('cgroup-launch-ok')"],
        timeout_seconds=5,
        stdout_limit=1024,
        stderr_limit=1024,
        cwd=tmp_path,
        cgroup_root=tmp_path,
    )
    assert result.returncode == 0
    assert result.stdout == b"cgroup-launch-ok\n"
    assert procs_file.read_text(encoding="ascii").strip().isdigit()
    assert job.closed is True


def test_bounded_process_fails_closed_without_observed_membership(tmp_path, monkeypatch):
    """If the launcher PID never appears in cgroup.procs, the run fails closed.

    The stubbed launcher exits with the shim's reserved join-failure code
    125 — the only way the real launcher can complete without its PID write
    having succeeded. A completed exit outside {125, 126} proves the join
    write happened and is accepted instead (see the fast-guest test below)."""
    job_path = tmp_path / "job"
    job_path.mkdir()
    (job_path / "cgroup.procs").write_text("", encoding="ascii")

    class FakeJob:
        path = job_path
        closed = 0

        def close(self):
            self.closed += 1

    job = FakeJob()
    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: job),
    )
    # Bypass the real shim with a launcher that fails its join exactly like
    # the trusted one does: nothing is ever written into the fake job, so
    # the service-side membership proof must fail closed.
    monkeypatch.setattr(
        pcap_sandbox,
        "_with_cgroup_launcher",
        lambda command, _job: [sys.executable, "-I", "-c", "import sys; sys.exit(125)"],
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable, match="did not appear"):
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "print('must-never-run')"],
            timeout_seconds=5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    # A failed membership proof must not leak the job directory either: the
    # run is destroyed AND the cgroup job is closed (exactly once).
    assert job.closed == 1


def test_bounded_process_closes_job_when_popen_fails(tmp_path, monkeypatch):
    """A Popen failure must not leak the created cgroup job."""
    job_path = tmp_path / "job"
    job_path.mkdir()

    class FakeJob:
        path = job_path
        closed = 0

        def close(self):
            self.closed += 1

    job = FakeJob()
    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: job),
    )

    def failing_popen(*args, **kwargs):
        raise OSError(12, "cannot allocate memory")

    monkeypatch.setattr(pcap_sandbox.subprocess, "Popen", failing_popen)
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable, match="could not be started"):
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "print('never')"],
            timeout_seconds=5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    # The job is closed exactly once on the Popen-failure path (no leak, no
    # double close) and the launch failure is the only reported error.
    assert job.closed == 1


def test_bounded_process_launch_failure_with_cleanup_failure_keeps_original_error(
    tmp_path, monkeypatch
):
    """Unit test (simulated close failure with a stub): when the process
    launch fails AND the cgroup job close fails, the launch error stays the
    primary failure and the cleanup failure is attached as its cause - it is
    never discarded and no success is reported."""
    job_path = tmp_path / "job"
    job_path.mkdir()

    class FailingCloseJob:
        path = job_path
        close_calls = 0

        def close(self):
            self.close_calls += 1
            raise pcap_sandbox.OfflineCaptureUnavailable("simulated cleanup failure")

    job = FailingCloseJob()
    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: job),
    )

    def failing_popen(*args, **kwargs):
        raise OSError(12, "cannot allocate memory")

    monkeypatch.setattr(pcap_sandbox.subprocess, "Popen", failing_popen)
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable) as excinfo:
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "print('never')"],
            timeout_seconds=5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    assert str(excinfo.value).count("could not be started") == 1
    assert excinfo.value.__cause__ is not None
    assert "simulated cleanup failure" in str(excinfo.value.__cause__)
    secondaries = excinfo.value.secondary_failures
    assert len(secondaries) == 1
    assert "simulated cleanup failure" in str(secondaries[0])
    assert job.close_calls == 1


def test_bounded_process_membership_failure_with_cleanup_failure_keeps_original_error(
    tmp_path, monkeypatch
):
    """Unit test (simulated close failure with a stub): when the
    service-side membership proof fails AND the cgroup job close fails, the
    membership error stays the primary failure and the cleanup failure is
    attached as its cause, exactly once, without duplicating the original
    error."""
    job_path = tmp_path / "job"
    job_path.mkdir()
    (job_path / "cgroup.procs").write_text("", encoding="ascii")

    class FailingCloseJob:
        path = job_path
        close_calls = 0

        def close(self):
            self.close_calls += 1
            raise pcap_sandbox.OfflineCaptureUnavailable("simulated cleanup failure")

    job = FailingCloseJob()
    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: job),
    )
    # The stubbed launcher fails its join exactly like the trusted shim
    # does (reserved exit code 125), so the service-side membership proof
    # fails closed and the close failure must be recorded on that error.
    monkeypatch.setattr(
        pcap_sandbox,
        "_with_cgroup_launcher",
        lambda command, _job: [sys.executable, "-I", "-c", "import sys; sys.exit(125)"],
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable) as excinfo:
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "print('must-never-run')"],
            timeout_seconds=5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    assert str(excinfo.value).count("did not appear") == 1
    assert excinfo.value.__cause__ is not None
    assert "simulated cleanup failure" in str(excinfo.value.__cause__)
    secondaries = excinfo.value.secondary_failures
    assert len(secondaries) == 1
    assert "simulated cleanup failure" in str(secondaries[0])
    assert job.close_calls == 1


def test_bounded_process_child_failure_with_cleanup_failure_keeps_original_error(
    tmp_path, monkeypatch
):
    """Unit test (simulated close failure, real failing child): a process
    that fails at runtime (launcher hand-over exit code 125) while the cgroup
    job close also fails keeps the process failure as the primary error with
    the cleanup failure as its cause."""
    job_path = tmp_path / "job"
    job_path.mkdir()

    class FailingCloseJob:
        path = job_path

        def close(self):
            raise pcap_sandbox.OfflineCaptureUnavailable("simulated cleanup failure")

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: FailingCloseJob()),
    )
    monkeypatch.setattr(
        pcap_sandbox,
        "_await_job_membership",
        lambda _job, _process: None,
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable) as excinfo:
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "raise SystemExit(125)"],
            timeout_seconds=5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    assert str(excinfo.value).count("hand the sandbox over") == 1
    assert excinfo.value.__cause__ is not None
    assert "simulated cleanup failure" in str(excinfo.value.__cause__)
    secondaries = excinfo.value.secondary_failures
    assert len(secondaries) == 1
    assert "simulated cleanup failure" in str(secondaries[0])


def test_successful_parse_is_destroyed_when_job_cleanup_cannot_be_proven(
    tmp_path, monkeypatch
):
    """A parse that produced valid output must not return a result when the
    cgroup job cleanup cannot be proven: the cleanup failure surfaces as the
    error and no partial success is reported (fail closed)."""
    job_path = tmp_path / "job"
    job_path.mkdir()

    class FailingCloseJob:
        path = job_path

        def close(self):
            raise pcap_sandbox.OfflineCaptureUnavailable("simulated cleanup failure")

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: FailingCloseJob()),
    )
    monkeypatch.setattr(
        pcap_sandbox,
        "_with_cgroup_launcher",
        lambda command, _job: list(command),
    )
    monkeypatch.setattr(
        pcap_sandbox,
        "_await_job_membership",
        lambda _job, _process: None,
    )
    with pytest.raises(
        pcap_sandbox.OfflineCaptureUnavailable, match="simulated cleanup failure"
    ) as excinfo:
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "print('cgroup-launch-ok')"],
            timeout_seconds=5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    # The error that surfaces is exactly the close failure, with no
    # fabricated aggregate of its own.
    assert excinfo.value.secondary_failures == ()


def test_cgroup_close_failure_keeps_job_directory_and_stays_unclosed(tmp_path, monkeypatch):
    """A close() that cannot remove the job directory must not claim success:
    it raises, the job stays marked open and the directory survives until a
    later close actually removes it."""
    job_path = tmp_path / "job"
    job_path.mkdir()
    (job_path / "cgroup.events").write_text("populated 0\nfrozen 0\n", encoding="ascii")
    # These tests simulate a job the operation itself created: mark ownership
    # explicitly (close() refuses directories the invocation did not create).
    job = pcap_sandbox._CgroupV2Job(job_path, created_here=True)
    real_rmdir = Path.rmdir
    attempts = {"count": 0}

    def flaky_rmdir(path):
        attempts["count"] += 1
        if attempts["count"] == 1:
            raise OSError(39, "directory not empty")
        # Emulate the kernel: removing a cgroup directory deletes its
        # pseudo-files automatically (a tmpfs directory needs this by hand).
        for child in path.iterdir():
            child.unlink()
        real_rmdir(path)

    monkeypatch.setattr(Path, "rmdir", flaky_rmdir)
    with pytest.raises(
        pcap_sandbox.OfflineCaptureUnavailable,
        match="could not be cleaned up safely",
    ):
        job.close()
    # No success is declared while the directory still exists.
    assert job._closed is False
    assert job_path.exists()
    # Once the fault clears, the same close finishes the cleanup for real.
    job.close()
    assert job._closed is True
    assert not job_path.exists()
    assert attempts["count"] == 2


def test_cgroup_launcher_isolated_from_site_and_executes_fixed_argv():
    launcher = pcap_sandbox._CGROUP_JOIN_AND_EXEC
    assert "os.getpid()" in launcher
    assert "os.execv(sys.argv[2],sys.argv[2:])" in launcher
    # Membership is proven service-side via cgroup.procs; the shim must not
    # attempt a /proc/self/cgroup path comparison (hierarchy-relative paths
    # can never match filesystem mount paths).
    assert "/proc/self/cgroup" not in launcher
    assert "cgroup.procs" not in launcher.split("sys.argv[1]")[0]
    assert "raise SystemExit(126)" in launcher
    assert "shell" not in launcher


def test_sandbox_command_disables_dynamic_plugins_and_extcap(monkeypatch):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._bwrap = Path("/usr/bin/bwrap")
    sandbox._prlimit = Path("/usr/bin/prlimit")
    sandbox._tshark = Path("/usr/bin/tshark")
    sandbox._true = Path("/usr/bin/true")
    monkeypatch.setattr(sandbox, "_system_mounts", lambda: [("/usr", "/usr")])

    command = sandbox._sandbox_command(["/usr/bin/tshark", "--version"], staged_directory=None)

    for variable in ("WIRESHARK_PLUGIN_DIR", "WIRESHARK_PLUGIN_PATH", "WIRESHARK_EXTCAP_DIR"):
        assert ["--setenv", variable, "/nonexistent"] in [
            command[index : index + 3] for index in range(len(command) - 2)
        ]


def test_bounded_process_maps_launcher_handover_failure_to_unavailable(tmp_path, monkeypatch):
    """Exit codes 125/126 with a cgroup job mean the launcher never exec'd."""
    job_path = tmp_path / "job"
    job_path.mkdir()

    class FakeJob:
        path = job_path
        closed = False

        def close(self):
            self.closed = True

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: FakeJob()),
    )
    # Membership proof is irrelevant here: the fake child itself exits with
    # the reserved launcher codes, which must map to unavailability.
    monkeypatch.setattr(
        pcap_sandbox,
        "_await_job_membership",
        lambda _job, _process: None,
    )
    for exit_code in (125, 126):
        with pytest.raises(
            pcap_sandbox.OfflineCaptureUnavailable, match="hand the sandbox over"
        ):
            pcap_sandbox._run_bounded_process(
                [sys.executable, "-c", f"raise SystemExit({exit_code})"],
                timeout_seconds=5,
                stdout_limit=1024,
                stderr_limit=1024,
                cwd=tmp_path,
                cgroup_root=tmp_path,
            )


def test_parse_capture_parser_error_carries_bounded_stderr_detail(tmp_path, monkeypatch):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._tshark = Path("/usr/bin/tshark")
    sandbox._bwrap = Path("/usr/bin/bwrap")
    sandbox._prlimit = Path("/usr/bin/prlimit")
    sandbox._true = Path("/usr/bin/true")
    monkeypatch.setattr(
        sandbox,
        "probe",
        lambda: pcap_sandbox.CaptureSandboxStatus(True, "sandbox_available"),
    )

    def failing_run(argv, **kwargs):
        return pcap_sandbox._ProcessOutput(
            returncode=2,
            stdout=b"",
            stderr=b"tshark: The file appears to have been cut short\n" + b"pad\n" * 400,
            stderr_truncated=True,
        )

    monkeypatch.setattr(sandbox, "_run_inside_sandbox", failing_run)
    capture = tmp_path / "fixture.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    with pytest.raises(pcap_sandbox.OfflineCaptureParserError, match="cut short") as excinfo:
        sandbox.parse_capture(capture, expected_file_identity=None)
    message = str(excinfo.value)
    assert len(message) < 400  # detail stays bounded in the exception text
    # stderr_truncated is now consumed: the diagnostic must admit that the
    # retained stderr preview is incomplete instead of implying full stderr.
    assert "truncated" in message


def test_parse_capture_parser_error_does_not_mark_untruncated_stderr(tmp_path, monkeypatch):
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._tshark = Path("/usr/bin/tshark")
    sandbox._bwrap = Path("/usr/bin/bwrap")
    sandbox._prlimit = Path("/usr/bin/prlimit")
    sandbox._true = Path("/usr/bin/true")
    monkeypatch.setattr(
        sandbox,
        "probe",
        lambda: pcap_sandbox.CaptureSandboxStatus(True, "sandbox_available"),
    )

    def failing_run(argv, **kwargs):
        return pcap_sandbox._ProcessOutput(
            returncode=2,
            stdout=b"",
            stderr=b"tshark: The file appears to have been cut short",
            stderr_truncated=False,
        )

    monkeypatch.setattr(sandbox, "_run_inside_sandbox", failing_run)
    capture = tmp_path / "fixture.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    with pytest.raises(pcap_sandbox.OfflineCaptureParserError) as excinfo:
        sandbox.parse_capture(capture, expected_file_identity=None)
    assert "truncated" not in str(excinfo.value)


def test_cgroup_job_cleanup_kills_remaining_tasks_and_removes_job(tmp_path, monkeypatch):
    job_path = tmp_path / "job"
    job_path.mkdir()
    (job_path / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (job_path / "cgroup.kill").write_text("", encoding="ascii")
    # These tests simulate a job the operation itself created: mark ownership
    # explicitly (close() refuses directories the invocation did not create).
    job = pcap_sandbox._CgroupV2Job(job_path, created_here=True)
    killed = []

    def fake_write(path, value):
        killed.append((path.name, value))
        (job_path / "cgroup.events").write_text(
            "populated 0\nfrozen 0\n", encoding="ascii"
        )

    real_rmdir = Path.rmdir

    def fake_rmdir(path):
        if path == job_path:
            for child in path.iterdir():
                child.unlink()
        real_rmdir(path)

    monkeypatch.setattr(pcap_sandbox._CgroupV2Job, "_write_control", staticmethod(fake_write))
    monkeypatch.setattr(Path, "rmdir", fake_rmdir)
    job.close()

    assert killed == [("cgroup.kill", "1")]
    assert job_path.exists() is False
    assert job._closed is True


def test_probe_fails_closed_when_delegated_cgroup_root_is_missing(monkeypatch):
    monkeypatch.setattr(pcap_sandbox.platform, "system", lambda: "Linux")
    monkeypatch.delenv(pcap_sandbox.PARSER_CGROUP_ROOT_ENV, raising=False)
    monkeypatch.setattr(
        pcap_sandbox,
        "_resolve_system_executable",
        lambda name: Path("/usr/bin") / name,
    )
    sandbox = pcap_sandbox.OfflinePcapSandbox()
    status = sandbox.probe()

    assert status.available is False
    assert "delegated cgroup v2 root is not configured" in status.reason
    assert status.cgroup_v2_enforced is False


def test_cgroup_job_applies_memory_swap_and_task_limits_before_launch(
    tmp_path, monkeypatch
):
    delegated = _fake_cgroup_root(tmp_path)
    monkeypatch.setattr(pcap_sandbox, "_find_cgroup2_mount", lambda _path: tmp_path)
    real_mkdir = Path.mkdir
    real_rmdir = Path.rmdir

    def fake_mkdir(path, mode=0o777, parents=False, exist_ok=False):
        result = real_mkdir(path, mode=mode, parents=parents, exist_ok=exist_ok)
        if path.parent == delegated:
            for name in (
                "memory.max",
                "memory.swap.max",
                "pids.max",
                "memory.oom.group",
                "cgroup.procs",
                "cgroup.kill",
            ):
                (path / name).write_text("", encoding="ascii")
            (path / "cgroup.events").write_text(
                "populated 0\nfrozen 0\n", encoding="ascii"
            )
        return result

    def fake_rmdir(path):
        if path.parent == delegated:
            for child in path.iterdir():
                child.unlink()
        real_rmdir(path)

    monkeypatch.setattr(Path, "mkdir", fake_mkdir)
    monkeypatch.setattr(Path, "rmdir", fake_rmdir)
    job = pcap_sandbox._CgroupV2Job.create(delegated)

    assert (job.path / "memory.max").read_text(encoding="ascii") == "536870912"
    assert (job.path / "memory.swap.max").read_text(encoding="ascii") == "0"
    assert (job.path / "pids.max").read_text(encoding="ascii") == "64"
    assert (job.path / "memory.oom.group").read_text(encoding="ascii") == "1"

    job.close()
    assert job.path.exists() is False


def test_cgroup_root_cannot_be_the_cgroup_mount_root(tmp_path, monkeypatch):
    (tmp_path / "cgroup.controllers").write_text("memory pids", encoding="ascii")
    (tmp_path / "cgroup.subtree_control").write_text("memory pids", encoding="ascii")
    monkeypatch.setattr(pcap_sandbox, "_find_cgroup2_mount", lambda _path: tmp_path)

    with pytest.raises(
        pcap_sandbox.OfflineCaptureUnavailable,
        match="mount root itself cannot be used",
    ):
        pcap_sandbox._validate_cgroup_v2_root(tmp_path)


def test_bounded_process_preserves_timeout_when_cleanup_fails(tmp_path, monkeypatch):
    """A failed cgroup cleanup never masks the real diagnosis.

    The body raised OfflineCaptureTimeout; the cleanup failure is attached as
    the cause instead of replacing the timeout, and no success is invented.
    """
    job_path = tmp_path / "job"
    job_path.mkdir()

    class FailingCloseJob:
        path = job_path

        def close(self):
            raise pcap_sandbox.OfflineCaptureUnavailable("simulated cleanup failure")

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: FailingCloseJob()),
    )
    # Bypass the real launcher construction and membership proof: this unit
    # test exercises the timeout-vs-cleanup interaction, not membership.
    monkeypatch.setattr(
        pcap_sandbox,
        "_with_cgroup_launcher",
        lambda command, _job: list(command),
    )
    monkeypatch.setattr(
        pcap_sandbox,
        "_await_job_membership",
        lambda _job, _process: None,
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureTimeout) as excinfo:
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout_seconds=1,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    assert excinfo.value.__cause__ is not None
    assert "simulated cleanup failure" in str(excinfo.value.__cause__)
    secondaries = excinfo.value.secondary_failures
    assert len(secondaries) == 1
    assert "simulated cleanup failure" in str(secondaries[0])


def test_parse_capture_rejects_staged_capture_altered_before_run(tmp_path, monkeypatch):
    """A staged capture altered after staging must never reach the sandbox."""
    sandbox = object.__new__(pcap_sandbox.OfflinePcapSandbox)
    sandbox._tshark = Path("/usr/bin/tshark")
    sandbox._bwrap = Path("/usr/bin/bwrap")
    sandbox._prlimit = Path("/usr/bin/prlimit")
    sandbox._true = Path("/usr/bin/true")
    sandbox._cgroup_root = None
    monkeypatch.setattr(
        sandbox,
        "probe",
        lambda: pcap_sandbox.CaptureSandboxStatus(True, "sandbox_available"),
    )

    real_stage = pcap_sandbox.OfflinePcapSandbox._stage_capture

    def tampering_stage(capture_path, staging_directory, *, expected_file_identity):
        digest, size = real_stage(
            capture_path,
            staging_directory,
            expected_file_identity=expected_file_identity,
        )
        staged = staging_directory / "capture.pcapng"
        staged.chmod(0o600)
        with open(staged, "ab") as handle:
            handle.write(b"tampered-after-staging")
        staged.chmod(0o400)
        return digest, size

    monkeypatch.setattr(sandbox, "_stage_capture", tampering_stage)

    def forbidden_run(*_args, **_kwargs):
        raise AssertionError("the sandbox must not run after staged tampering")

    monkeypatch.setattr(sandbox, "_run_inside_sandbox", forbidden_run)

    capture = tmp_path / "input.pcap"
    capture.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\x00" * 32)
    with pytest.raises(pcap_sandbox.OfflineCaptureRejected, match="altered before the sandbox run"):
        sandbox.parse_capture(capture, expected_file_identity=None)


# ---------------------------------------------------------------------------
# _CgroupV2Job.create() ownership and residual-path diagnostics (2026-11-23)
# ---------------------------------------------------------------------------


def _kernelish_job_root(tmp_path, monkeypatch, *, populated: str = "0") -> Path:
    """Fake delegated root whose newly created job directories expose
    kernel-style pseudo-files so create() can complete its full verification
    (the tmpfs stand-in for cgroup pseudo-files; the patched rmdir removes
    them by hand, the way the kernel removes a cgroup directory's contents).
    ``populated`` seeds the cgroup.events read-back for the job directory."""
    delegated = _fake_cgroup_root(tmp_path)
    monkeypatch.setattr(pcap_sandbox, "_find_cgroup2_mount", lambda _path: tmp_path)
    real_mkdir = Path.mkdir
    real_rmdir = Path.rmdir

    def fake_mkdir(path, mode=0o777, parents=False, exist_ok=False):
        result = real_mkdir(path, mode=mode, parents=parents, exist_ok=exist_ok)
        if path.parent == delegated:
            for name in (
                "memory.max",
                "memory.swap.max",
                "pids.max",
                "memory.oom.group",
                "cgroup.procs",
                "cgroup.kill",
            ):
                (path / name).write_text("", encoding="ascii")
            (path / "cgroup.events").write_text(
                f"populated {populated}\nfrozen 0\n", encoding="ascii"
            )
        return result

    def fake_rmdir(path):
        if path.parent == delegated:
            for child in path.iterdir():
                child.unlink()
        real_rmdir(path)

    monkeypatch.setattr(Path, "mkdir", fake_mkdir)
    monkeypatch.setattr(Path, "rmdir", fake_rmdir)
    return delegated


def test_cgroup_job_create_success_marks_ownership_and_proves_limits(tmp_path, monkeypatch):
    """Full setup over a fake delegated root: the returned job proves its
    limits were applied and is marked as created by this invocation."""
    delegated = _kernelish_job_root(tmp_path, monkeypatch)
    job = pcap_sandbox._CgroupV2Job.create(delegated)
    assert job.created_here is True
    # Intentional pin of the exact budget values (MAX_PARSER_CGROUP_*): a
    # loud break is wanted if the limits ever change.
    assert (job.path / "memory.max").read_text(encoding="ascii") == "536870912"
    assert (job.path / "memory.swap.max").read_text(encoding="ascii") == "0"
    assert (job.path / "pids.max").read_text(encoding="ascii") == "64"
    assert (job.path / "memory.oom.group").read_text(encoding="ascii") == "1"
    job.close()
    assert job.path.exists() is False


def test_cgroup_job_create_refuses_preexisting_directory_without_touching_it(
    tmp_path, monkeypatch
):
    """A name collision with a directory this invocation did NOT create must
    fail without inspecting, killing or removing the foreign directory: its
    cgroup.kill is never written and its files are never modified."""
    delegated = _fake_cgroup_root(tmp_path)
    monkeypatch.setattr(pcap_sandbox, "_find_cgroup2_mount", lambda _path: tmp_path)
    monkeypatch.setattr(pcap_sandbox.secrets, "token_hex", lambda _size: "collision")
    foreign = delegated / f"htm-pcap-{os.getpid()}-collision"
    foreign.mkdir()
    (foreign / "cgroup.kill").write_text("", encoding="ascii")
    (foreign / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    (foreign / "sentinel").write_text("do-not-touch", encoding="ascii")
    before = sorted(p.name for p in foreign.iterdir())
    # Inspection spy: neither the populated-state reader nor the control
    # writer may ever receive the foreign directory's path.
    touched: list[tuple[str, Path]] = []
    real_populated = pcap_sandbox._CgroupV2Job._populated

    def spy_populated(path):
        touched.append(("populated", path))
        return real_populated(path)

    def spy_write_control(path, value):
        touched.append(("write", path))
        raise AssertionError("no control file may be written for a foreign directory")

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job, "_populated", staticmethod(spy_populated)
    )
    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job, "_write_control", staticmethod(spy_write_control)
    )

    with pytest.raises(
        pcap_sandbox.OfflineCaptureUnavailable, match="already exists"
    ) as excinfo:
        pcap_sandbox._CgroupV2Job.create(delegated)

    assert excinfo.value.secondary_failures == ()
    assert foreign.exists()
    assert (foreign / "cgroup.kill").read_text(encoding="ascii") == ""
    assert (foreign / "cgroup.events").read_text(
        encoding="ascii"
    ) == "populated 1\nfrozen 0\n"
    assert (foreign / "sentinel").read_text(encoding="ascii") == "do-not-touch"
    assert sorted(p.name for p in foreign.iterdir()) == before
    assert sorted(p.name for p in delegated.iterdir()) == [
        "cgroup.controllers",
        "cgroup.subtree_control",
        foreign.name,
    ]
    assert not any(str(foreign) in str(path) for _kind, path in touched)


def test_cgroup_job_create_config_failure_cleans_up_owned_directory(tmp_path, monkeypatch):
    """A control-write failure after mkdir() must clean up the directory this
    invocation created, keep the original error as the primary failure, and
    report no residual when the removal provably succeeded."""
    delegated = _kernelish_job_root(tmp_path, monkeypatch)
    real_write = pcap_sandbox._CgroupV2Job._write_control

    def failing_memory_max_write(path, value):
        if path.name == "memory.max":
            raise OSError(5, "simulated control write failure")
        real_write(path, value)

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "_write_control",
        staticmethod(failing_memory_max_write),
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable) as excinfo:
        pcap_sandbox._CgroupV2Job.create(delegated)
    assert str(excinfo.value).count("could not be created safely") == 1
    assert isinstance(excinfo.value.__cause__, OSError)
    # mkdir() succeeded, so the owned directory was cleaned up: provably
    # gone, no residual diagnostic and no fabricated secondaries.
    assert excinfo.value.secondary_failures == ()
    assert not any(p.name.startswith("htm-pcap-") for p in delegated.iterdir())


def test_cgroup_job_create_does_not_return_job_when_limit_not_applied(tmp_path, monkeypatch):
    """The write succeeds but the kernel read-back disagrees: create() must
    fail (no job instance escapes) and still clean up the directory it
    created."""
    delegated = _kernelish_job_root(tmp_path, monkeypatch)
    real_write = pcap_sandbox._CgroupV2Job._write_control

    def lying_memory_max_write(path, value):
        if path.name == "memory.max":
            path.write_text("999", encoding="ascii")
            return
        real_write(path, value)

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "_write_control",
        staticmethod(lying_memory_max_write),
    )
    with pytest.raises(
        pcap_sandbox.OfflineCaptureUnavailable,
        match="did not apply the requested memory.max",
    ) as excinfo:
        pcap_sandbox._CgroupV2Job.create(delegated)
    assert excinfo.value.secondary_failures == ()
    assert not any(p.name.startswith("htm-pcap-") for p in delegated.iterdir())


def test_cgroup_job_create_cleanup_kill_failure_records_residual_path(tmp_path, monkeypatch):
    """When the owned job holds tasks and the cgroup.kill write fails, the
    create error stays primary, the cleanup failures are recorded on it, and
    the residual path is named WITHOUT claiming the directory was removed."""
    delegated = _kernelish_job_root(tmp_path, monkeypatch, populated="1")
    real_write = pcap_sandbox._CgroupV2Job._write_control

    def failing_config_and_kill(path, value):
        if path.name in ("memory.max", "cgroup.kill"):
            raise OSError(5, "simulated control write failure")
        real_write(path, value)

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "_write_control",
        staticmethod(failing_config_and_kill),
    )

    def refusing_rmdir(path):
        raise OSError(39, "directory not empty")

    monkeypatch.setattr(Path, "rmdir", refusing_rmdir)
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable) as excinfo:
        pcap_sandbox._CgroupV2Job.create(delegated)
    assert str(excinfo.value).count("could not be created safely") == 1
    # Recorded in order: the original write failure, then the cleanup
    # aggregate carrying the kill failure and the refused removal.
    secondaries = excinfo.value.secondary_failures
    assert len(secondaries) == 2
    assert isinstance(secondaries[0], OSError)
    assert excinfo.value.__cause__ is secondaries[0]
    cleanup_diagnostic = secondaries[1]
    assert "may still exist at" in str(cleanup_diagnostic)
    assert str(delegated) in str(cleanup_diagnostic)
    assert len(cleanup_diagnostic.secondary_failures) == 2
    # No success is declared while the directory still exists.
    assert any(p.name.startswith("htm-pcap-") for p in delegated.iterdir())


def test_cgroup_job_create_cleanup_rmdir_failure_records_residual_path(tmp_path, monkeypatch):
    """When the owned job is empty but the removal itself is refused, the
    cleanup failure is recorded with the residual path and the original
    configure error stays primary."""
    delegated = _kernelish_job_root(tmp_path, monkeypatch)
    real_write = pcap_sandbox._CgroupV2Job._write_control

    def failing_memory_max_write(path, value):
        if path.name == "memory.max":
            raise OSError(5, "simulated control write failure")
        real_write(path, value)

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "_write_control",
        staticmethod(failing_memory_max_write),
    )

    def refusing_rmdir(path):
        raise OSError(39, "directory not empty")

    monkeypatch.setattr(Path, "rmdir", refusing_rmdir)
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable) as excinfo:
        pcap_sandbox._CgroupV2Job.create(delegated)
    assert str(excinfo.value).count("could not be created safely") == 1
    secondaries = excinfo.value.secondary_failures
    assert len(secondaries) == 2
    assert isinstance(secondaries[0], OSError)
    assert "may still exist at" in str(secondaries[1])
    assert str(delegated) in str(secondaries[1])
    # Only the refused removal is recorded inside the cleanup aggregate.
    assert len(secondaries[1].secondary_failures) == 1
    assert any(p.name.startswith("htm-pcap-") for p in delegated.iterdir())


def test_cgroup_job_close_refuses_a_directory_it_did_not_create(tmp_path):
    """Ownership guard: a job instance that cannot prove this invocation
    created its directory is never inspected, killed or removed."""
    foreign = tmp_path / "htm-pcap-foreign"
    foreign.mkdir()
    (foreign / "cgroup.kill").write_text("", encoding="ascii")
    (foreign / "cgroup.events").write_text("populated 1\nfrozen 0\n", encoding="ascii")
    job = pcap_sandbox._CgroupV2Job(foreign)  # created_here defaults to False
    with pytest.raises(pcap_sandbox.OfflineCaptureError, match="was not created"):
        job.close()
    assert foreign.exists()
    assert (foreign / "cgroup.kill").read_text(encoding="ascii") == ""
    assert (foreign / "cgroup.events").read_text(
        encoding="ascii"
    ) == "populated 1\nfrozen 0\n"
    assert job._closed is False


# ---------------------------------------------------------------------------
# Multi-failure diagnostics: no secondary cleanup failure may disappear
# (Python 3.10 compatible: secondary_failures attribute + explicit cause
# chain, never an ExceptionGroup)
# ---------------------------------------------------------------------------


def test_membership_failure_with_unconfirmed_termination_records_both(tmp_path, monkeypatch):
    """Launch-phase failure + unconfirmable group termination: the
    membership proof is the only pre-reap failure with a live process (a
    Popen failure leaves no group to terminate). The termination diagnostic
    is simulated at the _stop_process_group seam after the real kill, so the
    membership error stays primary, the diagnostic is recorded on it and the
    job close (which succeeded) leaks nothing."""
    job_path = tmp_path / "job"
    job_path.mkdir()
    (job_path / "cgroup.procs").write_text("", encoding="ascii")

    class FakeJob:
        path = job_path
        closed = 0

        def close(self):
            self.closed += 1

    job = FakeJob()
    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job, "create", classmethod(lambda _cls, _root: job)
    )
    monkeypatch.setattr(
        pcap_sandbox, "_with_cgroup_launcher", lambda command, _job: list(command)
    )
    diagnostic = pcap_sandbox.OfflineCaptureUnavailable(
        "the parser process group termination could not be confirmed"
    )
    # Production fidelity: the diagnostic _stop_process_group returns always
    # carries the real TimeoutExpired as its cause.
    diagnostic.__cause__ = pcap_sandbox.subprocess.TimeoutExpired(cmd="stuck", timeout=2.0)
    real_stop = pcap_sandbox._stop_process_group

    def stop_and_simulate_unconfirmed(process):
        real_stop(process)  # the real kill still runs: nothing survives
        return diagnostic

    monkeypatch.setattr(pcap_sandbox, "_stop_process_group", stop_and_simulate_unconfirmed)
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable) as excinfo:
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout_seconds=5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    assert str(excinfo.value).count("did not appear") == 1
    assert excinfo.value.secondary_failures == (diagnostic,)
    assert excinfo.value.__cause__ is diagnostic
    assert isinstance(diagnostic.__cause__, pcap_sandbox.subprocess.TimeoutExpired)
    assert job.closed == 1


def test_timeout_with_unconfirmed_termination_and_close_failure_records_all(
    tmp_path, monkeypatch
):
    """Timeout + unconfirmable termination (seam-simulated after the real
    kill) + failed job close: the timeout stays the primary error, BOTH
    secondaries stay reachable through ``secondary_failures`` AND by walking
    the cause chain, no message is duplicated and no result is returned."""
    job_path = tmp_path / "job"
    job_path.mkdir()

    class FailingCloseJob:
        path = job_path

        def close(self):
            raise pcap_sandbox.OfflineCaptureUnavailable("simulated close failure")

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: FailingCloseJob()),
    )
    monkeypatch.setattr(
        pcap_sandbox, "_with_cgroup_launcher", lambda command, _job: list(command)
    )
    monkeypatch.setattr(pcap_sandbox, "_await_job_membership", lambda _job, _process: None)
    stop_diagnostic = pcap_sandbox.OfflineCaptureUnavailable(
        "the parser process group termination could not be confirmed"
    )
    # Production fidelity: the diagnostic _stop_process_group returns always
    # carries the real TimeoutExpired as its cause.
    stop_diagnostic.__cause__ = pcap_sandbox.subprocess.TimeoutExpired(
        cmd="stuck", timeout=2.0
    )
    real_stop = pcap_sandbox._stop_process_group

    def stop_and_simulate_unconfirmed(process):
        real_stop(process)
        return stop_diagnostic

    monkeypatch.setattr(pcap_sandbox, "_stop_process_group", stop_and_simulate_unconfirmed)
    with pytest.raises(pcap_sandbox.OfflineCaptureTimeout) as excinfo:
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout_seconds=1,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    primary = excinfo.value
    assert str(primary).count("wall-clock limit") == 1
    assert "simulated close failure" not in str(primary)
    secondaries = primary.secondary_failures
    assert len(secondaries) == 2
    assert secondaries[0] is stop_diagnostic
    assert "simulated close failure" in str(secondaries[1])
    # Cause chain: primary -> termination diagnostic -> its real
    # TimeoutExpired. Because the diagnostic carries that real cause, the
    # close failure is reachable through the authoritative
    # secondary_failures structure, not through pure __cause__ walking
    # (documented in _record_secondary_failure).
    assert primary.__cause__ is stop_diagnostic
    assert isinstance(stop_diagnostic.__cause__, pcap_sandbox.subprocess.TimeoutExpired)


def test_membership_failure_with_unconfirmed_termination_and_close_failure_records_all(
    tmp_path, monkeypatch
):
    """Membership failure + unconfirmable termination (seam-simulated after
    the real kill) + failed job close: the membership error stays primary
    with both secondaries recorded and reachable, and no success is
    reported."""
    job_path = tmp_path / "job"
    job_path.mkdir()
    (job_path / "cgroup.procs").write_text("", encoding="ascii")

    class FailingCloseJob:
        path = job_path

        def close(self):
            raise pcap_sandbox.OfflineCaptureUnavailable("simulated close failure")

    monkeypatch.setattr(
        pcap_sandbox._CgroupV2Job,
        "create",
        classmethod(lambda _cls, _root: FailingCloseJob()),
    )
    monkeypatch.setattr(
        pcap_sandbox, "_with_cgroup_launcher", lambda command, _job: list(command)
    )
    stop_diagnostic = pcap_sandbox.OfflineCaptureUnavailable(
        "the parser process group termination could not be confirmed"
    )
    # Production fidelity: the diagnostic _stop_process_group returns always
    # carries the real TimeoutExpired as its cause.
    stop_diagnostic.__cause__ = pcap_sandbox.subprocess.TimeoutExpired(
        cmd="stuck", timeout=2.0
    )
    real_stop = pcap_sandbox._stop_process_group

    def stop_and_simulate_unconfirmed(process):
        real_stop(process)
        return stop_diagnostic

    monkeypatch.setattr(pcap_sandbox, "_stop_process_group", stop_and_simulate_unconfirmed)
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable) as excinfo:
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout_seconds=5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=tmp_path,
            cgroup_root=tmp_path,
        )
    primary = excinfo.value
    assert str(primary).count("did not appear") == 1
    assert "simulated close failure" not in str(primary)
    secondaries = primary.secondary_failures
    assert len(secondaries) == 2
    assert secondaries[0] is stop_diagnostic
    assert "simulated close failure" in str(secondaries[1])
    assert primary.__cause__ is stop_diagnostic
    assert isinstance(stop_diagnostic.__cause__, pcap_sandbox.subprocess.TimeoutExpired)


# ---------------------------------------------------------------------------
# Membership proof under fast guests, reserved launcher codes, pipe-close
# errors and staging-dir binds (launcher-protocol regression round, 2026-11-23)
# ---------------------------------------------------------------------------


def test_membership_accepts_a_guest_that_completes_between_polls(tmp_path):
    """A reaped PID is no longer listed in cgroup.procs, so a fast guest that
    joins and finishes between two polls must be accepted through the real
    launcher contract, not through an arbitrary exit code.

    The launcher exercised here is the production shim itself, built with
    _with_cgroup_launcher(): it writes its own PID into a plain file standing
    in for cgroup.procs and only then execs the guest. The guest verifies at
    its own startup that the interface already held exactly the launcher PID,
    so the write-before-exec ordering is proven at runtime, and exit 0 stays
    reachable only through execv behind a successful join write.

    Scope limit, deliberately pinned: a plain file proves the launcher
    PROTOCOL, never kernel cgroup v2 behavior; the real delegated-cgroup
    integration tests keep their BLOCKED/SKIPPED contract on hosts that do
    not expose the kernel prerequisites."""
    procs = tmp_path / "cgroup.procs"
    procs.write_bytes(b"")
    job = pcap_sandbox._CgroupV2Job(tmp_path)
    guest_script = (
        "import os\n"
        f"with open({str(procs)!r}, 'rb') as interface:\n"
        "    written = interface.read()\n"
        "assert written == str(os.getpid()).encode('ascii'), written\n"
    )
    argv = pcap_sandbox._with_cgroup_launcher(
        [sys.executable, "-I", "-c", guest_script], job
    )
    process = pcap_sandbox.subprocess.Popen(argv)
    assert process.wait(timeout=30) == 0
    # Exactly the launcher PID was written into the interface, nothing else.
    assert procs.read_bytes() == str(process.pid).encode("ascii")
    # The kernel stops listing a reaped PID: empty the interface so the
    # acceptance below can only rest on the launcher's exit-code contract.
    procs.write_bytes(b"")
    pcap_sandbox._await_job_membership(job, process)


@pytest.mark.parametrize(
    ("reserved_code", "scenario"),
    [
        pytest.param(125, "join_write_failure", id="join-write-failure-125"),
        pytest.param(126, "exec_failure", id="exec-failure-126"),
    ],
)
def test_membership_stays_fail_closed_on_reserved_launcher_exit_codes(
    tmp_path, reserved_code, scenario
):
    """The reserved shim codes must be produced by the REAL launcher and must
    never count as proven membership.

    125: the join write cannot happen (the interface path fails
    os.open(..., O_WRONLY) with EISDIR for every uid), so the guest must
    never run.
    126: the join write succeeds (exactly the launcher PID is provably on
    the interface) but execv fails, so it still is not a valid execution.

    Scope limit, deliberately pinned: a plain file or directory exercises
    the launcher PROTOCOL, never kernel cgroup v2 behavior; the real
    delegated-cgroup integration tests keep their BLOCKED/SKIPPED contract
    on hosts that do not expose the kernel prerequisites."""
    procs = tmp_path / "cgroup.procs"
    job = pcap_sandbox._CgroupV2Job(tmp_path)
    guest_ran = tmp_path / "guest-ran"
    guest = [
        sys.executable,
        "-I",
        "-c",
        f"import pathlib; pathlib.Path({str(guest_ran)!r}).write_text('ran')",
    ]
    if scenario == "join_write_failure":
        # A directory in the place of cgroup.procs fails the shim's
        # O_WRONLY open with EISDIR regardless of uid: a real OSError on
        # the join path, without permission or kernel tricks.
        procs.mkdir()
    else:
        procs.write_bytes(b"")
        # execv itself must fail: the guest binary does not exist.
        guest = [str(tmp_path / "missing-guest"), "--flag"]
    argv = pcap_sandbox._with_cgroup_launcher(guest, job)
    process = pcap_sandbox.subprocess.Popen(
        argv,
        stdout=pcap_sandbox.subprocess.DEVNULL,
        stderr=pcap_sandbox.subprocess.PIPE,
    )
    try:
        assert process.wait(timeout=30) == reserved_code
        stderr = process.stderr.read()
    finally:
        # Close the launcher's stderr pipe deterministically on every exit
        # path (pass, assertion failure or timeout): nothing stays open.
        if process.stderr is not None:
            process.stderr.close()
    if scenario == "join_write_failure":
        assert b"failed to join required cgroup v2 job" in stderr
        assert not guest_ran.exists()
        # Nothing was ever written through a join interface that never
        # opened; the membership check must stay fail-closed on 125.
        assert procs.is_dir() and not procs.is_file()
    else:
        assert b"failed to exec the sandbox loader" in stderr
        assert not guest_ran.exists()
        # The join write happened before the failed execv: exactly the
        # launcher PID was on the interface when exec was attempted.
        assert procs.read_bytes() == str(process.pid).encode("ascii")
    # The kernel stops listing a reaped PID; simulate that, then require the
    # membership check to stay fail-closed on the reserved code.
    if procs.is_file():
        procs.write_bytes(b"")
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable):
        pcap_sandbox._await_job_membership(job, process)


def test_membership_fails_closed_when_the_launcher_never_appears(tmp_path):
    (tmp_path / "cgroup.procs").write_bytes(b"")
    stuck = pcap_sandbox.subprocess.Popen(
        [sys.executable, "-I", "-c", "import time; time.sleep(30)"]
    )
    try:
        with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable):
            pcap_sandbox._await_job_membership(SimpleNamespace(path=tmp_path), stuck)
    finally:
        stuck.kill()
        stuck.wait()


def test_consume_process_pipe_wraps_a_failing_pipe_close(tmp_path):
    """A close() failure at EOF must surface as the module's error type, not
    as a raw OSError that escapes the OfflineCaptureError hierarchy."""
    read_fd, write_fd = os.pipe()
    os.close(write_fd)

    class _BrokenClosePipe:
        def fileno(self):
            return read_fd

        def close(self):
            os.close(read_fd)
            raise OSError("close failed")

    selector = selectors.DefaultSelector()
    fileobj = _BrokenClosePipe()
    selector.register(fileobj, selectors.EVENT_READ, "stdout")
    key = selectors.SelectorKey(
        fileobj=fileobj, fd=read_fd, events=selectors.EVENT_READ, data="stdout"
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureParserError, match="closing the parser pipe"):
        pcap_sandbox._consume_process_pipe(
            key,
            selector,
            bytearray(),
            bytearray(),
            stdout_limit=8,
            stderr_limit=8,
        )


def test_staged_input_bind_rejects_a_symlinked_staging_directory(tmp_path):
    """The bind argv must never name a directory reached through a symlink:
    resolve() follows swaps, so the staging directory is lstat-checked first."""
    real_directory = tmp_path / "real-staging"
    real_directory.mkdir()
    swapped = tmp_path / "staging"
    os.symlink(real_directory, swapped)
    with pytest.raises(pcap_sandbox.OfflineCaptureRejected, match="directory was altered"):
        pcap_sandbox._staged_input_bind_command(swapped)
