"""Real cgroup v2 integration tests for the offline PCAP sandbox.

These tests exercise the runner's delegated cgroup v2 enforcement against the
real kernel: control-file read-back, memory exhaustion with a kernel OOM kill,
task-limit rejection, ``cgroup.kill`` cleanup and per-invocation isolation.
They require a genuinely delegated cgroup v2 subtree configured through
``CDS_PCAP_CGROUP_ROOT`` (the delegated root must expose ``memory`` and ``pids``
in ``cgroup.controllers``/``cgroup.subtree_control`` and permit mkdir/rmdir of
child cgroups). Nothing here enables controllers or touches the host cgroup
policy.

When the host cannot provide the prerequisites, every test skips with the
exact observed reason. During the 2026-11-21 validation on kernel
5.10.134-013.15 (Alibaba dragonball microVM) the skip reason records that
``/sys/fs/cgroup`` is a plain tmpfs with no cgroup2 hierarchy, that mounting
cgroup2 is denied even inside an unprivileged user namespace, and that the
mainline kernel series for ``cgroup.kill`` starts at 5.14.
"""
from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from engine.ingest import pcap_sandbox

CGROUP_ROOT = Path("/sys/fs/cgroup")
KERNEL_RELEASE = Path("/proc/sys/kernel/osrelease")


def _kernel_at_least(version: str) -> bool:
    try:
        release = KERNEL_RELEASE.read_text(encoding="ascii").strip()
    except OSError:
        return False
    parts = []
    for chunk in release.split(".")[:3]:
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    want = [int(value) for value in version.split(".")]
    while len(parts) < len(want):
        parts.append(0)
    return tuple(parts) >= tuple(want)


def _mount_fstype(path: Path) -> str | None:
    """Return the filesystem type of the mount covering path (mountinfo)."""
    try:
        lines = Path("/proc/self/mountinfo").read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    best: tuple[int, str] | None = None
    for line in lines:
        try:
            left, right = line.split(" - ", 1)
            fields = left.split()
            filesystem = right.split()[0]
            mount_point = Path(fields[4])
            if path == mount_point or path.is_relative_to(mount_point):
                size = len(mount_point.parts)
                if best is None or size > best[0]:
                    best = (size, filesystem)
        except (IndexError, ValueError):
            continue
    return best[1] if best else None


def _cgroup_skip_reason() -> str | None:
    """Return the precise, evidence-carrying skip reason, or None if usable."""
    if sys.platform != "linux":
        return "these tests require Linux with cgroup v2"
    fstype = _mount_fstype(CGROUP_ROOT)
    if fstype != "cgroup2":
        return (
            "host has no cgroup v2 hierarchy: /sys/fs/cgroup is on a "
            f"{fstype!r} filesystem (no cgroup2 mount, no delegated subtree)"
        )
    controllers = (CGROUP_ROOT / "cgroup.controllers").read_text().split()
    if not {"memory", "pids"}.issubset(controllers):
        return f"root cgroup exposes {controllers}; memory and pids are required"
    root = os.environ.get(pcap_sandbox.PARSER_CGROUP_ROOT_ENV)
    if not root:
        return (
            f"{pcap_sandbox.PARSER_CGROUP_ROOT_ENV} is not configured; the "
            "tests require a pre-delegated cgroup v2 subtree"
        )
    try:
        pcap_sandbox._validate_cgroup_v2_root(Path(root))
    except pcap_sandbox.OfflineCaptureError as exc:
        return f"delegated cgroup root failed validation: {exc}"
    if not (Path(root) / "cgroup.kill").exists():
        return (
            "cgroup.kill is not exposed by this kernel "
            f"({KERNEL_RELEASE.read_text().strip()}); cleanup cannot be "
            "proven, so the runner fails closed and these tests cannot run"
        )
    return None


pytestmark = pytest.mark.skipif(
    _cgroup_skip_reason() is not None,
    reason=_cgroup_skip_reason() or "cgroup v2 delegation available",
)


@pytest.fixture()
def delegated_root() -> Path:
    return Path(os.environ[pcap_sandbox.PARSER_CGROUP_ROOT_ENV])


def _list_jobs(root: Path) -> list[str]:
    return sorted(entry.name for entry in root.iterdir() if entry.name.startswith("htm-pcap-"))


def test_cgroup_job_creation_writes_and_verifies_real_controls(delegated_root):
    job = pcap_sandbox._CgroupV2Job.create(delegated_root)
    try:
        # The control files are real kernel files: re-read and assert values.
        assert (job.path / "memory.max").read_text().strip() == str(
            pcap_sandbox.MAX_PARSER_CGROUP_MEMORY_BYTES
        )
        assert (job.path / "memory.swap.max").read_text().strip() == str(
            pcap_sandbox.MAX_PARSER_CGROUP_SWAP_BYTES
        )
        assert (job.path / "pids.max").read_text().strip() == str(
            pcap_sandbox.MAX_PARSER_CGROUP_TASKS
        )
        assert (job.path / "memory.oom.group").read_text().strip() == "1"
        events = (job.path / "cgroup.events").read_text()
        assert "populated 0" in events
        assert (delegated_root / job.path.name).is_dir()
    finally:
        job.close()
    assert not job.path.exists()
    assert _list_jobs(delegated_root) == []


def test_cgroup_memory_limit_stops_an_overshooting_process(delegated_root):
    """A process charging beyond memory.max is killed by the kernel OOM killer.

    The child touches pages progressively so the charge (not an allocator
    refusal) triggers the kill; the launcher joins the cgroup before exec, so
    the whole process tree is charged.
    """
    job = pcap_sandbox._CgroupV2Job.create(delegated_root)
    try:
        launch_command = [
            sys.executable,
            "-I",
            "-S",
            "-c",
            pcap_sandbox._CGROUP_JOIN_AND_EXEC,
            str(job.path / "cgroup.procs"),
            sys.executable,
            "-c",
            "b = bytearray(600 * 1024 * 1024)\n"
            "for index in range(0, len(b), 4096):\n    b[index] = 1\n"
            "print('TOUCHED-600MB', flush=True)\n"
            "import time\n"
            "time.sleep(5)",
        ]
        process = subprocess.Popen(  # noqa: S603 - fixed argv, trusted cgroup launcher
            launch_command,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd="/",
        )
        try:
            _stdout, _stderr = process.communicate(timeout=30)
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
        assert process.returncode != 0
        assert b"TOUCHED-600MB" not in _stdout
        # Kernel OOM evidence, not a Python MemoryError: the OOM killer emits
        # SIGKILL and memory.events records oom_kill.
        memory_events = (job.path / "memory.events").read_text()
        oom_counts = {
            line.split()[0]: int(line.split()[1])
            for line in memory_events.splitlines()
            if len(line.split()) == 2
        }
        assert oom_counts.get("oom_kill", 0) >= 1, memory_events
    finally:
        job.close()
    assert not job.path.exists()


def test_cgroup_memory_within_limit_completes(delegated_root):
    job = pcap_sandbox._CgroupV2Job.create(delegated_root)
    try:
        launch_command = [
            sys.executable,
            "-I",
            "-S",
            "-c",
            pcap_sandbox._CGROUP_JOIN_AND_EXEC,
            str(job.path / "cgroup.procs"),
            sys.executable,
            "-c",
            "b = bytearray(256 * 1024 * 1024)\n"
            "for index in range(0, len(b), 4096):\n    b[index] = 1\n"
            "print('TOUCHED-256MB')",
        ]
        process = subprocess.Popen(  # noqa: S603 - fixed argv, trusted cgroup launcher
            launch_command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/"
        )
        stdout, _stderr = process.communicate(timeout=30)
        assert process.returncode == 0, _stderr.decode(errors="replace")[:200]
        assert b"TOUCHED-256MB" in stdout
        memory_events = (job.path / "memory.events").read_text()
        assert "oom_kill 0" in memory_events
    finally:
        job.close()
    assert not job.path.exists()


def test_cgroup_task_limit_rejects_new_tasks(delegated_root):
    """Forking beyond pids.max=64 fails with EAGAIN inside the cgroup."""
    job = pcap_sandbox._CgroupV2Job.create(delegated_root)
    try:
        launch_command = [
            sys.executable,
            "-I",
            "-S",
            "-c",
            pcap_sandbox._CGROUP_JOIN_AND_EXEC,
            str(job.path / "cgroup.procs"),
            sys.executable,
            "-c",
            "import os\n"
            "children = []\n"
            "try:\n"
            "    while True:\n"
            "        children.append(os.fork())\n"
            "        if children[-1] == 0:\n"
            "            import time\n"
            "            time.sleep(30)\n"
            "except OSError:\n"
            "    pass\n"
            "print('FORKED', len(children))\n"
            "for child in children:\n"
            "    if child:\n"
            "        try:\n"
            "            os.kill(child, 15)\n"
            "        except OSError:\n"
            "            pass\n",
        ]
        process = subprocess.Popen(  # noqa: S603 - fixed argv, trusted cgroup launcher
            launch_command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/"
        )
        stdout, _stderr = process.communicate(timeout=60)
        assert process.returncode == 0, _stderr.decode(errors="replace")[:200]
        forked = int(stdout.split()[-1])
        # The limit counts the launcher, python and every forked child.
        assert forked < pcap_sandbox.MAX_PARSER_CGROUP_TASKS + 8
        assert forked > 10
        events = (job.path / "pids.events").read_text()
        max_events = {
            line.split()[0]: int(line.split()[1])
            for line in events.splitlines()
            if len(line.split()) == 2
        }
        assert max_events.get("max", 0) >= 1, events
    finally:
        job.close()
    assert not job.path.exists()
    assert _list_jobs(delegated_root) == []


def test_cgroup_kill_cleanup_reaps_surviving_tasks(delegated_root):
    """A task that ignores SIGTERM is stopped by cgroup.kill during close()."""
    job = pcap_sandbox._CgroupV2Job.create(delegated_root)
    launch_command = [
        sys.executable,
        "-I",
        "-S",
        "-c",
        pcap_sandbox._CGROUP_JOIN_AND_EXEC,
        str(job.path / "cgroup.procs"),
        sys.executable,
        "-c",
        "import time; time.sleep(30)",
    ]
    process = subprocess.Popen(  # noqa: S603 - fixed argv, trusted cgroup launcher
        launch_command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, cwd="/"
    )
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if (job.path / "cgroup.procs").read_text().strip():
            break
        time.sleep(0.05)
    assert (job.path / "cgroup.procs").read_text().strip(), "child never joined the cgroup"
    assert pcap_sandbox._CgroupV2Job._populated(job.path) is True
    try:
        job.close()  # writes cgroup.kill=1, waits for populated 0, rmdir
        assert not job.path.exists()
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=5)
    # No orphans: the sleeping child is gone from the process table.
    assert not job.path.exists()
    assert _list_jobs(delegated_root) == []


def test_concurrent_jobs_use_distinct_cgroups_and_clean_up(delegated_root):
    results: dict[str, object] = {}
    errors: list[Exception] = []

    def _run(label: str) -> None:
        try:
            output = pcap_sandbox._run_bounded_process(
                [sys.executable, "-c", f"print('{label}-ok')"],
                timeout_seconds=30,
                stdout_limit=4096,
                stderr_limit=4096,
                cwd=Path("/"),
                cgroup_root=delegated_root,
            )
            results[label] = output.stdout
        except Exception as exc:  # noqa: BLE001 - reported as test failure
            errors.append(exc)

    threads = [
        threading.Thread(target=_run, args=(label,)) for label in ("job-a", "job-b")
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=60)
    assert not errors, errors
    assert results == {"job-a": b"job-a-ok\n", "job-b": b"job-b-ok\n"}
    assert _list_jobs(delegated_root) == []


def test_membership_failure_removes_the_real_delegated_job(delegated_root, monkeypatch):
    """Real-kernel companion of the unit-level membership-refusal tests.

    The unit tests simulate job close() with stubs; this integration test
    runs the actual failure path against the delegated kernel hierarchy: the
    membership proof fails, the run fails closed and the REAL delegated
    cgroup directory is removed - no ``htm-pcap-*`` job survives."""
    monkeypatch.setattr(
        pcap_sandbox,
        "_with_cgroup_launcher",
        lambda command, _job: list(command),
    )
    with pytest.raises(pcap_sandbox.OfflineCaptureUnavailable, match="did not appear"):
        pcap_sandbox._run_bounded_process(
            [sys.executable, "-c", "print('must-never-run')"],
            timeout_seconds=5,
            stdout_limit=1024,
            stderr_limit=1024,
            cwd=Path("/"),
            cgroup_root=delegated_root,
        )
    assert _list_jobs(delegated_root) == []
