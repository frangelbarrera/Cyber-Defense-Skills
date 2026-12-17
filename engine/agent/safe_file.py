"""Descriptor-bound helpers for reading and appending regular evidence files.

Final-component symlinks are rejected. Reads are bounded by bytes actually
returned from the open descriptor, and the path is checked against that same
inode after acquisition so a path swap cannot silently change the evidence
source.
"""
from __future__ import annotations

import errno
import os
import stat
from pathlib import Path
from typing import BinaryIO


def _snapshot(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _open_flags(base: int) -> int:
    return (
        base
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )


def _open_error(source: Path, label: str, exc: OSError) -> ValueError:
    if exc.errno == errno.ELOOP:
        return ValueError(f"{label} must not be a symbolic link: {source.name}")
    return ValueError(f"cannot open {label} {source.name}: {type(exc).__name__}")


def _verify_path_identity(source: Path, opened: os.stat_result, label: str) -> os.stat_result:
    try:
        current = os.stat(source, follow_symlinks=False)
    except OSError as exc:
        raise ValueError(f"{label} changed while it was accessed: {source.name}") from exc
    if not stat.S_ISREG(current.st_mode):
        raise ValueError(f"{label} is not a regular file or is a symbolic link: {source.name}")
    if (current.st_dev, current.st_ino) != (opened.st_dev, opened.st_ino):
        raise ValueError(f"{label} path changed while it was accessed: {source.name}")
    return current


def read_regular_file_bytes(
    path: str | Path,
    *,
    max_bytes: int | None,
    label: str,
) -> bytes:
    """Read from one no-follow descriptor and enforce a cap on actual bytes.

    The path metadata is never trusted for the size decision: at most
    max_bytes + 1 bytes are read. The opened object must be a regular file
    and remain the object named by the path for the duration of acquisition.
    """
    if max_bytes is not None and (
        isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0
    ):
        raise ValueError("max_bytes must be a non-negative integer or None")
    source = Path(path)
    try:
        descriptor = os.open(source, _open_flags(os.O_RDONLY))
    except OSError as exc:
        raise _open_error(source, label, exc) from exc

    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"{label} is not a regular file: {source.name}")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            payload = stream.read() if max_bytes is None else stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
        current = _verify_path_identity(source, after, label)
        if _snapshot(before) != _snapshot(after) or _snapshot(after) != _snapshot(current):
            raise ValueError(f"{label} changed while it was read: {source.name}")
        if max_bytes is not None and len(payload) > max_bytes:
            raise ValueError(f"{label} exceeds {max_bytes} bytes")
        return payload
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def read_open_file_bytes(
    path: str | Path,
    stream: BinaryIO,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    """Read a bounded snapshot through the descriptor used for append."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
    source = Path(path)
    descriptor = stream.fileno()
    before = os.fstat(descriptor)
    if not stat.S_ISREG(before.st_mode):
        raise ValueError(f"{label} is not a regular file: {source.name}")
    stream.seek(0)
    payload = stream.read(max_bytes + 1)
    after = os.fstat(descriptor)
    current = _verify_path_identity(source, after, label)
    if _snapshot(before) != _snapshot(after) or _snapshot(after) != _snapshot(current):
        raise ValueError(f"{label} changed while it was read: {source.name}")
    if len(payload) > max_bytes:
        raise ValueError(f"{label} exceeds {max_bytes} bytes")
    stream.seek(0, os.SEEK_END)
    return payload


def lock_open_file(stream: BinaryIO, *, label: str) -> None:
    """Acquire a non-blocking exclusive OS lock for this writer's lifetime."""
    descriptor = stream.fileno()
    try:
        if os.name == "nt":
            import msvcrt
            lock_function = "locking"
            lock_mode = "LK_NBLCK"

            os.lseek(descriptor, 0, os.SEEK_SET)
            getattr(msvcrt, lock_function)(descriptor, getattr(msvcrt, lock_mode), 1)
        else:
            import fcntl

            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EAGAIN, errno.EDEADLK):
            raise ValueError(f"{label} already has an active writer") from exc
        raise ValueError(f"cannot lock {label}: {type(exc).__name__}") from exc


def verify_open_file_path(path: str | Path, stream: BinaryIO, *, label: str) -> None:
    """Ensure an open evidence descriptor still names one unaliased path."""
    opened = os.fstat(stream.fileno())
    if not stat.S_ISREG(opened.st_mode):
        raise ValueError(f"{label} must be a regular file: {Path(path).name}")
    current = _verify_path_identity(Path(path), opened, label)
    # Inode identity checks do not detect hard links: every alias has the same
    # device/inode pair. Refuse multi-link append targets to avoid writing
    # evidence through a path that aliases an unrelated file.
    if opened.st_nlink != 1 or current.st_nlink != 1:
        raise ValueError(f"{label} must not have hard-link aliases: {Path(path).name}")


def open_regular_file_append(path: str | Path, *, label: str) -> BinaryIO:
    """Open a regular, unaliased append target without following a symlink."""
    source = Path(path)
    flags = _open_flags(os.O_RDWR | os.O_APPEND | os.O_CREAT)
    try:
        descriptor = os.open(source, flags, 0o600)
    except OSError as exc:
        raise _open_error(source, label, exc) from exc
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise ValueError(f"{label} must be a regular file: {source.name}")
        current = _verify_path_identity(source, opened, label)
        if opened.st_nlink != 1 or current.st_nlink != 1:
            raise ValueError(f"{label} must not have hard-link aliases: {source.name}")
        # Enforce owner-only permissions (CWE-732). The 0o600 mode arg above
        # only applies on file creation; an existing file created in a prior
        # run under a permissive umask retains its insecure mode on re-open.
        # Tighten via fchmod on the open descriptor (not the path) so a
        # path-swap race cannot redirect it. POSIX-only.
        if os.name != "nt":
            if stat.S_IMODE(opened.st_mode) != 0o600:
                os.fchmod(descriptor, 0o600)
        stream = os.fdopen(descriptor, "a+b")
        descriptor = -1
        return stream
    finally:
        if descriptor >= 0:
            os.close(descriptor)
