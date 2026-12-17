"""POSIX-hardened regular-file primitives shared by both audit mechanisms.

Extracted from ``engine/execution/audit.py`` during the 2026-11 repository
hardening so the LLM transfer-audit log and the execution audit log use ONE
security mechanism instead of two diverging copies (no duplicated security
controls, no circular imports: this module depends only on the stdlib).

Every primitive is fail-closed:

- ``open_regular_file_append`` opens a regular, unaliased append target
  without following symlinks (``O_NOFOLLOW``), refuses non-regular files and
  hard-link aliases, tightens the mode to owner-only (``0o600``) on the open
  descriptor, and re-validates the path identity after opening so a
  path-swap race cannot redirect the write.
- ``read_regular_bytes`` reads a bounded regular file through one no-follow
  descriptor and detects the file being swapped while it is read.
- ``lock_open_file`` takes a non-blocking exclusive inter-process lock held
  until the descriptor closes, so only one writer may extend a log.
- ``read_open_file_bytes``/``verify_open_file_path`` validate that the open
  descriptor still matches the path (identity + regular file + no aliases)
  before and after bounded reads, closing the read/append TOCTOU window.

Windows notes: ``O_NOFOLLOW`` does not exist and is skipped via ``getattr``;
POSIX mode bits are not applicable and ``fchmod`` is skipped; the
inter-process lock uses ``msvcrt.locking``.
"""
from __future__ import annotations

import errno
import os
import stat
from pathlib import Path
from typing import Any


def file_identity(metadata: os.stat_result) -> tuple[int, int, int, int, int, int]:
    """Return the (dev, ino, mode, size, mtime, ctime) identity of a file."""
    return (
        metadata.st_dev,
        metadata.st_ino,
        metadata.st_mode,
        metadata.st_size,
        metadata.st_mtime_ns,
        metadata.st_ctime_ns,
    )


# Shared default bound for whole-file validation reads (matches the previous
# per-module constant in engine/execution/audit.py).
DEFAULT_MAX_ARTIFACT_BYTES = 50 * 1024 * 1024


def read_regular_bytes(
    path: Path, *, max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES
) -> bytes:
    """Read a bounded regular file through one no-follow descriptor."""
    source = Path(path)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")
    path_before = source.lstat()
    if stat.S_ISLNK(path_before.st_mode):
        raise ValueError(f"refusing symbolic-link artifact: {source.name}")

    flags = os.O_RDONLY
    for flag_name in ("O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, flag_name, 0)
    try:
        descriptor = os.open(source, flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(
                f"refusing symbolic-link artifact: {source.name}"
            ) from exc
        raise

    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError(f"artifact is not a regular file: {source.name}")
        with os.fdopen(descriptor, "rb") as stream:
            descriptor = -1
            payload = stream.read(max_bytes + 1)
            after = os.fstat(stream.fileno())
        current = source.lstat()
        if file_identity(before) != file_identity(after) or file_identity(after) != file_identity(current):
            raise ValueError(f"artifact path changed while it was read: {source.name}")
        if len(payload) > max_bytes:
            raise ValueError(f"artifact exceeds {max_bytes} bytes: {source.name}")
        return payload
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def enforce_owner_only_mode(descriptor: int, opened: os.stat_result) -> None:
    """Tighten an already-open descriptor to owner-only (0o600).

    The ``0o600`` mode arg of ``os.open`` only applies when the file is
    CREATED; POSIX open(2) ignores it for an existing file, so a prior run
    that created the log under a permissive umask (e.g. 0o000 -> effective
    0o666) would retain that insecure mode on re-open for append. Tighten via
    ``fchmod`` on the open descriptor (not the path) so a path-swap race
    cannot redirect it. POSIX-only: Windows has no POSIX mode bits.
    """
    if os.name == "nt":
        return
    if stat.S_IMODE(opened.st_mode) != 0o600:
        os.fchmod(descriptor, 0o600)


def open_regular_file_append(path: Path) -> Any:
    """Open a regular, unaliased append target without following symlinks."""
    source = Path(path)
    try:
        existing = source.lstat()
    except FileNotFoundError:
        existing = None
    if existing is not None and stat.S_ISLNK(existing.st_mode):
        raise ValueError(f"audit log must not be a symbolic link: {source.name}")
    if existing is not None and not stat.S_ISREG(existing.st_mode):
        # Directories, FIFOs and devices would either discard the record or
        # block/hang the writer; refuse them before opening (the fstat check
        # below still catches anything swapped in after this check).
        raise ValueError(f"audit log must be a regular file: {source.name}")

    flags = os.O_RDWR | os.O_APPEND | os.O_CREAT
    for flag_name in ("O_CLOEXEC", "O_NOFOLLOW", "O_NONBLOCK"):
        flags |= getattr(os, flag_name, 0)
    try:
        descriptor = os.open(source, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise ValueError(
                f"audit log must not be a symbolic link: {source.name}"
            ) from exc
        raise
    try:
        opened = os.fstat(descriptor)
        if not stat.S_ISREG(opened.st_mode):
            raise ValueError(f"audit log must be a regular file: {source.name}")
        current = source.lstat()
        if (
            not stat.S_ISREG(current.st_mode)
            or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
        ):
            raise ValueError(
                f"audit log path changed while it was opened: {source.name}"
            )
        # Matching device/inode does not distinguish a file from one of its
        # hard-link aliases. Audit writes require a unique pathname.
        if opened.st_nlink != 1 or current.st_nlink != 1:
            raise ValueError(
                f"audit log must not have hard-link aliases: {source.name}"
            )
        enforce_owner_only_mode(descriptor, opened)
        stream = os.fdopen(descriptor, "a+b")
        descriptor = -1
        return stream
    finally:
        if descriptor >= 0:
            os.close(descriptor)


def verify_open_file_path(path: Path, stream: Any) -> os.stat_result:
    """Confirm the open descriptor still matches the (unique, regular) path."""
    opened = os.fstat(stream.fileno())
    if not stat.S_ISREG(opened.st_mode):
        raise ValueError(f"audit log must be a regular file: {path.name}")
    current = path.lstat()
    if (
        not stat.S_ISREG(current.st_mode)
        or (opened.st_dev, opened.st_ino) != (current.st_dev, current.st_ino)
    ):
        raise ValueError(f"audit log path changed while it was accessed: {path.name}")
    if opened.st_nlink != 1 or current.st_nlink != 1:
        raise ValueError(f"audit log must not have hard-link aliases: {path.name}")
    return current


def read_open_file_bytes(path: Path, stream: Any, *, max_bytes: int) -> bytes:
    """Validate and read through the descriptor which will also be used to append."""
    before = os.fstat(stream.fileno())
    if not stat.S_ISREG(before.st_mode):
        raise ValueError(f"audit log must be a regular file: {path.name}")
    stream.seek(0)
    payload = stream.read(max_bytes + 1)
    after = os.fstat(stream.fileno())
    current = verify_open_file_path(path, stream)
    if file_identity(before) != file_identity(after) or file_identity(after) != file_identity(current):
        raise ValueError(f"audit log changed while it was read: {path.name}")
    if len(payload) > max_bytes:
        raise ValueError(f"audit log exceeds {max_bytes} bytes")
    stream.seek(0, os.SEEK_END)
    return payload


def lock_open_file(stream: Any) -> None:
    """Hold a non-blocking exclusive inter-process lock until the descriptor closes."""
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
            raise ValueError("audit log already has an active writer") from exc
        raise ValueError(f"cannot lock audit log: {type(exc).__name__}") from exc
