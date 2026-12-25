#!/usr/bin/env python3
"""Check that a built wheel ships every file the declared packages own.

The required file set is derived from ``pyproject.toml`` instead of a
hand-maintained sample list, so a new package, module, or data file cannot
silently fall outside the sdist/wheel boundary again:

- every ``*.py`` module under each ``[tool.setuptools] packages`` entry;
- every repository file matched by that package's ``package-data`` globs;
- every ``[project] dependencies`` requirement appears as a ``Requires-Dist``
  entry in the wheel METADATA, so a clean ``pip install`` of the built wheel
  resolves its runtime dependencies instead of shipping a distribution that
  cannot import its own modules.

Exit 0 when the wheel contains the full derived set and declares its runtime
dependencies; exit 1 naming the missing files or requirements (fail
closed). Used by the ci.yml wheel leg and by the supply-chain conformance
tests. (#88, #93)
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import re
import stat
import sys
import zipfile
import zlib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
_MAX_MEMBER_BYTES = 128 * 1024 * 1024
_MAX_ARCHIVE_BYTES = 1024 * 1024 * 1024
_MAX_METADATA_BYTES = 4 * 1024 * 1024
_MAX_ZIP_MEMBERS = 100_000
_WINDOWS_RESERVED_NAMES = frozenset({
    "con", "prn", "aux", "nul", "conin$", "conout$",
    *(f"com{number}" for number in range(1, 10)),
    *(f"lpt{number}" for number in range(1, 10)),
})


def _declared_packages(text: str) -> list[str]:
    """Parse ``[tool.setuptools] packages`` (text-based, no tomllib)."""
    section = text.split("[tool.setuptools]", 1)[1]
    block = section.split("packages = [", 1)[1].split("]", 1)[0]
    packages = re.findall(r'"([A-Za-z0-9_.]+)"', block)
    if not packages:
        raise SystemExit("pyproject.toml: could not parse packages list")
    return packages


def _package_data_globs(text: str) -> list[tuple[str, list[str]]]:
    """Parse ``[tool.setuptools.package-data]`` entries (text-based)."""
    if "[tool.setuptools.package-data]" not in text:
        return []
    section = text.split("[tool.setuptools.package-data]", 1)[1]
    section = section.split("\n[", 1)[0]  # up to the next table header
    entries = []
    for match in re.finditer(r'([\w.-]+)\s*=\s*\[([^\]]*)\]', section):
        globs = re.findall(r'"([^"]+)"', match.group(2))
        if globs:
            entries.append((match.group(1), globs))
    return entries


def required_files() -> set[str]:
    """Derive the file set the distribution must ship, from pyproject.toml."""
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    required: set[str] = set()
    for package in _declared_packages(text):
        pkg_dir = REPO_ROOT / package.replace(".", "/")
        if not pkg_dir.is_dir():
            raise SystemExit(
                f"pyproject.toml declares missing package dir: {package}")
        for py in sorted(pkg_dir.rglob("*.py")):
            required.add(py.relative_to(REPO_ROOT).as_posix())
    for package, globs in _package_data_globs(text):
        base = REPO_ROOT / package.replace(".", "/")
        for pattern in globs:
            for path in sorted(base.glob(pattern)):
                if path.is_file():
                    required.add(path.relative_to(REPO_ROOT).as_posix())
    if not required:
        raise SystemExit("derived an empty required set; refusing to pass")
    return required


def _validate_member_type_and_size(info: zipfile.ZipInfo, total_size: int) -> int:
    """Validate one member's file type and account for its expanded size."""
    mode = info.external_attr >> 16
    file_type = stat.S_IFMT(mode)
    if file_type not in (0, stat.S_IFREG, stat.S_IFDIR):
        raise ValueError(f"wheel contains non-regular ZIP member: {info.filename!r}")
    if file_type == stat.S_IFDIR and not info.filename.endswith("/"):
        raise ValueError(f"wheel contains inconsistent directory member: {info.filename!r}")
    if file_type == stat.S_IFREG and info.filename.endswith("/"):
        raise ValueError(f"wheel contains inconsistent file member: {info.filename!r}")
    if info.file_size > _MAX_MEMBER_BYTES:
        raise ValueError(f"wheel member exceeds {_MAX_MEMBER_BYTES} bytes: {info.filename!r}")
    total_size += info.file_size
    if total_size > _MAX_ARCHIVE_BYTES:
        raise ValueError(f"wheel expanded contents exceed {_MAX_ARCHIVE_BYTES} bytes")
    return total_size


def _validate_path_component(component: str) -> None:
    base = component.rstrip(" .").split(".", 1)[0].casefold()
    if (
        any(ord(char) < 32 or char in '<>:"|?*' for char in component)
        or component.endswith((".", " "))
        or base in _WINDOWS_RESERVED_NAMES
        or re.fullmatch(r"(?:com|lpt)[¹²³]", base) is not None
    ):
        raise ValueError(f"wheel contains non-portable ZIP path component: {component!r}")


def _validate_member_path(name: str, files: set[str], directories: set[str],
                          windows_prefixes: dict[str, str]) -> None:
    parts = name.split("/")
    components = parts[:-1] if parts and parts[-1] == "" else parts
    if (
        not name or name.startswith("/") or "\\" in name
        or re.match(r"^[A-Za-z]:", name) is not None
        or any(part in {"", ".", ".."} for part in components)
    ):
        raise ValueError(f"wheel contains unsafe ZIP member path: {name!r}")
    for component in components:
        _validate_path_component(component)
    normalized = name[:-1] if name.endswith("/") else name
    parts_normalized = normalized.split("/")
    for index in range(1, len(parts_normalized) + 1):
        prefix = "/".join(parts_normalized[:index])
        windows_key = prefix.casefold()
        previous = windows_prefixes.get(windows_key)
        if previous is not None and previous != prefix:
            raise ValueError(f"wheel contains case-insensitive ZIP path collision: {previous!r} and {prefix!r}")
        windows_prefixes[windows_key] = prefix
    is_directory = name.endswith("/")
    if (is_directory and normalized in files) or (not is_directory and normalized in directories):
        raise ValueError(f"wheel contains conflicting file/directory entries: {normalized!r}")
    parents = ["/".join(normalized.split("/")[:index]) for index in range(1, len(normalized.split("/")))]
    if any(parent in files for parent in parents):
        raise ValueError(f"wheel contains a file used as a directory: {normalized!r}")
    if not is_directory and any(existing.startswith(normalized + "/") for existing in files | directories):
        raise ValueError(f"wheel contains a directory used as a file: {normalized!r}")
    (directories if is_directory else files).add(normalized)


def _validated_names(archive: zipfile.ZipFile) -> list[str]:
    """Return member names, rejecting ambiguous or unsafe archive entries."""
    try:
        infos = archive.infolist()
    except UnicodeError as exc:
        raise ValueError("wheel ZIP member names are not valid Unicode") from exc
    if len(infos) > _MAX_ZIP_MEMBERS:
        raise ValueError(f"wheel contains more than {_MAX_ZIP_MEMBERS} ZIP members")
    names = [info.filename for info in infos]
    if len(names) != len(set(names)):
        raise ValueError("wheel contains duplicate ZIP member names")
    files: set[str] = set()
    directories: set[str] = set()
    windows_prefixes: dict[str, str] = {}
    total_size = 0
    for info in infos:
        total_size = _validate_member_type_and_size(info, total_size)
    for name in names:
        _validate_member_path(name, files, directories, windows_prefixes)
    return names


def _wheel_filename_components(wheel: Path) -> tuple[str, str]:
    stem = wheel.name[:-4] if wheel.name.endswith(".whl") else ""
    filename_parts = stem.split("-")
    if len(filename_parts) not in (5, 6) or any(not part for part in filename_parts):
        raise ValueError("wheel filename must have five components and an optional build tag")
    if re.fullmatch(r"[A-Za-z0-9_]+", filename_parts[0]) is None:
        raise ValueError("wheel distribution component is invalid")
    if re.fullmatch(r"[A-Za-z0-9_.+!]+", filename_parts[1]) is None:
        raise ValueError("wheel version component is invalid")
    if len(filename_parts) == 6 and re.fullmatch(r"[0-9][A-Za-z0-9_]*", filename_parts[2]) is None:
        raise ValueError("wheel build tag must start with a digit and contain only alphanumerics or underscores")
    tag_pattern = r"[A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)*"
    for tag in filename_parts[-3:]:
        if re.fullmatch(tag_pattern, tag) is None:
            raise ValueError("wheel interpreter, ABI and platform tags are invalid")
    return filename_parts[0], filename_parts[1]


def _wheel_metadata_path(wheel: Path, names: list[str]) -> str:
    candidates = [name for name in names if name.endswith(".dist-info/METADATA")]
    if len(candidates) != 1:
        raise ValueError(
            "wheel must contain exactly one .dist-info/METADATA file; "
            f"found {len(candidates)}"
        )
    metadata_path = candidates[0]
    parts = metadata_path.split("/")
    if len(parts) != 2 or not parts[0].endswith(".dist-info"):
        raise ValueError("wheel METADATA must be at the top level of one .dist-info directory")
    distribution, version = _wheel_filename_components(wheel)
    expected = f"{distribution}-{version}.dist-info"
    if parts[0] != expected:
        raise ValueError("wheel METADATA dist-info directory does not match wheel filename")
    required_metadata = {
        f"{parts[0]}/METADATA", f"{parts[0]}/WHEEL", f"{parts[0]}/RECORD",
    }
    missing = sorted(required_metadata - set(names))
    if missing:
        raise ValueError("wheel is missing required dist-info files: " + ", ".join(missing))
    return metadata_path


def _read_member_bounded(archive: zipfile.ZipFile, name: str, limit: int) -> bytes:
    info = archive.getinfo(name)
    if info.file_size > limit:
        raise ValueError(f"wheel member exceeds the {limit}-byte read limit: {name!r}")
    try:
        with archive.open(info) as stream:
            data = stream.read(limit + 1)
    except (RuntimeError, NotImplementedError, EOFError, OSError, zipfile.BadZipFile, zlib.error) as exc:
        raise ValueError(f"wheel member could not be safely read: {name!r}") from exc
    if len(data) > limit:
        raise ValueError(f"wheel member expands beyond the {limit}-byte read limit: {name!r}")
    return data


def _validate_archive_file(wheel: Path) -> None:
    try:
        info = wheel.lstat()
    except OSError as exc:
        raise ValueError("wheel file cannot be inspected") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_ARCHIVE_BYTES:
        raise ValueError(f"wheel is not a regular file within {_MAX_ARCHIVE_BYTES} bytes")


def _read_record_rows(archive: zipfile.ZipFile, record_path: str) -> list[list[str]]:
    try:
        record_data = _read_member_bounded(archive, record_path, _MAX_METADATA_BYTES)
        return list(csv.reader(io.StringIO(record_data.decode("utf-8"), newline="")))
    except (UnicodeError, csv.Error) as exc:
        raise ValueError("wheel RECORD is not valid UTF-8 CSV") from exc


def _record_entries(rows: list[list[str]]) -> dict[str, tuple[str, str]]:
    recorded: dict[str, tuple[str, str]] = {}
    for row in rows:
        if len(row) != 3 or not row[0] or row[0] in recorded:
            raise ValueError("wheel RECORD contains malformed or duplicate entries")
        recorded[row[0]] = (row[1], row[2])
    return recorded


def _verify_record_member(archive: zipfile.ZipFile, name: str,
                          hash_field: str, size_field: str) -> None:
    if not hash_field or not size_field:
        raise ValueError(f"wheel RECORD lacks hash or size for {name!r}")
    algorithm, separator, expected_hash = hash_field.partition("=")
    if not separator or algorithm != "sha256":
        raise ValueError(f"wheel RECORD uses an unsupported hash for {name!r}")
    info = archive.getinfo(name)
    if info.is_dir():
        raise ValueError(f"wheel RECORD must not include directory entries: {name!r}")
    digest = hashlib.sha256()
    measured_size = 0
    try:
        with archive.open(info) as stream:
            while chunk := stream.read(64 * 1024):
                measured_size += len(chunk)
                if measured_size > _MAX_MEMBER_BYTES:
                    raise ValueError(f"wheel member expands beyond {_MAX_MEMBER_BYTES} bytes: {name!r}")
                digest.update(chunk)
    except (RuntimeError, NotImplementedError, EOFError, OSError, zipfile.BadZipFile, zlib.error) as exc:
        raise ValueError(f"wheel member could not be safely read: {name!r}") from exc
    actual_hash = base64.urlsafe_b64encode(digest.digest()).decode("ascii").rstrip("=")
    if size_field != str(measured_size) or expected_hash != actual_hash:
        raise ValueError(f"wheel RECORD hash or size mismatch for {name!r}")


def _validate_record(archive: zipfile.ZipFile, names: list[str], metadata_path: str) -> None:
    """Verify wheel RECORD coverage, sizes, and SHA-256 content hashes."""
    record_path = metadata_path.rsplit("/", 1)[0] + "/RECORD"
    rows = _read_record_rows(archive, record_path)
    recorded = _record_entries(rows)
    excluded = {record_path, record_path + ".jws", record_path + ".p7s"}
    expected = {
        name for name in names
        if name not in excluded and not archive.getinfo(name).is_dir()
    }
    if set(recorded) - {record_path} != expected:
        raise ValueError("wheel RECORD does not cover exactly the archive members")
    if recorded.get(record_path) != ("", ""):
        raise ValueError("wheel RECORD must contain its own path with empty hash and size")
    for name in sorted(expected):
        hash_field, size_field = recorded[name]
        _verify_record_member(archive, name, hash_field, size_field)


def check_wheel(wheel: Path) -> list[str]:
    _validate_archive_file(wheel)
    with zipfile.ZipFile(wheel) as archive:
        names_list = _validated_names(archive)
        required = required_files()
        missing = sorted(required - set(names_list))
        if missing:
            return missing
        metadata_path = _wheel_metadata_path(wheel, names_list)
        _validate_record(archive, names_list, metadata_path)
    return []


def _declared_dependencies(text: str) -> list[str]:
    """Parse ``[project] dependencies`` (text-based, no tomllib)."""
    section = text.split("[project]", 1)[1]
    block = section.split("dependencies = [", 1)[1].split("]", 1)[0]
    dependencies = re.findall(r'"([^"]+)"', block)
    if not dependencies:
        raise SystemExit("pyproject.toml: could not parse dependencies list")
    return dependencies


def _normalized_requirement(requirement: str) -> str:
    """Normalize harmless whitespace/casing changes in wheel metadata.

    Setuptools emits ``PyYAML >=6.0`` although the declaration may be written
    as ``PyYAML>=6.0``. Both spellings are the same PEP 508 requirement.
    """
    return re.sub(r"\s+", "", requirement).casefold()


def missing_dependencies(wheel: Path) -> list[str]:
    """Declared runtime requirements absent from the wheel's METADATA.

    A wheel whose METADATA drops a declared dependency installs cleanly
    but cannot import in a fresh environment; the metadata contract is
    what lets ``pip install <wheel>`` resolve the runtime dependency set.
    """
    declared = _declared_dependencies((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    _validate_archive_file(wheel)
    with zipfile.ZipFile(wheel) as archive:
        metadata_name = _wheel_metadata_path(wheel, _validated_names(archive))
        try:
            metadata = _read_member_bounded(archive, metadata_name, _MAX_METADATA_BYTES).decode("utf-8")
        except UnicodeError as exc:
            raise ValueError("wheel METADATA is not valid UTF-8") from exc
    requires = {
        _normalized_requirement(line.split(":", 1)[1].strip())
        for line in metadata.splitlines()
        if line.startswith("Requires-Dist:")
    }
    return [dep for dep in declared if _normalized_requirement(dep) not in requires]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--wheel-dir", type=Path,
                       help="directory holding cyber_defense_skills-*.whl")
    group.add_argument("--wheel", type=Path, help="wheel file to check")
    args = parser.parse_args(argv)

    if args.wheel:
        wheel = args.wheel
    else:
        candidates = sorted(args.wheel_dir.glob("cyber_defense_skills-*.whl"))
        if not candidates:
            print("ERROR: no cyber_defense_skills-*.whl in --wheel-dir",
                  file=sys.stderr)
            return 2
        wheel = candidates[0]

    try:
        missing = check_wheel(wheel)
        missing_deps = missing_dependencies(wheel) if not missing else []
    except (OSError, zipfile.BadZipFile, ValueError, RuntimeError, NotImplementedError, EOFError, zlib.error) as exc:
        print(f"FAIL {wheel.name}: invalid wheel: {exc}", file=sys.stderr)
        return 1
    if missing:
        print(f"FAIL {wheel.name}: {len(missing)} declared files missing "
              f"from the wheel:", file=sys.stderr)
        for path in missing:
            print(f"  {path}", file=sys.stderr)
        return 1
    if missing_deps:
        print(f"FAIL {wheel.name}: declared runtime dependencies missing "
              f"from the wheel METADATA:", file=sys.stderr)
        for dep in missing_deps:
            print(f"  Requires-Dist: {dep}", file=sys.stderr)
        return 1
    total = len(required_files())
    print(f"OK {wheel.name}: all {total} declared files present "
          f"with declared runtime dependencies")
    return 0


if __name__ == "__main__":
    sys.exit(main())
