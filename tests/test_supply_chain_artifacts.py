"""Supply-chain conformance tests (policy: docs/supply-chain-security.md).

These tests gate the supply-chain hardening implemented on the
``feature/supply-chain-hardening`` branch:

- the SBOM generator produces a valid, deterministic CycloneDX 1.5 document,
- wheel builds are byte-reproducible under a fixed ``SOURCE_DATE_EPOCH``,
- ``requirements-ci.txt`` pins a complete, well-formed version set,
- every GitHub Action in CI is pinned to an immutable commit SHA with the
  least-privilege settings preserved (read-only token, dropped credentials,
  job timeout, pinned runner),
- Dependabot coverage for the pip and github-actions ecosystems exists.

The workflow and constraints assertions are deliberate regression gates: a
change that reintroduces a mutable ``uses:`` tag or removes a pin fails here
before it can weaken CI.
"""
from __future__ import annotations

import base64
import csv
import hashlib
import importlib.util
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import zipfile
from importlib import metadata
from pathlib import Path

import defusedxml
import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"
WORKFLOW_PATH = WORKFLOW_DIR / "ci.yml"
# Every workflow file must pass the same conformance gates: a second workflow
# was added later without extending these tests, leaving it unguarded.
ALL_WORKFLOW_PATHS = sorted(WORKFLOW_DIR.glob("*.yml"))
DEPENDABOT_PATH = REPO_ROOT / ".github" / "dependabot.yml"
CONSTRAINTS_PATH = REPO_ROOT / "requirements-ci.txt"
SBOM_SCRIPT_PATH = REPO_ROOT / "scripts" / "generate_sbom.py"
POLICY_PATH = REPO_ROOT / "docs" / "supply-chain-security.md"
DEPENDENCY_AUDIT_WORKFLOW_PATH = WORKFLOW_DIR / "dependency-audit.yml"
CODEOWNERS_PATH = REPO_ROOT / ".github" / "CODEOWNERS"

# Allows multi-segment action paths like github/codeql-action/init@<sha>.
_USES_PIN = re.compile(r"^[A-Za-z0-9.-]+(?:/[A-Za-z0-9._-]+)+@[0-9a-f]{40}$")
_VERSION_COMMENT = re.compile(r"#\s*v\d+\.\d+\.\d+\s*$")
_PIN_LINE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*==[0-9][A-Za-z0-9.+*-]*)(?:;(?P<marker>.*))?$")
# Required pinned closures. The static-assurance quality gates added mypy,
# pytest-cov, coverage and types-PyYAML plus mypy's only runtime dependency
# (mypy_extensions); the supply-chain test must assert their presence so a
# future requirements-ci.txt regression cannot silently drop a gate tool.
_REQUIRED_CONSTRAINTS = {
    "pyyaml", "pytest", "ruff", "jsonschema", "mcp", "pip", "setuptools",
    "mypy", "mypy-extensions", "pytest-cov", "coverage", "types-pyyaml",
}
# Exact SHAs already used by existing workflows; the new gates must not change
# them. The upload-artifact SHA is the one ci.yml uses for build artifacts and
# the new coverage upload must reuse the same immutable pin.
_UPLOAD_ARTIFACT_SHA = "cf430e030ddbb5b0abf93d22962f4752f3646cd9"
_CHECKOUT_SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"
_SETUP_PYTHON_SHA = "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def _load_sbom_module():
    spec = importlib.util.spec_from_file_location("generate_sbom", SBOM_SCRIPT_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _root_distribution_installed() -> bool:
    try:
        metadata.version("cyber-defense-skills")
    except metadata.PackageNotFoundError:
        return False
    return True


@pytest.fixture(scope="module")
def sbom_module():
    return _load_sbom_module()


@pytest.fixture(scope="module", params=[p.name for p in ALL_WORKFLOW_PATHS])
def workflow(request):
    path = WORKFLOW_DIR / request.param
    return yaml.safe_load(path.read_text(encoding="utf-8"))


@pytest.fixture(scope="module", params=[p.name for p in ALL_WORKFLOW_PATHS])
def workflow_path(request) -> Path:
    return WORKFLOW_DIR / request.param


# ------------------------------------------------------------------- SBOM ---


@pytest.mark.skipif(
    not _root_distribution_installed(),
    reason="the cyber-defense-skills distribution must be installed (CI does: pip install -e '.')",
)
def test_sbom_is_valid_cyclonedx_and_deterministic(sbom_module, tmp_path):
    first, second = tmp_path / "sbom-1.json", tmp_path / "sbom-2.json"
    assert sbom_module.main(["--output", str(first)]) == 0
    assert sbom_module.main(["--output", str(second)]) == 0
    assert first.read_bytes() == second.read_bytes()

    sbom = json.loads(first.read_text(encoding="utf-8"))
    assert sbom["bomFormat"] == "CycloneDX"
    assert sbom["specVersion"] == "1.5"
    assert re.fullmatch(r"urn:uuid:[0-9a-f-]{36}", sbom["serialNumber"])
    # Determinism forbids wall-clock inputs anywhere in the document.
    assert "timestamp" not in sbom["metadata"]
    root = sbom["metadata"]["component"]
    assert root["name"] == "cyber-defense-skills"
    assert root["purl"].startswith("pkg:pypi/cyber-defense-skills@")


@pytest.mark.skipif(
    not _root_distribution_installed(),
    reason="the cyber-defense-skills distribution must be installed (CI does: pip install -e '.')",
)
def test_sbom_covers_declared_dependencies(sbom_module):
    sbom = sbom_module.build_sbom()
    component_names = {_canonical(component["name"]) for component in sbom["components"]}
    root_ref = sbom["metadata"]["component"]["bom-ref"]
    graph = {edge["ref"]: set(edge["dependsOn"]) for edge in sbom["dependencies"]}
    declared = {
        _canonical(re.split(r"[;<=>!~\[ (]", requirement, maxsplit=1)[0])
        for requirement in (metadata.requires("cyber-defense-skills") or [])
    }
    # Extras such as MCP are optional: the SBOM describes this interpreter's
    # installed environment, not every optional dependency declared in metadata.
    installed = {
        _canonical(dist.metadata["Name"])
        for dist in metadata.distributions()
        if dist.metadata.get("Name")
    }
    declared &= installed
    missing = {
        name
        for name in declared
        if name not in component_names
        and not any(dep.startswith(f"pkg:pypi/{name}@") for dep in graph[root_ref])
    }
    assert not missing, f"declared dependencies missing from SBOM: {sorted(missing)}"


@pytest.mark.skipif(
    not _root_distribution_installed(),
    reason="the cyber-defense-skills distribution must be installed (CI does: pip install -e '.')",
)
def test_sbom_components_are_sorted_with_purls(sbom_module):
    sbom = sbom_module.build_sbom()
    names = [component["name"] for component in sbom["components"]]
    # The generator's determinism contract: components are ordered by their
    # PEP 503 canonical names.
    assert names == sorted(names, key=_canonical)
    assert all(component["purl"] == f"pkg:pypi/{_canonical(component['name'])}@{component['version']}"
               for component in sbom["components"])


def test_sbom_fails_closed_without_installed_project(sbom_module, monkeypatch, tmp_path):
    monkeypatch.setattr(sbom_module, "_installed_distributions", dict)
    monkeypatch.chdir(tmp_path)
    # Library code raises ValueError; the CLI converts it into a clean exit.
    with pytest.raises(ValueError, match="not installed"):
        sbom_module.build_sbom()


# ------------------------------------------------------------------- wheel ---


def test_wheel_is_byte_reproducible_with_source_date_epoch(tmp_path):
    """Two builds of the same tree under a fixed epoch produce identical bytes."""
    epochs = "1735689600"
    source = _build_tree_copy(tmp_path)
    hashes = []
    for index in (1, 2):
        wheel_dir = tmp_path / f"wheel-{index}"
        env = dict(os.environ, SOURCE_DATE_EPOCH=epochs)
        # --no-build-isolation keeps the build offline: pip's isolated build
        # env would otherwise fetch setuptools from the network, breaking the
        # suite on air-gapped or cache-cold runners (setuptools is installed
        # in every profile that runs this test).
        subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
            [sys.executable, "-m", "pip", "wheel", "-q", "--no-deps",
             "--no-build-isolation",
             "--wheel-dir", str(wheel_dir), str(source)],
            check=True, cwd=source, env=env,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        )
        wheel = next(iter(wheel_dir.glob("cyber_defense_skills-*.whl")))
        hashes.append(hashlib.sha256(wheel.read_bytes()).hexdigest())
    assert hashes[0] == hashes[1]


def _declared_packages() -> list[str]:
    """Parse ``[tool.setuptools] packages`` out of pyproject.toml.

    Text-based on purpose (no tomllib), so the guard runs on the full CI
    matrix exactly like the runtime inventory guard.
    """
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    section = text.split("[tool.setuptools]", 1)[1]
    block = section.split("packages = [", 1)[1].split("]", 1)[0]
    packages = re.findall(r'"([A-Za-z0-9_.]+)"', block)
    assert len(packages) >= 14, "pyproject.toml packages parse failed"
    return packages


def test_wheel_ships_every_declared_package(tmp_path):
    """#88: the distribution must contain every module of every package
    declared in pyproject.toml.

    A declared-but-missing package (``engine.ingest`` at the original
    report) means every console script living in it (any
    ``cyber-defense-skills-*`` entry point) dies with
    ``ModuleNotFoundError`` on an installed wheel while the editable install
    used by every dev/CI path happily imports it from the tree. The check is
    derived from the declaration instead of a hand-maintained list so a new
    package (or a moved module) cannot silently fall out of the sdist/wheel
    boundary again.
    """
    env = dict(os.environ, SOURCE_DATE_EPOCH="1735689600")
    source = _build_tree_copy(tmp_path)
    wheel_dir = tmp_path / "wheel"
    subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [sys.executable, "-m", "pip", "wheel", "-q", "--no-deps",
         "--no-build-isolation", "--wheel-dir", str(wheel_dir),
         str(source)],
        check=True, cwd=source, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    wheel = next(iter(wheel_dir.glob("cyber_defense_skills-*.whl")))
    names = set(zipfile.ZipFile(wheel).namelist())

    missing = []
    for package in _declared_packages():
        pkg_dir = REPO_ROOT / package.replace(".", "/")
        py_files = sorted(pkg_dir.rglob("*.py")) if pkg_dir.is_dir() else []
        assert py_files, f"declared package has no python files: {package}"
        for py in py_files:
            rel = py.relative_to(REPO_ROOT).as_posix()
            if rel not in names:
                missing.append(rel)
    assert not missing, f"declared package files missing from wheel: {missing}"
    # The originally-omitted package stays pinned explicitly so a regression
    # names the failure instead of only the derivation.
    for pinned in ("engine/ingest/__init__.py", "engine/ingest/evidence.py"):
        assert pinned in names, pinned


def _declared_entry_points() -> list[tuple[str, str]]:
    """Parse ``[project.scripts]`` out of pyproject.toml (text-based)."""
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    section = text.split("[project.scripts]", 1)[1].split("\n[", 1)[0]
    entries = re.findall(r'^([A-Za-z0-9._-]+)\s*=\s*"([^"]+)"',
                         section, re.M)
    assert len(entries) >= 8, "pyproject.toml scripts parse failed"
    return entries


def _build_tree_copy(tmp_path: Path) -> Path:
    """Copy the repo tree (minus VCS and build artifacts) and build wheels
    from the copy, so ``pip wheel`` does not write ``build/`` and
    ``*.egg-info/`` into the repository root (#171 deliverable 6)."""
    target = tmp_path / "tree"
    shutil.copytree(
        REPO_ROOT, target,
        ignore=shutil.ignore_patterns(
            ".git", "__pycache__", "build", "*.egg-info", "dist",
            ".pytest_cache", ".ruff_cache", ".venv", "htmlcov"),
    )
    return target


def test_check_wheel_fails_closed_on_missing_declared_module(tmp_path):
    """A wheel that omits any declared module must make the checker fail
    closed with the file named, not pass on a hand-maintained sample."""
    wheel = tmp_path / "cyber_defense_skills-0.0.0-py3-none-any.whl"
    with zipfile.ZipFile(wheel, "w") as zf:
        zf.writestr("engine/__init__.py", "")
        zf.writestr("cyber_defense_skills-0.0.0.dist-info/METADATA", "")
    proc = subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [sys.executable, "-m", "scripts.check_wheel", "--wheel", str(wheel)],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    # a module of a declared package must be named in the failure output
    assert "engine/agent/runtime.py" in proc.stderr


def _load_wheel_checker():
    spec = importlib.util.spec_from_file_location(
        "check_wheel_under_test", REPO_ROOT / "scripts" / "check_wheel.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    "members, message",
    [
        (["engine/__init__.py", "engine/__init__.py"], "duplicate ZIP member"),
        (["engine/../outside.py"], "unsafe ZIP member path"),
        (["/engine/absolute.py"], "unsafe ZIP member path"),
        (["C:/engine/drive.py"], "unsafe ZIP member path"),
        (["engine/./module.py"], "unsafe ZIP member path"),
        (["engine//module.py"], "unsafe ZIP member path"),
        ([r"engine\\backslash.py"], "unsafe ZIP member path"),
        (["engine/module.py:payload"], "non-portable ZIP path component"),
        (["engine/CON"], "non-portable ZIP path component"),
        (["engine/NUL.txt"], "non-portable ZIP path component"),
        (["engine/trailing."], "non-portable ZIP path component"),
        (["engine/trailing "], "non-portable ZIP path component"),
        (["engine/Module.py", "engine/module.py"], "case-insensitive ZIP path collision"),
        (["Engine/one.py", "engine/two.py"], "case-insensitive ZIP path collision"),
        (["engine", "engine/module.py"], "file used as a directory"),
        (["engine/", "engine"], "conflicting file/directory"),
    ],
)
def test_check_wheel_rejects_ambiguous_or_unsafe_zip_members(tmp_path, members, message):
    checker = _load_wheel_checker()
    wheel = tmp_path / "adversarial.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for member in members:
            archive.writestr(member, "")
    with pytest.raises(ValueError, match=message):
        checker.check_wheel(wheel)


def test_check_wheel_rejects_symlink_members(tmp_path):
    checker = _load_wheel_checker()
    wheel = tmp_path / "symlink.whl"
    link = zipfile.ZipInfo("engine/agent/runtime.py")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr(link, "../../outside.py")
    with pytest.raises(ValueError, match="non-regular ZIP member"):
        checker.check_wheel(wheel)


def test_wheel_record_rejects_tampered_member_hash(tmp_path):
    checker = _load_wheel_checker()
    wheel = tmp_path / "integrity.whl"
    metadata = "demo-1.0.dist-info/METADATA"
    record = "demo-1.0.dist-info/RECORD"
    payload = "demo/module.py"
    members = {metadata: b"Name: demo\n", payload: b"print('safe')\n"}
    rows = []
    for name, data in members.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
        rows.append((name, f"sha256={digest}", str(len(data))))
    rows.append((record, "", ""))
    buffer = io.StringIO(newline="")
    csv.writer(buffer, lineterminator="\n").writerows(rows)
    members[record] = buffer.getvalue().encode("utf-8")
    members[payload] = b"print('tampered')\n"
    with zipfile.ZipFile(wheel, "w") as archive:
        for name, data in members.items():
            archive.writestr(name, data)
    with zipfile.ZipFile(wheel) as archive, pytest.raises(ValueError, match="RECORD hash or size mismatch"):
        checker._validate_record(archive, list(archive.namelist()), metadata)


def test_wheel_record_allows_explicit_unrecorded_directory_entries(tmp_path):
    checker = _load_wheel_checker()
    wheel = tmp_path / "directory-entry.whl"
    metadata = "demo-1.0.dist-info/METADATA"
    record = "demo-1.0.dist-info/RECORD"
    payload = "demo/module.py"
    members = {metadata: b"Name: demo\n", payload: b"print('ok')\n"}
    rows = []
    for name, data in members.items():
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
        rows.append((name, f"sha256={digest}", str(len(data))))
    rows.append((record, "", ""))
    buffer = io.StringIO(newline="")
    csv.writer(buffer, lineterminator="\n").writerows(rows)
    members[record] = buffer.getvalue().encode("utf-8")
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("demo/", "")
        for name, data in members.items():
            archive.writestr(name, data)
    with zipfile.ZipFile(wheel) as archive:
        names = checker._validated_names(archive)
        checker._validate_record(archive, names, metadata)


def test_wheel_checker_limits_physical_size_and_member_count(tmp_path, monkeypatch):
    checker = _load_wheel_checker()
    wheel = tmp_path / "limited.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("a", "a")
        archive.writestr("b", "b")
    monkeypatch.setattr(checker, "_MAX_ZIP_MEMBERS", 1)
    with zipfile.ZipFile(wheel) as archive, pytest.raises(ValueError, match="more than 1 ZIP members"):
        checker._validated_names(archive)
    monkeypatch.setattr(checker, "_MAX_ZIP_MEMBERS", 100_000)
    monkeypatch.setattr(checker, "_MAX_ARCHIVE_BYTES", 1)
    with pytest.raises(ValueError, match="regular file"):
        checker.check_wheel(wheel)


def test_wheel_checker_rejects_zip_symlink_as_input(tmp_path):
    checker = _load_wheel_checker()
    actual = tmp_path / "actual.whl"
    actual.write_bytes(b"not a wheel")
    link = tmp_path / "linked.whl"
    link.symlink_to(actual)
    with pytest.raises(ValueError, match="regular file"):
        checker.check_wheel(link)


def test_wheel_checker_handles_invalid_utf8_member_name_without_traceback(tmp_path, capsys):
    checker = _load_wheel_checker()
    wheel = tmp_path / "invalid-name.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        archive.writestr("a", "payload")
    raw = bytearray(wheel.read_bytes())
    local = raw.index(b"PK\x03\x04")
    local_name_length = int.from_bytes(raw[local + 26:local + 28], "little")
    raw[local + 7] |= 0x08
    raw[local + 30:local + 30 + local_name_length] = b"\xff"
    central = raw.index(b"PK\x01\x02")
    central_name_length = int.from_bytes(raw[central + 28:central + 30], "little")
    raw[central + 9] |= 0x08
    raw[central + 46:central + 46 + central_name_length] = b"\xff"
    wheel.write_bytes(raw)
    assert checker.main(["--wheel", str(wheel)]) == 1
    assert "FAIL invalid-name.whl: invalid wheel" in capsys.readouterr().err


@pytest.mark.parametrize("metadata_paths", [[], ["a.dist-info/METADATA", "b.dist-info/METADATA"]])
def test_missing_dependencies_requires_exactly_one_metadata_file(tmp_path, metadata_paths):
    checker = _load_wheel_checker()
    wheel = tmp_path / "metadata-invalid.whl"
    with zipfile.ZipFile(wheel, "w") as archive:
        for path in metadata_paths:
            archive.writestr(path, "")
    with pytest.raises(ValueError, match="exactly one .dist-info/METADATA"):
        checker.missing_dependencies(wheel)


@pytest.mark.parametrize(
    "wheel_name, metadata_path, message",
    [
        ("cyber_defense_skills-0.3.0-py3-none-any.whl", "nested/cyber_defense_skills-0.3.0.dist-info/METADATA", "top level"),
        ("other-0.3.0-py3-none-any.whl", "cyber_defense_skills-0.3.0.dist-info/METADATA", "does not match"),
    ],
)
def test_wheel_metadata_must_be_root_level_and_match_filename(
    tmp_path, wheel_name, metadata_path, message
):
    checker = _load_wheel_checker()
    wheel = tmp_path / wheel_name
    names = [metadata_path]
    with pytest.raises(ValueError, match=message):
        checker._wheel_metadata_path(wheel, names)


def test_wheel_metadata_requires_wheel_and_record_files(tmp_path):
    checker = _load_wheel_checker()
    wheel = tmp_path / "cyber_defense_skills-0.3.0-py3-none-any.whl"
    metadata = "cyber_defense_skills-0.3.0.dist-info/METADATA"
    with pytest.raises(ValueError, match="required dist-info files"):
        checker._wheel_metadata_path(wheel, [metadata])


def test_wheel_metadata_accepts_optional_build_tag(tmp_path):
    checker = _load_wheel_checker()
    wheel = tmp_path / "cyber_defense_skills-0.3.0-1local_build-py3-none-any.whl"
    dist_info = "cyber_defense_skills-0.3.0.dist-info"
    names = [f"{dist_info}/{member}" for member in ("METADATA", "WHEEL", "RECORD")]
    assert checker._wheel_metadata_path(wheel, names) == f"{dist_info}/METADATA"


@pytest.mark.parametrize(
    "wheel_name, metadata_name, message",
    [
        ("cyber_defense_skills-0.3.0-local-py3-none-any.whl", "cyber_defense_skills-0.3.0.dist-info/METADATA", "build tag"),
        ("cyber_defense_skills-0.3.0-1local-py3-none-any.whl", "cyber_defense_skills-0.2.9.dist-info/METADATA", "does not match"),
        ("cyber_defense_skills-0.3.0-py3$-none-any.whl", "cyber_defense_skills-0.3.0.dist-info/METADATA", "tags are invalid"),
        ("cyber_defense_skills-0.3$-py3-none-any.whl", "cyber_defense_skills-0.3$.dist-info/METADATA", "version component is invalid"),
    ],
)
def test_wheel_metadata_rejects_invalid_build_tag_or_mismatched_version(
    tmp_path, wheel_name, metadata_name, message
):
    checker = _load_wheel_checker()
    with pytest.raises(ValueError, match=message):
        checker._wheel_metadata_path(tmp_path / wheel_name, [metadata_name])


def _declared_runtime_dependencies() -> list[str]:
    """Parse ``[project] dependencies`` out of pyproject.toml (text-based)."""
    text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    section = text.split("[project]", 1)[1]
    block = section.split("dependencies = [", 1)[1].split("]", 1)[0]
    deps = re.findall(r'"([^"]+)"', block)
    assert deps, "pyproject.toml dependencies parse failed"
    return deps


def _normalized_requirement(requirement: str) -> str:
    """Match requirements despite setuptools inserting harmless whitespace."""
    return re.sub(r"\s+", "", requirement).casefold()


def _provision_pyyaml_into_venv(venv_dir: Path) -> None:
    """Install the PyYAML distribution this suite itself uses into the clean
    venv, offline.

    The package directory plus its dist-info are copied from the directory
    that actually owns ``yaml`` - located via ``yaml.__file__``, never guessed
    via ``site.getsitepackages()`` - into the venv's site-packages, exactly
    as a PyYAML wheel install lays them out. The clean venv then genuinely
    carries the wheel's runtime dependency and the entry-point smoke needs
    no PYTHONPATH borrowing; the borrowing (and the site-packages guessing)
    is what made the smoke fail on interpreters that keep their dependencies
    in user-site or foreign layouts (the recorded #93 inherited failure).
    """
    pkg_dir = Path(yaml.__file__).resolve().parent
    # dist-info dir names follow the PEP 503 canonical (lowercase) form on
    # case-sensitive filesystems ("pyyaml-6.0.3.dist-info") but keep the
    # project's own casing elsewhere ("PyYAML-6.0.3.dist-info"); match both.
    dist_infos = sorted(
        path for path in pkg_dir.parent.iterdir()
        if path.is_dir()
        and path.name.lower().endswith(".dist-info")
        and path.name.lower().startswith("pyyaml-")
    )
    assert dist_infos, (
        f"PyYAML distribution metadata not found next to {pkg_dir}; "
        "install PyYAML with pip so the clean-venv smoke can provision the "
        "wheel's runtime dependency offline"
    )
    proc = subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [str(venv_dir / "bin" / "python"), "-c",
         "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
        capture_output=True, text=True, check=True,
    )
    purelib = Path(proc.stdout.strip())
    shutil.copytree(pkg_dir, purelib / pkg_dir.name,
                   ignore=shutil.ignore_patterns("__pycache__"))
    for dist_info in dist_infos:
        shutil.copytree(dist_info, purelib / dist_info.name,
                        ignore=shutil.ignore_patterns("__pycache__"))


def _provision_defusedxml_into_venv(venv_dir: Path) -> None:
    """Copy the installed defusedxml package and metadata into a clean venv."""
    pkg_dir = Path(defusedxml.__file__).resolve().parent
    distribution = metadata.distribution("defusedxml")
    metadata_files = [
        entry for entry in (distribution.files or [])
        if entry.name == "METADATA" and entry.parent.name.lower().endswith(".dist-info")
    ]
    assert len(metadata_files) == 1, "defusedxml distribution must own exactly one METADATA file"
    dist_info = Path(distribution.locate_file(metadata_files[0])).resolve().parent
    owned_package = Path(distribution.locate_file("defusedxml")).resolve()
    assert owned_package == pkg_dir and dist_info.is_dir(), (
        f"defusedxml distribution metadata does not match imported package {pkg_dir}; "
        "the clean-venv wheel smoke needs its runtime dependency provisioned offline"
    )
    proc = subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [str(venv_dir / "bin" / "python"), "-c",
         "import sysconfig; print(sysconfig.get_paths()['purelib'])"],
        capture_output=True, text=True, check=True,
    )
    purelib = Path(proc.stdout.strip())
    shutil.copytree(pkg_dir, purelib / pkg_dir.name,
                   ignore=shutil.ignore_patterns("__pycache__"))
    shutil.copytree(dist_info, purelib / dist_info.name,
                    ignore=shutil.ignore_patterns("__pycache__"))


def test_built_wheel_passes_derived_check_and_installs(tmp_path):
    """#93: close the wheel blind spot end to end.

    The wheel the build produces is (1) checked by the derived completeness
    gate (``scripts.check_wheel.py``, the same command ci.yml runs, which now
    also fails closed when a declared runtime dependency is missing from the
    wheel METADATA) and (2) installed into a fresh venv together with its
    runtime dependencies (PyYAML and defusedxml), provisioned offline by
    copying the exact distributions the interpreter running this suite imports - located
    from their module files, never guessed from ``site.getsitepackages()``,
    whose layout guessing broke the smoke on interpreters that keep their
    dependencies in user-site/venv/conda layouts. Inside the venv every
    ``[project.scripts]`` entry point must import **from the installed
    wheel** (the dev tree's editable finder is stripped from
    ``sys.meta_path`` so the imports cannot silently resolve to the
    repository instead of the installed distribution), ``pip check`` must
    report a consistent dependency closure, and the primary console script
    must run offline off the wheel's own package data.
    """
    env = dict(os.environ, SOURCE_DATE_EPOCH="1735689600")
    source = _build_tree_copy(tmp_path)
    wheel_dir = tmp_path / "wheel"
    subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [sys.executable, "-m", "pip", "wheel", "-q", "--no-deps",
         "--no-build-isolation", "--wheel-dir", str(wheel_dir),
         str(source)],
        check=True, cwd=source, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    wheel = next(iter(wheel_dir.glob("cyber_defense_skills-*.whl")))

    # (1) derived completeness + dependency-metadata gate, exactly the
    # ci.yml command
    subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [sys.executable, "-m", "scripts.check_wheel", "--wheel", str(wheel)],
        check=True, cwd=REPO_ROOT, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )

    # (1b) the wheel METADATA must carry the declared runtime dependencies:
    # this is the contract that lets ``pip install <wheel>`` resolve PyYAML
    # in a networked clean install (CI's smoke leg does exactly that).
    with zipfile.ZipFile(wheel) as archive:
        meta_name = next(name for name in archive.namelist()
                         if name.endswith(".dist-info/METADATA"))
        requires = {
            _normalized_requirement(line.split(":", 1)[1].strip())
            for line in archive.read(meta_name).decode("utf-8").splitlines()
            if line.startswith("Requires-Dist:")
        }
    for dep in _declared_runtime_dependencies():
        assert _normalized_requirement(dep) in requires, (
            f"wheel METADATA lost declared dependency: {dep}"
        )

    # (2) install smoke in a fresh venv
    venv_dir = tmp_path / "venv"
    subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [sys.executable, "-m", "venv", str(venv_dir)],
        check=True, cwd=tmp_path, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    venv_py = str(venv_dir / "bin" / "python")
    subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [venv_py, "-m", "pip", "install", "--quiet", "--no-deps",
         "--no-input", str(wheel)],
        check=True, cwd=tmp_path, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    # Runtime dependencies are installed into the venv from the exact
    # distributions this suite imports, so the smoke stays offline while the
    # clean venv genuinely carries every package dependency.
    _provision_pyyaml_into_venv(venv_dir)
    _provision_defusedxml_into_venv(venv_dir)
    # Dependency closure inside the clean venv must be consistent.
    proc = subprocess.run([venv_py, "-m", "pip", "check"], cwd=tmp_path,  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
                          capture_output=True, text=True)
    assert proc.returncode == 0, (
        f"pip check failed inside the clean venv:\n{proc.stdout}\n{proc.stderr}"
    )
    # No PYTHONPATH inheritance: imports must resolve inside the venv only.
    smoke_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    # Strip any editable-install meta finder from the dev environment so the
    # import provably comes from the installed wheel's site-packages.
    prologue = (
        "import sys; "
        "sys.meta_path = [m for m in sys.meta_path "
        "if 'editable' not in type(m).__name__.lower()]; "
        "import importlib"
    )
    for name, target in _declared_entry_points():
        module, _, func = target.partition(":")
        assert module and func, f"unparsable entry point: {name}={target}"
        code = (
            f"{prologue}; "
            f"m = importlib.import_module({module!r}); "
            f"assert hasattr(m, {func!r}), {name!r}; "
            f"assert m.__file__.startswith({str(venv_dir)!r}), "
            f"(name, m.__file__); print({name!r}, 'ok')"
        )
        proc = subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
            [venv_py, "-c", code],
            cwd=tmp_path, capture_output=True, text=True, env=smoke_env,
        )
        assert proc.returncode == 0, (
            f"entry point {name} does not resolve from the installed wheel:\n"
            f"{proc.stdout}\n{proc.stderr}"
        )
    # The primary console script must run offline from the installed wheel's
    # own package data (this also proves the twin lab data ships correctly).
    proc = subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [str(venv_dir / "bin" / "cyber-defense-skills"), "labs", "list"],
        cwd=tmp_path, capture_output=True, text=True, env=smoke_env,
    )
    assert proc.returncode == 0, (
        f"console script 'cyber-defense-skills labs list' failed in the clean venv:\n"
        f"{proc.stdout}\n{proc.stderr}"
    )
    assert "water_treatment_lab" in proc.stdout


def test_check_wheel_fails_closed_on_missing_declared_dependency(tmp_path):
    """A wheel whose METADATA drops a declared runtime dependency must make
    the checker fail closed with the dependency named - the metadata
    contract a clean ``pip install`` depends on."""
    env = dict(os.environ, SOURCE_DATE_EPOCH="1735689600")
    source = _build_tree_copy(tmp_path)
    wheel_dir = tmp_path / "wheel"
    subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [sys.executable, "-m", "pip", "wheel", "-q", "--no-deps",
         "--no-build-isolation", "--wheel-dir", str(wheel_dir),
         str(source)],
        check=True, cwd=source, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    wheel = next(iter(wheel_dir.glob("cyber_defense_skills-*.whl")))
    tampered = tmp_path / wheel.name
    with zipfile.ZipFile(wheel) as src:
        members = {item.filename: src.read(item.filename) for item in src.infolist()}
        record_name = next(name for name in members if name.endswith(".dist-info/RECORD"))
        metadata_name = next(name for name in members if name.endswith(".dist-info/METADATA"))
    stripped = "\n".join(
        line for line in members[metadata_name].decode("utf-8").splitlines()
        if not line.startswith("Requires-Dist:")
    )
    members[metadata_name] = stripped.encode("utf-8")
    rows = []
    for name, data in members.items():
        if name == record_name:
            continue
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")
        rows.append((name, f"sha256={digest}", str(len(data))))
    rows.append((record_name, "", ""))
    record_buffer = io.StringIO(newline="")
    csv.writer(record_buffer, lineterminator="\n").writerows(rows)
    members[record_name] = record_buffer.getvalue().encode("utf-8")
    with zipfile.ZipFile(wheel) as src, zipfile.ZipFile(tampered, "w") as dst:
        for item in src.infolist():
            dst.writestr(item, members[item.filename])
    proc = subprocess.run(  # noqa: S603  controlled subprocess.run([venv_py/python, '-m', pip/build, ...]) in the supply-chain reproducibility tests; no shell, argv is fixed by the test
        [sys.executable, "-m", "scripts.check_wheel", "--wheel", str(tampered)],
        cwd=REPO_ROOT, capture_output=True, text=True,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    for dep in _declared_runtime_dependencies():
        assert dep in proc.stderr, (
            f"checker must name the dropped dependency {dep}:\n{proc.stderr}"
        )


# ---------------------------------------------------- constraints registry ---


def test_constraints_file_is_wellformed_and_complete():
    pins = {}
    for raw in CONSTRAINTS_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        match = _PIN_LINE.match(line)
        assert match, f"requirements-ci.txt must contain exact pins: {line!r}"
        name = _canonical(match.group("name").partition("==")[0])
        marker = (match.group("marker") or "").strip()
        if name in pins:
            # Multiple pins for one name are only legitimate as complementary
            # python_version gates (e.g. a dependency that dropped 3.10).
            assert marker and "python_version" in marker, f"unmarked duplicate pin for {name}"
            assert "python_version" in pins[name], f"unmarked duplicate pin for {name}"
        pins.setdefault(name, marker)
    missing = _REQUIRED_CONSTRAINTS - set(pins)
    assert not missing, f"required pins absent from requirements-ci.txt: {sorted(missing)}"


# ------------------------------------------------------------- CI workflow ---


def test_workflow_keeps_least_privilege_baseline(workflow, workflow_path):
    assert workflow["permissions"] == {"contents": "read"}, workflow_path.name
    assert workflow.get("on") or workflow.get(True), f"{workflow_path.name}: no trigger"
    for job_id, job in workflow["jobs"].items():
        assert job["timeout-minutes"], f"{workflow_path.name}:{job_id} needs a timeout"
        assert job["runs-on"] == "ubuntu-24.04", (
            f"{workflow_path.name}:{job_id} must pin the runner image"
        )
        for step in job["steps"]:
            if "checkout" in str(step.get("uses", "")):
                assert step["with"].get("persist-credentials") is False, (
                    f"{workflow_path.name}:{job_id} checkout must drop credentials"
                )


def test_workflow_actions_are_pinned_to_immutable_shas(workflow, workflow_path):
    used: list[str] = []
    for job in workflow["jobs"].values():
        used += [step["uses"] for step in job["steps"] if "uses" in step]
    assert used, f"{workflow_path.name} must declare its actions explicitly"
    for ref in used:
        assert _USES_PIN.match(ref), (
            f"{workflow_path.name}: action ref must be pinned to a 40-hex commit "
            f"SHA, found: {ref}"
        )
    # Every `uses:` line must document its released version in a trailing
    # comment. The check is deliberately version-agnostic: Dependabot rewrites
    # both the SHA and the comment when it bumps an action, and this gate must
    # survive legitimate updates (only the SHA-vs-tag pin itself is immutable).
    for line in workflow_path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.startswith("- uses:") or stripped.startswith("uses:"):
            assert _VERSION_COMMENT.search(stripped), (
                f"{workflow_path.name}: pinned action must document its released "
                f"version in a comment: {stripped!r}"
            )


def test_ci_workflow_installs_with_ci_constraints():
    # ci.yml is the *verification* environment and must resolve inside the
    # pinned closure. The onboarding workflow intentionally installs without
    # constraints - it validates the documented consumer command - so the
    # constraint gate applies to the CI workflow only.
    workflow = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    install = next(step for step in workflow["jobs"]["test"]["steps"]
                   if str(step.get("name", "")).startswith("Install"))
    assert install["env"]["PIP_CONSTRAINT"] == "requirements-ci.txt"
    setup_python = next(step for step in workflow["jobs"]["test"]["steps"]
                        if "setup-python" in str(step.get("uses", "")))
    # #171: the cache key must cover the dependency *declaration* too, so a
    # pyproject.toml change cannot silently reuse a stale wheel cache.
    assert (setup_python["with"]["cache-dependency-path"].split()
            == ["requirements-ci.txt", "pyproject.toml"])


# ------------------------------------------------------------- Dependabot ---


def test_dependabot_covers_pip_and_github_actions():
    config = yaml.safe_load(DEPENDABOT_PATH.read_text(encoding="utf-8"))
    assert config["version"] == 2
    ecosystems = {update["package-ecosystem"] for update in config["updates"]}
    assert {"pip", "github-actions"} <= ecosystems
    for update in config["updates"]:
        assert update["schedule"]["interval"] in {"daily", "weekly", "monthly"}


# ------------------------------------------------------------------ policy ---


def test_supply_chain_policy_document_exists():
    text = POLICY_PATH.read_text(encoding="utf-8")
    assert "integrity" in text and "provenance" in text and "authenticity" in text
    assert "requirements-ci.txt" in text
    assert "dependency-audit.yml" in text
    assert "CODEOWNERS" in text


# ----------------------------------------------------- scheduled audit ---


def test_dependency_audit_is_scheduled_and_covers_the_supported_matrix():
    workflow = yaml.safe_load(
        DEPENDENCY_AUDIT_WORKFLOW_PATH.read_text(encoding="utf-8")
    )
    triggers = workflow.get("on") or workflow.get(True)
    assert triggers["schedule"] == [{"cron": "23 8 * * 1"}]
    assert "workflow_dispatch" in triggers
    assert triggers["push"]["branches"] == ["main", "release/*", "fix/followup-hardening-review"]
    expected_paths = {
        "pyproject.toml",
        "requirements-ci.txt",
        ".github/workflows/**",
        ".github/dependabot.yml",
    }
    assert set(triggers["push"]["paths"]) == expected_paths
    assert set(triggers["pull_request"]["paths"]) == expected_paths

    job = workflow["jobs"]["audit"]
    assert job["strategy"]["matrix"]["python-version"] == ["3.11", "3.12"]
    assert job["timeout-minutes"] <= 20
    assert job["runs-on"] == "ubuntu-24.04"

    steps = job["steps"]
    install = next(step for step in steps if step.get("name") == "Install pinned audit tool")
    audit = next(step for step in steps if step.get("name") == "Audit the complete pinned CI dependency closure")
    assert "pip-audit==2.10.1" in install["run"]
    # #171: the auditor is installed from the same pinned closure it audits.
    assert install["env"]["PIP_CONSTRAINT"] == "requirements-ci.txt"

    command = audit["run"]
    assert "pip-audit" in command
    assert "--no-deps" in command and "--strict" in command
    assert "--requirement requirements-ci.txt" in command
    assert "--vulnerability-service osv" in command
    assert "--ignore-vuln" not in command
    assert "--fix" not in command
    assert "|| true" not in command
    assert job.get("continue-on-error") is not True


def test_supply_chain_codeowners_assign_a_single_maintainer():
    expected = {
        "/pyproject.toml",
        "/requirements-ci.txt",
        "/.github/dependabot.yml",
        "/.github/workflows/dependency-audit.yml",
        "/docs/supply-chain-security.md",
        "/SECURITY.md",
        "/intel/",
        "/package/",
        "/engine/execution/",
        "/engine/mas/",
        "/engine/assets/",
        "/engine/ingest/",
        "/integrations/mcp_server.py",
        "/engine/llm_privacy.py",
        "/engine/agent/decision.py",
        "/engine/cve_policy.py",
        "/.github/workflows/codeql.yml",
        "/.github/workflows/ci.yml",
    }
    owners = {}
    for raw in CODEOWNERS_PATH.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        pattern, owner = line.split()
        owners[pattern] = owner
    assert set(owners) == expected
    assert set(owners.values()) == {"@frangelbarrera"}


# ----------------------------------------------- quality-gate workflows ---


CODEQL_WORKFLOW_PATH = WORKFLOW_DIR / "codeql.yml"

# Workflow changes (the new codeql.yml + the new CI steps: ruff_si gate, mypy
# gate, single pytest-with-coverage, coverage upload) are delivered as a
# SEPARATE patch when the configured push token lacks the GitHub `workflow`
# scope (the configured PAT cannot create/update files under
# .github/workflows/). The content branch that is pushed carries the code,
# baselines, tests and docs but NOT the workflow YAMLs. Tests below that
# assert workflow-file or workflow-step behavior FAIL (not skip) when the
# artifact they assert is absent: a missing required workflow is a real
# regression of the supply-chain gate, not a tolerated absence. The failure
# message records the exact blocker so it is actionable.
#
# Blocker (verified empirically 2026-11-15): the configured fine-grained PAT
# has Contents:Read-and-write but NOT the Workflows permission. Git push,
# the Contents API, and the git Database API all return 403
# "Resource not accessible by personal access token" for any path under
# .github/workflows/. No authenticated browser session is available. The two
# workflow files (ci.yml with the new gates, codeql.yml new) must be applied
# by a principal that holds the Workflows permission (repo admin via web UI,
# or a PAT/token with that scope). Until then, these tests fail by design.
WORKFLOW_NOT_PUBLISHED = (
    "REQUIRED workflow file/step is ABSENT from the published tree. The "
    "configured fine-grained PAT lacks the Workflows permission (verified: "
    "git push, Contents API and git Database API all return 403 for "
    ".github/workflows/). Publish ci.yml and codeql.yml on this branch via "
    "a principal that holds the Workflows permission (web UI), then this "
    "test will run its full assertion."
)


def _require_codeql_workflow_present():
    if not CODEQL_WORKFLOW_PATH.is_file():
        pytest.fail(WORKFLOW_NOT_PUBLISHED, pytrace=False)


def _ci_workflow_has_ruff_si_step(wf: dict) -> bool:
    steps = wf["jobs"]["test"]["steps"]
    return any("ruff_si_gate" in str(s.get("run", "")) for s in steps)


def _require_ci_workflow_new_gates(wf: dict):
    """Fail the CI-workflow-step assertions when the published ci.yml lacks
    the new gates. A missing required gate step is a supply-chain regression,
    not a tolerated skip."""
    if not _ci_workflow_has_ruff_si_step(wf):
        pytest.fail(WORKFLOW_NOT_PUBLISHED, pytrace=False)


def test_codeql_workflow_file_exists():
    """The CodeQL SAST workflow must exist as a real file (the dynamic
    ALL_WORKFLOW_PATHS glob does not prove a specific workflow is present)."""
    if not CODEQL_WORKFLOW_PATH.is_file():
        pytest.fail(WORKFLOW_NOT_PUBLISHED, pytrace=False)
    assert CODEQL_WORKFLOW_PATH.is_file(), (
        ".github/workflows/codeql.yml must exist for the CodeQL SAST gate"
    )


def test_codeql_workflow_triggers_required():
    """CodeQL must run on pull_request, push to main and release/*, and a
    weekly schedule mirroring dependency-audit.yml. No workflow_dispatch."""
    _require_codeql_workflow_present()
    wf = yaml.safe_load(CODEQL_WORKFLOW_PATH.read_text(encoding="utf-8"))
    triggers = wf.get("on") or wf.get(True)
    assert "pull_request" in triggers
    assert triggers["push"]["branches"] == ["main", "release/*", "fix/followup-hardening-review"]
    assert triggers["schedule"] == [{"cron": "23 8 * * 1"}]
    # No manual dispatch: the standing Actions policy forbids reruns.
    assert "workflow_dispatch" not in triggers


def test_codeql_workflow_uses_python_and_security_extended():
    """The init step must analyze Python with the security-extended suite."""
    _require_codeql_workflow_present()
    wf = yaml.safe_load(CODEQL_WORKFLOW_PATH.read_text(encoding="utf-8"))
    init = next(s for s in wf["jobs"]["analyze"]["steps"]
                if "codeql-action/init" in s.get("uses", ""))
    assert init["with"]["languages"] == "python"
    assert init["with"]["queries"] == "security-extended"


def test_codeql_workflow_actions_pinned_to_immutable_shas():
    """Every action in codeql.yml must be pinned to a 40-hex SHA with a
    version comment, and every github/codeql-action step must share the
    same immutable pin, so a partial bump cannot slip through.

    The tracked pin is deliberately not hardcoded here: keeping a test
    literal in sync with routine codeql-action releases was brittle (the
    full v4.39.4 bump in #371/#372 broke the test without any real
    regression). Whether the pinned version is the latest official
    release is a review concern documented in CONTRIBUTING.md, not a
    test constant; this test enforces pin immutability, version-comment
    discipline and internal consistency instead."""
    _require_codeql_workflow_present()
    text = CODEQL_WORKFLOW_PATH.read_text(encoding="utf-8")
    codeql_shas: set[str] = set()
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("- uses:") or stripped.startswith("uses:"):
            ref = stripped.split("#", 1)[0].strip().split(maxsplit=1)[1]
            assert _USES_PIN.search(ref), (
                f"codeql.yml action not pinned to SHA: {stripped!r}"
            )
            assert _VERSION_COMMENT.search(stripped), (
                f"codeql.yml pinned action must document its version: {stripped!r}"
            )
            if ref.startswith("github/codeql-action/"):
                codeql_shas.add(ref.rsplit("@", 1)[1])
    assert codeql_shas, "codeql.yml must pin github/codeql-action steps"
    assert len(codeql_shas) == 1, (
        "codeql.yml github/codeql-action steps must share one pinned SHA, "
        f"found {sorted(codeql_shas)}"
    )


def test_codeql_workflow_minimum_privilege_permissions():
    """Workflow-level AND job-level permissions are contents:read only. The
    workflow does NOT upload to Code Scanning (analyze step uses
    `upload: never`), so no `security-events: write` is granted at any level."""
    _require_codeql_workflow_present()
    wf = yaml.safe_load(CODEQL_WORKFLOW_PATH.read_text(encoding="utf-8"))
    assert wf["permissions"] == {"contents": "read"}
    job_perms = wf["jobs"]["analyze"].get("permissions", {})
    assert job_perms.get("contents") == "read"
    # security-events:write is NOT granted because upload: never means the
    # analyze step never calls the Code Scanning API.
    assert "security-events" not in job_perms, (
        "security-events: write must not be granted when upload: never is set; "
        "it would be an unused write scope."
    )
    # No write scopes at all.
    extra_writes = {k for k, v in job_perms.items() if v == "write"}
    assert not extra_writes, f"unexpected write scopes: {extra_writes}"


def test_codeql_workflow_analyze_uses_upload_never():
    """The analyze step must set `upload: never` so it does not attempt the
    Code Scanning API upload that fails on a private repo without GHAS."""
    _require_codeql_workflow_present()
    wf = yaml.safe_load(CODEQL_WORKFLOW_PATH.read_text(encoding="utf-8"))
    analyze = next(s for s in wf["jobs"]["analyze"]["steps"]
                   if "codeql-action/analyze" in s.get("uses", ""))
    assert analyze["with"].get("upload") == "never", (
        "analyze step must set upload: never (default 'always' fails on a "
        "non-GHAS private repo and blocks the baseline gate)"
    )


def test_codeql_workflow_persists_sarif_and_runs_baseline():
    """The analyze step must persist SARIF via `output:` to a known path so
    the baseline gate can read it, and a subsequent step must run
    scripts.sarif_baseline against quality/codeql-baseline.txt."""
    _require_codeql_workflow_present()
    wf = yaml.safe_load(CODEQL_WORKFLOW_PATH.read_text(encoding="utf-8"))
    analyze = next(s for s in wf["jobs"]["analyze"]["steps"]
                   if "codeql-action/analyze" in s.get("uses", ""))
    assert analyze["with"].get("output"), (
        "analyze step must set `output:` to persist SARIF for the baseline gate"
    )
    sarif_path = analyze["with"]["output"]
    baseline_steps = [s for s in wf["jobs"]["analyze"]["steps"]
                      if "sarif_baseline" in str(s.get("run", ""))]
    assert baseline_steps, "a step must run scripts.sarif_baseline after analyze"
    run_cmd = baseline_steps[0]["run"]
    assert sarif_path in run_cmd
    assert "quality/codeql-baseline.txt" in run_cmd


def test_codeql_workflow_sarif_artifact_uploaded_with_if_always():
    """The SARIF artifact upload must use `if: always()` so the SARIF is
    retained even when the baseline gate fails (regression evidence)."""
    _require_codeql_workflow_present()
    wf = yaml.safe_load(CODEQL_WORKFLOW_PATH.read_text(encoding="utf-8"))
    upload_steps = [s for s in wf["jobs"]["analyze"]["steps"]
                    if "upload-artifact" in str(s.get("uses", ""))]
    assert upload_steps, "SARIF artifact upload step missing"
    step = upload_steps[0]
    assert step.get("if") == "always()", (
        "SARIF artifact upload must use `if: always()` so regression evidence "
        "is retained when the baseline gate fails"
    )
    assert step["with"]["path"] == "codeql-results.sarif"
    # if-no-files-found is 'warn' (not 'error') because with if: always() the
    # step runs even when analyze failed to produce SARIF; a hard error there
    # would mask the real failure (the baseline gate).
    assert step["with"]["if-no-files-found"] == "warn"


def test_codeql_workflow_pinned_runner_and_timeout():
    """CodeQL job must pin the runner image (no ubuntu-latest drift) and
    declare a timeout."""
    _require_codeql_workflow_present()
    wf = yaml.safe_load(CODEQL_WORKFLOW_PATH.read_text(encoding="utf-8"))
    job = wf["jobs"]["analyze"]
    assert job["runs-on"] == "ubuntu-24.04"
    assert job["timeout-minutes"]


def test_ci_workflow_keeps_existing_gates():
    """ci.yml must still lint the whole tree through the legacy ratchet, run
    the knowledge review, the safety self-test and the inventory guard —
    the gates are additive.

    The raw ``ruff check .`` step failed CI on ~967 pre-existing legacy
    findings, so the step now runs
    scripts.ruff_ratchet_gate over the SAME full-tree ruff invocation (the
    raw check is still executed and its findings are ratcheted per
    (rule, path); nothing is excluded or dropped). The zero-tolerance S/I
    gate and the S/I/C90 ratchet remain separate steps below it.
    """
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    steps = wf["jobs"]["test"]["steps"]
    runs = "\n".join(str(s.get("run", "")) for s in steps)
    assert "scripts.ruff_ratchet_gate" in runs
    assert "ruff check --output-format=concise ." in runs
    assert "quality/ruff-legacy-baseline.txt" in runs
    assert "scripts.review_knowledge" in runs
    assert "ui.cli safety-check" in runs
    assert "scripts.test_inventory" in runs


def test_ci_workflow_preserves_build_wheel_sbom_and_checksums():
    """The reproducible wheel build, check_wheel, isolated install smoke,
    SBOM generation and SHA256 verification must all remain present."""
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    steps = wf["jobs"]["test"]["steps"]
    names = [str(s.get("name", "")) for s in steps]
    runs = "\n".join(str(s.get("run", "")) for s in steps)
    assert any("wheel" in n.lower() and "deterministic" in n.lower() for n in names), names
    assert "scripts.check_wheel" in runs
    assert any("smoke" in n.lower() or "entry point" in n.lower() for n in names), names
    assert "scripts.generate_sbom" in runs
    assert "sha256sum" in runs
    # Matrix must remain 3.10/3.11/3.12.
    assert wf["jobs"]["test"]["strategy"]["matrix"]["python-version"] == ["3.10", "3.11", "3.12"]


def test_ci_workflow_adds_ruff_security_baseline_gate():
    """The Ruff S/I/C90 baseline gate must be wired as a separate step using
    scripts.baseline_gate and quality/ruff-security-baseline.txt."""
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    _require_ci_workflow_new_gates(wf)
    steps = wf["jobs"]["test"]["steps"]
    ruff_gate = [s for s in steps
                 if "baseline_gate" in str(s.get("run", ""))
                 and "ruff-security-baseline" in str(s.get("run", ""))]
    assert ruff_gate, "Ruff S/I/C90 baseline gate step missing"
    cmd = ruff_gate[0]["run"]
    assert "ruff check --select S,I,C90" in cmd
    assert "quality/ruff-security-baseline.txt" in cmd
    assert "scripts.baseline_gate" in cmd


def test_ci_workflow_adds_ruff_si_substitution_guard():
    """A separate S/I zero-tolerance gate must run after the S/I/C90 ratchet.
    It counts ONLY S/I findings (excludes C90) and requires zero, so a new
    security finding cannot hide behind a removed complexity finding."""
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    _require_ci_workflow_new_gates(wf)
    steps = wf["jobs"]["test"]["steps"]
    si_gate = [s for s in steps
               if "ruff_si_gate" in str(s.get("run", ""))]
    assert si_gate, "Ruff S/I zero-tolerance gate step missing"
    cmd = si_gate[0]["run"]
    assert "scripts.ruff_si_gate" in cmd
    assert "quality/ruff-si-baseline.txt" in cmd
    assert "ruff check --select S,I" in cmd
    # The S/I gate must NOT select C90 (that is the point — C90 is ratcheted
    # separately and must not mask a substitution).
    assert "C90" not in cmd


def test_ci_workflow_adds_mypy_baseline_gate():
    """The mypy baseline gate must be wired using scripts.baseline_gate and
    quality/mypy-baseline.txt."""
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    _require_ci_workflow_new_gates(wf)
    steps = wf["jobs"]["test"]["steps"]
    mypy_gate = [s for s in steps
                 if "baseline_gate" in str(s.get("run", ""))
                 and "mypy-baseline" in str(s.get("run", ""))]
    assert mypy_gate, "mypy baseline gate step missing"
    cmd = mypy_gate[0]["run"]
    assert "mypy --show-error-codes" in cmd
    assert "quality/mypy-baseline.txt" in cmd


def test_ci_workflow_runs_pytest_once_with_coverage():
    """pytest must run exactly once per job with coverage enabled; no parallel
    pytest-only run may exist. The coverage command must match the workflow
    contract (cov sources + xml + term-missing) and be followed by the
    product-package coverage floors gate."""
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    _require_ci_workflow_new_gates(wf)
    steps = wf["jobs"]["test"]["steps"]
    pytest_steps = [s for s in steps if "pytest" in str(s.get("run", ""))]
    # Exactly one step invokes pytest (the coverage step). The smoke test step
    # imports modules but does not run pytest.
    assert len(pytest_steps) == 1, (
        f"expected exactly one pytest step, found {len(pytest_steps)}: "
        f"{[s.get('name') for s in pytest_steps]}"
    )
    cmd = pytest_steps[0]["run"]
    assert "--cov=engine" in cmd
    assert "--cov=twin" in cmd
    assert "--cov=knowledge" in cmd
    assert "--cov=integrations" in cmd
    assert "--cov=ui" in cmd
    assert "--cov=scripts" in cmd
    assert "--cov-report=xml" in cmd
    assert "--cov-report=term-missing" in cmd
    assert "scripts.coverage_components_gate" in cmd
    assert "--xml coverage.xml" in cmd


def test_ci_workflow_uploads_coverage_artifact_with_existing_sha():
    """coverage.xml must be uploaded as an artifact using the exact same
    upload-artifact SHA the repo already uses, with if-no-files-found: error."""
    wf = yaml.safe_load(WORKFLOW_PATH.read_text(encoding="utf-8"))
    _require_ci_workflow_new_gates(wf)
    steps = wf["jobs"]["test"]["steps"]
    cov_upload = [s for s in steps
                  if "upload-artifact" in str(s.get("uses", ""))
                  and "coverage" in str(s.get("name", "")).lower()
                  or ("with" in s and s["with"].get("path") == "coverage.xml")]
    assert cov_upload, "coverage.xml artifact upload step missing"
    step = cov_upload[0]
    assert step["uses"] == f"actions/upload-artifact@{_UPLOAD_ARTIFACT_SHA}"
    assert step["with"]["path"] == "coverage.xml"
    assert step["with"]["if-no-files-found"] == "error"
