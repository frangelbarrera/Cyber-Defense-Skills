"""Generate a deterministic CycloneDX 1.5 SBOM from installed distribution metadata.

Standard library only: the inventory comes from ``importlib.metadata``, so the
SBOM describes exactly the environment CI installs and tests (the project
distribution plus every distribution visible to the interpreter). Output is
byte-deterministic: components and dependency edges are sorted, there are no
timestamps, and the serial number is a name-derived UUIDv5.

Scope (see ``docs/supply-chain-security.md``): an SBOM is an *integrity
inventory* of components. It does not assert provenance (who built it, from
which commit) or authenticity (a cryptographic signature). Those properties
are documented separately and are handled by the CI checksums today and, as a
pending recommendation, by signed attestations when release publishing starts.

Usage::

    python -m scripts.generate_sbom --output dist/sbom.cdx.json
    python -m scripts.generate_sbom            # report to stdout

Exit codes: 0 on success, 2 when the project distribution is not installed or
the metadata cannot be read.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from importlib import metadata
from pathlib import Path
from typing import Any

CYCLONEDX_SPEC_VERSION = "1.5"
GENERATOR_NAME = "cyber-defense-skills-sbom-generator"
GENERATOR_VERSION = "1.0.0"
ROOT_DISTRIBUTION = "cyber-defense-skills"
_SERIAL_NAMESPACE_CONTEXT = "https://cyber-defense-skills.invalid/sbom/"


def _canonical(name: str) -> str:
    """PEP 503 name normalization."""
    return re.sub(r"[-_.]+", "-", name).strip().lower()


def _purl(name: str, version: str) -> str:
    return f"pkg:pypi/{_canonical(name)}@{version}"


def _requirement_name(requirement: str) -> str | None:
    """Extract the normalized distribution name from a PEP 508 requirement."""
    name = re.split(r"[;<=>!~\[ (]", requirement, maxsplit=1)[0].strip()
    return _canonical(name) if name else None


def _installed_distributions() -> dict[str, metadata.Distribution]:
    """Index all visible distributions by canonical name (first one wins)."""
    index: dict[str, metadata.Distribution] = {}
    for dist in metadata.distributions():
        name = dist.metadata["Name"] if "Name" in dist.metadata else None
        version = dist.metadata["Version"] if "Version" in dist.metadata else None
        if not name or not version:
            continue
        key = _canonical(name)
        index.setdefault(key, dist)
    return index


def _component(dist: metadata.Distribution) -> dict[str, Any]:
    name = dist.metadata["Name"]
    version = dist.metadata["Version"]
    purl = _purl(name, version)
    return {"bom-ref": purl, "type": "library", "name": name, "version": version, "purl": purl}


def build_sbom() -> dict[str, Any]:
    """Build the CycloneDX 1.5 document for the installed environment."""
    dists = _installed_distributions()
    root_key = _canonical(ROOT_DISTRIBUTION)
    if root_key not in dists:
        raise ValueError(
            f"SBOM error: distribution '{ROOT_DISTRIBUTION}' is not installed in this "
            "environment; install the project first (pip install -e '.')."
        )

    components = [_component(dists[key]) for key in sorted(dists)]
    root_purl = _purl(dists[root_key].metadata["Name"], dists[root_key].metadata["Version"])
    root_component = next(c for c in components if c["bom-ref"] == root_purl)

    dependencies = []
    for key in sorted(dists):
        dist = dists[key]
        refs = set()
        for requirement in dist.requires or []:
            target = _requirement_name(requirement)
            if target and target in dists and target != key:
                refs.add(_purl(dists[target].metadata["Name"], dists[target].metadata["Version"]))
        dependencies.append({"ref": _purl(dist.metadata["Name"], dist.metadata["Version"]),
                             "dependsOn": sorted(refs)})

    serial = uuid.uuid5(uuid.NAMESPACE_URL, f"{_SERIAL_NAMESPACE_CONTEXT}{root_component['purl']}")
    return {
        "bomFormat": "CycloneDX",
        "specVersion": CYCLONEDX_SPEC_VERSION,
        "serialNumber": f"urn:uuid:{serial}",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [
                    {"type": "application", "name": GENERATOR_NAME, "version": GENERATOR_VERSION}
                ]
            },
            "component": root_component,
        },
        "components": [c for c in components if c["bom-ref"] != root_component["bom-ref"]],
        "dependencies": dependencies,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate a deterministic CycloneDX 1.5 SBOM from installed metadata.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Write the SBOM JSON to this path instead of stdout",
    )
    args = parser.parse_args(argv)

    try:
        sbom = build_sbom()
    except ValueError as exc:
        parser.exit(2, f"error: {exc}\n")
    payload = json.dumps(sbom, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(payload, encoding="utf-8")
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
