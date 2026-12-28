"""Declarative legal and regulatory knowledge for research and compliance support.

This package intentionally does not decide legal compliance. It validates source-linked
records and exposes applicability inputs, obligations, deadlines and mappings for a
human-reviewed workflow.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_REQUIRED_FILES = (
    "sources.yaml",
    "jurisdictions.yaml",
    "instruments.yaml",
    "obligations.yaml",
    "mappings.yaml",
)


@dataclass(frozen=True)
class LegalCatalog:
    """Loaded legal catalog with source-linked records and validation findings."""

    path: Path
    sources: list[dict[str, Any]]
    jurisdictions: list[dict[str, Any]]
    instruments: list[dict[str, Any]]
    obligations: list[dict[str, Any]]
    mappings: list[dict[str, Any]]
    findings: tuple[str, ...]

    @property
    def is_valid(self) -> bool:
        return not self.findings

    @property
    def source_ids(self) -> set[str]:
        return {item["id"] for item in self.sources}

    @property
    def instrument_ids(self) -> set[str]:
        return {item["id"] for item in self.instruments}


def load(path: str | Path) -> LegalCatalog:
    """Load the versioned catalog from a directory and validate cross-references."""
    root = Path(path)
    documents: dict[str, Any] = {}
    findings: list[str] = []
    for filename in _REQUIRED_FILES:
        target = root / filename
        if not target.is_file():
            findings.append(f"missing required file: {filename}")
            documents[filename] = []
            continue
        try:
            value = yaml.safe_load(target.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            findings.append(f"cannot load {filename}: {exc}")
            value = {}
        documents[filename] = value or {}

    sources = _records(documents["sources.yaml"], "sources", findings)
    jurisdictions = _records(documents["jurisdictions.yaml"], "jurisdictions", findings)
    instruments = _records(documents["instruments.yaml"], "instruments", findings)
    obligations = _records(documents["obligations.yaml"], "obligations", findings)
    mappings = _records(documents["mappings.yaml"], "mappings", findings)
    source_ids = {item.get("id") for item in sources}
    jurisdiction_ids = {item.get("id") for item in jurisdictions}
    instrument_ids = {item.get("id") for item in instruments}

    _unique_ids(sources, "sources", findings)
    _unique_ids(jurisdictions, "jurisdictions", findings)
    _unique_ids(instruments, "instruments", findings)
    _unique_ids(obligations, "obligations", findings)
    _unique_ids(mappings, "mappings", findings)

    for index, record in enumerate(sources):
        _require(record, "url", f"sources[{index}]", findings)
        if not str(record.get("url", "")).startswith("https://"):
            findings.append(f"sources[{index}].url must use https")
    for index, record in enumerate(instruments):
        _refs(record, "source_ids", source_ids, f"instruments[{index}]", findings)
        _refs(record, "jurisdiction_ids", jurisdiction_ids, f"instruments[{index}]", findings)
    for index, record in enumerate(obligations):
        _refs(record, "source_ids", source_ids, f"obligations[{index}]", findings)
        _refs(record, "instrument_ids", instrument_ids, f"obligations[{index}]", findings)
    for index, record in enumerate(mappings):
        _refs(record, "obligation_ids", {item.get("id") for item in obligations},
              f"mappings[{index}]", findings)

    return LegalCatalog(root, sources, jurisdictions, instruments, obligations, mappings, tuple(findings))


def _records(document: Any, key: str, findings: list[str]) -> list[dict[str, Any]]:
    if not isinstance(document, dict) or document.get("schema_version") != 1:
        findings.append(f"{key}: expected schema_version: 1")
    records = document.get(key) if isinstance(document, dict) else None
    if not isinstance(records, list):
        findings.append(f"{key}: expected a list")
        return []
    result = [item for item in records if isinstance(item, dict)]
    if len(result) != len(records):
        findings.append(f"{key}: every record must be a mapping")
    for index, item in enumerate(result):
        _require(item, "id", f"{key}[{index}]", findings)
    return result


def _unique_ids(records: list[dict[str, Any]], kind: str, findings: list[str]) -> None:
    ids = [item.get("id") for item in records]
    if len(ids) != len(set(ids)):
        findings.append(f"{kind}: ids must be unique")


def _require(record: dict[str, Any], field: str, path: str, findings: list[str]) -> None:
    if not isinstance(record.get(field), str) or not record[field].strip():
        findings.append(f"{path}.{field} must be a non-empty string")


def _refs(record: dict[str, Any], field: str, allowed: set[Any], path: str,
          findings: list[str]) -> None:
    values = record.get(field)
    if not isinstance(values, list) or not values:
        findings.append(f"{path}.{field} must be a non-empty list")
        return
    for value in values:
        if value not in allowed:
            findings.append(f"{path}.{field} references unknown id {value!r}")


__all__ = ["LegalCatalog", "load"]
