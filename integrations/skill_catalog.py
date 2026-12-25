"""Bounded discovery of local agentskills.io-style Markdown skills.

The catalog indexes metadata only. It never executes a skill script, expands a
scope, invokes a command, or treats a skill as authorization. Execution remains
a separate reviewed adapter concern.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

_MAX_SKILLS = 2_000
_MAX_SKILL_BYTES = 128 * 1024
_MAX_FIELD_LENGTH = 512


@dataclass(frozen=True)
class SkillRecord:
    """Searchable metadata for one local skill document."""

    name: str
    description: str
    path: str
    domain: str = ""
    subdomain: str = ""
    license: str = ""
    version: str = ""
    tags: tuple[str, ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "path": self.path,
            "domain": self.domain,
            "subdomain": self.subdomain,
            "license": self.license,
            "version": self.version,
            "tags": list(self.tags),
            "metadata_only": True,
            "executable": False,
        }


def _text(value: Any, field: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError(f"skill metadata field {field!r} must be text")
    value = value.strip()
    if len(value) > _MAX_FIELD_LENGTH:
        raise ValueError(f"skill metadata field {field!r} exceeds its length limit")
    return value


def _tags(value: Any) -> tuple[str, ...]:
    if value is None:
        return ()
    if not isinstance(value, list) or len(value) > 64:
        raise ValueError("skill metadata tags must be a bounded list")
    result: list[str] = []
    for item in value:
        tag = _text(item, "tags")
        if not tag:
            continue
        if tag not in result:
            result.append(tag)
    return tuple(result)


def _frontmatter(raw: str, source: str) -> dict[str, Any]:
    lines = raw.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError(f"{source}: missing YAML frontmatter")
    try:
        end = next(index for index, line in enumerate(lines[1:], start=1) if line.strip() == "---")
    except StopIteration as exc:
        raise ValueError(f"{source}: unterminated YAML frontmatter") from exc
    payload = yaml.safe_load("\n".join(lines[1:end]))
    if not isinstance(payload, dict):
        raise ValueError(f"{source}: frontmatter must be a mapping")
    return payload


def _read_skill(path: Path, root: Path) -> SkillRecord:
    try:
        info = path.stat()
        if not path.is_file() or info.st_size > _MAX_SKILL_BYTES:
            raise ValueError("skill file is not a regular bounded file")
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"cannot read skill: {exc}") from exc
    metadata = _frontmatter(raw, path.as_posix())
    name = _text(metadata.get("name"), "name")
    description = _text(metadata.get("description"), "description")
    if not name or not description:
        raise ValueError("skill metadata requires non-empty name and description")
    relative = path.resolve().relative_to(root.resolve()).as_posix()
    return SkillRecord(
        name=name,
        description=description,
        path=relative,
        domain=_text(metadata.get("domain"), "domain"),
        subdomain=_text(metadata.get("subdomain"), "subdomain"),
        license=_text(metadata.get("license"), "license"),
        version=_text(metadata.get("version"), "version"),
        tags=_tags(metadata.get("tags")),
    )


def load_skill_catalog(root: str | Path, *, query: str = "", limit: int = 50) -> dict[str, Any]:
    """Return bounded metadata for local ``SKILL.md`` files.

    ``root`` is the workspace root. Symlinks are skipped so a catalog cannot
    escape the workspace. A query matches the name, description, domain,
    subdomain, tags, and relative path case-insensitively.
    """
    workspace = Path(root).resolve(strict=True)
    if isinstance(query, bool) or not isinstance(query, str) or len(query.encode()) > 200:
        raise ValueError("query must be text of at most 200 UTF-8 bytes")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 100:
        raise ValueError("limit must be an integer from 1 to 100")
    skills_root = workspace / "skills"
    if not skills_root.is_dir():
        return {"schema": "cds.skill-catalog/1", "count": 0, "matched_count": 0, "skills": []}

    needle = query.casefold().strip()
    records: list[SkillRecord] = []
    errors: list[dict[str, str]] = []
    for path in sorted(skills_root.rglob("SKILL.md")):
        if len(records) >= _MAX_SKILLS:
            break
        try:
            if path.is_symlink() or not path.resolve().is_relative_to(workspace):
                continue
            record = _read_skill(path, workspace)
        except (OSError, ValueError) as exc:
            errors.append({"path": str(path.relative_to(workspace)), "error": str(exc)[:300]})
            continue
        haystack = " ".join((record.name, record.description, record.domain, record.subdomain, *record.tags, record.path)).casefold()
        if needle and needle not in haystack:
            continue
        records.append(record)

    records.sort(key=lambda item: (item.name.casefold(), item.path))
    return {
        "schema": "cds.skill-catalog/1",
        "count": min(len(records), limit),
        "matched_count": len(records),
        "truncated": len(records) > limit,
        "skills": [record.as_dict() for record in records[:limit]],
        "metadata_only": True,
        "execution": "not_performed",
        "errors": errors[:20],
    }
