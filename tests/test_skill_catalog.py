from __future__ import annotations

from pathlib import Path

import pytest

from integrations.skill_catalog import (
    SkillRecord,
    _frontmatter,
    _tags,
    _text,
    load_skill_catalog,
)


def _write_skill(root: Path, relative: str, metadata: str) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"---\n{metadata}\n---\n\nBody is never executed.\n", encoding="utf-8")
    return path


def test_skill_record_and_catalog_are_sorted_bounded_and_metadata_only(tmp_path: Path) -> None:
    _write_skill(
        tmp_path,
        "skills/zulu/SKILL.md",
        "name: Zulu\ndescription: Network incident response\ndomain: security\nsubdomain: cloud\nlicense: MIT\nversion: '1.2'\ntags: [blue-team, triage, blue-team, '']",
    )
    _write_skill(
        tmp_path,
        "skills/alpha/SKILL.md",
        "name: Alpha\ndescription: Identity hardening\ndomain: security\nsubdomain: identity\ntags: [iam, access]",
    )

    result = load_skill_catalog(tmp_path, limit=1)

    assert result["schema"] == "cds.skill-catalog/1"
    assert result["matched_count"] == 2
    assert result["count"] == 1
    assert result["truncated"] is True
    assert result["skills"][0] == {
        "name": "Alpha",
        "description": "Identity hardening",
        "path": "skills/alpha/SKILL.md",
        "domain": "security",
        "subdomain": "identity",
        "license": "",
        "version": "",
        "tags": ["iam", "access"],
        "metadata_only": True,
        "executable": False,
    }
    assert result["metadata_only"] is True
    assert result["execution"] == "not_performed"
    assert result["errors"] == []

    filtered = load_skill_catalog(tmp_path, query="CLOUD")
    assert filtered["matched_count"] == 1
    assert filtered["skills"][0]["name"] == "Zulu"
    assert filtered["skills"][0]["tags"] == ["blue-team", "triage"]

    record = SkillRecord("A", "B", "skills/a/SKILL.md")
    assert record.as_dict()["executable"] is False


def test_catalog_returns_empty_shape_when_skills_directory_is_missing(tmp_path: Path) -> None:
    assert load_skill_catalog(tmp_path) == {
        "schema": "cds.skill-catalog/1",
        "count": 0,
        "matched_count": 0,
        "skills": [],
    }


def test_catalog_collects_bounded_errors_and_keeps_valid_records(tmp_path: Path) -> None:
    _write_skill(tmp_path, "skills/good/SKILL.md", "name: Good\ndescription: Valid skill")
    for index in range(22):
        _write_skill(
            tmp_path,
            f"skills/bad-{index:02d}/SKILL.md",
            "description: Missing required name",
        )

    result = load_skill_catalog(tmp_path)

    assert result["matched_count"] == 1
    assert result["skills"][0]["name"] == "Good"
    assert len(result["errors"]) == 20
    assert all("path" in item and "error" in item for item in result["errors"])


def test_catalog_skips_symlinks_and_rejects_oversized_invalid_and_non_file_inputs(tmp_path: Path) -> None:
    skills = tmp_path / "skills"
    outside = tmp_path / "outside.md"
    outside.parent.mkdir(parents=True, exist_ok=True)
    outside.write_text("---\nname: Outside\ndescription: outside\n---\n", encoding="utf-8")
    link = skills / "linked" / "SKILL.md"
    link.parent.mkdir(parents=True)
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks are not supported on this platform")

    oversized = skills / "oversized" / "SKILL.md"
    oversized.parent.mkdir(parents=True)
    oversized.write_bytes(b"x" * (128 * 1024 + 1))
    invalid_utf8 = skills / "invalid-utf8" / "SKILL.md"
    invalid_utf8.parent.mkdir(parents=True)
    invalid_utf8.write_bytes(b"\xff\xfe")
    directory = skills / "directory" / "SKILL.md"
    directory.mkdir(parents=True)

    result = load_skill_catalog(tmp_path)

    assert result["matched_count"] == 0
    assert len(result["errors"]) == 3
    assert not any(item["path"].startswith("skills/linked") for item in result["errors"])


@pytest.mark.parametrize("query", [True, 1, object(), "é" * 101])
def test_catalog_rejects_invalid_or_oversized_queries(tmp_path: Path, query: object) -> None:
    with pytest.raises(ValueError, match="query must be text"):
        load_skill_catalog(tmp_path, query=query)  # type: ignore[arg-type]


@pytest.mark.parametrize("limit", [True, 0, 101, 1.5])
def test_catalog_rejects_invalid_limits(tmp_path: Path, limit: object) -> None:
    with pytest.raises(ValueError, match="limit must be an integer"):
        load_skill_catalog(tmp_path, limit=limit)  # type: ignore[arg-type]


def test_text_and_tag_metadata_validation() -> None:
    assert _text(None, "optional") == ""
    assert _text("  value  ", "field") == "value"
    with pytest.raises(ValueError, match="must be text"):
        _text(3, "name")
    with pytest.raises(ValueError, match="length limit"):
        _text("x" * 513, "name")

    assert _tags(None) == ()
    assert _tags(["one", "", "two", "one"]) == ("one", "two")
    with pytest.raises(ValueError, match="bounded list"):
        _tags("not-a-list")
    with pytest.raises(ValueError, match="bounded list"):
        _tags(["tag"] * 65)
    with pytest.raises(ValueError, match="must be text"):
        _tags([4])


def test_frontmatter_requires_delimited_yaml_mapping() -> None:
    assert _frontmatter("---\nname: Example\n---\nbody", "example") == {"name": "Example"}
    with pytest.raises(ValueError, match="missing YAML frontmatter"):
        _frontmatter("name: Example", "example")
    with pytest.raises(ValueError, match="unterminated YAML frontmatter"):
        _frontmatter("---\nname: Example", "example")
    with pytest.raises(ValueError, match="must be a mapping"):
        _frontmatter("---\n- scalar\n---", "example")
