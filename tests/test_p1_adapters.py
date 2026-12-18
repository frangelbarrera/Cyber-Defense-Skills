"""Adversarial and contract tests for P1 offline evidence adapters."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.ingest.p1_adapters import P1ImportError, import_osv, import_sbom, import_wazuh


def _write(path: Path, value: str) -> Path:
    path.write_text(value, encoding="utf-8")
    return path


def test_osv_preserves_provenance_and_does_not_confirm_deployment(tmp_path: Path) -> None:
    path = _write(tmp_path / "osv.json", json.dumps({
        "id": "OSV-DEMO-1",
        "summary": "demo",
        "affected": [{"package": {"ecosystem": "PyPI", "name": "demo"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}]}]}],
    }))
    result = import_osv(path)
    assert result["provenance"]["sha256"]
    assert result["claims"]["observed"][0]["value"]["affected"][0]["package"] == "demo"
    assert result["claims"]["unknown"][0]["value"]["status"] == "not_assessed"


def test_sbom_cyclonedx_becomes_universal_asset_and_dependency_graph(tmp_path: Path) -> None:
    path = _write(tmp_path / "bom.json", json.dumps({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "components": [
            {"bom-ref": "a", "type": "library", "name": "a", "version": "1.0", "purl": "pkg:pypi/a@1.0"},
            {"bom-ref": "b", "type": "library", "name": "b", "version": "2.0", "purl": "pkg:pypi/b@2.0"},
        ],
        "dependencies": [{"ref": "a", "dependsOn": ["b"]}],
    }))
    result = import_sbom(path)
    assets = result["universal_assets"]["assets"]
    assert {asset["asset_id"] for asset in assets} == {"component:a", "component:b"}
    assert assets[0]["relationships"] == [{"target_asset_id": "component:b", "type": "depends_on"}]
    assert result["provenance"]["declared"]["deployment"] == "not_established"


def test_sbom_spdx_uses_spdx_identifier_when_no_purl(tmp_path: Path) -> None:
    path = _write(tmp_path / "spdx.json", json.dumps({
        "spdxVersion": "SPDX-2.3",
        "packages": [{"SPDXID": "SPDXRef-Pkg", "name": "demo", "versionInfo": "1.0"}],
    }))
    result = import_sbom(path)
    assert result["universal_assets"]["assets"][0]["identifiers"][0]["type"] == "other"


def test_wazuh_redacts_secret_like_fields_and_disables_active_features(tmp_path: Path) -> None:
    path = _write(tmp_path / "wazuh.json", json.dumps({
        "data": [{"id": "agent-1", "agent": {"id": "001"}, "password": "never-copy", "message": "event"}],
    }))
    result = import_wazuh(path)
    value = result["claims"]["observed"][0]["value"]
    assert "password" not in value
    assert result["provenance"]["declared"]["active_response"] is False
    assert result["provenance"]["declared"]["command_monitoring"] is False


@pytest.mark.parametrize("payload", [
    '{"id":"x","id":"y"}',
    '{"id":"x","affected":[{"package":{"ecosystem":"PyPI","name":"x"}}],"bad":NaN}',
])
def test_json_ambiguity_fails_closed(tmp_path: Path, payload: str) -> None:
    with pytest.raises(P1ImportError):
        import_osv(_write(tmp_path / "bad.json", payload))


def test_symlink_is_rejected(tmp_path: Path) -> None:
    target = _write(tmp_path / "target.json", '{"id":"x"}')
    link = tmp_path / "link.json"
    link.symlink_to(target)
    with pytest.raises(P1ImportError, match="symbolic link"):
        import_osv(link)
