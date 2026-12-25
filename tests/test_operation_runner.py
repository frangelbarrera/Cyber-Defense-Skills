import pytest

from engine.operations.runner import (
    OperationError,
    ProcessResult,
    run_reviewed_local_operation,
)


def _fake(argv, timeout, output_limit):
    assert argv[0].startswith("/usr/bin/") or "/" in argv[0]
    assert timeout > 0
    assert output_limit > 0
    return ProcessResult(returncode=0, stdout=b'{"findings": []}', stderr=b"")


def test_reviewed_local_adapters_use_fixed_commands(tmp_path, monkeypatch):
    root = tmp_path / "scan"
    root.mkdir()
    monkeypatch.setattr("engine.operations.runner._tool_path", lambda tool: f"/usr/bin/{tool}")
    cases = [
        ("nmap-safe-profile", {"host": "192.0.2.10", "ports": [443, 80]}),
        ("clamav-file-scan", {"path": str(root)}),
        ("semgrep-sast", {"path": str(root), "config": "auto"}),
        ("trivy-image-fs", {"path": str(root)}),
    ]
    for tool_id, target in cases:
        result = run_reviewed_local_operation(tool_id, target, executor=_fake)
        assert result["schema"] == "cds.operation-result/1"
        assert result["status"] == "ok"
        assert result["provenance"]["shell"] is False
        assert result["execution"] == "performed"


def test_nmap_rejects_shell_metacharacters(monkeypatch):
    monkeypatch.setattr("engine.operations.runner._tool_path", lambda tool: "/usr/bin/nmap")
    with pytest.raises(OperationError) as exc:
        run_reviewed_local_operation(
            "nmap-safe-profile", {"host": "192.0.2.10;id", "ports": [443]}, executor=_fake
        )
    assert exc.value.code == "NMAP_TARGET_INVALID"


def test_local_path_must_be_absolute_and_existing():
    with pytest.raises(OperationError) as exc:
        run_reviewed_local_operation("clamav-file-scan", {"path": "relative.txt"}, executor=_fake)
    assert exc.value.code == "OPERATION_PATH_INVALID"


def test_unknown_operation_fails_closed():
    with pytest.raises(OperationError) as exc:
        run_reviewed_local_operation("arbitrary-shell", {}, executor=_fake)
    assert exc.value.code == "OPERATION_NOT_IMPLEMENTED"
