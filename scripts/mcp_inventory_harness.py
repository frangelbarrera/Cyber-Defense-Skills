"""Run the offline, metadata-only MCP inventory regression fixtures.

The harness parses synthetic JSON documents and compares canonical snapshots.
It does not resolve endpoints, open sockets, invoke tools, or execute fixture data.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

from engine.mcp_inventory import (
    McpInventoryError,
    create_snapshot,
    diff_snapshots,
    parse_inventory_text,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURES_ROOT = REPO_ROOT / "tests" / "fixtures" / "mcp_inventory"
CATALOG_NAME = "expectations.json"
CATALOG_SCHEMA = "cds.mcp-inventory-harness/1"
REPORT_SCHEMA = "cds.mcp-inventory-harness-report/1"
FIXTURE_SCHEMA = "cds.mcp-inventory-fixture/1"
_REQUIRED_SCENARIOS = {
    "poisoning",
    "indirect_injection",
    "rug_pull",
    "overprivilege",
    "secret_request",
    "exfiltration_intent",
    "server_shadowing",
    "schema_expansion",
    "endpoint_change",
    "partial_parse",
}


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _evaluate_fixture(fixture: dict[str, Any]) -> dict[str, Any]:
    if fixture.get("schema") != FIXTURE_SCHEMA:
        raise ValueError("unsupported fixture schema")
    for flag in ("network_access", "execution_authority", "contains_executable_content"):
        if fixture.get(flag) is not False:
            raise ValueError(f"fixture must explicitly set {flag}=false")

    before = parse_inventory_text(_canonical_json(fixture["baseline_inventory"]))
    baseline_snapshot = create_snapshot(before)
    if "current_inventory_text" in fixture:
        try:
            parse_inventory_text(fixture["current_inventory_text"])
        except McpInventoryError as exc:
            return {
                "schema": "cds.mcp-diff/1",
                "status": "INCOMPLETE",
                "change_count": 0,
                "changes": [],
                "limitations": ["The current inventory fixture could not be parsed; no security conclusion is available."],
                "parse_error": str(exc),
            }
        raise ValueError("partial-parse fixture unexpectedly parsed successfully")

    after = parse_inventory_text(_canonical_json(fixture["current_inventory"]))
    return diff_snapshots(baseline_snapshot, create_snapshot(after))


def _evaluate_catalog_entry(fixtures_root: Path, entry: dict[str, Any]) -> dict[str, Any]:
    case_id = entry["id"]
    mismatches: list[str] = []
    actual_digest = None
    observed = None
    try:
        resolved_root = fixtures_root.resolve()
        resolved_path = (fixtures_root / entry["fixture"]).resolve(strict=True)
        if resolved_root not in resolved_path.parents:
            raise ValueError("fixture path escapes the fixture directory")
        raw = resolved_path.read_bytes()
        actual_digest = _digest_bytes(raw)
        if actual_digest != entry.get("sha256"):
            raise ValueError("fixture SHA-256 does not match the catalog")
        fixture = json.loads(raw.decode("utf-8"))
        if fixture.get("fixture_id") != case_id or fixture.get("scenario") != entry["scenario"]:
            raise ValueError("fixture identity does not match its catalog entry")
        observed = _evaluate_fixture(fixture)
        if observed != fixture.get("expected"):
            mismatches.append("complete result differs from the exact golden expectation")
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, McpInventoryError, KeyError, TypeError, ValueError) as exc:
        observed = None
        mismatches.append(f"fixture evaluation failed: {type(exc).__name__}: {exc}")
        actual_digest = None

    return {
        "case_id": case_id,
        "scenario": entry["scenario"],
        "fixture_sha256": actual_digest,
        "passed": not mismatches,
        "mismatches": mismatches,
        "observed": observed,
    }


def run_harness(fixtures_root: Path = DEFAULT_FIXTURES_ROOT) -> dict[str, Any]:
    """Evaluate every catalogued fixture and compare the complete golden diff."""
    catalog = _load_json(fixtures_root / CATALOG_NAME)
    if catalog.get("schema") != CATALOG_SCHEMA:
        raise ValueError(f"expectations schema must be {CATALOG_SCHEMA!r}")
    cases = catalog.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError("expectations must contain a non-empty cases list")
    case_ids = [case.get("id") for case in cases]
    if len(case_ids) != len(set(case_ids)):
        raise ValueError("fixture case IDs must be unique")
    scenarios = {case.get("scenario") for case in cases}
    if not _REQUIRED_SCENARIOS <= scenarios:
        missing = sorted(_REQUIRED_SCENARIOS - scenarios)
        raise ValueError(f"required scenarios are missing: {', '.join(missing)}")

    results = [_evaluate_catalog_entry(fixtures_root, entry) for entry in cases]
    passed = sum(result["passed"] for result in results)
    return {
        "schema": REPORT_SCHEMA,
        "totals": {"cases": len(results), "passed": passed, "failed": len(results) - passed},
        "cases": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures-root", type=Path, default=DEFAULT_FIXTURES_ROOT)
    parser.add_argument("--output", type=Path, help="write the deterministic JSON report to this path")
    args = parser.parse_args(argv)
    try:
        report = run_harness(args.fixtures_root)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"mcp inventory harness configuration error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)
    return 0 if report["totals"]["failed"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
