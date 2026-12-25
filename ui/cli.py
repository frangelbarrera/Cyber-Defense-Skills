"""Simulation-only CLI with conditional, read-only scenario runs."""
from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path

import engine
from engine.agent.adapters import TwinScenarioAdapter
from engine.agent.decision import LLMBranchSelector
from engine.agent.evidence import EvidenceStore, verify_evidence_store
from engine.agent.runtime import ScenarioRunner
from engine.agent.scenario import ScenarioError, load_scenario
from engine.assessment_manifest import fingerprint_inputs
from engine.execution.audit import AuditLog, verify_audit_log
from engine.execution.net_guard import NetworkEgressBlocked, network_guard
from engine.execution.safety import Action, ActionType, SafetyGate, SafetyViolation
from engine.kb import KBError, KnowledgeBase
from engine.labcheck import LabCheckError, render_lab_check_markdown, run_lab_check
from engine.orchestrator.agent import FAIL_ON_CHOICES, Orchestrator
from engine.reporting.diff import diff_assessments, load_assessment, render_diff_console, render_diff_markdown
from twin.adapters.yaml_loader import load_twin
from twin.models import TwinValidationError

BANNER = f"""CYBER-DEFENSE-SKILLS v{engine.__version__}
Simulation-only OT assessment. Never target production OT networks.
Targets must declare simulation: true.
"""
COLORS = {"step": "\033[92m", "warn": "\033[93m", "reset": "\033[0m"}


def _c(args, key, value):
    if not getattr(args, "no_color", False) and sys.stdout.isatty():
        return f"{COLORS[key]}{value}{COLORS['reset']}"
    return value


def _speaker(args):
    def say(kind, value):
        if kind in ("step", "warn"):
            print(_c(args, kind, value))

    return say


def _resolve_knowledge(value=None):
    import os
    candidates = [Path(value)] if value else []
    env_dir = os.environ.get("CDS_KNOWLEDGE")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates += [Path.cwd() / "knowledge", Path(__file__).resolve().parent.parent / "knowledge"]
    for path in candidates:
        if path.exists():
            return path
    raise KBError("knowledge directory not found; pass --knowledge-dir or run from repo root")


def cmd_labs(args):
    if args.labs_command == "show":
        twin = load_twin(args.show)
        data = twin.summary()
        if args.full:
            print(json.dumps(data, indent=2))
        else:
            print(f"{data['name']} ({data['id']}) - simulation={data['simulation']}")
        return 0
    directory = Path(args.labs_dir)
    if not directory.exists():
        print(f"labs directory not found: {directory}", file=sys.stderr)
        return 4
    for path in sorted(list(directory.glob("*.yaml")) + list(directory.glob("*.yml"))):
        try:
            print(f"{path}  {load_twin(path).meta.name}")
        except TwinValidationError as exc:
            print(f"{path} INVALID: {exc}")
    return 0


def cmd_twin(args):
    twin = load_twin(args.file)
    if args.subcommand == "validate":
        summary = twin.summary()
        print(
            f"OK: '{twin.meta.name}' is a valid simulation twin ({twin.meta.id}); "
            f"zones={summary['zones']} assets={summary['assets']}"
        )
    else:
        print(json.dumps(twin.summary(), indent=2))
    return 0


def cmd_knowledge(args):
    kb = KnowledgeBase.load(_resolve_knowledge(args.knowledge_dir))
    for key, value in kb.stats().items():
        print(f"{key:18s} {value}")
    if args.list_techniques:
        for item in sorted(kb.techniques.values(), key=lambda x: x.id):
            print(f"{item.id} {item.name}")
    if args.list_malware:
        for profile in sorted(kb.malware_profiles.values(), key=lambda x: x.id):
            print(f"{profile.id} {profile.name}")
    return 0


def cmd_assess(args):
    print(BANNER)
    # Capture the original twin bytes before loading; Orchestrator rechecks the
    # same path after execution before emitting a reproducibility manifest.
    input_fingerprints_before = fingerprint_inputs([
        ("simulation_twin", args.twin)
    ])
    twin = load_twin(args.twin)
    kb = KnowledgeBase.load(_resolve_knowledge(args.knowledge_dir))
    result = Orchestrator(
        twin=twin, kb=kb, report_dir=args.report_dir, planner=args.planner,
        fail_on=args.fail_on, max_actions_total=args.max_actions,
        speaker=_speaker(args), twin_source=args.twin,
        initial_input_fingerprints=input_fingerprints_before,
        multiagent=getattr(args, "multiagent", False),
    ).run()
    ctx = result.context
    print(f"Assessment complete: findings={len(ctx.findings)} reverted={ctx.reverted_cleanly} audit={ctx.audit_verified}")
    if result.report_md:
        print(f"report markdown: {result.report_md}\nreport JSON: {result.report_json}")
    print(f"AI planner: mode={ctx.llm_status.mode} status={ctx.llm_status.status}")
    if ctx.aborted_reason:
        print(f"aborted: {ctx.aborted_reason}")
    return result.exit_code


def cmd_diff(args):
    diff = diff_assessments(load_assessment(args.old), load_assessment(args.new))
    print(render_diff_console(diff))
    if args.markdown:
        out = Path(args.markdown)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(render_diff_markdown(diff), encoding="utf-8")
    return 0


def cmd_lab_check(args):
    twin = load_twin(args.twin)
    kb = KnowledgeBase.load(_resolve_knowledge(args.knowledge_dir))
    report = run_lab_check(
        args.log, twin=twin, kb=kb, protocol=args.protocol,
        flood_threshold=args.flood_threshold)
    print(
        f"lab-check: {report.events_total} events, {len(report.behaviors)} behaviors, "
        f"{len(report.misses)} predicted detection gaps"
    )
    md = render_lab_check_markdown(report, twin.meta.name)
    if args.markdown:
        out = Path(args.markdown)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(md, encoding="utf-8")
    else:
        print(md)
    return 0


def cmd_safety_check(args):
    twin = load_twin(Path(__file__).resolve().parent.parent / "twin/labs/minimal_lab.yaml")
    gate = SafetyGate(twin, max_actions_total=10)
    gate.validate(Action(ActionType.READ_TWIN_STATE, "self-test", {}),
                  target_twin_id=twin.meta.id)
    invalid_action = Action(ActionType.READ_TWIN_STATE, "must fail", {})
    object.__setattr__(invalid_action, "type", "deploy_exploit")
    try:
        gate.validate(invalid_action, target_twin_id=twin.meta.id)
    except SafetyViolation:
        pass
    else:
        return 4
    with network_guard():
        try:
            import socket
            socket.create_connection(("93.184.216.34", 80), timeout=0.2)
            return 4
        except NetworkEgressBlocked:
            pass
        except OSError:
            return 4
    print("Self-test passed: allowlist and best-effort process-level egress guard active.")
    return 0


def _validate_cli_scenario(path):
    scenario = load_scenario(path)
    unsupported = sorted({n.action for n in scenario.nodes.values()} - {"observe", "check"})
    if unsupported:
        raise ScenarioError(f"unsupported scenario actions: {', '.join(unsupported)}")
    return scenario


def cmd_scenario_validate(args):
    scenario = _validate_cli_scenario(args.file)
    print(f"Scenario valid: {scenario.id} v{scenario.version}; {len(scenario.nodes)} nodes; max_steps={scenario.max_steps}")
    print("Registered actions: observe, check (read-only).")
    return 0


def cmd_scenario_run(args):
    scenario = _validate_cli_scenario(args.file)
    if args.max_actions < 1:
        raise ValueError("--max-actions must be positive")
    twin = load_twin(args.twin)
    adapter = TwinScenarioAdapter(
        twin, telemetry_jsonl=args.telemetry_jsonl, protocol=args.protocol)
    report_dir = Path(args.report_dir)
    report_dir.mkdir(parents=True, exist_ok=True)
    run_id = uuid.uuid4().hex
    audit_path = report_dir / "audit-log.jsonl"
    evidence_path = report_dir / "scenario-evidence.jsonl"
    selector = (
        LLMBranchSelector(audit_path=report_dir / "llm-transfer-audit.jsonl")
        if args.planner == "llm" else None
    )
    result = None
    # #171: close failures (including fsync failures on the durability path)
    # are disclosed in the run's report instead of silently passing or
    # crashing without context.
    close_errors: list[str] = []
    audit = AuditLog(audit_path)
    store = EvidenceStore(evidence_path)
    try:
        audit.append("scenario_start", {
            "run_id": run_id, "scenario_id": scenario.id, "twin_id": twin.meta.id,
            "planner": args.planner, "telemetry_jsonl_used": bool(args.telemetry_jsonl)})
        gate = SafetyGate(twin, audit=audit, max_actions_total=args.max_actions)
        result = ScenarioRunner(
            adapter, safety_gate=gate, audit=audit,
            evidence_store=store, decision_provider=selector, run_id=run_id).run(scenario)
        audit.append("scenario_finish", {
            "run_id": run_id, "status": result.status, "steps": result.steps,
            "terminal_reached": result.terminal_reached,
            "recovery_succeeded": result.recovery_succeeded})
    finally:
        for handle, label in ((audit, "audit chain"), (store, "evidence store")):
            try:
                handle.close()
            except Exception as exc:
                close_errors.append(
                    f"{label} close failed: {type(exc).__name__}")
    audit_ok, audit_msg = verify_audit_log(audit_path)
    evidence_ok, evidence_msg = verify_evidence_store(evidence_path)
    status = result.status
    if (not audit_ok or not evidence_ok or result.recovery_succeeded is not True
            or close_errors):
        status = "safety_failure"
    report = {
        **result.to_dict(), "status": status, "twin_id": twin.meta.id,
        "audit": {"path": str(audit_path), "verified": audit_ok, "message": audit_msg},
        "evidence_store": {"path": str(evidence_path), "verified": evidence_ok, "message": evidence_msg},
        "close_failures": close_errors,
        "planner": selector.to_dict() if selector else {
            "mode": "deterministic", "status": "used",
            "detail": "YAML conditions and ordered branches determined every transition."},
        "safety_scope": "simulation twin; registered read-only actions; no adapter network connections",
    }
    output = report_dir / "scenario-report.json"
    output.write_text(
        json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False) + "\n",
        encoding="utf-8")
    print(f"Scenario {scenario.id}: {status}; steps={result.steps}; terminal={result.terminal_reached}")
    print(f"recovery={result.recovery_succeeded}; audit={audit_ok}; evidence={evidence_ok}")
    print(f"report: {output}\nevidence: {evidence_path}")
    if selector:
        print(f"LLM branch selector: {selector.status}; configured endpoint receives sanitized lab metadata.")
    for error in result.errors:
        print(f"note: {error}")
    if status == "completed" and result.terminal_reached:
        return 0
    if status in {"blocked", "safety_failure"}:
        return 3
    return 4


def build_parser():
    root = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        prog="cyber-defense-skills",
        description="Simulation-only OT assessment against digital twins and offline lab evidence.")
    sub = parser.add_subparsers(dest="command", required=True)
    labs = sub.add_parser("labs")
    ls = labs.add_subparsers(dest="labs_command", required=True)
    p = ls.add_parser("list")
    p.add_argument("--labs-dir", default=str(root / "twin/labs"))
    p.set_defaults(func=cmd_labs)
    p = ls.add_parser("show")
    p.add_argument("show")
    p.add_argument("--full", action="store_true")
    p.set_defaults(func=cmd_labs)
    p = sub.add_parser("twin")
    ts = p.add_subparsers(dest="subcommand", required=True)
    p = ts.add_parser("validate")
    p.add_argument("file")
    p.set_defaults(func=cmd_twin)
    p = ts.add_parser("show")
    p.add_argument("file")
    p.set_defaults(func=cmd_twin)
    p = sub.add_parser("knowledge")
    p.add_argument("--knowledge-dir")
    p.add_argument("--list-techniques", action="store_true")
    p.add_argument("--list-malware", action="store_true")
    p.set_defaults(func=cmd_knowledge)
    p = sub.add_parser("assess")
    p.add_argument("twin")
    p.add_argument("--report-dir", default="out/assessment")
    p.add_argument("--knowledge-dir")
    p.add_argument("--planner", choices=["heuristic", "llm"], default="heuristic")
    p.add_argument(
        "--multiagent", action="store_true",
        help="run the deterministic multi-agent evaluation and embed its section in the reports",
    )
    p.add_argument("--fail-on", choices=list(FAIL_ON_CHOICES), default="none")
    p.add_argument("--max-actions", type=int, default=50000)
    p.add_argument("--no-color", action="store_true")
    p.set_defaults(func=cmd_assess)
    p = sub.add_parser("scenario")
    ss = p.add_subparsers(dest="scenario_command", required=True)
    p = ss.add_parser("validate")
    p.add_argument("file")
    p.set_defaults(func=cmd_scenario_validate)
    p = ss.add_parser("run")
    p.add_argument("file")
    p.add_argument("--twin", required=True)
    p.add_argument("--telemetry-jsonl")
    p.add_argument("--protocol", default="modbus-tcp")
    p.add_argument("--planner", choices=["deterministic", "llm"], default="deterministic")
    p.add_argument("--report-dir", default="out/scenario")
    p.add_argument("--max-actions", type=int, default=1000)
    p.set_defaults(func=cmd_scenario_run)
    p = sub.add_parser("diff")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--markdown")
    p.set_defaults(func=cmd_diff)
    p = sub.add_parser("lab-check")
    p.add_argument("log")
    p.add_argument("--twin", required=True)
    p.add_argument("--knowledge-dir")
    p.add_argument("--protocol", default="modbus-tcp")
    p.add_argument("--flood-threshold", type=int, default=20)
    p.add_argument("--markdown")
    p.set_defaults(func=cmd_lab_check)
    p = sub.add_parser("safety-check")
    p.add_argument("--no-color", action="store_true")
    p.set_defaults(func=cmd_safety_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (TwinValidationError, KBError, LabCheckError, ScenarioError,
            FileNotFoundError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 4
    except SafetyViolation as exc:
        print(f"safety violation: {exc}", file=sys.stderr)
        return 3
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
