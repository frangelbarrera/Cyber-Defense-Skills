"""Orchestrator: executes a full assessment against a simulation twin.

Flow:
  1. Load twin + knowledge base (caller).
  2. Build deterministic plan (optionally re-prioritized by an LLM - see llm.py;
     the LLM's contribution and its status are disclosed in the report).
  3. Enter the network egress guard; execute every step through the SafetyGate
     (allowlist + twin binding + kill-switch + rate limits + audit log).
     Technique simulation mutates the twin runtime state (typed effects with
     per-field deltas); a dedicated revert phase restores the baseline and
     verifies reversion.
  4. Build Markdown + JSON reports (WRITE_REPORT action).
  5. Verify the audit chain and embed its head hash in the report.

Exit codes: 0 = assessment ran (severity gate not tripped), 2 = findings at
or above ``fail_on`` severity, 3 = safety violation, 4 = other error.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import engine
from engine.assessment_manifest import (
    AssessmentManifestError,
    add_report_integrity,
    build_assessment_manifest,
    fingerprint_inputs,
)
from engine.cve_intelligence import CveAssessment, assess_cve_intelligence
from engine.execution.audit import AuditLog, verify_audit_log
from engine.execution.net_guard import network_guard
from engine.execution.safety import Action, ActionType, SafetyGate, SafetyViolation
from engine.kb import KnowledgeBase
from engine.orchestrator import simulate as sim
from engine.orchestrator.chains import build_chains
from engine.orchestrator.llm import LLMStatus, prioritize_plan
from engine.orchestrator.paths import AttackPath, analyze_paths
from engine.orchestrator.planner import Plan, PlanStep, build_plan
from engine.orchestrator.technology_context import (
    TechnologyContextError,
    build_technology_context,
)
from engine.predicates import evaluate_predicates, matched_assets
from engine.probes.base import SEVERITY_ORDER, Finding
from engine.probes.config_probes import CONFIG_PROBES
from engine.probes.network_probes import NETWORK_PROBES
from engine.reporting.markdown import render_markdown
from twin.models import DigitalTwin
from twin.state import TwinState

FAIL_ON_CHOICES = ("none", "info", "low", "medium", "high", "critical")

ALL_PROBES = {p.id: p for p in [*CONFIG_PROBES, *NETWORK_PROBES]}


@dataclass
class AssessmentContext:
    twin: DigitalTwin
    kb: KnowledgeBase
    plan: Plan
    findings: list[Finding] = field(default_factory=list)
    merged_vulns: list[dict[str, Any]] = field(default_factory=list)
    cve_assessments: list[CveAssessment] = field(default_factory=list)
    protocol_posture: list[dict[str, Any]] = field(default_factory=list)
    paths: dict[str, list[AttackPath]] = field(default_factory=dict)
    chains: list = field(default_factory=list)
    technique_results: list[sim.SimulatedTechnique] = field(default_factory=list)
    malware_results: list[sim.MalwareResult] = field(default_factory=list)
    state: TwinState | None = None
    llm_status: LLMStatus = field(default_factory=LLMStatus)
    inventory: dict[str, Any] = field(default_factory=dict)
    planner_name: str = "heuristic"
    started_at: str = ""
    finished_at: str = ""
    audit_head_hash: str = ""
    audit_verified: bool = False
    reverted_cleanly: bool = False
    aborted_reason: str = ""
    assessment_manifest: dict[str, Any] | None = None
    mas_evaluation: dict[str, Any] | None = None


@dataclass
class AssessmentResult:
    exit_code: int
    report_md: Path | None
    report_json: Path | None
    context: AssessmentContext


class Orchestrator:
    def __init__(
        self,
        twin: DigitalTwin,
        kb: KnowledgeBase,
        report_dir: str | Path,
        planner: str = "heuristic",
        fail_on: str = "none",
        max_actions_total: int = 50_000,
        speaker: Callable[[str, str], None] | None = None,
        twin_source: str | Path | None = None,
        initial_input_fingerprints: list[dict[str, Any]] | None = None,
        multiagent: bool = False,
    ) -> None:
        if fail_on not in FAIL_ON_CHOICES:
            raise ValueError(f"fail_on must be one of {FAIL_ON_CHOICES}")
        self.twin = twin
        self.kb = kb
        self.report_dir = Path(report_dir)
        self.planner_mode = planner
        self.fail_on = fail_on
        self.max_actions_total = max_actions_total
        self._say = speaker if speaker else (lambda *_a, **_k: None)
        self.twin_source = Path(twin_source) if twin_source is not None else None
        self.initial_input_fingerprints = initial_input_fingerprints
        # Optional multi-agent evaluation (MAS phase 2): OFF by
        # default; it never changes the deterministic plan or its results.
        self.multiagent = bool(multiagent)

    # ------------------------------------------------------------------ main
    def run(self) -> AssessmentResult:
        ctx = AssessmentContext(
            twin=self.twin,
            kb=self.kb,
            plan=Plan(twin_id=self.twin.meta.id, planner=self.planner_mode, steps=()),
            started_at=datetime.now(timezone.utc).isoformat(),
        )
        if self.twin_source is not None and self.initial_input_fingerprints is None:
            self.initial_input_fingerprints = fingerprint_inputs([
                ("simulation_twin", self.twin_source)
            ])

        self.report_dir.mkdir(parents=True, exist_ok=True)
        audit = AuditLog(self.report_dir / "audit-log.jsonl")
        gate = SafetyGate(self.twin, audit=audit, max_actions_total=self.max_actions_total)

        plan = build_plan(self.twin, self.kb)
        if self.planner_mode == "llm":
            # LLM runs OUTSIDE the network guard (documented exception);
            # it may only order the allowlisted candidate techniques. Optional
            # domain context comes only from explicit, catalog-resolved twin tags.
            if not any(step.phase == "techniques" for step in plan.steps):
                plan, status = prioritize_plan(
                    plan, audit_path=self.report_dir / "llm-transfer-audit.jsonl"
                )
            else:
                try:
                    technology_context = build_technology_context(self.twin, self.kb)
                except TechnologyContextError:
                    status = LLMStatus(
                        mode="llm",
                        status="context_invalid",
                        model=os.environ.get("HTM_LLM_MODEL", ""),
                        detail=("Declared technology context did not resolve against the "
                                "local catalog; external request blocked and deterministic "
                                "order kept."),
                    )
                else:
                    plan, status = prioritize_plan(
                        plan,
                        audit_path=self.report_dir / "llm-transfer-audit.jsonl",
                        technology_context=technology_context,
                    )
            ctx.llm_status = status
            self._say("step", f"LLM planner status: {status.status}")
        else:
            ctx.llm_status = LLMStatus(mode="heuristic", status="not_requested")
        ctx.plan = plan
        ctx.planner_name = plan.planner
        # Runtime state: created up-front so techniques can mutate it; every
        # mutation is recorded as a delta and reverted in the revert phase.
        ctx.state = TwinState(self.twin)
        audit.append(
            "plan",
            {"planner": plan.planner, "steps": [s.title for s in plan.steps],
             "llm": ctx.llm_status.to_dict()},
        )
        audit.append("state", {"event": "baseline_initialized",
                               "assets": len(ctx.state.assets)})

        try:
            with network_guard():
                for index, step in enumerate(plan.steps, start=1):
                    # The plan's report phase is intentionally deferred. Its
                    # actual WRITE_REPORT action is gated and audited once,
                    # after recovery, in _write_reports().
                    if step.phase == "report":
                        continue
                    self._say("step", f"[{index}/{len(plan.steps)}] {step.title}")
                    gate.execute(
                        Action(
                            type=step.action_type,
                            description=step.title,
                            detail=step.detail,
                        ),
                        lambda s=step: self._dispatch(s, ctx),
                        target_twin_id=self.twin.meta.id,
                    )
            ctx.finished_at = datetime.now(timezone.utc).isoformat()
            audit.append("finish", {"status": "complete"})
        except SafetyViolation as exc:
            ctx.aborted_reason = str(exc)
            self._say("warn", f"ABORTED by safety layer: {exc}")
            try:
                audit.append("abort", {"reason": str(exc), "kind": "safety_violation"})
            except Exception as audit_exc:
                # Disclose the gap instead of swallowing it: the log is then
                # missing its abort record, which integrity verification alone
                # cannot detect.
                ctx.aborted_reason = (
                    f"{ctx.aborted_reason} (abort audit record failed: "
                    f"{type(audit_exc).__name__})"
                )
        except Exception as exc:
            # Unexpected engine failures are incomplete assessments, never green.
            ctx.aborted_reason = f"execution error: {type(exc).__name__}"
            self._say("error", f"Assessment aborted: {ctx.aborted_reason}")
            try:
                audit.append("abort", {"reason": ctx.aborted_reason, "kind": "execution_error"})
            except Exception as audit_exc:
                ctx.aborted_reason = (
                    f"{ctx.aborted_reason} (abort audit record failed: "
                    f"{type(audit_exc).__name__})"
                )
        finally:
            if not ctx.finished_at:
                ctx.finished_at = datetime.now(timezone.utc).isoformat()
            # Always recover, regardless of whether the explicit plan reached
            # its revert phase. TwinState.revert_all() is safe on clean state.
            try:
                if ctx.state is not None and not ctx.state.reverted_cleanly():
                    ctx.state.revert_all()
                ctx.reverted_cleanly = bool(
                    ctx.state is not None and ctx.state.reverted_cleanly()
                )
                if not ctx.reverted_cleanly:
                    ctx.aborted_reason = (
                        ctx.aborted_reason or "state recovery could not be verified"
                    )
                try:
                    audit.append("recovery", {"reverted_cleanly": ctx.reverted_cleanly})
                except Exception as audit_exc:
                    ctx.aborted_reason = ctx.aborted_reason or (
                        f"audit recovery record failed: {type(audit_exc).__name__}"
                    )
            except Exception as recovery_exc:
                ctx.reverted_cleanly = False
                ctx.aborted_reason = ctx.aborted_reason or (
                    f"state recovery failed: {type(recovery_exc).__name__}"
                )
                try:
                    audit.append(
                        "recovery_failed", {"error_type": type(recovery_exc).__name__}
                    )
                except Exception:  # noqa: S110 - audit-append failure must not mask the original recovery error
                    pass

        # Prepare derived report content after execution/recovery. The abort
        # path still reaches this point and gets the same gated report attempt.
        try:
            ctx.chains = build_chains(self.twin, ctx.technique_results, kb=self.kb)
        except Exception as exc:
            ctx.aborted_reason = ctx.aborted_reason or (
                f"report preparation failed: {type(exc).__name__}"
            )
            try:
                audit.append("abort", {
                    "reason": ctx.aborted_reason,
                    "kind": "report_preparation_error",
                })
            except Exception:  # noqa: S110 - audit-append failure must not mask the original abort reason
                pass

        if self.twin_source is not None and self.initial_input_fingerprints is not None:
            try:
                fingerprints_after = fingerprint_inputs([
                    ("simulation_twin", self.twin_source)
                ])
                if fingerprints_after != self.initial_input_fingerprints:
                    ctx.aborted_reason = ctx.aborted_reason or (
                        "assessment input changed during execution; source manifest "
                        "records the pre-run bytes"
                    )
                ctx.assessment_manifest = build_assessment_manifest(
                    self.initial_input_fingerprints,
                    protocol="not_applicable",
                    telemetry_format="not_supplied",
                    telemetry_supplied=False,
                )
            except AssessmentManifestError as exc:
                ctx.aborted_reason = ctx.aborted_reason or (
                    f"assessment input verification failed: {type(exc).__name__}"
                )

        # Optional multi-agent evaluation: runs AFTER the deterministic plan,
        # state recovery and input fingerprints (complete twin state), and
        # BEFORE report writing, so its section is inside the report JSON
        # before the fingerprint/attestation. Its audit events precede the
        # report anchor in the same single-writer AuditLog.
        if self.multiagent:
            try:
                from engine.mas.integration import run_mas_for_context

                ctx.mas_evaluation = run_mas_for_context(ctx, audit=audit)
            except Exception as mas_exc:
                from engine.mas.integration import failed_mas_section

                ctx.mas_evaluation = failed_mas_section(mas_exc)
            try:
                audit.append(
                    "mas",
                    {
                        "actor": "mas:coordinator",
                        "status": (ctx.mas_evaluation or {}).get("status", "failed"),
                        "complete": bool((ctx.mas_evaluation or {}).get("complete")),
                    },
                )
            except Exception as audit_exc:
                # Same disclosure pattern as every other append: a failed audit
                # record must not silently drop the MAS section from the chain.
                ctx.aborted_reason = ctx.aborted_reason or (
                    f"mas audit record failed: {type(audit_exc).__name__}"
                )

        report_md = None
        try:
            report_md = self._write_reports(ctx, audit)
        except Exception as report_exc:
            ctx.aborted_reason = ctx.aborted_reason or (
                f"report write failed: {type(report_exc).__name__}"
            )
            try:
                audit.append("report_write_failed", {
                    "error_type": type(report_exc).__name__,
                    "reason": ctx.aborted_reason,
                })
            except Exception:
                ctx.aborted_reason = (
                    f"{ctx.aborted_reason} (failure could not be recorded in audit)"
                )
        finally:
            try:
                audit.close()
            except Exception as close_exc:
                ctx.aborted_reason = ctx.aborted_reason or (
                    f"audit close failed: {type(close_exc).__name__}"
                )

        # Verify the complete chain, including the final report_written event.
        ok, message = verify_audit_log(self.report_dir / "audit-log.jsonl")
        ctx.audit_verified = ok
        if not ok:
            ctx.aborted_reason = ctx.aborted_reason or f"audit verification failed: {message}"

        exit_code = (
            3 if ctx.aborted_reason or report_md is None
            or not ctx.reverted_cleanly or not ctx.audit_verified
            else self._severity_exit(ctx)
        )
        return AssessmentResult(
            exit_code=exit_code,
            report_md=report_md,
            report_json=(
                self.report_dir / "report.json" if report_md is not None else None
            ),
            context=ctx,
        )

    # -------------------------------------------------------------- dispatch
    def _dispatch(self, step: PlanStep, ctx: AssessmentContext) -> None:
        if step.phase == "inventory":
            ctx.inventory = self.twin.summary()
        elif step.phase == "probes":
            probe_id = step.detail.get("probe", "")
            probe = ALL_PROBES.get(probe_id)
            if probe is not None:
                new = probe.run(self.twin)
                known = {f.id for f in ctx.findings}
                ctx.findings.extend(f for f in new if f.id not in known)
        elif step.phase == "vulns":
            known = {f.id for f in ctx.findings}
            for vuln in self.kb.vulns.values():
                matches = matched_assets(vuln.applicability, self.twin,
                                         source=f"vuln:{vuln.id}")
                if not matches or f"VULN:{vuln.id}" in known:
                    continue
                if self._merge_vuln_if_duplicate(ctx, vuln, matches):
                    continue
                ctx.findings.append(self._vuln_finding(vuln, matches))

            # CVE intelligence is evaluated independently from posture records.
            # Uncertain matches remain evidence-only; formal findings require
            # explicit record opt-in plus strict identity/version promotion gates.
            ctx.cve_assessments, cve_findings = assess_cve_intelligence(self.twin, self.kb)
            existing = {finding.id for finding in ctx.findings}
            ctx.findings.extend(
                finding for finding in cve_findings if finding.id not in existing
            )
        elif step.phase == "protocols":
            ctx.protocol_posture = self._protocol_posture(ctx)
        elif step.phase == "paths":
            ctx.paths = analyze_paths(self.twin)
        elif step.phase == "techniques":
            tech_id = step.detail.get("technique")
            technique = self.kb.technique(tech_id) if isinstance(tech_id, str) else None
            if technique is not None:
                result = sim.simulate_technique(technique, self.twin, state=ctx.state)
                if result is not None:
                    ctx.technique_results.append(result)
        elif step.phase == "malware":
            profile = self.kb.malware_profiles.get(step.detail.get("profile", ""))
            if profile is not None:
                # Fail loud on malformed behavior predicates: a broken KB entry
                # must never silently understate susceptibility.
                conjunctions = self._malware_conjunctions(profile)
                ctx.malware_results.append(
                    sim.compare_malware_profile(profile, self.twin, conjunctions=conjunctions)
                )
        elif step.phase == "revert":
            if ctx.state is not None:
                ctx.state.revert_all()
                ctx.reverted_cleanly = ctx.state.reverted_cleanly()
                self._say("step", f"state reverted cleanly: {ctx.reverted_cleanly}")
    # -------------------------------------------------------------- helpers
    def _protocol_posture(self, ctx: AssessmentContext) -> list[dict[str, Any]]:
        """Evaluate every protocol entry's posture warnings against the twin."""
        results: list[dict[str, Any]] = []
        for proto in self.kb.protocols.values():
            matched_warnings = []
            for warning in proto.posture_warnings:
                assets = matched_assets(
                    warning.condition, self.twin,
                    source=f"protocol:{proto.id}:{warning.id}",
                )
                if assets:
                    matched_warnings.append(
                        {"id": warning.id, "assets": assets, "enables": list(warning.enables),
                         "note": warning.note}
                    )
            used = [a for a in self.twin.assets.values() if proto.protocol in a.protocols]
            if matched_warnings or used:
                results.append(
                    {
                        "protocol_id": proto.id,
                        "protocol": proto.protocol,
                        "name": proto.name,
                        "assets": [a.id for a in used],
                        "matched_warnings": matched_warnings,
                    }
                )
        return results

    def _malware_conjunctions(self, profile) -> dict[str, tuple[str, ...]]:
        """For each behavior, the assets satisfying its same-asset (all_asset) groups."""
        conjunctions: dict[str, tuple[str, ...]] = {}
        for behavior in profile.behaviors:
            groups = evaluate_predicates(
                behavior.requires, self.twin, source=f"{profile.id}:{behavior.id}"
            )
            for group in groups:
                if group.kind == "all_asset":
                    existing = set(conjunctions.get(behavior.id, ()))
                    conjunctions[behavior.id] = tuple(
                        sorted(existing & set(group.assets)) if existing
                        else sorted(group.assets)
                    )
        return conjunctions

    def _merge_vuln_if_duplicate(self, ctx: AssessmentContext, vuln, matches: list[str]) -> bool:
        """Fold a vuln into an existing probe finding when it duplicates the symptom.

        A vuln may declare ``merge_with: P-CONF-xxx``. When that probe already
        produced findings covering the same assets, the vuln is appended to
        those findings' evidence instead of being reported again as a
        standalone (duplicate) finding. The merge is disclosed in the report.
        """
        if not vuln.merge_with:
            return False
        covered: list[Finding] = [
            f for f in ctx.findings
            if f.id.split(":")[0] == vuln.merge_with and set(f.assets) & set(matches)
        ]
        if not covered:
            return False
        merged_assets = sorted(set(matches))
        for i, finding in enumerate(ctx.findings):
            if finding.id.split(":")[0] != vuln.merge_with:
                continue
            if not set(finding.assets) & set(matches):
                continue
            ctx.findings[i] = replace(
                finding,
                evidence=finding.evidence
                + (f"corroborated by {vuln.id} ({vuln.kind}): {vuln.name}",),
            )
        ctx.merged_vulns.append(
            {
                "vuln": vuln.id,
                "merged_into": sorted({f.id for f in covered}),
                "assets": merged_assets,
                "reason": "same symptom already reported by probe "
                          f"{vuln.merge_with}; merged instead of duplicated",
            }
        )
        return True

    def _vuln_finding(self, vuln, matches: list[str]) -> Finding:
        return Finding(
            id=f"VULN:{vuln.id}",
            title=f"{vuln.id}: {vuln.name}",
            severity=vuln.severity,
            category="vulnerability",
            description=vuln.summary,
            assets=tuple(matches),
            evidence=(f"applicability matched on: {', '.join(matches)}",),
            techniques=vuln.techniques,
            iec62443=tuple(m for m in vuln.mitigations if m.startswith("IEC 62443")),
            recommendation=" ".join(vuln.mitigations),
            extra={"references": list(vuln.references), "kind": vuln.kind},
        )

    def _write_reports(self, ctx: AssessmentContext, audit: AuditLog) -> Path:
        from engine.reporting.models import build_assessment

        def atomic_write(path: Path, payload: bytes) -> None:
            temporary: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="wb", prefix=f".{path.name}.", suffix=".tmp",
                    dir=path.parent, delete=False,
                ) as stream:
                    temporary = Path(stream.name)
                    stream.write(payload)
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, path)
            finally:
                if temporary is not None:
                    try:
                        temporary.unlink(missing_ok=True)
                    except OSError:
                        pass

        def write() -> Path:
            # SafetyGate has already appended its WRITE_REPORT action. The
            # report binds that exact chain prefix as its cycle-free anchor.
            ctx.audit_head_hash = audit.head_hash
            prefix_ok, prefix_message = verify_audit_log(audit.path)
            ctx.audit_verified = prefix_ok
            if not prefix_ok:
                ctx.aborted_reason = ctx.aborted_reason or (
                    f"audit verification failed before report write: {prefix_message}"
                )

            assessment = build_assessment(ctx, tool_version=engine.__version__)
            if ctx.assessment_manifest is not None:
                assessment["assessment_manifest"] = ctx.assessment_manifest
            assessment["audit"]["head_hash_semantics"] = (
                "hash immediately before the final report_written attestation event"
            )
            assessment["audit"]["report_attestation_event"] = "report_written"
            assessment = add_report_integrity(assessment)

            report_bytes = (
                json.dumps(
                    assessment, indent=2, ensure_ascii=False, allow_nan=False
                ) + "\n"
            ).encode("utf-8")
            markdown_bytes = render_markdown(assessment).encode("utf-8")
            report_path = self.report_dir / "report.json"
            md_path = self.report_dir / "report.md"
            atomic_write(report_path, report_bytes)
            atomic_write(md_path, markdown_bytes)

            audit.append("report_written", {
                "anchor_hash": ctx.audit_head_hash,
                "report_file": report_path.name,
                "report_sha256": hashlib.sha256(report_bytes).hexdigest(),
                "report_size_bytes": len(report_bytes),
                "markdown_file": md_path.name,
                "markdown_sha256": hashlib.sha256(markdown_bytes).hexdigest(),
                "markdown_size_bytes": len(markdown_bytes),
            })
            return md_path

        # A fresh gate provides one bounded report action even if the
        # assessment action budget was exhausted. It remains bound to the same
        # simulation twin and the same audit log, and still honors kill-switches.
        report_gate = SafetyGate(self.twin, audit=audit, max_actions_total=1)
        return report_gate.execute(
            Action(
                type=ActionType.WRITE_REPORT,
                description="Write and attest Markdown/JSON assessment reports",
                detail={"dir": str(self.report_dir)},
            ),
            write,
            target_twin_id=self.twin.meta.id,
        )

    def _severity_exit(self, ctx: AssessmentContext) -> int:
        if self.fail_on == "none":
            return 0
        threshold = SEVERITY_ORDER.get(self.fail_on, 0)
        return 2 if any(f.severity_rank >= threshold for f in ctx.findings) else 0
