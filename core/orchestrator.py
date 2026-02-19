from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.core.policy import SafetyApprovalGate
from sage.execution.runner import ExecutionRuntime
from sage.memory.kg import KnowledgeGraph
from sage.memory.evidence_store import EvidenceStore
from sage.registry.loader import load_tools_manifest
from sage.reporting.report_html import build_html_report
from sage.reporting.report_md import build_markdown_report
from sage.utils.io import write_text
from sage.utils.logger import get_logger


@dataclass
class SAGECoreOrchestrator:
    profile: str = "safe"
    planner: AdaptivePlannerSelfCorrection = field(default_factory=AdaptivePlannerSelfCorrection)
    policy: SafetyApprovalGate = field(default_factory=SafetyApprovalGate)
    runtime: ExecutionRuntime = field(default_factory=ExecutionRuntime)
    kg: KnowledgeGraph = field(default_factory=KnowledgeGraph)
    evidence: EvidenceStore = field(default_factory=EvidenceStore)

    def run(self, target: str) -> None:
        log = get_logger(__name__)
        manifest = load_tools_manifest()
        session = {"target": target, "profile": self.profile}
        log.info("session_start", extra=session)

        plan = deque(self.planner.bootstrap_plan(target=target))
        while plan:
            step = plan.popleft()
            tool_name = step.get("tool")
            tool_meta = manifest.get("tools", {}).get(tool_name, {})
            destructive = bool(tool_meta.get("policy", {}).get("destructive", False))
            gated_step = {**step, "destructive": destructive}

            if not self.policy.allow(gated_step, profile=self.profile):
                log.warning("policy_blocked", extra={"step": step})
                continue
            result = self.runtime.execute(step, manifest=manifest)
            observations = self.planner.ingest_result(step, result)
            log.info(
                "step_done tool=%s exit_code=%s observations=%s",
                tool_name,
                result.get("exit_code"),
                len(observations),
            )
            self.kg.apply_observations(observations)
            self.evidence.add(step, result, observations)
            for next_step in self.planner.self_correct(step, result):
                plan.append(next_step)
                log.info("self_correct_append", extra={"step": next_step})

        report_md = build_markdown_report(target=target, kg=self.kg, evidence=self.evidence)
        report_html = build_html_report(target=target, kg=self.kg, evidence=self.evidence)
        safe_target = target.replace("://", "_").replace("/", "_").replace(":", "_")
        project_root = Path(__file__).resolve().parents[1]
        out_dir = project_root / "artifacts" / safe_target
        out_dir.mkdir(parents=True, exist_ok=True)
        md_path = out_dir / "report.md"
        html_path = out_dir / "report.html"
        write_text(str(md_path), report_md)
        write_text(str(html_path), report_html)
        log.info("report_ready", extra={"markdown": str(md_path), "html": str(html_path), "bytes": len(report_md)})
