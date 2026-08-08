from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import time
from uuid import uuid4

from sage.core.budget import BudgetedLLMClient, CandidateCRSBudget, LLMCallBudget
from sage.core.orchestrator import SAGECoreOrchestrator
from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.execution.runner import ExecutionRuntime
from sage.llm.client import LLMClient
from sage.llm.client import LLMClientError
from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph
from sage.registry.loader import load_tools_manifest
from sage.reporting.report_mcp import build_mcp_markdown_report
from sage.utils.io import write_text


@dataclass
class MCPAuditRunner:
    profile: str = "safe"
    planner: AdaptivePlannerSelfCorrection = field(default_factory=AdaptivePlannerSelfCorrection)
    runtime: ExecutionRuntime = field(default_factory=ExecutionRuntime)
    kg: KnowledgeGraph = field(default_factory=KnowledgeGraph)
    evidence: EvidenceStore = field(default_factory=EvidenceStore)
    max_steps: int = 8
    llm_usage_budget: LLMCallBudget | None = field(default=None, init=False, repr=False)

    @staticmethod
    def _safe_target(target: str) -> str:
        return target.replace("://", "_").replace("/", "_").replace(":", "_")

    @classmethod
    def _target_root_dir(cls, project_root: Path, target: str) -> Path:
        return project_root / "artifacts" / cls._safe_target(target)

    @staticmethod
    def _next_audit_dir(target_root: Path) -> Path:
        existing: list[int] = []
        for child in target_root.iterdir() if target_root.exists() else []:
            if not child.is_dir() or not child.name.startswith("mcp-audit-"):
                continue
            try:
                existing.append(int(child.name.split("-")[-1]))
            except ValueError:
                continue
        next_idx = (max(existing) + 1) if existing else 1
        return target_root / f"mcp-audit-{next_idx:03d}"

    @staticmethod
    def _build_claims(step: dict, evidence_id: str, observations: list[dict]) -> list[dict]:
        claims: list[dict] = []
        tool = step.get("tool", "unknown")
        for obs in observations:
            claims.append(
                {
                    "claim_id": f"clm-{uuid4().hex[:10]}",
                    "kind": "observation_claim",
                    "tool": tool,
                    "statement": f"{obs.get('type')}={obs.get('value')}",
                    "confidence": obs.get("confidence", 0.5),
                    "evidence_links": [evidence_id],
                    "status": "supported",
                }
            )
        return claims

    @staticmethod
    def _step_signature(step: dict) -> str:
        tool = str(step.get("tool", ""))
        target = str(step.get("target", ""))
        params = step.get("params", {})
        try:
            params_text = json.dumps(params, sort_keys=True, ensure_ascii=True)
        except TypeError:
            params_text = str(params)
        return f"{tool}|{target}|{params_text}"

    @staticmethod
    def _sync_latest_dir(target_root: Path, out_dir: Path, file_names: list[str]) -> None:
        latest_path = target_root / "latest-mcp-audit"
        latest_path.mkdir(parents=True, exist_ok=True)
        write_text(str(latest_path / "pointer.txt"), out_dir.name)
        for name in file_names:
            src = out_dir / name
            if src.exists():
                dst = latest_path / name
                try:
                    if src.resolve() == dst.resolve() or (dst.exists() and src.samefile(dst)):
                        continue
                except OSError:
                    pass
                if dst.exists():
                    dst.unlink()
                try:
                    os.link(src, dst)
                except OSError:
                    write_text(str(dst), src.read_text(encoding="utf-8"))

    @classmethod
    def sync_latest_artifacts(cls, target_root: Path, out_dir: Path, file_names: list[str]) -> None:
        cls._sync_latest_dir(target_root=target_root, out_dir=out_dir, file_names=file_names)

    @staticmethod
    def _role_configured(prefix: str) -> bool:
        keys = ["BASE_URL", "MODEL", "API_KEY", "PROVIDER"]
        return any(os.environ.get(f"{prefix}_{key}", "").strip() for key in keys)

    def _initial_plan(self, target: str) -> deque:
        return deque([self.planner._render_mcp_probe_step(target)])

    def _write_snapshot(
        self,
        snapshot_path: Path,
        remaining_plan: deque,
        run_logs: list[dict],
        status: str,
    ) -> None:
        tool_runs = sum(1 for item in run_logs if item.get("tool") == "mcp_probe")
        tool_failures = sum(
            1 for item in run_logs if item.get("tool") == "mcp_probe" and int(item.get("exit_code", 1)) != 0
        )
        snapshot = {
            "status": status,
            "remaining_plan": list(remaining_plan),
            "run_logs": run_logs,
            "kg": self.kg.to_dict(),
            "evidence": self.evidence.to_list(),
            "claims": self.evidence.claims_list(),
            "planner_retry_count": {},
            "tool_health": {
                "mcp_probe": {
                    "runs": tool_runs,
                    "failures": tool_failures,
                }
            },
        }
        write_text(str(snapshot_path), json.dumps(snapshot, indent=2, ensure_ascii=True))

    def run(self, target: str, instruction: str = "", max_steps: int | None = None) -> dict:
        run_started = time.perf_counter()
        step_budget = max_steps or self.max_steps
        budget = CandidateCRSBudget.from_env()
        try:
            verification_reserve = max(0, int(os.environ.get("SAGE_VERIFY_RESERVED_LLM_CALLS", "2")))
        except ValueError:
            verification_reserve = 2
        self.llm_usage_budget = LLMCallBudget(
            max_calls=budget.max_llm_calls,
            verification_reserve=verification_reserve,
        )
        if hasattr(self.planner, "llm_budget"):
            self.planner.llm_budget = self.llm_usage_budget
        if hasattr(self.planner, "_llm_usable"):
            self.planner._llm_usable = None if budget.max_llm_calls > 0 else False
        if hasattr(self.planner, "_secondary_llm_usable"):
            self.planner._secondary_llm_usable = None if budget.max_llm_calls > 0 else False
        manifest = load_tools_manifest()
        project_root = Path(__file__).resolve().parents[1]
        target_root = self._target_root_dir(project_root=project_root, target=target)
        target_root.mkdir(parents=True, exist_ok=True)
        out_dir = self._next_audit_dir(target_root)
        out_dir.mkdir(parents=True, exist_ok=True)
        runlog_path = out_dir / "runlog.json"
        runlog_summary_path = out_dir / "runlog.summary.md"
        snapshot_path = out_dir / "snapshot.json"

        plan = self._initial_plan(target)
        run_logs: list[dict] = []
        completed_signatures: set[str] = set()
        pending_signatures = {self._step_signature(item) for item in plan}
        completed_tools: set[str] = set()
        pending_tools = {str(item.get("tool", "")) for item in plan if item.get("tool")}

        try:
            checkpoint_every_steps = max(1, int(os.environ.get("SAGE_CHECKPOINT_EVERY_STEPS", "3")))
        except ValueError:
            checkpoint_every_steps = 3
        try:
            checkpoint_every_sec = max(0.1, float(os.environ.get("SAGE_CHECKPOINT_EVERY_SEC", "5")))
        except ValueError:
            checkpoint_every_sec = 5.0

        def write_progress(status: str) -> None:
            self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=plan, run_logs=run_logs, status=status)
            write_text(str(runlog_path), json.dumps(run_logs, indent=2, ensure_ascii=True))
            write_text(str(runlog_summary_path), SAGECoreOrchestrator._summarize_run_logs(run_logs))
            self._sync_latest_dir(
                target_root,
                out_dir,
                ["runlog.json", "runlog.summary.md", "snapshot.json"],
            )
            if hasattr(self.runtime, "flush_cache"):
                self.runtime.flush_cache()

        write_progress("running")

        steps_run = 0
        last_checkpoint = time.monotonic()
        while plan and steps_run < step_budget:
            step = plan.popleft()
            signature = self._step_signature(step)
            pending_signatures.discard(signature)
            pending_tools.discard(str(step.get("tool", "")))

            result = self.runtime.execute(step, manifest=manifest)
            observations = list(result.get("observations", []))
            for obs in observations:
                obs.setdefault("source_tool", step.get("tool"))

            run_log = {
                    "tool": step.get("tool"),
                    "target": step.get("target"),
                    "params": step.get("params", {}),
                    "runner": result.get("runner"),
                    "exit_code": result.get("exit_code"),
                    "observations": len(observations),
                    "cached": bool(result.get("cached", False)),
                    "duration_ms": float(result.get("duration_ms", 0.0) or 0.0),
                    "http_requests": int(result.get("http_requests", 0) or 0),
                    "http_response_bytes": int(result.get("http_response_bytes", 0) or 0),
                    "planner_source": step.get("planner_source", "bootstrap"),
                    "planner_rationale": step.get("planner_rationale", ""),
                    "planner_review_rationale": step.get("planner_review_rationale", ""),
                }
            run_logs.append(run_log)

            evidence_item = self.evidence.add(step, result, observations)
            self.kg.apply_evidence(evidence_item)
            run_log["evidence_id"] = evidence_item["evidence_id"]
            run_log["evidence_refs"] = list(step.get("evidence_refs", []) or [])
            self.evidence.add_claims(self._build_claims(step, evidence_item["evidence_id"], observations))
            completed_signatures.add(signature)
            completed_tools.add(str(step.get("tool", "")))
            steps_run += 1

            next_steps = self.planner.self_correct(
                step=step,
                result=result,
                observations=observations,
                profile=self.profile,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                scan_mode="deep",
                instruction=instruction or "mcp audit",
                force=False,
                kg=self.kg,
            )

            # Dedicated MCP audit mode keeps only MCP probe follow-ups.
            for next_step in next_steps:
                if str(next_step.get("tool", "")) != "mcp_probe":
                    continue
                next_step.setdefault("evidence_refs", [evidence_item["evidence_id"]])
                next_step.setdefault(
                    "hypothesis",
                    str(next_step.get("planner_rationale", "") or "MCP capability follow-up"),
                )
                next_step.setdefault("hypothesis_confidence", 0.5)
                next_step.setdefault("preconditions", [])
                next_step.setdefault("expected_observations", [])
                next_signature = self._step_signature(next_step)
                if next_signature in completed_signatures or next_signature in pending_signatures:
                    continue
                plan.append(next_step)
                pending_signatures.add(next_signature)
                pending_tools.add("mcp_probe")

            if steps_run % checkpoint_every_steps == 0 or (time.monotonic() - last_checkpoint) >= checkpoint_every_sec:
                write_progress("running")
                last_checkpoint = time.monotonic()

        report_llm = self._report_llm()
        if report_llm is not None and self.llm_usage_budget is not None:
            report_llm = BudgetedLLMClient(
                client=report_llm,
                budget=self.llm_usage_budget,
                purpose="mcp_report",
            )
        report_md = build_mcp_markdown_report(
            target=target,
            kg=self.kg,
            evidence=self.evidence,
            run_logs=run_logs,
            instruction=instruction,
            llm=report_llm,
        )
        report_path = out_dir / "mcp_audit.md"
        evidence_path = out_dir / "mcp_evidence.json"
        write_text(str(report_path), report_md)
        write_text(str(evidence_path), json.dumps(self.evidence.to_list(), indent=2, ensure_ascii=True))
        write_progress("completed")
        metrics = {
            "total_run_ms": round((time.perf_counter() - run_started) * 1000.0, 3),
            "steps": steps_run,
            "failed_steps": sum(1 for item in run_logs if int(item.get("exit_code", 0) or 0) != 0),
            "cache_hits": sum(1 for item in run_logs if bool(item.get("cached", False))),
            "http_requests": sum(int(item.get("http_requests", 0) or 0) for item in run_logs),
            "llm": self.llm_usage_budget.to_dict() if self.llm_usage_budget is not None else {},
        }
        metrics_path = out_dir / "metrics.json"
        write_text(str(metrics_path), json.dumps(metrics, indent=2, ensure_ascii=True))
        self._sync_latest_dir(
            target_root,
            out_dir,
            ["mcp_audit.md", "mcp_evidence.json", "runlog.json", "runlog.summary.md", "snapshot.json", "metrics.json"],
        )
        return {
            "target": target,
            "output_dir": str(out_dir),
            "target_root": str(target_root),
            "report_md": report_md,
            "report_md_path": str(report_path),
            "evidence_json_path": str(evidence_path),
            "runlog_path": str(runlog_path),
            "runlog_summary_path": str(runlog_summary_path),
            "snapshot_path": str(snapshot_path),
            "metrics_path": str(metrics_path),
            "metrics": metrics,
            "steps_run": steps_run,
            "claims": self.evidence.claims_list(),
        }

    @staticmethod
    def _report_llm() -> LLMClient | None:
        role_order = [
            ("SAGE_POC_LLM", "SAGE_VERIFY_LLM"),
            ("SAGE_REVIEW_PRIMARY_LLM", "SAGE_VERIFY_LLM"),
            ("SAGE_VERIFY_LLM", "SAGE_LLM"),
        ]
        for prefix, fallback in role_order:
            if MCPAuditRunner._role_configured(prefix):
                try:
                    return LLMClient.from_env(prefix, fallback_prefix=fallback)
                except LLMClientError:
                    continue
        if MCPAuditRunner._role_configured("SAGE_LLM"):
            try:
                return LLMClient.from_env("SAGE_LLM", fallback_prefix=None)
            except LLMClientError:
                pass
        return None
