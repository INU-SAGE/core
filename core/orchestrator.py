from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import json
from pathlib import Path
from urllib.parse import urljoin, urlparse
from uuid import uuid4

from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.core.policy import SafetyApprovalGate
from sage.core.scheduler import Scheduler
from sage.core.scope_guard import ScopeGuard
from sage.execution.runner import ExecutionRuntime
from sage.memory.kg import KnowledgeGraph
from sage.memory.evidence_store import EvidenceStore
from sage.registry.loader import load_tools_manifest
from sage.reporting.report_html import build_html_report
from sage.reporting.report_md import build_markdown_report
from sage.core.verifier import VerificationJudge
from sage.utils.io import read_text
from sage.utils.io import write_text
from sage.utils.logger import get_logger


@dataclass
class SAGECoreOrchestrator:
    profile: str = "safe"
    planner: AdaptivePlannerSelfCorrection = field(default_factory=AdaptivePlannerSelfCorrection)
    policy: SafetyApprovalGate = field(default_factory=SafetyApprovalGate)
    scope_guard: ScopeGuard = field(default_factory=ScopeGuard)
    scheduler: Scheduler = field(default_factory=Scheduler)
    runtime: ExecutionRuntime = field(default_factory=ExecutionRuntime)
    kg: KnowledgeGraph = field(default_factory=KnowledgeGraph)
    evidence: EvidenceStore = field(default_factory=EvidenceStore)

    @staticmethod
    def _safe_target(target: str) -> str:
        return target.replace("://", "_").replace("/", "_").replace(":", "_")

    @classmethod
    def _target_root_dir(cls, project_root: Path, target: str) -> Path:
        return project_root / "artifacts" / cls._safe_target(target)

    @staticmethod
    def _next_run_dir(target_root: Path) -> Path:
        existing = []
        for child in target_root.iterdir() if target_root.exists() else []:
            if not child.is_dir() or not child.name.startswith("run-"):
                continue
            try:
                existing.append(int(child.name.split("-")[-1]))
            except ValueError:
                continue
        next_idx = (max(existing) + 1) if existing else 1
        return target_root / f"run-{next_idx:03d}"

    @staticmethod
    def _latest_run_dir(target_root: Path) -> Path | None:
        latest = target_root / "latest"
        if latest.exists():
            return latest
        runs = sorted(
            [child for child in target_root.iterdir() if child.is_dir() and child.name.startswith("run-")],
            key=lambda item: item.name,
        ) if target_root.exists() else []
        return runs[-1] if runs else None

    @staticmethod
    def _sync_latest_dir(target_root: Path, out_dir: Path, file_names: list[str]) -> None:
        latest_path = target_root / "latest"
        write_text(str(latest_path / "pointer.txt"), out_dir.name)
        for name in file_names:
            src = out_dir / name
            if src.exists():
                write_text(str(latest_path / name), read_text(str(src)))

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
        if tool == "http_request" and isinstance(params, dict):
            method = str(params.get("method", "GET")).upper()
            url = str(params.get("url", "") or "").strip()
            path = str(params.get("path", "") or "").strip()
            if not url and path:
                if path.startswith(("http://", "https://")):
                    url = path
                else:
                    url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            if url:
                parsed = urlparse(url)
                canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
                query_params = params.get("params", {})
                body_data = params.get("data", {})
                json_body = params.get("json", {})
                signature_payload = {
                    "method": method,
                    "url": canonical_url,
                    "params": query_params if isinstance(query_params, dict) else query_params,
                    "data": body_data if isinstance(body_data, dict) else body_data,
                    "json": json_body if isinstance(json_body, dict) else json_body,
                }
                try:
                    params_text = json.dumps(signature_payload, sort_keys=True, ensure_ascii=True)
                except TypeError:
                    params_text = str(signature_payload)
                return f"{tool}|{params_text}"
        if tool == "browser_visit" and isinstance(params, dict):
            url = str(params.get("url", "") or "").strip()
            path = str(params.get("path", "") or "").strip()
            if not url and path:
                url = urljoin(target.rstrip("/") + "/", path.lstrip("/"))
            if url:
                parsed = urlparse(url)
                canonical_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
                return f"{tool}|{canonical_url}"
        try:
            params_text = json.dumps(params, sort_keys=True, ensure_ascii=True)
        except TypeError:
            params_text = str(params)
        return f"{tool}|{target}|{params_text}"

    @staticmethod
    def _is_multi_instance_tool(tool_name: str) -> bool:
        return tool_name in {"http_request", "form_submit", "browser_visit", "agent_shell", "mcp_probe"}

    @staticmethod
    def _verification_driven_max_loops() -> int:
        raw = str(__import__("os").environ.get("SAGE_VERIFY_DRIVEN_MAX_LOOPS", "2")).strip()
        try:
            return max(0, min(int(raw), 5))
        except Exception:
            return 2

    @staticmethod
    def _verification_llm_configured() -> bool:
        prefixes = (
            "SAGE_VERIFY_LLM",
            "SAGE_REVIEW_PRIMARY_LLM",
            "SAGE_REVIEW_SECONDARY_LLM",
            "SAGE_POC_LLM",
        )
        suffixes = ("BASE_URL", "MODEL", "API_KEY", "PROVIDER", "TIMEOUT_SEC")
        env = __import__("os").environ
        return any(f"{prefix}_{suffix}" in env for prefix in prefixes for suffix in suffixes)

    @staticmethod
    def _verification_followup_instruction(verification: dict) -> str:
        next_actions = [str(item).strip() for item in (verification.get("next_actions", []) or []) if str(item).strip()]
        reason = str(verification.get("reason", "") or "").strip()
        parts = [
            "Use verification feedback to plan the next highest-signal validation steps.",
        ]
        if reason:
            parts.append(f"Verification reason: {reason}")
        if next_actions:
            parts.append("Required follow-up actions:")
            parts.extend(f"- {item}" for item in next_actions[:5])
        return "\n".join(parts)

    def _verification_feedback_steps(
        self,
        target: str,
        verification: dict,
        completed_tools: set[str],
        pending_tools: set[str],
        scan_mode: str,
        force: bool,
    ) -> list[dict]:
        if not self._verification_llm_configured():
            return []
        instruction = self._verification_followup_instruction(verification)
        pseudo_step = {"tool": "verification_feedback", "target": target, "params": {}}
        pseudo_result = {
            "exit_code": 0,
            "stdout": json.dumps(
                {
                    "verdict": verification.get("verdict"),
                    "score": verification.get("final_score"),
                    "reason": verification.get("reason", ""),
                    "next_actions": verification.get("next_actions", []),
                },
                ensure_ascii=True,
            ),
            "stderr": "",
        }
        return self.planner.self_correct(
            step=pseudo_step,
            result=pseudo_result,
            observations=[],
            profile=self.profile,
            completed_tools=completed_tools,
            pending_tools=pending_tools,
            scan_mode=scan_mode,
            instruction=instruction,
            force=force,
        )

    @staticmethod
    def _should_continue_from_verification(verification: dict, loop_index: int) -> bool:
        if loop_index >= SAGECoreOrchestrator._verification_driven_max_loops():
            return False
        if str(verification.get("verdict", "")).strip().lower() == "pass":
            return False
        next_actions = verification.get("next_actions", []) or []
        return any(str(item).strip() for item in next_actions)

    @staticmethod
    def _summarize_run_logs(run_logs: list[dict]) -> str:
        total = len(run_logs)
        failures = sum(1 for item in run_logs if int(item.get("exit_code", 0)) != 0)
        by_tool: dict[str, dict[str, int]] = {}
        for item in run_logs:
            tool = item.get("tool", "unknown")
            stat = by_tool.setdefault(tool, {"runs": 0, "failures": 0})
            stat["runs"] += 1
            if int(item.get("exit_code", 0)) != 0:
                stat["failures"] += 1
        lines = [
            "# RunLog Summary",
            f"- total_steps: {total}",
            f"- failed_steps: {failures}",
            "",
            "## Per Tool",
        ]
        for tool, stat in sorted(by_tool.items()):
            lines.append(f"- {tool}: runs={stat['runs']} failures={stat['failures']}")
        return "\n".join(lines)

    def _load_resume_state(self, snapshot_path: Path) -> tuple[deque, list[dict]]:
        data = json.loads(read_text(str(snapshot_path)))
        self.kg.nodes = data.get("kg", {}).get("nodes", {})
        self.kg.edges = data.get("kg", {}).get("edges", [])
        self.evidence.items = data.get("evidence", [])
        self.evidence.claims = data.get("claims", [])
        self.planner._retry_count = data.get("planner_retry_count", {})
        self.scheduler.tool_health = data.get("tool_health", {})
        remaining = data.get("remaining_plan", [])
        run_logs = data.get("run_logs", [])
        return deque(remaining), run_logs

    def _write_snapshot(
        self,
        snapshot_path: Path,
        remaining_plan: deque,
        run_logs: list[dict],
        status: str,
    ) -> None:
        payload = {
            "status": status,
            "remaining_plan": list(remaining_plan),
            "run_logs": run_logs,
            "kg": self.kg.to_dict(),
            "evidence": self.evidence.to_list(),
            "claims": self.evidence.claims_list(),
            "planner_retry_count": self.planner._retry_count,
            "tool_health": self.scheduler.tool_health,
        }
        write_text(str(snapshot_path), json.dumps(payload, ensure_ascii=True))

    def run(
        self,
        target: str,
        force: bool = False,
        resume: bool = False,
        scenario: str = "default",
        scope_allowlist: list[str] | None = None,
        scan_mode: str = "balanced",
        instruction: str = "",
    ) -> dict:
        log = get_logger(__name__)
        manifest = load_tools_manifest()
        session = {"target": target, "profile": self.profile}
        log.info("session_start", extra=session)

        configured_scope = manifest.get("settings", {}).get("safety", {}).get("allowlist", [])
        final_scope = list(configured_scope) + list(scope_allowlist or [])
        if not self.scope_guard.allow(target=target, allowlist=final_scope):
            raise RuntimeError(f"target out of scope: {target}")

        project_root = Path(__file__).resolve().parents[1]
        target_root = self._target_root_dir(project_root=project_root, target=target)
        target_root.mkdir(parents=True, exist_ok=True)
        out_dir = self._latest_run_dir(target_root) if resume else None
        if out_dir is None:
            out_dir = self._next_run_dir(target_root)
            out_dir.mkdir(parents=True, exist_ok=True)
        snapshot_path = out_dir / "snapshot.json"

        if resume and snapshot_path.exists():
            plan, run_logs = self._load_resume_state(snapshot_path=snapshot_path)
            log.info("session_resumed", extra={"remaining_steps": len(plan)})
        else:
            planned = self.planner.bootstrap_plan(
                target=target,
                scenario=scenario,
                scan_mode=scan_mode,
                instruction=instruction,
                profile=self.profile,
                force=force,
            )
            planned = self.scheduler.schedule(planned, profile=self.profile)
            plan = deque(planned)
            run_logs = []

        completed_tools = {str(item.get("tool", "")) for item in run_logs if item.get("tool")}
        pending_tools = {str(item.get("tool", "")) for item in plan if item.get("tool")}
        completed_step_signatures = {
            self._step_signature(item)
            for item in run_logs
            if item.get("tool") and item.get("target") is not None
        }
        pending_step_signatures = {
            self._step_signature(item)
            for item in plan
            if item.get("tool")
        }

        self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=plan, run_logs=run_logs, status="running")
        self._sync_latest_dir(target_root=target_root, out_dir=out_dir, file_names=["snapshot.json"])
        verification_loop = 0
        while True:
            while plan:
                step = plan.popleft()
                tool_name = step.get("tool")
                if tool_name:
                    pending_tools.discard(str(tool_name))
                    pending_step_signatures.discard(self._step_signature(step))
                tool_meta = manifest.get("tools", {}).get(tool_name, {})
                destructive = bool(tool_meta.get("policy", {}).get("destructive", False))
                high_risk = bool(tool_meta.get("policy", {}).get("high_risk", False))
                rationale = {
                    "observation": f"kg_nodes={len(self.kg.nodes)}",
                    "hypothesis": f"{tool_name} can produce {','.join(output.get('type', '') for output in tool_meta.get('outputs', [])) or 'unknown'} observations",
                    "next_action": tool_name,
                    "capability": {
                        "category": tool_meta.get("category"),
                        "outputs": [output.get("type") for output in tool_meta.get("outputs", [])],
                        "runners": list(tool_meta.get("runners", {}).keys()),
                    },
                    "policy": {"destructive": destructive, "high_risk": high_risk, "force": force},
                }
                gated_step = {**step, "destructive": destructive}
                gated_step["high_risk"] = high_risk

                if not self.policy.allow(gated_step, profile=self.profile, force=force):
                    log.warning("policy_blocked", extra={"step": step})
                    run_logs.append(
                        {
                            "tool": tool_name,
                            "target": step.get("target"),
                            "params": step.get("params", {}),
                            "exit_code": 403,
                            "reason": "policy_blocked",
                            "rationale": rationale,
                        }
                    )
                    if tool_name:
                        completed_tools.add(str(tool_name))
                        completed_step_signatures.add(self._step_signature(step))
                    continue
                result = self.runtime.execute(step, manifest=manifest)
                observations = self.planner.ingest_result(step, result)
                for obs in observations:
                    obs.setdefault("source_tool", tool_name)
                log.info(
                    "step_done tool=%s exit_code=%s observations=%s",
                    tool_name,
                    result.get("exit_code"),
                    len(observations),
                )
                self.scheduler.record(tool=tool_name, exit_code=int(result.get("exit_code", 1)))
                run_logs.append(
                    {
                        "tool": tool_name,
                        "target": step.get("target"),
                        "params": step.get("params", {}),
                        "runner": result.get("runner"),
                        "exit_code": result.get("exit_code"),
                        "observations": len(observations),
                        "cached": bool(result.get("cached", False)),
                        "stderr": str(result.get("stderr", ""))[:500],
                        "rationale": rationale,
                        "planner_source": step.get("planner_source", "bootstrap"),
                        "planner_rationale": step.get("planner_rationale", ""),
                        "planner_review_rationale": step.get("planner_review_rationale", ""),
                    }
                    )
                self.kg.apply_observations(observations)
                evidence_item = self.evidence.add(step, result, observations)
                claims = self._build_claims(step, evidence_item["evidence_id"], observations)
                self.evidence.add_claims(claims)
                if tool_name:
                    completed_tools.add(str(tool_name))
                    completed_step_signatures.add(self._step_signature(step))
                next_steps = self.planner.self_correct(
                    step,
                    result,
                    observations=observations,
                    profile=self.profile,
                    completed_tools=completed_tools,
                    pending_tools=pending_tools,
                    scan_mode=scan_mode,
                    instruction=instruction,
                    force=force,
                )
                next_steps = self.scheduler.schedule(next_steps, profile=self.profile)
                for next_step in next_steps:
                    next_tool = str(next_step.get("tool", ""))
                    if not next_tool:
                        continue
                    next_signature = self._step_signature(next_step)
                    if self._is_multi_instance_tool(next_tool):
                        if next_signature in completed_step_signatures or next_signature in pending_step_signatures:
                            continue
                    else:
                        if next_tool in completed_tools or next_tool in pending_tools:
                            continue
                    next_step.setdefault("planner_source", "heuristic")
                    next_step.setdefault("planner_rationale", f"follow-up after {tool_name} exit={result.get('exit_code')}")
                    log.info("self_correct_append", extra={"step": next_step})
                    plan.append(next_step)
                    pending_tools.add(next_tool)
                    pending_step_signatures.add(next_signature)
                self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=plan, run_logs=run_logs, status="running")
                write_text(str(out_dir / "runlog.json"), json.dumps(run_logs, ensure_ascii=True))
                write_text(str(out_dir / "runlog.summary.md"), self._summarize_run_logs(run_logs))
                self._sync_latest_dir(
                    target_root=target_root,
                    out_dir=out_dir,
                    file_names=["snapshot.json", "runlog.json", "runlog.summary.md"],
                )

            report_md = build_markdown_report(target=target, kg=self.kg, evidence=self.evidence)
            verification = VerificationJudge().evaluate(
                target=target,
                profile=self.profile,
                report_md=report_md,
                evidence=self.evidence,
                kg=self.kg,
            )
            if not self._should_continue_from_verification(verification, verification_loop):
                break
            verification_loop += 1
            followup_steps = self._verification_feedback_steps(
                target=target,
                verification=verification,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                scan_mode=scan_mode,
                force=force,
            )
            followup_steps = self.scheduler.schedule(followup_steps, profile=self.profile)
            appended = 0
            for next_step in followup_steps:
                next_tool = str(next_step.get("tool", ""))
                if not next_tool:
                    continue
                next_signature = self._step_signature(next_step)
                if self._is_multi_instance_tool(next_tool):
                    if next_signature in completed_step_signatures or next_signature in pending_step_signatures:
                        continue
                else:
                    if next_tool in completed_tools or next_tool in pending_tools:
                        continue
                next_step.setdefault("planner_source", "verification_feedback")
                next_step.setdefault(
                    "planner_rationale",
                    self._verification_followup_instruction(verification),
                )
                plan.append(next_step)
                pending_tools.add(next_tool)
                pending_step_signatures.add(next_signature)
                appended += 1
            if appended == 0:
                break
            self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=plan, run_logs=run_logs, status="running")
            self._sync_latest_dir(
                target_root=target_root,
                out_dir=out_dir,
                file_names=["snapshot.json", "runlog.json", "runlog.summary.md"],
            )

        report_md = build_markdown_report(target=target, kg=self.kg, evidence=self.evidence)
        report_html = build_html_report(target=target, kg=self.kg, evidence=self.evidence)
        md_path = out_dir / "report.md"
        html_path = out_dir / "report.html"
        runlog_path = out_dir / "runlog.json"
        runlog_summary_path = out_dir / "runlog.summary.md"
        write_text(str(md_path), report_md)
        write_text(str(html_path), report_html)
        write_text(str(runlog_path), json.dumps(run_logs, ensure_ascii=True))
        write_text(str(runlog_summary_path), self._summarize_run_logs(run_logs))
        self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=deque(), run_logs=run_logs, status="completed")
        self._sync_latest_dir(
            target_root=target_root,
            out_dir=out_dir,
            file_names=["report.md", "report.html", "runlog.json", "runlog.summary.md", "snapshot.json"],
        )
        log.info("report_ready", extra={"markdown": str(md_path), "html": str(html_path), "bytes": len(report_md)})
        return {
            "target": target,
            "report_md": report_md,
            "report_html": report_html,
            "report_md_path": str(md_path),
            "report_html_path": str(html_path),
            "runlog_path": str(runlog_path),
            "runlog_summary_path": str(runlog_summary_path),
            "snapshot_path": str(snapshot_path),
            "project_root": str(project_root),
            "output_dir": str(out_dir),
            "target_root": str(target_root),
        }
