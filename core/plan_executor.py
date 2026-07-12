"""Plan execution engine extracted from ``SAGECoreOrchestrator``.

``PlanExecutor`` owns the concurrency-bounded execution of a pending plan: it gates each
step through the safety policy, runs the allowed steps in parallel, ingests results into
the knowledge graph and evidence store, and appends planner self-correction follow-ups.

It is intentionally decoupled from the orchestrator — every collaborator and shared
helper is injected — so it can be unit-tested with fakes and, later, evolve independently
(e.g. into a full ``RunSession``/scheduler-aware component).
"""

from __future__ import annotations

import concurrent.futures
from collections import deque
from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Callable

from sage.handoff.step_schema import ExecutionStepPacket
from sage.utils.io import write_text
from sage.utils.logger import get_logger


@dataclass
class ExecState:
    """Mutable execution state shared across plan-draining waves within a single run.

    The collections are mutated in place (append/add/discard/popleft), so the same
    ``ExecState`` instance can be handed between the orchestrator's outer verification
    loop and ``PlanExecutor.drain`` while preserving the original inline-loop semantics.
    """

    plan: deque
    run_logs: list[dict]
    completed_tools: set[str] = field(default_factory=set)
    pending_tools: set[str] = field(default_factory=set)
    completed_step_signatures: set[str] = field(default_factory=set)
    pending_step_signatures: set[str] = field(default_factory=set)


class PlanExecutor:
    """Drain a pending plan to completion, one concurrency-bounded wave at a time."""

    def __init__(
        self,
        *,
        kg,
        evidence,
        policy,
        scheduler,
        planner,
        runtime,
        profile: str,
        step_signature: Callable[[dict], str],
        is_multi_instance_tool: Callable[[str], bool],
        build_claims: Callable[[dict, str, list[dict]], list[dict]],
        write_snapshot: Callable[..., None],
        sync_latest_dir: Callable[..., None],
        summarize_run_logs: Callable[[list[dict]], str],
    ) -> None:
        self.kg = kg
        self.evidence = evidence
        self.policy = policy
        self.scheduler = scheduler
        self.planner = planner
        self.runtime = runtime
        self.profile = profile
        self._step_signature = step_signature
        self._is_multi_instance_tool = is_multi_instance_tool
        self._build_claims = build_claims
        self._write_snapshot = write_snapshot
        self._sync_latest_dir = sync_latest_dir
        self._summarize_run_logs = summarize_run_logs

    def drain(
        self,
        *,
        state: ExecState,
        cfg,
        manifest: dict,
        max_concurrency: int,
        final_scope: list[str],
        signal_pack_names: list[str],
        out_dir: Path,
        target_root: Path,
        snapshot_path: Path,
        effective_instruction: Callable[[], str],
        oob_base_url: str = "",
    ) -> None:
        """Execute all currently pending steps to completion. Mutates ``state`` in place."""
        log = get_logger(__name__)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_concurrency) as executor:
            while state.plan:
                batch = []
                while state.plan and len(batch) < max_concurrency:
                    step = state.plan.popleft()
                    batch.append(step)
                    tool_name = step.get("tool")
                    if tool_name:
                        state.pending_tools.discard(str(tool_name))
                        state.pending_step_signatures.discard(self._step_signature(step))

                futures = {}
                for step in batch:
                    tool_name = step.get("tool")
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
                        "policy": {"destructive": destructive, "high_risk": high_risk, "force": cfg.force},
                    }
                    gated_step = {**step, "destructive": destructive}
                    gated_step["high_risk"] = high_risk

                    if not self.policy.allow(gated_step, profile=self.profile, force=cfg.force):
                        log.warning("policy_blocked", extra={"step": step})
                        state.run_logs.append(
                            {
                                "tool": tool_name,
                                "target": step.get("target"),
                                "params": step.get("params", {}),
                                "execution_step": ExecutionStepPacket.from_step(
                                    step_id=f"step-{len(state.run_logs) + 1:04d}",
                                    step=gated_step,
                                    actor="codex",
                                    purpose=str(step.get("planner_rationale", "") or f"run {tool_name}"),
                                    status="blocked",
                                ).to_dict(),
                                "exit_code": 403,
                                "reason": "policy_blocked",
                                "rationale": rationale,
                            }
                        )
                        if tool_name:
                            state.completed_tools.add(str(tool_name))
                            state.completed_step_signatures.add(self._step_signature(step))
                        continue

                    scoped_step = {**step, "scope_allowlist": final_scope, "signal_packs": signal_pack_names, "oob_base_url": oob_base_url}
                    future = executor.submit(self.runtime.execute, scoped_step, manifest)
                    futures[future] = (scoped_step, tool_name, rationale)

                for future in concurrent.futures.as_completed(futures):
                    step, tool_name, rationale = futures[future]
                    try:
                        result = future.result()
                    except Exception as e:
                        log.error("execution_error", extra={"error": str(e), "step": step})
                        result = {"exit_code": 1, "stderr": str(e)}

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
                    state.run_logs.append(
                        {
                            "tool": tool_name,
                            "target": step.get("target"),
                            "params": step.get("params", {}),
                            "execution_step": ExecutionStepPacket.from_step(
                                step_id=f"step-{len(state.run_logs) + 1:04d}",
                                step=step,
                                actor="codex",
                                purpose=str(step.get("planner_rationale", "") or f"run {tool_name}"),
                                status="completed" if int(result.get("exit_code", 1)) == 0 else "failed",
                            ).to_dict(),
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
                        state.completed_tools.add(str(tool_name))
                        state.completed_step_signatures.add(self._step_signature(step))

                    next_steps = self.planner.self_correct(
                        step,
                        result,
                        observations=observations,
                        profile=self.profile,
                        completed_tools=state.completed_tools | state.completed_step_signatures,
                        pending_tools=state.pending_tools | state.pending_step_signatures,
                        scan_mode=cfg.scan_mode,
                        instruction=effective_instruction(),
                        force=cfg.force,
                        kg=self.kg,
                    )
                    next_steps = self.scheduler.schedule(next_steps, profile=self.profile)
                    for next_step in next_steps:
                        next_tool = str(next_step.get("tool", ""))
                        if not next_tool:
                            continue
                        next_signature = self._step_signature(next_step)
                        if self._is_multi_instance_tool(next_tool):
                            if next_signature in state.completed_step_signatures or next_signature in state.pending_step_signatures:
                                continue
                        else:
                            if next_tool in state.completed_tools or next_tool in state.pending_tools:
                                continue
                        next_step.setdefault("planner_source", "heuristic")
                        next_step.setdefault("planner_rationale", f"follow-up after {tool_name} exit={result.get('exit_code')}")
                        log.info("self_correct_append", extra={"step": next_step})
                        state.plan.append(next_step)
                        state.pending_tools.add(next_tool)
                        state.pending_step_signatures.add(next_signature)

                self._write_snapshot(snapshot_path=snapshot_path, remaining_plan=state.plan, run_logs=state.run_logs, status="running")
                write_text(str(out_dir / "runlog.json"), json.dumps(state.run_logs, ensure_ascii=True))
                write_text(str(out_dir / "runlog.summary.md"), self._summarize_run_logs(state.run_logs))
                self._sync_latest_dir(
                    target_root=target_root,
                    out_dir=out_dir,
                    file_names=["snapshot.json", "runlog.json", "runlog.summary.md"],
                )
