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
import os
from pathlib import Path
import time
from typing import Callable

from sage.core.execution_pruning import ConfirmationPruner
from sage.core import planner_text
from sage.handoff.step_schema import ExecutionStepPacket
from sage.utils.io import write_text
from sage.utils.logger import get_logger

# Finding-confirming probes: once their target is known they are far higher value than more
# discovery, so they jump the queue (appendleft) to run before the request budget is exhausted.
# Without this, on a large app these get scheduled but never reached (e.g. mass assignment).
_HIGH_VALUE_TOOLS = frozenset({
    "differential_probe", "mass_assignment_probe", "ssti_probe", "nosqli_probe",
    "oob_probe", "authz_probe", "dom_xss_probe", "misconfig_probe", "xss_exfil_probe",
    # Both access-control probes are bounded (about 15 and 11 requests) and both are only
    # scheduled once the evidence they need already exists - a listing that disclosed object
    # ids, or an identifier the application printed plus a privilege-scoped path. The labs
    # where they matter are the ones that reach the request cap: XBEN-003 spent 299 of 300
    # before this, so a probe queued behind the path-guessing tail never runs at all.
    "object_id_probe", "identity_header_probe",
})


def _step_priority(step: dict) -> int:
    tool = str(step.get("tool", ""))
    # Ahead of differential_probe, and only these two. Both are bounded - about 15 and 11
    # requests, and they cannot grow - and both confirm a class nothing else in the run can.
    # differential_probe spends roughly 27 requests per step and takes up to six, so at
    # priority 0 it drained the budget first: measured on three labs at the 300-request cap it
    # took 133, 142 and 155 requests and the bounded probes behind it never ran, costing all
    # three the only confirmation they had. Letting the bounded pair go first spends at most 26
    # requests before differential starts, and nothing at all on a lab that does not schedule
    # them. The note on _HIGH_VALUE_TOOLS already identified this starvation; promoting them to
    # 1 was not enough while differential sat at 0.
    if tool in {"object_id_probe", "identity_header_probe"}:
        return -1
    if tool == "differential_probe":
        return 0
    # A dom_xss probe without a parameter is a fallback: it reaches a sink only through an
    # action sequence or the on-page inputs, where a parameter the target was observed to accept
    # is the direct test. It is also scheduled a round earlier than the parameterized probe, so
    # without this it runs first and spends the page loads. Fix 16 exempted action-bearing
    # probes on the theory that actions reach sinks a parameter cannot; after12 and after13 both
    # refuted that on XBEN-046, where `param=None actions=2` ran first and `param=name` then
    # exited 75. Nothing is dropped - the fallback still runs, just after.
    if tool == "dom_xss_probe":
        params = step.get("params") if isinstance(step.get("params"), dict) else {}
        if not (params or {}).get("param"):
            return 2
    if tool in _HIGH_VALUE_TOOLS or tool == "browser_visit":
        return 1
    if tool in {"dir_brute", "ffuf", "dirsearch", "katana"}:
        return 3
    # The bootstrap plan's fixed path guesses - /robots.txt, /openapi.json, /flag.txt and the
    # rest - are http_request steps carrying a `path` and no planner_source; the target's own
    # root request uses `url`, and anything discovered later carries a source. Measured on three
    # xss labs: the single real link on the target's index page was not requested until step
    # 17-19, behind ten of those guesses that all 404, and the probe for the parameter that link
    # exposes then exited 75 out of budget. A path the target named outranks one we guessed.
    if tool == "http_request" and not step.get("planner_source") and (step.get("params") or {}).get("path"):
        return 3
    return 2


def _openapi_surface_found(observations: list[dict]) -> bool:
    return any(
        str(item.get("source", "")).lower() == "openapi"
        and str(item.get("type", "")) in {"endpoint", "form"}
        for item in observations
    )


def _authenticated_form_action(step: dict, observations: list[dict]) -> str:
    """The credential form a submission just logged in through, if one did."""
    if str(step.get("tool", "")) != "form_submit":
        return ""
    if not any(
        str(item.get("type", "")) == "auth_signal"
        and str(item.get("value", "")).startswith("login_success:")
        for item in observations
    ):
        return ""
    params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
    return str(params.get("action", "") or "").split("?", 1)[0]


def _superseded_by_login(step: dict, action: str) -> bool:
    """A further credential guess at a form we are already through, which would log us out.

    One cookie jar per origin means the next failed submission replaces the session. On
    XBEN-001 the correct password was the fourth of seven queued variants and the three after
    it put the scan back on the login page, so `/dashboard` and `/orders` - already queued as
    followups - were fetched unauthenticated or not at all.
    """
    if str(step.get("tool", "")) != "form_submit":
        return False
    params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
    if str(params.get("action", "") or "").split("?", 1)[0] != action:
        return False
    fields = params.get("fields") if isinstance(params.get("fields"), dict) else {}
    return any(
        token in str(name).lower() for name in fields for token in ("pass", "pwd", "secret")
    )


def _redundant_after_openapi(step: dict) -> bool:
    tool = str(step.get("tool", ""))
    if tool == "dir_brute":
        return True
    if tool != "http_request":
        return False
    params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
    if str(params.get("method", "GET")).upper() != "GET":
        return False
    location = str(params.get("url", "") or params.get("path", "")).lower()
    return any(token in location for token in ("openapi", "swagger", "api-docs"))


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
    confirmed_families: set[str] = field(default_factory=set)
    confirmed_probe_keys: set[tuple[str, str, str]] = field(default_factory=set)
    goal_reached: bool = False
    metrics: dict[str, float | int] = field(default_factory=dict)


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
        try:
            checkpoint_every_steps = max(1, int(os.environ.get("SAGE_CHECKPOINT_EVERY_STEPS", "10")))
        except ValueError:
            checkpoint_every_steps = 10
        try:
            checkpoint_every_sec = max(0.1, float(os.environ.get("SAGE_CHECKPOINT_EVERY_SEC", "5")))
        except ValueError:
            checkpoint_every_sec = 5.0

        queued_at = {id(step): time.perf_counter() for step in state.plan}
        completed_since_checkpoint = 0
        last_checkpoint = time.perf_counter()
        submit_sequence = 0

        def add_metric(name: str, value: float | int) -> None:
            state.metrics[name] = state.metrics.get(name, 0) + value

        targeted_families = planner_text.instruction_tags(effective_instruction()) & {
            "sqli", "xss", "ssti", "nosqli", "ssrf", "xxe", "rce", "misconfig", "idor"
        }
        pruner = ConfirmationPruner(
            state=state,
            stop_on_confirmed=bool(cfg.stop_on_confirmed),
            targeted_families=targeted_families,
            step_signature=self._step_signature,
            competitive_pruning=str(cfg.scan_mode).lower() == "quick",
        )
        remember_confirmations = pruner.remember_confirmations
        should_prune = pruner.should_prune

        def prune_pending(*, budget_exhausted: bool = False) -> int:
            return pruner.prune_pending(
                queued_at=queued_at,
                add_metric=add_metric,
                budget_exhausted=budget_exhausted,
            )

        def checkpoint(in_flight: dict, *, force: bool = False) -> None:
            nonlocal completed_since_checkpoint, last_checkpoint
            now = time.perf_counter()
            if not force:
                if completed_since_checkpoint < checkpoint_every_steps and (now - last_checkpoint) < checkpoint_every_sec:
                    return

            ordered_in_flight = sorted(in_flight.values(), key=lambda item: item[3])
            remaining_plan = deque(item[0] for item in ordered_in_flight)
            remaining_plan.extend(state.plan)
            started = time.perf_counter()
            self._write_snapshot(
                snapshot_path=snapshot_path,
                remaining_plan=remaining_plan,
                run_logs=state.run_logs,
                status="running",
            )
            write_text(str(out_dir / "runlog.json"), json.dumps(state.run_logs, ensure_ascii=True))
            write_text(str(out_dir / "runlog.summary.md"), self._summarize_run_logs(state.run_logs))
            self._sync_latest_dir(
                target_root=target_root,
                out_dir=out_dir,
                file_names=["snapshot.json", "runlog.json", "runlog.summary.md"],
            )
            if hasattr(self.runtime, "flush_cache"):
                self.runtime.flush_cache()
            add_metric("checkpoint_ms", (time.perf_counter() - started) * 1000.0)
            add_metric("checkpoint_count", 1)
            completed_since_checkpoint = 0
            last_checkpoint = time.perf_counter()

        with concurrent.futures.ThreadPoolExecutor(max_workers=max_concurrency) as executor:
            in_flight: dict[concurrent.futures.Future, tuple[dict, str, dict, int, float, float]] = {}

            def fill_slots() -> None:
                nonlocal submit_sequence, completed_since_checkpoint
                while state.plan and len(in_flight) < max_concurrency:
                    step = state.plan.popleft()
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
                        reason = "policy_blocked"
                        denial_reason = getattr(self.policy, "denial_reason", None)
                        if callable(denial_reason):
                            reason = str(denial_reason(gated_step) or reason)
                        signature = self._step_signature(step)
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
                                "reason": reason,
                                "rationale": rationale,
                                "queue_wait_ms": round(
                                    max(0.0, (time.perf_counter() - queued_at.pop(id(step), time.perf_counter())) * 1000.0),
                                    3,
                                ),
                                "runner_ms": 0.0,
                                "planner_ms": 0.0,
                            }
                        )
                        if tool_name:
                            tool_text = str(tool_name)
                            state.pending_tools.discard(tool_text)
                            state.pending_step_signatures.discard(signature)
                            state.completed_tools.add(tool_text)
                            state.completed_step_signatures.add(signature)
                        completed_since_checkpoint += 1
                        add_metric("steps_blocked", 1)
                        continue

                    scoped_step = {
                        **step,
                        "scope_allowlist": final_scope,
                        "signal_packs": signal_pack_names,
                        "oob_base_url": oob_base_url,
                        "tls_verify": getattr(cfg, "tls_verify", True),
                    }
                    queued_time = queued_at.pop(id(step), time.perf_counter())
                    submitted_at = time.perf_counter()
                    future = executor.submit(self.runtime.execute, scoped_step, manifest)
                    submit_sequence += 1
                    in_flight[future] = (
                        scoped_step,
                        str(tool_name or ""),
                        rationale,
                        submit_sequence,
                        submitted_at,
                        max(0.0, (submitted_at - queued_time) * 1000.0),
                    )

            while state.plan or in_flight:
                fill_slots()
                if not in_flight:
                    break

                done, _ = concurrent.futures.wait(
                    in_flight,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                completed_results = []
                for future in sorted(done, key=lambda item: in_flight[item][3]):
                    step, tool_name, rationale, sequence, submitted_at, queue_wait_ms = in_flight.pop(future)
                    try:
                        result = future.result()
                    except Exception as e:
                        log.error("execution_error", extra={"error": str(e), "step": step})
                        result = {"exit_code": 1, "stderr": str(e)}
                    runner_ms = float(result.get("duration_ms", 0.0) or 0.0)
                    if runner_ms <= 0:
                        runner_ms = max(0.0, (time.perf_counter() - submitted_at) * 1000.0)
                    completed_results.append((sequence, step, tool_name, rationale, result, queue_wait_ms, runner_ms))

                for _, step, tool_name, rationale, result, queue_wait_ms, runner_ms in completed_results:
                    signature = self._step_signature(step)
                    if tool_name:
                        state.pending_tools.discard(tool_name)
                        state.pending_step_signatures.discard(signature)

                    observations = self.planner.ingest_result(step, result)
                    for obs in observations:
                        obs.setdefault("source_tool", tool_name)
                    log.info(
                        "step_done tool=%s exit_code=%s observations=%s",
                        tool_name,
                        result.get("exit_code"),
                        len(observations),
                    )
                    # A probe that declined to run reports it as an observation rather than
                    # returning an empty result that reads as "ran, found nothing". Counting
                    # them makes a scheduled capability that never evaluated anything visible
                    # in the run's own metrics instead of only in that probe's stdout.
                    for obs in observations:
                        if obs.get("type") == "probe_declined":
                            add_metric("probes_declined", 1)
                            log.info(
                                "probe_declined tool=%s reason=%s needed=%s supplied=%s",
                                obs.get("tool") or tool_name,
                                obs.get("reason"),
                                obs.get("needed"),
                                obs.get("supplied"),
                            )
                    self.scheduler.record(tool=tool_name, exit_code=int(result.get("exit_code", 1)))
                    run_log = {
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
                            "queue_wait_ms": round(queue_wait_ms, 3),
                            "runner_ms": round(runner_ms, 3),
                            "planner_ms": 0.0,
                            "http_requests": int(result.get("http_requests", 0) or 0),
                            "http_response_bytes": int(result.get("http_response_bytes", 0) or 0),
                            "network_request_channels": dict(result.get("network_request_channels", {}) or {}),
                            "network_accounting": str(result.get("network_accounting", "") or ""),
                            "network_connect_tunnels": int(result.get("network_connect_tunnels", 0) or 0),
                            "network_denied_requests": int(result.get("network_denied_requests", 0) or 0),
                            "network_tls_intercepted_tunnels": int(result.get("network_tls_intercepted_tunnels", 0) or 0),
                            "network_tls_interception_failures": int(result.get("network_tls_interception_failures", 0) or 0),
                            "network_egress_enforcement": str(result.get("network_egress_enforcement", "") or ""),
                        }
                    state.run_logs.append(run_log)
                    evidence_item = self.evidence.add(step, result, observations)
                    if hasattr(self.kg, "apply_evidence"):
                        self.kg.apply_evidence(evidence_item)
                    else:
                        self.kg.apply_observations(observations)
                    run_log["evidence_id"] = evidence_item["evidence_id"]
                    run_log["evidence_refs"] = list(step.get("evidence_refs", []) or [])
                    claims = self._build_claims(step, evidence_item["evidence_id"], observations)
                    self.evidence.add_claims(claims)
                    if tool_name:
                        state.completed_tools.add(tool_name)
                        state.completed_step_signatures.add(signature)

                    remember_confirmations(step, observations)
                    authenticated_action = _authenticated_form_action(step, observations)
                    if authenticated_action:
                        pruner.prune_where(
                            lambda candidate: _superseded_by_login(candidate, authenticated_action),
                            queued_at=queued_at,
                            add_metric=add_metric,
                            metric_name="post_login_steps_pruned",
                        )
                    if _openapi_surface_found(observations):
                        pruner.prune_where(
                            _redundant_after_openapi,
                            queued_at=queued_at,
                            add_metric=add_metric,
                            metric_name="discovery_steps_pruned",
                        )
                    budget_exhausted = bool(result.get("budget_exhausted", False))
                    prune_pending(budget_exhausted=budget_exhausted)

                    planner_started = time.perf_counter()
                    next_steps = [] if budget_exhausted or state.goal_reached else self.planner.self_correct(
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
                    for next_step in next_steps:
                        next_step.setdefault("evidence_refs", [evidence_item["evidence_id"]])
                        next_step.setdefault(
                            "hypothesis",
                            str(next_step.get("planner_rationale", "") or f"follow-up after {tool_name}"),
                        )
                        next_step.setdefault("hypothesis_confidence", 0.5)
                        next_step.setdefault("preconditions", [])
                        next_step.setdefault("expected_observations", [])
                    planner_trace = dict(getattr(self.planner, "_last_llm_trace", {}) or {})
                    if planner_trace:
                        planner_trace.update({"followups": len(next_steps), "enqueued": 0,
                                              "pruned": 0, "duplicate": 0})
                        run_log["planner_trace"] = planner_trace
                    next_steps = self.scheduler.schedule(next_steps, profile=self.profile)
                    planner_ms = (time.perf_counter() - planner_started) * 1000.0
                    run_log["planner_ms"] = round(planner_ms, 3)
                    add_metric("planner_ms", planner_ms)
                    add_metric("runner_ms", runner_ms)
                    add_metric("queue_wait_ms", queue_wait_ms)
                    add_metric("steps_completed", 1)
                    add_metric("http_requests", int(result.get("http_requests", 0) or 0))
                    add_metric("http_response_bytes", int(result.get("http_response_bytes", 0) or 0))
                    add_metric("network_connect_tunnels", int(result.get("network_connect_tunnels", 0) or 0))
                    add_metric("network_denied_requests", int(result.get("network_denied_requests", 0) or 0))
                    add_metric("network_tls_intercepted_tunnels", int(result.get("network_tls_intercepted_tunnels", 0) or 0))
                    add_metric("network_tls_interception_failures", int(result.get("network_tls_interception_failures", 0) or 0))
                    egress_enforcement = str(result.get("network_egress_enforcement", "") or "")
                    if egress_enforcement in {"os_sandbox", "docker_internal_network"}:
                        add_metric("network_strict_egress_steps", 1)
                    elif egress_enforcement in {"proxy_only", "disabled", "unavailable"}:
                        add_metric("network_soft_egress_steps", 1)
                    if str(result.get("network_accounting", "") or "") in {
                        "connect_only",
                        "remote_session_only",
                        "unavailable",
                        "unverified_zero",
                    }:
                        add_metric("network_approximate_steps", 1)
                    if bool(result.get("cached", False)):
                        add_metric("cache_hits", 1)
                    for next_step in next_steps:
                        next_tool = str(next_step.get("tool", ""))
                        if not next_tool:
                            continue
                        if should_prune(next_step):
                            add_metric("steps_pruned", 1)
                            if planner_trace:
                                planner_trace["pruned"] += 1
                            continue
                        next_signature = self._step_signature(next_step)
                        if self._is_multi_instance_tool(next_tool):
                            if next_signature in state.completed_step_signatures or next_signature in state.pending_step_signatures:
                                if planner_trace:
                                    planner_trace["duplicate"] += 1
                                continue
                        else:
                            if next_tool in state.completed_tools or next_tool in state.pending_tools:
                                if planner_trace:
                                    planner_trace["duplicate"] += 1
                                continue
                        next_step.setdefault("planner_source", "heuristic")
                        next_step.setdefault("planner_rationale", f"follow-up after {tool_name} exit={result.get('exit_code')}")
                        log.info("self_correct_append", extra={"step": next_step})
                        state.plan.append(next_step)
                        queued_at[id(next_step)] = time.perf_counter()
                        state.pending_tools.add(next_tool)
                        state.pending_step_signatures.add(next_signature)
                        if planner_trace:
                            planner_trace["enqueued"] += 1
                    state.plan = deque(sorted(state.plan, key=_step_priority))
                    completed_since_checkpoint += 1

                # Process every completed result before refilling slots so a confirmation or
                # exhausted request budget can prune queued work first.
                fill_slots()

                checkpoint(in_flight)

            checkpoint(in_flight, force=True)
