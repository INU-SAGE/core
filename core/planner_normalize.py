"""LLM-output normalization for the adaptive planner.

Converts a planner LLM's ``next_steps`` JSON into concrete, policy-gated step dicts using
the shared step builders. Also holds the tool-policy gate (``allow_tool``) used both here
and by the planner's heuristic fallbacks. Pure functions with no planner instance state.
"""

from __future__ import annotations

import json
from typing import Any

from sage.core import planner_commands
from sage.core import planner_steps
from sage.memory.evidence_store import redact_sensitive_text
from sage.targets import detect_target_spec


# Free-form shell is intentionally outside the LLM capability set.  Operator-authored and
# deterministic heuristic steps use other construction paths; force/profile must not bypass
# this trust boundary.  Repository commands may still normalize into typed read-only tools.
_LLM_DENIED_TOOLS = frozenset({"agent_shell"})


def tool_policy(tool_meta: dict) -> tuple[bool, bool]:
    policy = tool_meta.get("policy", {})
    return bool(policy.get("destructive", False)), bool(policy.get("high_risk", False))


def allow_tool(tool_name: str, profile: str, force: bool, tools_manifest: dict) -> bool:
    tool_meta = tools_manifest.get("tools", {}).get(tool_name, {})
    destructive, high_risk = tool_policy(tool_meta)
    if force:
        return True
    if profile == "exploit":
        return True
    if profile == "normal":
        return not destructive
    return not destructive and not high_risk


def normalize_llm_steps(
    llm_result: dict[str, Any],
    host_target: str,
    web_target: str,
    completed_tools: set[str],
    pending_tools: set[str],
    profile: str,
    force: bool,
    tools_manifest: dict,
    max_llm_steps: int,
    planner_source: str = "agentic_primary",
    planner_rationale: str = "",
    planner_review_rationale: str = "",
    available_evidence_ids: set[str] | None = None,
    diagnostics: dict[str, int] | None = None,
) -> list[dict]:
    next_steps = llm_result.get("next_steps", [])
    if not isinstance(next_steps, list):
        return []
    if diagnostics is not None:
        diagnostics["proposed"] = len(next_steps)
        diagnostics["rejected_evidence_refs"] = 0
    llm_rationale = llm_result.get("rationale", "")
    llm_rationale_text = llm_rationale if isinstance(llm_rationale, str) else json.dumps(llm_rationale, ensure_ascii=True)

    manifest_tools = tools_manifest.get("tools", {})
    normalized: list[dict] = []
    temp_pending = set(pending_tools)
    temp_pending_step_signatures: set[str] = set()
    available_refs = {str(ref).strip() for ref in (available_evidence_ids or set()) if str(ref).strip()}

    def _step_signature(step_item: dict) -> str:
        try:
            params_text = json.dumps(step_item.get("params", {}), sort_keys=True, ensure_ascii=True)
        except TypeError:
            params_text = str(step_item.get("params", {}))
        return f"{step_item.get('tool', '')}|{step_item.get('target', '')}|{params_text}"

    for item in next_steps[: max_llm_steps]:
        if not isinstance(item, dict):
            continue
        raw_refs = item.get("evidence_refs", [])
        if not isinstance(raw_refs, list):
            continue
        proposed_refs = [str(ref).strip() for ref in raw_refs if str(ref).strip()]
        if available_refs and (not proposed_refs or any(ref not in available_refs for ref in proposed_refs)):
            # Once evidence exists, every model-originated action must cite only real ledger ids.
            if diagnostics is not None:
                diagnostics["rejected_evidence_refs"] += 1
            continue
        valid_evidence_refs = proposed_refs if available_refs else []

        raw_preconditions = item.get("preconditions", [])
        raw_expected = item.get("expected_observations", [])
        preconditions = (
            [redact_sensitive_text(value)[:300] for value in raw_preconditions[:10]]
            if isinstance(raw_preconditions, list)
            else []
        )
        expected_observations = (
            [redact_sensitive_text(value)[:300] for value in raw_expected[:10]]
            if isinstance(raw_expected, list)
            else []
        )
        hypothesis = redact_sensitive_text(item.get("hypothesis") or planner_rationale or llm_rationale_text)[:1_000]
        try:
            hypothesis_confidence = max(0.0, min(float(item.get("hypothesis_confidence", 0.5)), 1.0))
        except (TypeError, ValueError):
            hypothesis_confidence = 0.5
        has_grounding_metadata = bool(
            available_refs
            or proposed_refs
            or any(
                key in item
                for key in ("hypothesis", "hypothesis_confidence", "preconditions", "expected_observations")
            )
        )

        def _apply_grounding(rendered: dict) -> dict:
            if not has_grounding_metadata:
                return rendered
            rendered["evidence_refs"] = list(valid_evidence_refs)
            rendered["hypothesis"] = hypothesis
            rendered["hypothesis_confidence"] = hypothesis_confidence
            rendered["preconditions"] = list(preconditions)
            rendered["expected_observations"] = list(expected_observations)
            return rendered

        tool_name = str(item.get("tool", "")).strip()
        command = str(item.get("command", "")).strip()
        action = str(item.get("action", "")).strip().lower()
        request_payload = item.get("request", {})
        if not tool_name or tool_name not in manifest_tools:
            tool_name = ""
        if tool_name in _LLM_DENIED_TOOLS:
            tool_name = ""

        target_selector = str(item.get("target", "web")).strip().lower()
        if target_selector in {"host", "ip"}:
            step_target = host_target
        elif target_selector in {"target", "same"}:
            step_target = host_target if "://" not in host_target and host_target.count(".") < 2 else web_target
        else:
            step_target = web_target

        if action == "mcp_call":
            if "mcp_probe" not in manifest_tools:
                continue
            method_name = ""
            method_params: dict[str, Any] | None = None
            if isinstance(request_payload, dict):
                method_name = str(request_payload.get("method", "")).strip()
                raw_params = request_payload.get("params", {})
                method_params = raw_params if isinstance(raw_params, dict) else {}
            if not method_name:
                method_name = str(item.get("method", "")).strip()
            if not method_name:
                continue
            rendered_step = planner_steps.render_mcp_probe_step(
                target=step_target,
                method=method_name,
                params=method_params,
            )
            rendered_step["planner_source"] = planner_source
            rendered_step["planner_rationale"] = redact_sensitive_text(planner_rationale or llm_rationale_text)[:1_000]
            if planner_review_rationale:
                rendered_step["planner_review_rationale"] = redact_sensitive_text(planner_review_rationale)[:1_000]
            _apply_grounding(rendered_step)
            normalized.append(rendered_step)
            temp_pending.add(f"mcp_probe:{method_name}")
            continue

        if action in {"http_request", "form_submit", "browser_visit"} or isinstance(request_payload, dict) and request_payload:
            request_tool = "http_request"
            if action == "form_submit":
                request_tool = "form_submit"
            elif action == "browser_visit":
                request_tool = "browser_visit"
            if request_tool not in manifest_tools:
                continue
            if not allow_tool(request_tool, profile=profile, force=force, tools_manifest=tools_manifest):
                continue
            if request_tool == "form_submit":
                rendered_step = planner_steps.render_form_submit_step(
                        request_payload=request_payload if isinstance(request_payload, dict) else {},
                        target=step_target,
                        host_target=host_target,
                        web_target=web_target,
                    )
            elif request_tool == "browser_visit":
                rendered_step = planner_steps.render_browser_visit_step(
                        request_payload=request_payload if isinstance(request_payload, dict) else {},
                        target=step_target,
                        host_target=host_target,
                        web_target=web_target,
                    )
            else:
                rendered_step = planner_steps.render_http_request_step(
                        request_payload=request_payload if isinstance(request_payload, dict) else {},
                        target=step_target,
                        host_target=host_target,
                        web_target=web_target,
                    )
            rendered_step["planner_source"] = planner_source
            rendered_step["planner_rationale"] = redact_sensitive_text(planner_rationale or llm_rationale_text)[:1_000]
            if planner_review_rationale:
                rendered_step["planner_review_rationale"] = redact_sensitive_text(planner_review_rationale)[:1_000]
            _apply_grounding(rendered_step)
            rendered_signature = _step_signature(rendered_step)
            if rendered_signature in temp_pending_step_signatures:
                continue
            normalized.append(rendered_step)
            temp_pending_step_signatures.add(rendered_signature)
            continue

        if command:
            if "agent_shell" not in manifest_tools:
                continue
            if detect_target_spec(step_target).kind == "repo":
                normalized_repo_tool = planner_commands.normalize_repo_command_as_tool(command, step_target)
                if normalized_repo_tool is not None:
                    normalized_repo_tool["planner_source"] = planner_source
                    normalized_repo_tool["planner_rationale"] = redact_sensitive_text(planner_rationale or llm_rationale_text)[:1_000]
                    if planner_review_rationale:
                        normalized_repo_tool["planner_review_rationale"] = redact_sensitive_text(planner_review_rationale)[:1_000]
                    _apply_grounding(normalized_repo_tool)
                    rendered_signature = _step_signature(normalized_repo_tool)
                    if rendered_signature in temp_pending_step_signatures:
                        continue
                    normalized.append(normalized_repo_tool)
                    temp_pending_step_signatures.add(rendered_signature)
                    continue
                if not planner_commands.looks_like_shell_command(command):
                    continue
            # Never turn free-form model output into a host shell step.  The command may have
            # been converted to a typed repo tool above; otherwise it is rejected here.
            continue

        if not tool_name:
            continue
        if tool_name in completed_tools or tool_name in temp_pending:
            continue
        if not allow_tool(tool_name, profile=profile, force=force, tools_manifest=tools_manifest):
            continue
        params = item.get("params", {})
        params = params if isinstance(params, dict) else {}
        rendered_step = planner_steps.render_step(tool_name, step_target, params)
        rendered_step["planner_source"] = planner_source
        rendered_step["planner_rationale"] = redact_sensitive_text(planner_rationale or llm_rationale_text)[:1_000]
        if planner_review_rationale:
            rendered_step["planner_review_rationale"] = redact_sensitive_text(planner_review_rationale)[:1_000]
        _apply_grounding(rendered_step)
        normalized.append(rendered_step)
        temp_pending.add(tool_name)
    if diagnostics is not None:
        diagnostics["normalized"] = len(normalized)
    return normalized
