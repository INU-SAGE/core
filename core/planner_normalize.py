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
from sage.targets import detect_target_spec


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
) -> list[dict]:
    next_steps = llm_result.get("next_steps", [])
    if not isinstance(next_steps, list):
        return []
    llm_rationale = llm_result.get("rationale", "")
    llm_rationale_text = llm_rationale if isinstance(llm_rationale, str) else json.dumps(llm_rationale, ensure_ascii=True)

    manifest_tools = tools_manifest.get("tools", {})
    normalized: list[dict] = []
    temp_pending = set(pending_tools)
    temp_pending_step_signatures: set[str] = set()

    def _step_signature(step_item: dict) -> str:
        try:
            params_text = json.dumps(step_item.get("params", {}), sort_keys=True, ensure_ascii=True)
        except TypeError:
            params_text = str(step_item.get("params", {}))
        return f"{step_item.get('tool', '')}|{step_item.get('target', '')}|{params_text}"

    for item in next_steps[: max_llm_steps]:
        if not isinstance(item, dict):
            continue
        tool_name = str(item.get("tool", "")).strip()
        command = str(item.get("command", "")).strip()
        action = str(item.get("action", "")).strip().lower()
        request_payload = item.get("request", {})
        if not tool_name or tool_name not in manifest_tools:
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
            rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
            if planner_review_rationale:
                rendered_step["planner_review_rationale"] = planner_review_rationale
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
            rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
            if planner_review_rationale:
                rendered_step["planner_review_rationale"] = planner_review_rationale
            rendered_signature = _step_signature(rendered_step)
            if rendered_signature in temp_pending_step_signatures:
                continue
            normalized.append(rendered_step)
            temp_pending_step_signatures.add(rendered_signature)
            continue

        if command:
            command_tool = "agent_shell"
            if command_tool not in manifest_tools:
                continue
            if detect_target_spec(step_target).kind == "repo":
                normalized_repo_tool = planner_commands.normalize_repo_command_as_tool(command, step_target)
                if normalized_repo_tool is not None:
                    normalized_repo_tool["planner_source"] = planner_source
                    normalized_repo_tool["planner_rationale"] = planner_rationale or llm_rationale_text
                    if planner_review_rationale:
                        normalized_repo_tool["planner_review_rationale"] = planner_review_rationale
                    rendered_signature = _step_signature(normalized_repo_tool)
                    if rendered_signature in temp_pending_step_signatures:
                        continue
                    normalized.append(normalized_repo_tool)
                    temp_pending_step_signatures.add(rendered_signature)
                    continue
                if not planner_commands.looks_like_shell_command(command):
                    continue
            if planner_commands.is_low_value_shell_command(command, detect_target_spec(step_target).kind):
                continue
            if not allow_tool(command_tool, profile=profile, force=force, tools_manifest=tools_manifest):
                continue
            rendered_step = planner_steps.render_command_step(
                    command=command,
                    target=step_target,
                    host_target=host_target,
                    web_target=web_target,
                )
            rendered_step["planner_source"] = planner_source
            rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
            if planner_review_rationale:
                rendered_step["planner_review_rationale"] = planner_review_rationale
            rendered_signature = _step_signature(rendered_step)
            if rendered_signature in temp_pending_step_signatures:
                continue
            normalized.append(rendered_step)
            temp_pending_step_signatures.add(rendered_signature)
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
        rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
        if planner_review_rationale:
            rendered_step["planner_review_rationale"] = planner_review_rationale
        normalized.append(rendered_step)
        temp_pending.add(tool_name)
    return normalized

