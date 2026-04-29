from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from typing import Any
from urllib.parse import urlparse
from string import Formatter

from sage.llm.client import LLMClient
from sage.llm.client import LLMClientError
from sage.registry.loader import load_tools_manifest
from sage.registry.loader import load_scenarios_manifest
from sage.targets import detect_target_spec


@dataclass
class AdaptivePlannerSelfCorrection:
    """Adaptive planner with heuristic + LLM agentic next-step selection."""
    max_retries_per_tool: int = 1
    max_llm_steps: int = 3
    llm: LLMClient | None = None
    secondary_llm: LLMClient | None = None
    _retry_count: dict[str, int] = field(default_factory=dict)
    _llm_usable: bool | None = None
    _secondary_llm_usable: bool | None = None

    _fallback_tools: dict[str, list[str]] = field(
        default_factory=lambda: {
            "whatweb": ["httpx"],
            "katana": ["ffuf", "dirsearch"],
            "dalfox": ["xsstrike"],
            "tplmap": ["sqlmap"],
        }
    )

    @staticmethod
    def _normalize_targets(target: str) -> tuple[str, str, bool]:
        is_http_target = target.startswith("http://") or target.startswith("https://")
        parsed = urlparse(target if is_http_target else f"http://{target}")
        host = parsed.hostname or target
        web_target = target if is_http_target else f"http://{target}"
        return host, web_target, is_http_target

    @staticmethod
    def _instruction_tags(instruction: str) -> set[str]:
        text = (instruction or "").lower()
        tags: set[str] = set()
        if any(token in text for token in ["xss", "cross site"]):
            tags.add("xss")
        if any(token in text for token in ["sql", "sqli", "injection"]):
            tags.add("sqli")
        if any(token in text for token in ["graphql", "api"]):
            tags.add("api")
        if any(token in text for token in ["mcp", "model context protocol"]):
            tags.add("mcp")
            tags.add("api")
        if any(token in text for token in ["tls", "ssl", "https", "certificate"]):
            tags.add("tls")
        if any(token in text for token in ["crawl", "endpoint", "content discovery", "dir"]):
            tags.add("discovery")
        if any(token in text for token in ["browser", "render", "javascript", "js", "dom"]):
            tags.add("browser")
        return tags

    @staticmethod
    def _tool_policy(tool_meta: dict) -> tuple[bool, bool]:
        policy = tool_meta.get("policy", {})
        return bool(policy.get("destructive", False)), bool(policy.get("high_risk", False))

    def _allow_tool(self, tool_name: str, profile: str, force: bool, tools_manifest: dict) -> bool:
        tool_meta = tools_manifest.get("tools", {}).get(tool_name, {})
        destructive, high_risk = self._tool_policy(tool_meta)
        if force:
            return True
        if profile == "exploit":
            return True
        if profile == "normal":
            return not destructive
        return not destructive and not high_risk

    def _render_step(self, tool_name: str, target: str, params: dict | None = None) -> dict:
        payload = {
            "tool": tool_name,
            "target": target,
            "params": params or {},
            "time_based": True,
        }
        if tool_name == "ffuf":
            payload["params"] = {"wordlist": self._default_wordlist()}
        return payload

    @staticmethod
    def _mcp_payload(method: str, params: dict[str, Any] | None = None) -> str:
        return json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params or {},
            },
            ensure_ascii=True,
        )

    def _render_mcp_probe_step(
        self,
        target: str,
        method: str = "initialize",
        params: dict[str, Any] | None = None,
    ) -> dict:
        request_params = params
        if method == "initialize" and request_params is None:
            request_params = {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "sage", "version": "0.1"},
            }
        return {
            "tool": "mcp_probe",
            "target": target,
            "params": {
                "jsonrpc_method": method,
                "payload": self._mcp_payload(method, request_params),
            },
            "time_based": True,
        }

    @staticmethod
    def _render_command_template(command: str, context: dict[str, str]) -> str:
        rendered = command
        formatter = Formatter()
        try:
            fields = [field_name for _, field_name, _, _ in formatter.parse(command) if field_name]
        except ValueError:
            fields = []
            for key in context:
                placeholder = "{" + key + "}"
                if placeholder in command:
                    fields.append(key)
        for field_name in fields:
            if field_name not in context:
                continue
            rendered = rendered.replace("{" + field_name + "}", context[field_name])
        return rendered

    def _render_command_step(self, command: str, target: str, host_target: str, web_target: str) -> dict:
        rendered_command = self._render_command_template(
            command,
            {
                "target": target,
                "host_target": host_target,
                "web_target": web_target,
            },
        )
        return {
            "tool": "agent_shell",
            "target": target,
            "params": {"command": rendered_command},
            "time_based": True,
        }

    def _render_structure(self, value: Any, context: dict[str, str]) -> Any:
        if isinstance(value, str):
            return self._render_command_template(value, context)
        if isinstance(value, dict):
            return {str(key): self._render_structure(item, context) for key, item in value.items()}
        if isinstance(value, list):
            return [self._render_structure(item, context) for item in value]
        return value

    def _render_http_request_step(
        self,
        request_payload: dict[str, Any],
        target: str,
        host_target: str,
        web_target: str,
    ) -> dict:
        context = {
            "target": target,
            "host_target": host_target,
            "web_target": web_target,
        }
        request_cfg = self._render_structure(request_payload, context)
        request_cfg = request_cfg if isinstance(request_cfg, dict) else {}
        request_cfg.setdefault("method", "GET")
        return {
            "tool": "http_request",
            "target": target,
            "params": request_cfg,
            "time_based": True,
        }

    def _render_form_submit_step(
        self,
        request_payload: dict[str, Any],
        target: str,
        host_target: str,
        web_target: str,
    ) -> dict:
        context = {
            "target": target,
            "host_target": host_target,
            "web_target": web_target,
        }
        request_cfg = self._render_structure(request_payload, context)
        request_cfg = request_cfg if isinstance(request_cfg, dict) else {}
        return {
            "tool": "form_submit",
            "target": target,
            "params": request_cfg,
            "time_based": True,
        }

    def _render_browser_visit_step(
        self,
        request_payload: dict[str, Any],
        target: str,
        host_target: str,
        web_target: str,
    ) -> dict:
        context = {
            "target": target,
            "host_target": host_target,
            "web_target": web_target,
        }
        request_cfg = self._render_structure(request_payload, context)
        request_cfg = request_cfg if isinstance(request_cfg, dict) else {}
        return {
            "tool": "browser_visit",
            "target": target,
            "params": request_cfg,
            "time_based": True,
        }

    @staticmethod
    def _extract_endpoints(observations: list[dict]) -> list[str]:
        endpoints: list[str] = []
        for item in observations:
            if str(item.get("type", "")) != "endpoint":
                continue
            value = str(item.get("value", "")).strip()
            if not value:
                continue
            endpoints.append(value)
        deduped: list[str] = []
        seen: set[str] = set()
        for endpoint in endpoints:
            if endpoint in seen:
                continue
            seen.add(endpoint)
            deduped.append(endpoint)
        return deduped

    @staticmethod
    def _truncate_text(text: str, limit: int = 2000) -> str:
        if len(text) <= limit:
            return text
        return text[:limit]

    def _normalize_llm_steps(
        self,
        llm_result: dict[str, Any],
        host_target: str,
        web_target: str,
        completed_tools: set[str],
        pending_tools: set[str],
        profile: str,
        force: bool,
        tools_manifest: dict,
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
        for item in next_steps[: self.max_llm_steps]:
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
                rendered_step = self._render_mcp_probe_step(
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
                if request_tool in completed_tools or request_tool in temp_pending:
                    continue
                if request_tool not in manifest_tools:
                    continue
                if not self._allow_tool(request_tool, profile=profile, force=force, tools_manifest=tools_manifest):
                    continue
                if request_tool == "form_submit":
                    rendered_step = self._render_form_submit_step(
                            request_payload=request_payload if isinstance(request_payload, dict) else {},
                            target=step_target,
                            host_target=host_target,
                            web_target=web_target,
                        )
                elif request_tool == "browser_visit":
                    rendered_step = self._render_browser_visit_step(
                            request_payload=request_payload if isinstance(request_payload, dict) else {},
                            target=step_target,
                            host_target=host_target,
                            web_target=web_target,
                        )
                else:
                    rendered_step = self._render_http_request_step(
                            request_payload=request_payload if isinstance(request_payload, dict) else {},
                            target=step_target,
                            host_target=host_target,
                            web_target=web_target,
                        )
                rendered_step["planner_source"] = planner_source
                rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
                if planner_review_rationale:
                    rendered_step["planner_review_rationale"] = planner_review_rationale
                normalized.append(rendered_step)
                temp_pending.add(request_tool)
                continue

            if command:
                command_tool = "agent_shell"
                if command_tool in completed_tools or command_tool in temp_pending:
                    continue
                if command_tool not in manifest_tools:
                    continue
                if not self._allow_tool(command_tool, profile=profile, force=force, tools_manifest=tools_manifest):
                    continue
                rendered_step = self._render_command_step(
                        command=command,
                        target=step_target,
                        host_target=host_target,
                        web_target=web_target,
                    )
                rendered_step["planner_source"] = planner_source
                rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
                if planner_review_rationale:
                    rendered_step["planner_review_rationale"] = planner_review_rationale
                normalized.append(rendered_step)
                temp_pending.add(command_tool)
                continue

            if not tool_name:
                continue
            if tool_name in completed_tools or tool_name in temp_pending:
                continue
            if not self._allow_tool(tool_name, profile=profile, force=force, tools_manifest=tools_manifest):
                continue
            params = item.get("params", {})
            params = params if isinstance(params, dict) else {}
            rendered_step = self._render_step(tool_name, step_target, params)
            rendered_step["planner_source"] = planner_source
            rendered_step["planner_rationale"] = planner_rationale or llm_rationale_text
            if planner_review_rationale:
                rendered_step["planner_review_rationale"] = planner_review_rationale
            normalized.append(rendered_step)
            temp_pending.add(tool_name)
        return normalized

    @staticmethod
    def _role_configured(prefix: str) -> bool:
        keys = ["BASE_URL", "MODEL", "API_KEY", "PROVIDER", "TIMEOUT_SEC"]
        return any(f"{prefix}_{key}" in os.environ for key in keys)

    def _planner_clients(self) -> list[tuple[str, LLMClient]]:
        primary = self.llm or LLMClient.from_env("SAGE_PLANNER_LLM")
        clients: list[tuple[str, LLMClient]] = [("planner_primary", primary)]
        if self.secondary_llm is not None:
            clients.append(("planner_secondary", self.secondary_llm))
        elif self._role_configured("SAGE_PLANNER_SECONDARY_LLM"):
            clients.append(("planner_secondary", LLMClient.from_env("SAGE_PLANNER_SECONDARY_LLM", fallback_prefix="SAGE_LLM")))
        return clients

    def _review_llm_result(
        self,
        target: str,
        current_step: dict,
        observations: list[dict],
        completed_tools: set[str],
        pending_tools: set[str],
        primary_result: dict[str, Any],
        host_target: str,
        web_target: str,
        profile: str,
        force: bool,
        tools_manifest: dict,
    ) -> list[dict]:
        if self._secondary_llm_usable is False:
            return self._normalize_llm_steps(
                llm_result=primary_result,
                host_target=host_target,
                web_target=web_target,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
                planner_source="agentic_primary",
                planner_rationale=str(primary_result.get("rationale", "") or ""),
            )

        clients = self._planner_clients()
        if len(clients) < 2:
            return self._normalize_llm_steps(
                llm_result=primary_result,
                host_target=host_target,
                web_target=web_target,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
                planner_source="agentic_primary",
                planner_rationale=str(primary_result.get("rationale", "") or ""),
            )

        review_client = clients[1][1]
        review_prompt = (
            "You are the second planner in a two-model security workflow. "
            "Review the first planner's proposed steps, remove noisy or unsafe steps, and improve the plan if needed. "
            "Return strict JSON with keys: rationale, next_steps. "
            "Each step must follow the same schema as the first planner output."
        )
        review_user_prompt = {
            "target": target,
            "current_step": {
                "tool": current_step.get("tool"),
                "target": current_step.get("target"),
            },
            "observations": observations[:20],
            "completed_tools": sorted(list(completed_tools)),
            "pending_tools": sorted(list(pending_tools)),
            "first_planner_output": primary_result,
        }
        try:
            reviewed = review_client.generate_json(
                system_prompt=review_prompt,
                user_prompt=json.dumps(review_user_prompt, ensure_ascii=True),
            )
            self._secondary_llm_usable = True
            normalized = self._normalize_llm_steps(
                llm_result=reviewed,
                host_target=host_target,
                web_target=web_target,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
                planner_source="agentic_dual",
                planner_rationale=str(primary_result.get("rationale", "") or ""),
                planner_review_rationale=str(reviewed.get("rationale", "") or ""),
            )
            if normalized:
                return normalized
        except LLMClientError:
            self._secondary_llm_usable = False

        return self._normalize_llm_steps(
            llm_result=primary_result,
            host_target=host_target,
            web_target=web_target,
            completed_tools=completed_tools,
            pending_tools=pending_tools,
            profile=profile,
            force=force,
            tools_manifest=tools_manifest,
            planner_source="agentic_primary",
            planner_rationale=str(primary_result.get("rationale", "") or ""),
        )

    def _llm_agent_next_steps(
        self,
        target: str,
        step: dict,
        result: dict,
        observations: list[dict],
        completed_tools: set[str],
        pending_tools: set[str],
        profile: str,
        scan_mode: str,
        instruction: str,
        force: bool,
    ) -> list[dict]:
        if detect_target_spec(target).kind != "web":
            return []
        if self._llm_usable is False:
            return []

        tools_manifest = load_tools_manifest()
        available_tools = sorted(list(tools_manifest.get("tools", {}).keys()))
        host_target, web_target, _ = self._normalize_targets(target)
        client = self._planner_clients()[0][1]

        system_prompt = (
            "You are an autonomous security scan planner. "
            "Return strict JSON with keys: rationale, next_steps. "
            "next_steps must be a list of up to 3 items. "
            "Each item must contain either tool, command, action=http_request, action=form_submit, action=browser_visit, or action=mcp_call. "
            "tool items use keys: tool, target, params. "
            "command items use keys: command, target. "
            "http_request items use keys: action, target, request. "
            "form_submit items use keys: action, target, request, where request can contain source_url, action, form_index, method, and fields. "
            "browser_visit items use keys: action, target, request, where request can contain url or path and optional fill/click selectors. "
            "mcp_call items use keys: action=mcp_call, target, request where request must contain method and optional params. "
            "request may contain method, path or url, params, data, json, headers. "
            "target must be one of: host, web, same, target. "
            "For command items, prefer concrete shell commands and you may use placeholders "
            "{host_target}, {web_target}, or {target}. "
            "Prefer structured http_request actions for web interaction, keep noise low, and avoid destructive commands. "
            "When MCP observations are present, prefer mcp_call actions for initialize, tools/list, resources/list, prompts/list, "
            "and safe read-only tools/call follow-ups over generic web crawling."
        )
        mcp_observations = [item for item in observations[:30] if any(token in str(item.get("type", "")) for token in ("mcp",)) or str(item.get("type", "")) in {"capability", "exposure", "service"}]
        user_prompt = {
            "target": target,
            "profile": profile,
            "scan_mode": scan_mode,
            "instruction": instruction,
            "current_step": {
                "tool": step.get("tool"),
                "target": step.get("target"),
                "exit_code": result.get("exit_code"),
            },
            "observations": observations[:20],
            "stdout": self._truncate_text(str(result.get("stdout", ""))),
            "stderr": self._truncate_text(str(result.get("stderr", ""))),
            "completed_tools": sorted(list(completed_tools)),
            "pending_tools": sorted(list(pending_tools)),
            "available_tools": available_tools,
            "available_actions": ["http_request", "form_submit", "browser_visit", "mcp_call"],
            "mcp_context": {
                "observations": mcp_observations,
                "tool_call_candidates": [
                    str(item.get("value", ""))
                    for item in observations[:30]
                    if str(item.get("type", "")) == "service" and str(item.get("value", "")).startswith("tool_call_candidate:")
                ],
            },
        }

        try:
            llm_result = client.generate_json(system_prompt=system_prompt, user_prompt=json.dumps(user_prompt, ensure_ascii=True))
            self._llm_usable = True
            return self._review_llm_result(
                target=target,
                current_step=step,
                observations=observations,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                primary_result=llm_result,
                host_target=host_target,
                web_target=web_target,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
            )
        except LLMClientError:
            self._llm_usable = False
            return []

    def _llm_repo_next_steps(
        self,
        target: str,
        step: dict,
        result: dict,
        observations: list[dict],
        completed_tools: set[str],
        pending_tools: set[str],
        profile: str,
        instruction: str,
        force: bool,
    ) -> list[dict]:
        if self._llm_usable is False:
            return []
        tools_manifest = load_tools_manifest()
        available_tools = ["repo_index", "symbol_search", "agent_shell"]
        client = self._planner_clients()[0][1]
        system_prompt = (
            "You are an autonomous repository security planner. "
            "Return strict JSON with keys: rationale, next_steps. "
            "next_steps must be a list of up to 3 items. "
            "Each item must contain either tool or command. "
            "Prefer repo_index, symbol_search, and precise read-only rg based commands. "
            "Avoid destructive commands and keep noise low."
        )
        user_prompt = {
            "target": target,
            "profile": profile,
            "instruction": instruction,
            "current_step": {
                "tool": step.get("tool"),
                "target": step.get("target"),
                "exit_code": result.get("exit_code"),
            },
            "observations": observations[:20],
            "stdout": self._truncate_text(str(result.get("stdout", ""))),
            "stderr": self._truncate_text(str(result.get("stderr", ""))),
            "completed_tools": sorted(list(completed_tools)),
            "pending_tools": sorted(list(pending_tools)),
            "available_tools": available_tools,
        }
        try:
            llm_result = client.generate_json(system_prompt=system_prompt, user_prompt=json.dumps(user_prompt, ensure_ascii=True))
            self._llm_usable = True
            reviewed = self._review_llm_result(
                target=target,
                current_step=step,
                observations=observations,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                primary_result=llm_result,
                host_target=target,
                web_target=target,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
            )
            return [item for item in reviewed if item.get("tool") in {"repo_index", "symbol_search", "agent_shell"}]
        except LLMClientError:
            self._llm_usable = False
            return []

    @staticmethod
    def _default_wordlist() -> str:
        import os
        from pathlib import Path
        _seclists = "/usr/share/seclists/Discovery/Web-Content/common.txt"
        _local = str(Path(__file__).resolve().parents[1] / ".tools" / "wordlists" / "common.txt")
        return _seclists if os.path.isfile(_seclists) else _local

    @staticmethod
    def _endpoint_priority(endpoint: str) -> tuple[int, int, str]:
        lowered = (endpoint or "").lower()
        score = 0
        if any(token in lowered for token in ("login", "signin", "auth", "oauth", "session")):
            score += 6
        if any(token in lowered for token in ("graphql", "/api", "swagger", "openapi", "rpc")):
            score += 5
        if any(token in lowered for token in ("admin", "manage", "dashboard", "debug")):
            score += 4
        if any(token in lowered for token in ("upload", "import", "export", "callback", "redirect")):
            score += 4
        if any(token in lowered for token in ("search", "query", "filter", "id=")):
            score += 3
        if any(token in lowered for token in (".js", "/static/", "/assets/")):
            score += 2
        if lowered.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".css")):
            score -= 3
        return (-score, len(lowered), endpoint)

    @staticmethod
    def _should_schedule_browser(
        observations: list[dict],
        scan_mode: str,
        tags: set[str],
    ) -> bool:
        if "browser" in tags:
            return True
        if scan_mode == "deep":
            return True
        obs_types = {str(item.get("type", "")) for item in observations}
        if "form" in obs_types or "auth_surface" in obs_types:
            return True
        endpoints = [str(item.get("value", "")).lower() for item in observations if str(item.get("type", "")) == "endpoint"]
        if any(value.endswith(".js") or "/login" in value or "/signin" in value for value in endpoints):
            return True
        return False

    @staticmethod
    def _repo_seed_queries() -> list[str]:
        return [
            "auth",
            "login",
            "jwt",
            "session",
            "token",
            "password",
            "secret",
            "exec",
            "subprocess",
            "system",
            "command",
            "sql",
            "deserialize",
        ]

    def bootstrap_plan(
        self,
        target: str,
        scenario: str = "default",
        scan_mode: str = "balanced",
        instruction: str = "",
        profile: str = "safe",
        force: bool = False,
    ) -> list[dict]:
        target_spec = detect_target_spec(target)
        if target_spec.kind == "repo":
            repo_target = target_spec.normalized
            scenario_key = (scenario or "default").strip().lower()
            scenarios = load_scenarios_manifest().get("scenarios", {})
            scenario_steps = scenarios.get(scenario_key, {}).get("steps", [])
            if scenario_key in {"default", "auto", "adaptive"}:
                plan = [{"tool": "repo_index", "target": repo_target, "params": {}, "time_based": True}]
                for query in self._repo_seed_queries():
                    plan.append(
                        {
                            "tool": "symbol_search",
                            "target": repo_target,
                            "params": {"query": query},
                            "time_based": True,
                        }
                    )
                llm_seed = self._llm_repo_next_steps(
                    target=repo_target,
                    step={"tool": "bootstrap", "target": repo_target},
                    result={"exit_code": 0},
                    observations=[],
                    completed_tools=set(),
                    pending_tools={
                        "repo_index",
                        *{f"symbol_search:{query}" for query in self._repo_seed_queries()},
                    },
                    profile=profile,
                    instruction=instruction,
                    force=force,
                )
                plan.extend(llm_seed)
                return plan
            if scenario_steps:
                plan: list[dict] = []
                for step in scenario_steps:
                    tool = str(step.get("tool", "")).strip()
                    params = step.get("params", {})
                    params = params if isinstance(params, dict) else {}
                    if tool:
                        plan.append({"tool": tool, "target": repo_target, "params": params, "time_based": True})
                if plan:
                    return plan
        host, web_target, _ = self._normalize_targets(target)
        is_local = host in {"localhost", "127.0.0.1", "::1"}
        scenario_key = (scenario or "default").strip().lower()
        scan_mode = (scan_mode or "balanced").strip().lower()
        tags = self._instruction_tags(instruction)

        scenarios = load_scenarios_manifest().get("scenarios", {})
        scenario_steps = scenarios.get(scenario_key, {}).get("steps", [])
        plan: list[dict] = []

        # default/auto/adaptive: start with minimal reconnaissance and let follow-up
        # tools be selected dynamically based on observations.
        if scenario_key in {"default", "auto", "adaptive"}:
            if not is_local and "." in host:
                plan.append({"tool": "subfinder", "target": host, "params": {}})
            if not is_local:
                plan.append({"tool": "naabu", "target": host, "params": {}, "time_based": True})
            plan.append({"tool": "httpx", "target": web_target, "params": {}, "time_based": True})
            plan.append({"tool": "http_request", "target": web_target, "params": {"method": "GET", "path": "/"}, "time_based": True})
            if scan_mode == "deep" or "browser" in tags:
                plan.append({"tool": "browser_visit", "target": web_target, "params": {"path": "/"}, "time_based": True})
            if scan_mode == "deep":
                plan.append({"tool": "whatweb", "target": web_target, "params": {}, "time_based": True})
                plan.append({"tool": "katana", "target": web_target, "params": {}, "time_based": True})
            if "tls" in tags:
                plan.append({"tool": "testssl", "target": host, "params": {}, "time_based": True})
            if "api" in tags:
                plan.append({"tool": "inql", "target": web_target, "params": {}, "time_based": True})
            if "mcp" in tags:
                plan.append(self._render_mcp_probe_step(web_target))
            if "discovery" in tags and scan_mode != "quick":
                plan.append({"tool": "ffuf", "target": web_target, "params": {"wordlist": self._default_wordlist()}, "time_based": True})
            if "xss" in tags:
                plan.append({"tool": "dalfox", "target": web_target, "params": {}, "time_based": True})
            if "sqli" in tags and scan_mode in {"balanced", "deep"}:
                plan.append({"tool": "sqlmap", "target": web_target, "params": {}, "time_based": True})

            # Agentic bootstrap: ask model for additional context-aware first moves.
            llm_seed = self._llm_agent_next_steps(
                target=target,
                step={"tool": "bootstrap", "target": target},
                result={"exit_code": 0},
                observations=[],
                completed_tools=set(),
                pending_tools={str(item.get("tool")) for item in plan if item.get("tool")},
                profile=profile,
                scan_mode=scan_mode,
                instruction=instruction,
                force=force,
            )
            plan.extend(llm_seed)
            return plan

        if scenario_steps:
            for step in scenario_steps:
                tool = step.get("tool")
                if tool == "subfinder":
                    if not is_local and "." in host:
                        plan.append({"tool": "subfinder", "target": host, "params": {}})
                    continue
                if tool == "naabu":
                    plan.append({"tool": "naabu", "target": host, "params": {}})
                elif tool in {"testssl"}:
                    plan.append({"tool": tool, "target": host, "params": {}})
                elif tool in {"ffuf"}:
                    plan.append({"tool": "ffuf", "target": web_target, "params": {"wordlist": self._default_wordlist()}, "time_based": True})
                elif tool == "mcp_probe":
                    plan.append(self._render_mcp_probe_step(web_target))
                else:
                    plan.append({"tool": tool, "target": web_target, "params": {}, "time_based": True})
        else:
            # Unknown scenario key: fallback to adaptive default behavior.
            if not is_local and "." in host:
                plan.append({"tool": "subfinder", "target": host, "params": {}})
            if not is_local:
                plan.append({"tool": "naabu", "target": host, "params": {}, "time_based": True})
            plan.append({"tool": "httpx", "target": web_target, "params": {}, "time_based": True})

        return plan

    def ingest_result(self, step: dict, result: dict) -> list[dict]:
        # Placeholder: parse normalized observations list
        return result.get("observations", [])

    def self_correct(
        self,
        step: dict,
        result: dict,
        observations: list[dict] | None = None,
        profile: str = "safe",
        completed_tools: set[str] | None = None,
        pending_tools: set[str] | None = None,
        scan_mode: str = "balanced",
        instruction: str = "",
        force: bool = False,
    ) -> list[dict]:
        tool = step.get("tool", "")
        exit_code = int(result.get("exit_code", 0))
        completed = completed_tools or set()
        pending = pending_tools or set()
        observations = observations or []
        step_target_spec = detect_target_spec(str(step.get("target", "")))
        if step_target_spec.kind == "repo":
            next_steps: list[dict] = []

            def _push_repo(query: str) -> None:
                signature = json.dumps({"tool": "symbol_search", "target": step_target_spec.normalized, "query": query}, sort_keys=True, ensure_ascii=True)
                pending_signature = f"symbol_search:{signature}"
                if pending_signature in pending:
                    return
                next_steps.append(
                    {
                        "tool": "symbol_search",
                        "target": step_target_spec.normalized,
                        "params": {"query": query},
                        "time_based": True,
                        "planner_source": "heuristic",
                        "planner_rationale": f"repo follow-up after {tool} exit={exit_code}",
                    }
                )
                pending.add(pending_signature)

            if exit_code == 0 and tool == "repo_index":
                for query in self._repo_seed_queries():
                    _push_repo(query)
            llm_repo_steps = self._llm_repo_next_steps(
                target=step_target_spec.normalized,
                step=step,
                result=result,
                observations=observations,
                completed_tools=completed,
                pending_tools=pending,
                profile=profile,
                instruction=instruction,
                force=force,
            )
            return _merge_steps(next_steps, llm_repo_steps)
        host, web_target, _ = self._normalize_targets(str(step.get("target", "")))
        scan_mode = (scan_mode or "balanced").strip().lower()
        tags = self._instruction_tags(instruction)
        obs_types = {str(item.get("type", "")) for item in observations}

        def _same_origin(value: str) -> bool:
            endpoint_host, _, _ = self._normalize_targets(value)
            return endpoint_host == host

        def _interesting_rank(endpoint: str) -> tuple[int, str]:
            priority, _, raw = self._endpoint_priority(endpoint)
            return (priority, raw)

        def _endpoint_followups(next_steps: list[dict], endpoints: list[str], limit: int = 5) -> None:
            same_origin = [endpoint for endpoint in endpoints if endpoint and _same_origin(endpoint)]
            deduped: list[str] = []
            seen: set[str] = set()
            for endpoint in sorted(same_origin, key=_interesting_rank):
                if endpoint in seen:
                    continue
                seen.add(endpoint)
                lowered = endpoint.lower()
                if lowered.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".css")):
                    continue
                deduped.append(endpoint)
            for endpoint in deduped[:limit]:
                _push_http(
                    next_steps,
                    endpoint,
                    {"method": "GET", "url": endpoint},
                )

        def _step_signature(step_item: dict) -> str:
            tool_name = str(step_item.get("tool", ""))
            target_name = str(step_item.get("target", ""))
            params_value = step_item.get("params", {})
            try:
                params_text = json.dumps(params_value, sort_keys=True, ensure_ascii=True)
            except TypeError:
                params_text = str(params_value)
            return f"{tool_name}|{target_name}|{params_text}"

        def _merge_steps(primary: list[dict], secondary: list[dict], limit: int = 8) -> list[dict]:
            merged: list[dict] = []
            seen: set[str] = set()
            for item in [*primary, *secondary]:
                signature = _step_signature(item)
                if signature in seen:
                    continue
                seen.add(signature)
                merged.append(item)
                if len(merged) >= limit:
                    break
            return merged

        def _push(next_steps: list[dict], tool_name: str, target: str, params: dict | None = None) -> None:
            if tool_name in completed or tool_name in pending:
                return
            rendered_step = self._render_step(tool_name, target, params)
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"follow-up after {tool} exit={exit_code} based on observations: {sorted(obs_types)}"
            next_steps.append(rendered_step)
            pending.add(tool_name)

        def _push_http(next_steps: list[dict], target: str, request_payload: dict) -> None:
            signature = json.dumps({"tool": "http_request", "target": target, "request": request_payload}, sort_keys=True, ensure_ascii=True)
            pending_signature = f"http_request:{signature}"
            if pending_signature in pending:
                return
            rendered_step = self._render_http_request_step(
                    request_payload=request_payload,
                    target=target,
                    host_target=host,
                    web_target=web_target,
                )
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"structured HTTP follow-up after {tool} exit={exit_code}"
            next_steps.append(rendered_step)
            pending.add(pending_signature)

        def _push_mcp(next_steps: list[dict], target: str, method_name: str, params: dict[str, Any] | None = None) -> None:
            signature = json.dumps(
                {"tool": "mcp_probe", "target": target, "method": method_name, "params": params or {}},
                sort_keys=True,
                ensure_ascii=True,
            )
            pending_signature = f"mcp_probe:{signature}"
            if pending_signature in pending:
                return
            rendered_step = self._render_mcp_probe_step(target=target, method=method_name, params=params)
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"MCP follow-up after {tool} exit={exit_code}"
            next_steps.append(rendered_step)
            pending.add(pending_signature)

        def _extract_mcp_call_candidates() -> list[dict[str, Any]]:
            candidates: list[dict[str, Any]] = []
            for item in observations:
                if str(item.get("type", "")) != "service":
                    continue
                value = str(item.get("value", ""))
                prefix = "tool_call_candidate:"
                if not value.startswith(prefix):
                    continue
                raw = value[len(prefix) :]
                try:
                    parsed = json.loads(raw)
                except Exception:
                    continue
                if isinstance(parsed, dict):
                    candidates.append(parsed)
            return candidates

        def _push_form(next_steps: list[dict], target: str, request_payload: dict) -> None:
            signature = json.dumps({"tool": "form_submit", "target": target, "request": request_payload}, sort_keys=True, ensure_ascii=True)
            pending_signature = f"form_submit:{signature}"
            if pending_signature in pending:
                return
            rendered_step = self._render_form_submit_step(
                    request_payload=request_payload,
                    target=target,
                    host_target=host,
                    web_target=web_target,
                )
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"form re-submission follow-up after {tool} exit={exit_code}"
            next_steps.append(rendered_step)
            pending.add(pending_signature)

        def _push_browser(next_steps: list[dict], target: str, request_payload: dict) -> None:
            signature = json.dumps({"tool": "browser_visit", "target": target, "request": request_payload}, sort_keys=True, ensure_ascii=True)
            pending_signature = f"browser_visit:{signature}"
            if pending_signature in pending:
                return
            rendered_step = self._render_browser_visit_step(
                    request_payload=request_payload,
                    target=target,
                    host_target=host,
                    web_target=web_target,
                )
            rendered_step["planner_source"] = "heuristic"
            rendered_step["planner_rationale"] = f"browser rendering follow-up after {tool} exit={exit_code}"
            next_steps.append(rendered_step)
            pending.add(pending_signature)

        target_for_llm = str(step.get("target", "")) or web_target
        llm_suggested = self._llm_agent_next_steps(
            target=target_for_llm,
            step=step,
            result=result,
            observations=observations,
            completed_tools=completed,
            pending_tools=pending,
            profile=profile,
            scan_mode=scan_mode,
            instruction=instruction,
            force=force,
        )

        if exit_code == 0:
            next_steps: list[dict] = []

            if tool == "subfinder":
                _push(next_steps, "naabu", host)
                _push(next_steps, "httpx", web_target)
            elif tool == "naabu":
                if "port" in obs_types:
                    _push(next_steps, "httpx", web_target)
                if any("443" in str(item.get("value", "")) for item in observations):
                    _push(next_steps, "testssl", host)
            elif tool == "httpx":
                if "service" in obs_types or "endpoint" in obs_types:
                    _push(next_steps, "whatweb", web_target)
                    _push(next_steps, "katana", web_target)
                    _push(next_steps, "http_request", web_target, {"method": "GET", "path": "/"})
                if scan_mode in {"balanced", "deep"} and ("api" in tags):
                    _push(next_steps, "inql", web_target)
                    _push(next_steps, "clairvoyance", web_target)
                if "mcp" in tags:
                    _push_mcp(next_steps, web_target, "initialize")
            elif tool == "http_request":
                endpoints = self._extract_endpoints(observations)
                forms = []
                for item in observations:
                    if str(item.get("type", "")) != "form":
                        continue
                    try:
                        forms.append(json.loads(str(item.get("value", ""))))
                    except Exception:
                        continue
                if "endpoint" in obs_types and scan_mode in {"balanced", "deep"}:
                    _push(next_steps, "katana", web_target)
                    if any(self._endpoint_priority(endpoint)[0] <= -4 for endpoint in endpoints):
                        _push(next_steps, "ffuf", web_target)
                _endpoint_followups(next_steps, endpoints, limit=2 if scan_mode == "quick" else 4)
                if self._should_schedule_browser(observations, scan_mode, tags):
                    _push_browser(next_steps, web_target, {"path": "/"})
                if "parameter" in obs_types and "xss" in tags:
                    _push(next_steps, "dalfox", web_target)
                if "parameter" in obs_types and "sqli" in tags and profile in {"normal", "exploit"}:
                    _push(next_steps, "sqlmap", web_target)
                if "api_finding" in obs_types:
                    graphql_targets = [endpoint for endpoint in endpoints if "graphql" in endpoint.lower()]
                    for endpoint in graphql_targets[:2]:
                        _push_http(
                            next_steps,
                            endpoint,
                            {
                                "method": "POST",
                                "url": endpoint,
                                "headers": {"Content-Type": "application/json"},
                                "json": {"query": "{ __schema { queryType { name } } }"},
                            },
                        )
                    _push(next_steps, "inql", web_target)
                    _push(next_steps, "clairvoyance", web_target)
                if "auth_surface" in obs_types:
                    auth_targets = [endpoint for endpoint in endpoints if any(token in endpoint.lower() for token in ("login", "signin", "auth"))]
                    for endpoint in auth_targets[:2]:
                        _push_http(next_steps, endpoint, {"method": "GET", "url": endpoint})
                for form in forms[:3]:
                    fields = [str(field) for field in form.get("fields", []) if isinstance(field, str)]
                    action = str(form.get("action", "") or web_target)
                    method = str(form.get("method", "GET")).upper()
                    low_fields = [field.lower() for field in fields]
                    if any(name in low_fields for name in ("q", "query", "search", "id")):
                        submit_fields: dict[str, str] = {}
                        for field in fields:
                            lowered = field.lower()
                            if lowered in {"q", "query", "search"}:
                                submit_fields[field] = "<sage-test>"
                            elif lowered == "id":
                                submit_fields[field] = "1"
                        if submit_fields:
                            _push_form(
                                next_steps,
                                action,
                                {
                                    "source_url": str(form.get("source_url", web_target)),
                                    "action": action,
                                    "method": method,
                                    "fields": submit_fields,
                                },
                            )
                if "reflection" in obs_types and "xss" in tags:
                    reflected = next((str(item.get("value", "")) for item in observations if str(item.get("type", "")) == "reflection"), "")
                    if reflected:
                        _push_http(
                            next_steps,
                            web_target,
                            {"method": "GET", "path": "/", "params": {"q": reflected}},
                        )
            elif tool == "mcp_probe":
                capability_values = {
                    str(item.get("value", ""))
                    for item in observations
                    if str(item.get("type", "")) == "capability"
                }
                exposure_values = {
                    str(item.get("value", ""))
                    for item in observations
                    if str(item.get("type", "")) == "exposure"
                }
                if "mcp_tools" in capability_values:
                    _push_mcp(next_steps, web_target, "tools/list")
                if "mcp_resources" in capability_values:
                    _push_mcp(next_steps, web_target, "resources/list")
                if "mcp_prompts" in capability_values:
                    _push_mcp(next_steps, web_target, "prompts/list")
                for candidate in _extract_mcp_call_candidates()[:3]:
                    tool_name = str(candidate.get("name", "")).strip()
                    arguments = candidate.get("arguments", {})
                    if tool_name and isinstance(arguments, dict):
                        _push_mcp(
                            next_steps,
                            web_target,
                            "tools/call",
                            {"name": tool_name, "arguments": arguments},
                        )
                if any(value.startswith("dangerous_tool:") for value in exposure_values):
                    _push(next_steps, "whatweb", web_target)
                    _push(next_steps, "http_request", web_target, {"method": "GET", "path": "/"})
                if "exposure" in obs_types and scan_mode in {"balanced", "deep"}:
                    _push(next_steps, "katana", web_target)
            elif tool == "form_submit":
                if "reflection" in obs_types and "xss" in tags:
                    _push(next_steps, "dalfox", web_target)
                if "parameter" in obs_types and "sqli" in tags and profile in {"normal", "exploit"}:
                    _push(next_steps, "sqlmap", web_target)
            elif tool == "browser_visit":
                endpoints = self._extract_endpoints(observations)
                if "endpoint" in obs_types and scan_mode in {"balanced", "deep"}:
                    _push(next_steps, "katana", web_target)
                _endpoint_followups(next_steps, endpoints, limit=2 if scan_mode == "quick" else 4)
                if "form" in obs_types:
                    _push_form(
                        next_steps,
                        web_target,
                        {
                            "source_url": web_target,
                            "form_index": 0,
                            "fields": {"q": "<sage-browser>"},
                        },
                    )
            elif tool == "whatweb":
                _push(next_steps, "katana", web_target)
                if "service" in obs_types:
                    _push(next_steps, "ffuf", web_target)
            elif tool == "katana":
                endpoints = self._extract_endpoints(observations)
                if "endpoint" in obs_types:
                    _endpoint_followups(next_steps, endpoints, limit=2 if scan_mode == "quick" else 4)
                    if scan_mode in {"balanced", "deep"} and any(self._endpoint_priority(endpoint)[0] <= -4 for endpoint in endpoints):
                        _push(next_steps, "ffuf", web_target)
                    _push(next_steps, "linkfinder", web_target)
            elif tool == "linkfinder":
                endpoints = self._extract_endpoints(observations)
                if "endpoint" in obs_types:
                    _endpoint_followups(next_steps, endpoints, limit=2 if scan_mode == "quick" else 4)
                    if scan_mode != "quick" or "xss" in tags:
                        _push(next_steps, "dalfox", web_target)
                    if scan_mode == "deep":
                        _push(next_steps, "tplmap", web_target)
            elif tool == "ffuf":
                endpoints = self._extract_endpoints(observations)
                if "endpoint" in obs_types:
                    _endpoint_followups(next_steps, endpoints, limit=2 if scan_mode == "quick" else 4)
                    if scan_mode != "quick" or "xss" in tags:
                        _push(next_steps, "dalfox", web_target)
                    if scan_mode == "deep":
                        _push(next_steps, "tplmap", web_target)
            elif tool == "dalfox":
                if any(str(item.get("value", "")).lower() == "xss" for item in observations):
                    _push(next_steps, "xsstrike", web_target)
                if "sqli" in tags and profile in {"normal", "exploit"} and scan_mode != "quick":
                    _push(next_steps, "sqlmap", web_target)
            elif tool == "tplmap":
                if profile in {"normal", "exploit"}:
                    _push(next_steps, "sqlmap", web_target)

            if tool in {"httpx", "whatweb", "katana", "ffuf"}:
                _push(next_steps, "testssl", host)
            if llm_suggested and tool == "httpx":
                return llm_suggested
            if llm_suggested and tool == "http_request" and not observations:
                return llm_suggested
            return _merge_steps(next_steps, llm_suggested)

        retry_count = self._retry_count.get(tool, 0)
        if retry_count >= self.max_retries_per_tool:
            return []
        self._retry_count[tool] = retry_count + 1

        target = step.get("target")
        params = step.get("params", {})
        next_steps: list[dict] = []
        tools_manifest = load_tools_manifest()
        for fallback_tool in self._fallback_tools.get(tool, []):
            if fallback_tool in completed or fallback_tool in pending:
                continue
            if not self._allow_tool(fallback_tool, profile=profile, force=force, tools_manifest=tools_manifest):
                continue
            next_steps.append({"tool": fallback_tool, "target": target, "params": dict(params), "time_based": True})
            pending.add(fallback_tool)
        if str(target).startswith("http://") or str(target).startswith("https://"):
            _push_http(
                next_steps,
                str(target),
                {"method": "GET", "url": str(target)},
            )
        elif str(web_target).startswith("http://") or str(web_target).startswith("https://"):
            _push_http(
                next_steps,
                web_target,
                {"method": "GET", "url": web_target},
            )
        return _merge_steps(next_steps, llm_suggested)
