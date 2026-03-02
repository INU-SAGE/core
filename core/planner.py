from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any
from urllib.parse import urlparse

from sage.llm.client import LLMClient
from sage.llm.client import LLMClientError
from sage.registry.loader import load_tools_manifest
from sage.registry.loader import load_scenarios_manifest


@dataclass
class AdaptivePlannerSelfCorrection:
    """Adaptive planner with heuristic + LLM agentic next-step selection."""
    max_retries_per_tool: int = 1
    max_llm_steps: int = 3
    llm: LLMClient | None = None
    _retry_count: dict[str, int] = field(default_factory=dict)
    _llm_usable: bool | None = None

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
        if any(token in text for token in ["tls", "ssl", "https", "certificate"]):
            tags.add("tls")
        if any(token in text for token in ["crawl", "endpoint", "content discovery", "dir"]):
            tags.add("discovery")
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
    ) -> list[dict]:
        next_steps = llm_result.get("next_steps", [])
        if not isinstance(next_steps, list):
            return []

        manifest_tools = tools_manifest.get("tools", {})
        normalized: list[dict] = []
        temp_pending = set(pending_tools)
        for item in next_steps[: self.max_llm_steps]:
            if not isinstance(item, dict):
                continue
            tool_name = str(item.get("tool", "")).strip()
            if not tool_name or tool_name not in manifest_tools:
                continue
            if tool_name in completed_tools or tool_name in temp_pending:
                continue
            if not self._allow_tool(tool_name, profile=profile, force=force, tools_manifest=tools_manifest):
                continue

            target_selector = str(item.get("target", "web")).strip().lower()
            if target_selector in {"host", "ip"}:
                step_target = host_target
            elif target_selector in {"target", "same"}:
                step_target = host_target if "://" not in host_target and host_target.count(".") < 2 else web_target
            else:
                step_target = web_target

            params = item.get("params", {})
            params = params if isinstance(params, dict) else {}
            normalized.append(self._render_step(tool_name, step_target, params))
            temp_pending.add(tool_name)
        return normalized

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
        if self._llm_usable is False:
            return []

        tools_manifest = load_tools_manifest()
        available_tools = sorted(list(tools_manifest.get("tools", {}).keys()))
        host_target, web_target, _ = self._normalize_targets(target)
        client = self.llm or LLMClient()

        system_prompt = (
            "You are an autonomous security scan planner. "
            "Return strict JSON with keys: rationale, next_steps. "
            "next_steps must be a list of up to 3 items; each item has tool, target, params. "
            "target must be one of: host, web. "
            "Prefer safe, low-noise progression and avoid repeating tools."
        )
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
            "completed_tools": sorted(list(completed_tools)),
            "pending_tools": sorted(list(pending_tools)),
            "available_tools": available_tools,
        }

        try:
            llm_result = client.generate_json(system_prompt=system_prompt, user_prompt=json.dumps(user_prompt, ensure_ascii=True))
            self._llm_usable = True
            return self._normalize_llm_steps(
                llm_result=llm_result,
                host_target=host_target,
                web_target=web_target,
                completed_tools=completed_tools,
                pending_tools=pending_tools,
                profile=profile,
                force=force,
                tools_manifest=tools_manifest,
            )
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

    def bootstrap_plan(
        self,
        target: str,
        scenario: str = "default",
        scan_mode: str = "balanced",
        instruction: str = "",
        profile: str = "safe",
        force: bool = False,
    ) -> list[dict]:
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
            plan.append({"tool": "naabu", "target": host, "params": {}, "time_based": True})
            plan.append({"tool": "httpx", "target": web_target, "params": {}, "time_based": True})
            if scan_mode == "deep":
                plan.append({"tool": "whatweb", "target": web_target, "params": {}, "time_based": True})
                plan.append({"tool": "katana", "target": web_target, "params": {}, "time_based": True})
            if "tls" in tags:
                plan.append({"tool": "testssl", "target": host, "params": {}, "time_based": True})
            if "api" in tags:
                plan.append({"tool": "inql", "target": web_target, "params": {}, "time_based": True})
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
                else:
                    plan.append({"tool": tool, "target": web_target, "params": {}, "time_based": True})
        else:
            # Unknown scenario key: fallback to adaptive default behavior.
            if not is_local and "." in host:
                plan.append({"tool": "subfinder", "target": host, "params": {}})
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
        host, web_target, _ = self._normalize_targets(str(step.get("target", "")))
        scan_mode = (scan_mode or "balanced").strip().lower()
        tags = self._instruction_tags(instruction)

        def _push(next_steps: list[dict], tool_name: str, target: str, params: dict | None = None) -> None:
            if tool_name in completed or tool_name in pending:
                return
            next_steps.append(self._render_step(tool_name, target, params))
            pending.add(tool_name)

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
        if llm_suggested:
            return llm_suggested

        if exit_code == 0:
            next_steps: list[dict] = []
            obs_types = {str(item.get("type", "")) for item in observations}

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
                if scan_mode in {"balanced", "deep"} and ("api" in tags):
                    _push(next_steps, "inql", web_target)
                    _push(next_steps, "clairvoyance", web_target)
            elif tool == "whatweb":
                _push(next_steps, "katana", web_target)
                if "service" in obs_types:
                    _push(next_steps, "ffuf", web_target)
            elif tool == "katana":
                if "endpoint" in obs_types:
                    if scan_mode in {"balanced", "deep"}:
                        _push(next_steps, "ffuf", web_target)
                    _push(next_steps, "linkfinder", web_target)
            elif tool == "linkfinder":
                if "endpoint" in obs_types:
                    if scan_mode != "quick" or "xss" in tags:
                        _push(next_steps, "dalfox", web_target)
                    if scan_mode == "deep":
                        _push(next_steps, "tplmap", web_target)
            elif tool == "ffuf":
                if "endpoint" in obs_types:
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
            return next_steps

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
        return next_steps
