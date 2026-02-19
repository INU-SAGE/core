from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse

from sage.registry.loader import load_scenarios_manifest


@dataclass
class AdaptivePlannerSelfCorrection:
    """Minimal planner stub with self-correction hooks."""
    max_retries_per_tool: int = 1
    _retry_count: dict[str, int] = field(default_factory=dict)

    _fallback_tools: dict[str, list[str]] = field(
        default_factory=lambda: {
            "whatweb": ["httpx"],
            "katana": ["ffuf", "dirsearch"],
            "dalfox": ["xsstrike"],
            "tplmap": ["sqlmap"],
        }
    )

    def bootstrap_plan(self, target: str, scenario: str = "default") -> list[dict]:
        is_http_target = target.startswith("http://") or target.startswith("https://")
        parsed = urlparse(target if is_http_target else f"http://{target}")
        host = parsed.hostname or target
        is_local = host in {"localhost", "127.0.0.1", "::1"}

        web_target = target if is_http_target else f"http://{target}"

        scenarios = load_scenarios_manifest().get("scenarios", {})
        scenario_steps = scenarios.get(scenario, {}).get("steps", [])
        plan: list[dict] = []
        if not is_local and "." in host:
            plan.append({"tool": "subfinder", "target": host, "params": {}})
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
                    plan.append({"tool": "ffuf", "target": web_target, "params": {"wordlist": "/usr/share/seclists/Discovery/Web-Content/common.txt"}, "time_based": True})
                else:
                    plan.append({"tool": tool, "target": web_target, "params": {}, "time_based": True})
        else:
            plan.extend(
                [
                    {"tool": "naabu", "target": host, "params": {}, "time_based": True},
                    {"tool": "httpx", "target": web_target, "params": {}, "time_based": True},
                    {"tool": "whatweb", "target": web_target, "params": {}, "time_based": True},
                    {"tool": "katana", "target": web_target, "params": {}, "time_based": True},
                    {"tool": "ffuf", "target": web_target, "params": {"wordlist": "/usr/share/seclists/Discovery/Web-Content/common.txt"}, "time_based": True},
                    {"tool": "dalfox", "target": web_target, "params": {}, "time_based": True},
                    {"tool": "tplmap", "target": web_target, "params": {}, "time_based": True},
                    {"tool": "testssl", "target": host, "params": {}, "time_based": True},
                ]
            )

        return plan

    def ingest_result(self, step: dict, result: dict) -> list[dict]:
        # Placeholder: parse normalized observations list
        return result.get("observations", [])

    def self_correct(self, step: dict, result: dict) -> list[dict]:
        tool = step.get("tool", "")
        exit_code = int(result.get("exit_code", 0))
        if exit_code == 0:
            return []

        retry_count = self._retry_count.get(tool, 0)
        if retry_count >= self.max_retries_per_tool:
            return []
        self._retry_count[tool] = retry_count + 1

        target = step.get("target")
        params = step.get("params", {})
        next_steps: list[dict] = []
        for fallback_tool in self._fallback_tools.get(tool, []):
            next_steps.append({"tool": fallback_tool, "target": target, "params": dict(params)})
        return next_steps
