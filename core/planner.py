from __future__ import annotations

from dataclasses import dataclass, field
from urllib.parse import urlparse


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

    def bootstrap_plan(self, target: str) -> list[dict]:
        is_http_target = target.startswith("http://") or target.startswith("https://")
        parsed = urlparse(target if is_http_target else f"http://{target}")
        host = parsed.hostname or target
        is_local = host in {"localhost", "127.0.0.1", "::1"}

        web_target = target if is_http_target else f"http://{target}"

        plan: list[dict] = []
        if not is_local and "." in host:
            plan.append({"tool": "subfinder", "target": host, "params": {}})
        plan.extend(
            [
                {"tool": "naabu", "target": host, "params": {}},
                {"tool": "httpx", "target": web_target, "params": {}},
                {"tool": "whatweb", "target": web_target, "params": {}},
                {"tool": "katana", "target": web_target, "params": {}},
                {"tool": "ffuf", "target": web_target, "params": {"wordlist": "/usr/share/seclists/Discovery/Web-Content/common.txt"}},
                {"tool": "dalfox", "target": web_target, "params": {}},
                {"tool": "tplmap", "target": web_target, "params": {}},
                {"tool": "testssl", "target": host, "params": {}},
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
