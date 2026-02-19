from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Scheduler:
    max_concurrency: int = 3
    tool_health: dict[str, dict[str, int]] = field(default_factory=dict)

    def record(self, tool: str, exit_code: int) -> None:
        stat = self.tool_health.setdefault(tool, {"runs": 0, "failures": 0})
        stat["runs"] += 1
        if exit_code != 0:
            stat["failures"] += 1

    def schedule(self, steps: list[dict], profile: str = "safe") -> list[dict]:
        def step_weight(step: dict) -> tuple[float, int]:
            tool = step.get("tool", "")
            stat = self.tool_health.get(tool, {"runs": 0, "failures": 0})
            runs = max(stat.get("runs", 0), 1)
            fail_ratio = stat.get("failures", 0) / runs
            # Safe mode prefers low-risk (time-based) checks first when available.
            safe_bonus = 0
            if profile == "safe" and step.get("time_based"):
                safe_bonus = -1
            return (fail_ratio, safe_bonus)

        return sorted(steps, key=step_weight)
