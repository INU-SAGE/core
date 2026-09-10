"""Created: 2026-09-10 10:00 KST

Purpose: Provide a bounded, deterministic proposal/verification/backtrack controller.
Input is successive verification summaries; output is a next-action hint or termination.
Dependencies: Python standard library only. It never invokes an LLM itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping


@dataclass
class ValidationRound:
    max_rounds: int = 2
    history: list[dict[str, Any]] = field(default_factory=list)

    def review(self, verification: Mapping[str, Any]) -> str | None:
        raw_actions = verification.get("next_actions", [])
        actions = list(raw_actions) if isinstance(raw_actions, (list, tuple)) else []
        self.history.append({"verdict": verification.get("verdict"), "next_actions": actions})
        if len(self.history) >= self.max_rounds or str(verification.get("verdict", "")).lower() == "pass":
            return None
        actions = self.history[-1]["next_actions"]
        if actions:
            return "Independent review requested: " + "; ".join(str(item) for item in actions[:3])
        return "Independent review requested: collect a stronger control pair or identify the missing execution evidence."
