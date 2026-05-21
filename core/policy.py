from __future__ import annotations

from dataclasses import dataclass


@dataclass
class SafetyApprovalGate:
    """Policy gate for destructive or high-risk steps."""

    def allow(self, step: dict, profile: str, force: bool = False) -> bool:
        destructive = step.get("destructive", False)
        high_risk = step.get("high_risk", False)
        if force:
            return True

        if profile == "exploit":
            return True
        if (destructive or high_risk) and not force:
            return False
        if profile == "normal":
            return not destructive
        return not destructive and not high_risk
