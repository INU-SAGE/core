from __future__ import annotations

from dataclasses import dataclass


@dataclass
class SafetyApprovalGate:
    """Policy gate: stub for destructive action approval."""

    def allow(self, step: dict, profile: str) -> bool:
        destructive = step.get("destructive", False)
        if profile == "exploit":
            return True
        if profile == "normal":
            return not destructive
        return not destructive
