from __future__ import annotations

from dataclasses import dataclass

from sage.core.program_policy import ProgramPolicy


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


@dataclass
class ProgramPolicyGate:
    """Program rules are hard constraints and cannot be bypassed by ``--force``."""

    base: SafetyApprovalGate
    program_policy: ProgramPolicy

    def allow(self, step: dict, profile: str, force: bool = False) -> bool:
        allowed, _ = self.program_policy.allows_step(step)
        return allowed and self.base.allow(step, profile=profile, force=force)

    def denial_reason(self, step: dict) -> str:
        return self.program_policy.allows_step(step)[1]
