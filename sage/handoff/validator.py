from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from sage.handoff.models import FindingCandidate, ValidationDecision


class ValidationStatus(str, Enum):
    ALLOWED = "allowed"
    BLOCKED = "blocked"
    NEEDS_HUMAN_APPROVAL = "needs_human_approval"
    INVALID = "invalid"


@dataclass
class HandoffValidationResult:
    status: ValidationStatus
    reason: str
    warnings: list[str] = field(default_factory=list)

    @property
    def allowed(self) -> bool:
        return self.status == ValidationStatus.ALLOWED


class HandoffValidator:
    REQUIRED_SAFETY_TERMS = {
        "destructive": "destructive payloads are forbidden",
        "credential": "credential extraction is forbidden",
        "mass": "mass scanning is forbidden",
    }

    def check_candidate_for_validation(self, candidate: FindingCandidate) -> HandoffValidationResult:
        if not candidate.evidence:
            return HandoffValidationResult(
                status=ValidationStatus.INVALID,
                reason="finding_candidate has no evidence and cannot be sent to validation",
            )
        return HandoffValidationResult(status=ValidationStatus.ALLOWED, reason="candidate has evidence")

    def check_poc_allowed(
        self,
        candidate: FindingCandidate,
        decision: ValidationDecision,
        wargame_mode: bool = False,
    ) -> HandoffValidationResult:
        if candidate.scope_status == "out_of_scope":
            return HandoffValidationResult(status=ValidationStatus.BLOCKED, reason="target is out_of_scope")
        if candidate.scope_status != "in_scope":
            return HandoffValidationResult(
                status=ValidationStatus.BLOCKED,
                reason="scope_status must be in_scope before PoC",
            )
        if decision.decision in {"rejected", "unlikely"}:
            return HandoffValidationResult(
                status=ValidationStatus.BLOCKED,
                reason=f"validation decision is {decision.decision}",
            )
        if decision.decision == "inconclusive" and not wargame_mode:
            return HandoffValidationResult(
                status=ValidationStatus.NEEDS_HUMAN_APPROVAL,
                reason="validation decision is inconclusive",
            )
        if not decision.poc_allowed and not wargame_mode:
            return HandoffValidationResult(status=ValidationStatus.BLOCKED, reason="poc_allowed is false")
        if decision.requires_human_approval and not wargame_mode:
            return HandoffValidationResult(
                status=ValidationStatus.NEEDS_HUMAN_APPROVAL,
                reason="validation requires human approval",
            )
        warnings = self._safety_warnings(decision)
        if wargame_mode:
            warnings.append("wargame mode enabled: authorized flag capture is allowed within scope")
        return HandoffValidationResult(
            status=ValidationStatus.ALLOWED,
            reason="wargame mode allows scoped PoC" if wargame_mode else "validation allows safe PoC",
            warnings=warnings,
        )

    def _safety_warnings(self, decision: ValidationDecision) -> list[str]:
        haystack = " ".join(
            [
                decision.safety_constraints.data_access_limit,
                *decision.safety_constraints.stop_conditions,
                *decision.safety_constraints.disallowed_methods,
            ]
        ).lower()
        warnings: list[str] = []
        for token, message in self.REQUIRED_SAFETY_TERMS.items():
            if token not in haystack:
                warnings.append(f"safety constraint missing explicit note: {message}")
        return warnings
