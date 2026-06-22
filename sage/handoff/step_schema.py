from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal


StepActor = Literal["codex", "claude", "sage"]
StepStatus = Literal["proposed", "approved", "running", "completed", "blocked", "failed"]


@dataclass
class ExecutionStepPacket:
    """Fixed model-to-model execution step shape for Codex/Claude handoff."""

    id: str
    actor: StepActor
    tool: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)
    purpose: str = "unknown"
    expected_evidence: list[str] = field(default_factory=list)
    safety: dict[str, Any] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    status: StepStatus = "proposed"

    def __post_init__(self) -> None:
        if self.actor not in {"codex", "claude", "sage"}:
            raise ValueError("actor must be codex, claude, or sage")
        if self.status not in {"proposed", "approved", "running", "completed", "blocked", "failed"}:
            raise ValueError("status is not a valid execution step status")
        if not self.id.strip():
            raise ValueError("id is required")
        if not self.tool.strip():
            raise ValueError("tool is required")
        if not self.target.strip():
            raise ValueError("target is required")
        self.params = self.params if isinstance(self.params, dict) else {}
        self.expected_evidence = [str(item) for item in self.expected_evidence]
        self.safety = self.safety if isinstance(self.safety, dict) else {}
        self.depends_on = [str(item) for item in self.depends_on]

    @classmethod
    def from_step(
        cls,
        step_id: str,
        step: dict[str, Any],
        actor: StepActor = "codex",
        purpose: str = "execute planned validation step",
        status: StepStatus = "proposed",
    ) -> "ExecutionStepPacket":
        return cls(
            id=step_id,
            actor=actor,
            tool=str(step.get("tool", "") or ""),
            target=str(step.get("target", "") or ""),
            params=step.get("params", {}) if isinstance(step.get("params"), dict) else {},
            purpose=purpose,
            expected_evidence=["stdout", "stderr", "observations"],
            safety={
                "destructive": bool(step.get("destructive", False)),
                "high_risk": bool(step.get("high_risk", False)),
                "time_based": bool(step.get("time_based", False)),
            },
            status=status,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
