"""Run SAGE against evaluation targets and collect the detection outputs to score.

``run_target`` drives the orchestrator in-process against a (usually local or authorized
wargame) target and returns its candidate queue + verification confirmations. ``score_target``
turns that into a ``RunScore``. Kept separate from :mod:`evalkit.scoring` so scoring stays
pure and unit-testable without any live requests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any

from sage.evalkit.scoring import RunScore, score_run


@dataclass
class TargetSpec:
    name: str
    target: str
    expected_classes: list[str] = field(default_factory=list)
    expected_flag: bool = False
    profile: str = "normal"
    wargame: bool = False
    scope: list[str] = field(default_factory=list)
    instruction: str = ""
    scan_mode: str = "balanced"
    max_candidates: int | None = None

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TargetSpec":
        return cls(
            name=str(data.get("name") or data.get("target") or "target"),
            target=str(data["target"]),
            expected_classes=list(data.get("expected", []) or []),
            expected_flag=bool(data.get("flag", False)),
            profile=str(data.get("profile", "normal")),
            wargame=bool(data.get("wargame", False)),
            scope=list(data.get("scope", []) or []),
            instruction=str(data.get("instruction", "")),
            scan_mode=str(data.get("scan_mode", "balanced")),
            max_candidates=data.get("max_candidates"),
        )


@dataclass
class RunOutput:
    candidates: list[dict[str, Any]] = field(default_factory=list)
    confirmations: list[dict[str, Any]] = field(default_factory=list)
    verification: dict[str, Any] = field(default_factory=dict)


def load_targets(path: str | Path) -> list[TargetSpec]:
    import yaml  # type: ignore

    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return [TargetSpec.from_dict(item) for item in data.get("targets", []) if item.get("target")]


def run_target(spec: TargetSpec) -> RunOutput:
    """Execute the orchestrator against ``spec`` and collect candidates + confirmations."""
    from sage.core.orchestrator import SAGECoreOrchestrator

    orch = SAGECoreOrchestrator(profile=spec.profile)
    result = orch.run(
        target=spec.target,
        scenario="default",
        scope_allowlist=spec.scope,
        scan_mode=spec.scan_mode,
        instruction=spec.instruction,
        wargame_mode=spec.wargame,
        max_candidates=spec.max_candidates,
    )
    candidates: list[dict[str, Any]] = []
    candidates_path = result.get("candidates_path")
    if candidates_path and Path(candidates_path).exists():
        try:
            candidates = json.loads(Path(candidates_path).read_text(encoding="utf-8")).get("candidates", [])
        except Exception:
            candidates = []
    verification = result.get("verification", {}) or {}
    confirmations = verification.get("confirmations", []) or []
    return RunOutput(candidates=candidates, confirmations=confirmations, verification=verification)


def score_target(spec: TargetSpec, output: RunOutput) -> RunScore:
    return score_run(
        target=spec.name,
        expected_classes=spec.expected_classes,
        candidates=output.candidates,
        confirmations=output.confirmations,
        expected_flag=spec.expected_flag,
    )
