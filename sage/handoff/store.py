from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import shutil
from datetime import datetime, timezone

from sage.handoff.models import FindingCandidate, PocPlan, PocResult, ValidationDecision
from sage.handoff.renderer import render_candidate, render_poc_plan, render_poc_result, render_validation
from sage.utils.io import write_text


@dataclass
class HandoffStore:
    root: Path | str = Path("artifacts") / "handoff"

    def __post_init__(self) -> None:
        self.root = Path(self.root)

    def get_finding_dir(self, finding_id: str) -> Path:
        path = self.root / finding_id
        path.mkdir(parents=True, exist_ok=True)
        (path / "evidence").mkdir(parents=True, exist_ok=True)
        return path

    def list_handoffs(self) -> list[Path]:
        if not self.root.exists():
            return []
        return sorted(path for path in self.root.iterdir() if path.is_dir())

    @staticmethod
    def _backup_existing(path: Path) -> None:
        if not path.exists():
            return
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
        backup = path.with_name(f"{path.stem}.{stamp}.bak{path.suffix}")
        counter = 1
        while backup.exists():
            backup = path.with_name(f"{path.stem}.{stamp}.{counter}.bak{path.suffix}")
            counter += 1
        shutil.copy2(path, backup)

    def _write_stage(self, finding_id: str, filename: str, content: str) -> Path:
        path = self.get_finding_dir(finding_id) / filename
        self._backup_existing(path)
        write_text(str(path), content)
        return path

    def save_candidate(self, candidate: FindingCandidate) -> Path:
        return self._write_stage(candidate.id, "01_candidate.md", render_candidate(candidate))

    def save_validation(self, decision: ValidationDecision) -> Path:
        return self._write_stage(decision.input_finding_id, "02_validation.md", render_validation(decision))

    def save_poc_plan(self, plan: PocPlan) -> Path:
        return self._write_stage(plan.finding_id, "03_poc_plan.md", render_poc_plan(plan))

    def save_poc_result(self, result: PocResult) -> Path:
        return self._write_stage(result.finding_id, "04_poc_result.md", render_poc_result(result))
