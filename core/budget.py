from __future__ import annotations

from dataclasses import dataclass
import os


@dataclass(frozen=True)
class CandidateCRSBudget:
    max_candidates: int = 5
    max_llm_calls: int = 6
    llm_budget_usd: float | None = None
    patch_generation: bool = False

    @classmethod
    def from_env(
        cls,
        max_candidates: int | None = None,
        llm_budget_usd: float | None = None,
    ) -> "CandidateCRSBudget":
        raw_candidates = os.environ.get("SAGE_MAX_CANDIDATES", "5")
        raw_calls = os.environ.get("SAGE_MAX_LLM_CALLS", "6")
        try:
            default_candidates = max(0, int(raw_candidates))
        except ValueError:
            default_candidates = 5
        try:
            default_calls = max(0, int(raw_calls))
        except ValueError:
            default_calls = 6
        return cls(
            max_candidates=max_candidates if max_candidates is not None else default_candidates,
            max_llm_calls=default_calls,
            llm_budget_usd=llm_budget_usd,
            patch_generation=os.environ.get("SAGE_ENABLE_PATCH_GENERATION", "").strip().lower()
            in {"1", "true", "yes", "on"},
        )

    def to_dict(self) -> dict:
        return {
            "max_candidates": self.max_candidates,
            "max_llm_calls": self.max_llm_calls,
            "llm_budget_usd": self.llm_budget_usd,
            "patch_generation": self.patch_generation,
        }
