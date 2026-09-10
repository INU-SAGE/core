"""Created: 2026-09-10 10:00 KST

Purpose: Separate vulnerability evidence outcome from scan execution quality. Input is
the verifier result and deterministic findings; output contains two explicit summaries.
Dependencies: Python standard library only.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping


def build_run_outcomes(result: Mapping[str, Any], findings: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    items = list(findings)
    counts = {name: sum(str(item.get("status", "")) == name for item in items) for name in ("confirmed", "likely", "suspected")}
    if counts["confirmed"]:
        finding_status = "confirmed"
    elif counts["likely"]:
        finding_status = "likely"
    elif counts["suspected"]:
        finding_status = "suspected"
    else:
        finding_status = "inconclusive"
    return {
        "finding_outcome": {"status": finding_status, "counts": counts, "authority": "deterministic_confirmation"},
        "run_quality": {
            "verdict": str(result.get("verdict", "inconclusive")),
            "score": result.get("final_score"),
            "judge_mode": str(result.get("judge_mode", "heuristic")),
            "scope": "execution, evidence, report, and autonomy quality; not vulnerability truth",
        },
    }
