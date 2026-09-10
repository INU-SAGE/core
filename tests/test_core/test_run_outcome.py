"""Created: 2026-09-10 10:00 KST; purpose: verify finding/run-quality separation.
Inputs: synthetic verifier state. Outputs: assertions. Dependencies: runtime modules.
"""

from sage.core.run_outcome import build_run_outcomes


def test_confirmed_finding_can_coexist_with_failed_run_quality():
    result = build_run_outcomes({"verdict": "fail", "final_score": 41, "judge_mode": "heuristic"}, [{"status": "confirmed"}])
    assert result["finding_outcome"]["status"] == "confirmed"
    assert result["run_quality"]["verdict"] == "fail"
    assert "not vulnerability truth" in result["run_quality"]["scope"]
