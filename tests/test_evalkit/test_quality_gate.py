from __future__ import annotations

from sage.evalkit.quality_gate import evaluate_quality


def _positive(
    *,
    recall=1.0,
    confirmed=1.0,
    top_3=1.0,
    fp=0,
    errors=0,
    p95=2.0,
    requests_per_confirmed=20.0,
):
    return {
        "full": {
            "recall": recall,
            "confirmed_recall": confirmed,
            "false_positives": fp,
            "performance": {
                "errors": errors,
                "wall_time_sec": {"p95": p95},
                "candidate_top_k_recall": {"3": top_3},
                "requests_per_confirmed_finding": requests_per_confirmed,
            },
        }
    }


def _negative(*, fp=0, errors=0):
    return {"false_positives": fp, "performance": {"errors": errors}}


def test_quality_gate_passes_exact_release_floor():
    result = evaluate_quality(_positive(), _negative())
    assert result["passed"] is True
    assert all(result["checks"].values())


def test_quality_gate_reports_recall_fp_error_and_performance_failures():
    result = evaluate_quality(
        _positive(
            recall=0.9,
            confirmed=0.8,
            top_3=0.5,
            fp=1,
            errors=1,
            p95=20,
            requests_per_confirmed=200,
        ),
        _negative(fp=2, errors=1),
    )
    assert result["passed"] is False
    assert not any(result["checks"].values())
