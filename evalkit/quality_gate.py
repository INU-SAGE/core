"""Executable CI quality gate for deterministic detection and performance regression."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from sage.evalkit.run_eval import run_negative_suite, run_suite_comparison


def _dig(d: Any, *keys: str) -> Any:
    """Walk nested dicts, defaulting to {} at each level (mirrors the old repeated ternary guards)."""
    for key in keys:
        d = d.get(key, {}) if isinstance(d, dict) else {}
    return d


def evaluate_quality(
    positive: dict[str, Any],
    negative: dict[str, Any],
    *,
    min_recall: float = 1.0,
    min_confirmed_recall: float = 1.0,
    min_candidate_top_3_recall: float = 0.8,
    max_false_positives: int = 0,
    max_wall_p95_sec: float = 10.0,
    max_requests_per_confirmed_finding: float = 100.0,
) -> dict[str, Any]:
    """Evaluate explicit, machine-readable release thresholds."""
    full = _dig(positive, "full")
    performance = _dig(full, "performance")
    wall = _dig(performance, "wall_time_sec")
    p95 = wall.get("p95") if isinstance(wall, dict) else None
    candidate_top_k = _dig(performance, "candidate_top_k_recall")
    candidate_top_3 = candidate_top_k.get("3") if isinstance(candidate_top_k, dict) else None
    requests_per_confirmed = performance.get("requests_per_confirmed_finding")
    checks = {
        "recall": float(full.get("recall", 0.0) or 0.0) >= min_recall,
        "confirmed_recall": float(full.get("confirmed_recall", 0.0) or 0.0) >= min_confirmed_recall,
        "candidate_top_3_recall": (
            isinstance(candidate_top_3, (int, float))
            and float(candidate_top_3) >= min_candidate_top_3_recall
        ),
        "positive_false_positives": int(full.get("false_positives", 0) or 0) <= max_false_positives,
        "positive_errors": int(performance.get("errors", 0) or 0) == 0,
        "negative_false_positives": int(negative.get("false_positives", 0) or 0) <= max_false_positives,
        "negative_errors": int((negative.get("performance", {}) or {}).get("errors", 0) or 0) == 0,
        "wall_p95": isinstance(p95, (int, float)) and float(p95) <= max_wall_p95_sec,
        "requests_per_confirmed_finding": (
            isinstance(requests_per_confirmed, (int, float))
            and float(requests_per_confirmed) <= max_requests_per_confirmed_finding
        ),
    }
    return {
        "passed": all(checks.values()),
        "checks": checks,
        "thresholds": {
            "min_recall": min_recall,
            "min_confirmed_recall": min_confirmed_recall,
            "min_candidate_top_3_recall": min_candidate_top_3_recall,
            "max_false_positives": max_false_positives,
            "max_wall_p95_sec": max_wall_p95_sec,
            "max_requests_per_confirmed_finding": max_requests_per_confirmed_finding,
        },
        "observed": {
            "recall": full.get("recall"),
            "confirmed_recall": full.get("confirmed_recall"),
            "candidate_top_3_recall": candidate_top_3,
            "positive_false_positives": full.get("false_positives"),
            "negative_false_positives": negative.get("false_positives"),
            "positive_errors": performance.get("errors"),
            "negative_errors": (negative.get("performance", {}) or {}).get("errors"),
            "wall_p95_sec": p95,
            "requests_per_confirmed_finding": requests_per_confirmed,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run SAGE deterministic release quality gates")
    parser.add_argument("--min-recall", type=float, default=1.0)
    parser.add_argument("--min-confirmed-recall", type=float, default=1.0)
    parser.add_argument("--min-candidate-top-3-recall", type=float, default=0.8)
    parser.add_argument("--max-false-positives", type=int, default=0)
    parser.add_argument("--max-wall-p95-sec", type=float, default=10.0)
    parser.add_argument("--max-requests-per-confirmed-finding", type=float, default=100.0)
    parser.add_argument("--cache-mode", choices=("cold", "warm", "off"), default="cold")
    parser.add_argument("--output", default="", help="optional JSON result path")
    args = parser.parse_args(argv)

    positive = run_suite_comparison(cache_mode=args.cache_mode)
    negative = run_negative_suite(cache_mode=args.cache_mode)
    result = evaluate_quality(
        positive,
        negative,
        min_recall=args.min_recall,
        min_confirmed_recall=args.min_confirmed_recall,
        min_candidate_top_3_recall=args.min_candidate_top_3_recall,
        max_false_positives=args.max_false_positives,
        max_wall_p95_sec=args.max_wall_p95_sec,
        max_requests_per_confirmed_finding=args.max_requests_per_confirmed_finding,
    )
    payload = {"quality_gate": result, "positive": positive, "negative": negative}
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, indent=2, ensure_ascii=True), encoding="utf-8")
    print("\n== Quality Gate ==")
    for name, passed in result["checks"].items():
        print(f"{name:28} {'PASS' if passed else 'FAIL'}")
    print(f"quality_gate={'PASS' if result['passed'] else 'FAIL'}")
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
