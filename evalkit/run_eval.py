"""CLI for the SAGE detection evaluation harness.

Usage:
    python3 -m sage.evalkit.run_eval evalkit/targets.yaml
    python3 -m sage.evalkit.run_eval evalkit/targets.yaml --save-baseline evalkit/baseline.json
    python3 -m sage.evalkit.run_eval evalkit/targets.yaml --baseline evalkit/baseline.json

Runs every target, scores detection against ground truth, prints a per-target table plus
aggregate recall, and optionally saves the aggregate as a baseline or compares against one
(the before/after recall workflow).
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from sage.evalkit.harness import RunOutput, load_targets, run_target, score_target
from sage.evalkit.scoring import RunScore, aggregate, compare_to_baseline


def _run_all(targets_path: str) -> list[RunScore]:
    scores: list[RunScore] = []
    for spec in load_targets(targets_path):
        print(f"[eval] running {spec.name} ({spec.target}) ...", flush=True)
        try:
            output = run_target(spec)
        except Exception as exc:  # a dead/unreachable target should not abort the whole suite
            print(f"[eval]   ERROR: {exc}")
            output = RunOutput()
        score = score_target(spec, output)
        scores.append(score)
        print(f"[eval]   recall={score.recall:.2f} confirmed={score.confirmed_recall:.2f} "
              f"detected={score.detected} missed={score.missed} fp={score.false_positives}")
    return scores


def _print_table(scores: list[RunScore]) -> None:
    print("\n== Detection Eval ==")
    print(f"{'target':28} {'recall':>7} {'confirm':>8} {'missed'}")
    for s in scores:
        print(f"{s.target[:28]:28} {s.recall:>7.2f} {s.confirmed_recall:>8.2f} {','.join(s.missed) or '-'}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sage-eval", description="SAGE detection evaluation harness")
    parser.add_argument("targets", help="path to targets.yaml")
    parser.add_argument("--save-baseline", default="", help="write the aggregate to this path as a baseline")
    parser.add_argument("--baseline", default="", help="compare the aggregate against this baseline json")
    parser.add_argument("--json", action="store_true", help="print the aggregate as JSON")
    args = parser.parse_args(argv)

    scores = _run_all(args.targets)
    agg = aggregate(scores)
    _print_table(scores)
    print("\n== Aggregate ==")
    print(json.dumps(agg, indent=2, ensure_ascii=True) if args.json else
          f"recall={agg['recall']} confirmed_recall={agg['confirmed_recall']} "
          f"detected={agg['total_detected']}/{agg['total_expected']} "
          f"false_positives={agg['false_positives']} flag_rate={agg['flag_capture_rate']}")

    if args.save_baseline:
        Path(args.save_baseline).write_text(json.dumps(agg, indent=2, ensure_ascii=True), encoding="utf-8")
        print(f"[eval] baseline saved -> {args.save_baseline}")

    if args.baseline and Path(args.baseline).exists():
        baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        diff = compare_to_baseline(baseline, agg)
        print("\n== Before / After ==")
        print(json.dumps(diff, indent=2, ensure_ascii=True))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
