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
import contextlib
from hashlib import sha256
import json
import os
from pathlib import Path
import tempfile
from typing import Iterator

from sage.evalkit.harness import load_targets, run_scored, target_available
from sage.evalkit.scoring import RunScore, aggregate, compare_to_baseline


def _positive_int(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return parsed


@contextlib.contextmanager
def _cache_workspace(cache_dir: str = "") -> Iterator[Path]:
    if cache_dir:
        root = Path(cache_dir).expanduser().resolve()
        root.mkdir(parents=True, exist_ok=True)
        yield root
        return
    with tempfile.TemporaryDirectory(prefix="sage-eval-cache-") as temp_dir:
        yield Path(temp_dir)


@contextlib.contextmanager
def _eval_llm_mode(with_llm: bool) -> Iterator[None]:
    """Keep benchmarks deterministic unless the caller explicitly includes LLM latency."""
    if with_llm:
        yield
        return
    key = "SAGE_MAX_LLM_CALLS"
    prior = os.environ.get(key)
    os.environ[key] = "0"
    try:
        yield
    finally:
        if prior is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = prior


def _cache_settings(
    *,
    cache_mode: str,
    cache_root: Path,
    key: str,
    repetition: int,
) -> tuple[bool, Path | None]:
    if cache_mode == "off":
        return False, None
    digest = sha256(key.encode("utf-8")).hexdigest()[:16]
    suffix = "warm" if cache_mode == "warm" else f"cold-{repetition:03d}"
    path = cache_root / f"{digest}-{suffix}.json"
    if cache_mode == "cold" and path.exists():
        path.unlink()
    return True, path


def _annotate_run(score: RunScore, *, repetition: int, cache_mode: str) -> None:
    score.metrics["repetition"] = repetition
    score.metrics["cache_mode"] = cache_mode


def _run_all(
    targets_path: str,
    *,
    repeat: int = 1,
    cache_mode: str = "cold",
    cache_dir: str = "",
    with_llm: bool = False,
) -> list[RunScore]:
    scores: list[RunScore] = []
    specs = load_targets(targets_path)
    with _eval_llm_mode(with_llm), _cache_workspace(cache_dir) as cache_root:
        for repetition in range(1, repeat + 1):
            for spec in specs:
                print(
                    f"[eval] running {spec.name} ({spec.target}) "
                    f"repeat={repetition}/{repeat} cache={cache_mode} ...",
                    flush=True,
                )
                cache_enabled, cache_path = _cache_settings(
                    cache_mode=cache_mode,
                    cache_root=cache_root,
                    key=f"target:{spec.target}",
                    repetition=repetition,
                )
                score = run_scored(
                    spec,
                    cache_enabled=cache_enabled,
                    cache_path=cache_path,
                )
                _annotate_run(score, repetition=repetition, cache_mode=cache_mode)
                scores.append(score)
                if score.metrics.get("error"):
                    print(f"[eval]   ERROR: {score.metrics['error']}")
                print(
                    f"[eval]   recall={score.recall:.2f} confirmed={score.confirmed_recall:.2f} "
                    f"wall={float(score.metrics.get('wall_time_sec', 0.0)):.3f}s "
                    f"detected={score.detected} missed={score.missed} fp={score.false_positives}"
                )
    return scores


def _print_table(scores: list[RunScore]) -> None:
    print("\n== Detection Eval ==")
    print(f"{'target':24} {'run':>4} {'recall':>7} {'confirm':>8} {'wall':>8} {'missed'}")
    for s in scores:
        repetition = int(s.metrics.get("repetition", 1) or 1)
        wall = float(s.metrics.get("wall_time_sec", 0.0) or 0.0)
        print(
            f"{s.target[:24]:24} {repetition:>4} {s.recall:>7.2f} "
            f"{s.confirmed_recall:>8.2f} {wall:>7.2f}s {','.join(s.missed) or '-'}"
        )


def run_suite_comparison(
    *,
    repeat: int = 1,
    cache_mode: str = "cold",
    cache_dir: str = "",
    with_llm: bool = False,
) -> dict:
    """Spin up the built-in lab suite and measure passive-only vs full multi-channel recall.

    Returns the before/after aggregates + deltas. One command, no external setup — the core
    quantitative proof that the added observation channels raise detection recall.
    """
    from sage.evalkit.labs.suite import start_suite

    specs, stop = start_suite()
    try:
        passive_scores: list[RunScore] = []
        full_scores: list[RunScore] = []
        per_target_runs = {spec.name: {"passive": [], "full": []} for spec in specs}
        print(
            f"[eval] lab suite: {len(specs)} targets x {repeat} repeats, "
            f"passive vs full, cache={cache_mode} ...",
            flush=True,
        )
        with _eval_llm_mode(with_llm), _cache_workspace(cache_dir) as cache_root:
            for repetition in range(1, repeat + 1):
                for spec in specs:
                    passive_cache = _cache_settings(
                        cache_mode=cache_mode,
                        cache_root=cache_root,
                        key=f"suite:passive:{spec.target}",
                        repetition=repetition,
                    )
                    full_cache = _cache_settings(
                        cache_mode=cache_mode,
                        cache_root=cache_root,
                        key=f"suite:full:{spec.target}",
                        repetition=repetition,
                    )
                    passive = run_scored(
                        spec,
                        passive_only=True,
                        cache_enabled=passive_cache[0],
                        cache_path=passive_cache[1],
                    )
                    full = run_scored(
                        spec,
                        passive_only=False,
                        cache_enabled=full_cache[0],
                        cache_path=full_cache[1],
                    )
                    _annotate_run(passive, repetition=repetition, cache_mode=cache_mode)
                    _annotate_run(full, repetition=repetition, cache_mode=cache_mode)
                    passive_scores.append(passive)
                    full_scores.append(full)
                    per_target_runs[spec.name]["passive"].append(passive)
                    per_target_runs[spec.name]["full"].append(full)
                    print(
                        f"[eval]   {spec.name:16} run={repetition}/{repeat} "
                        f"passive det={passive.recall:.2f} conf={passive.confirmed_recall:.2f} "
                        f"wall={float(passive.metrics.get('wall_time_sec', 0.0)):.2f}s"
                        f"  ->  full det={full.recall:.2f} conf={full.confirmed_recall:.2f} "
                        f"wall={float(full.metrics.get('wall_time_sec', 0.0)):.2f}s"
                    )
    finally:
        stop()

    before, after = aggregate(passive_scores), aggregate(full_scores)
    diff = compare_to_baseline(before, after)
    print("\n== Passive baseline vs Full (6-channel) ==")
    print(f"{'metric':18} {'passive':>9} {'full':>9} {'delta':>9}")
    for metric in ("recall", "confirmed_recall", "total_detected", "false_positives"):
        row = diff[metric] if metric in diff else {"before": before.get(metric), "after": after.get(metric)}
        b, a = row.get("before"), row.get("after")
        d = row.get("delta")
        print(f"{metric:18} {str(b):>9} {str(a):>9} {('' if d is None else ('%+g' % d)):>9}")
    for metric in (
        "wall_time_p50_sec",
        "wall_time_p95_sec",
        "tool_runs",
        "http_request_steps",
        "request_count",
        "active_probe_steps",
        "confirmed_findings_per_100_requests",
        "candidate_top_3_recall",
    ):
        row = diff[metric]
        print(
            f"{metric:18} {str(row.get('before')):>9} {str(row.get('after')):>9} "
            f"{str(row.get('delta')):>9}"
        )
    return {
        "config": {"repetitions": repeat, "cache_mode": cache_mode, "with_llm": with_llm},
        "passive": before,
        "full": after,
        "delta": diff,
        "per_target": {
            spec.name: {
                "target": spec.target,
                "passive": per_target_runs[spec.name]["passive"][0].to_dict(),
                "full": per_target_runs[spec.name]["full"][0].to_dict(),
                "passive_runs": [score.to_dict() for score in per_target_runs[spec.name]["passive"]],
                "full_runs": [score.to_dict() for score in per_target_runs[spec.name]["full"]],
            }
            for spec in specs
        },
    }


def run_negative_suite(
    *,
    repeat: int = 1,
    cache_mode: str = "cold",
    cache_dir: str = "",
    with_llm: bool = False,
) -> dict:
    """Run benign negative controls. Any confirmed finding counts as a false positive."""
    from sage.evalkit.labs.negative_suite import start_negative_suite

    specs, stop = start_negative_suite()
    scores: list[RunScore] = []
    try:
        print(
            f"[eval] negative suite: {len(specs)} targets x {repeat} repeats, cache={cache_mode} ...",
            flush=True,
        )
        with _eval_llm_mode(with_llm), _cache_workspace(cache_dir) as cache_root:
            for repetition in range(1, repeat + 1):
                for spec in specs:
                    cache_enabled, cache_path = _cache_settings(
                        cache_mode=cache_mode,
                        cache_root=cache_root,
                        key=f"negative:{spec.target}",
                        repetition=repetition,
                    )
                    score = run_scored(
                        spec,
                        cache_enabled=cache_enabled,
                        cache_path=cache_path,
                    )
                    _annotate_run(score, repetition=repetition, cache_mode=cache_mode)
                    scores.append(score)
                    print(
                        f"[eval]   {spec.name:28} run={repetition}/{repeat} "
                        f"fp={score.false_positives or '-'} "
                        f"wall={float(score.metrics.get('wall_time_sec', 0.0)):.2f}s"
                    )
    finally:
        stop()

    result = aggregate(scores)
    result["benchmark"] = {
        "kind": "negative",
        "repetitions": repeat,
        "cache_mode": cache_mode,
        "with_llm": with_llm,
    }
    result["passed"] = result["false_positives"] == 0 and result["performance"]["errors"] == 0
    result["per_target"] = [score.to_dict() for score in scores]
    print(
        "\n== Negative Controls ==\n"
        f"false_positives={result['false_positives']} "
        f"errors={result['performance']['errors']} passed={result['passed']}"
    )
    return result


def run_external_benchmarks(
    targets_path: str,
    *,
    repeat: int = 1,
    cache_mode: str = "cold",
    cache_dir: str = "",
    with_llm: bool = False,
    require_available: bool = False,
    min_confirmed_recall: float = 0.0,
) -> dict:
    """Run authorized local third-party apps and report results separately by app family."""
    specs = load_targets(targets_path)
    available_specs = []
    skipped: list[dict[str, str]] = []
    for spec in specs:
        available, detail = target_available(spec)
        if available:
            available_specs.append(spec)
        else:
            skipped.append({"target": spec.name, "reason": detail})
            print(f"[eval] external skip {spec.name}: {detail}")

    scores: list[RunScore] = []
    with _eval_llm_mode(with_llm), _cache_workspace(cache_dir) as cache_root:
        for repetition in range(1, repeat + 1):
            for spec in available_specs:
                cache_enabled, cache_path = _cache_settings(
                    cache_mode=cache_mode,
                    cache_root=cache_root,
                    key=f"external:{spec.name}:{spec.target}",
                    repetition=repetition,
                )
                print(
                    f"[eval] external {spec.benchmark_group}/{spec.name} "
                    f"run={repetition}/{repeat} ...",
                    flush=True,
                )
                score = run_scored(spec, cache_enabled=cache_enabled, cache_path=cache_path)
                score.metrics.setdefault("benchmark_group", spec.benchmark_group)
                _annotate_run(score, repetition=repetition, cache_mode=cache_mode)
                scores.append(score)
                print(
                    f"[eval]   recall={score.recall:.2f} confirmed={score.confirmed_recall:.2f} "
                    f"missed={score.missed or '-'} fp={score.false_positives or '-'}"
                )

    groups: dict[str, dict] = {}
    for group in sorted({spec.benchmark_group for spec in available_specs}):
        group_scores = [score for score in scores if score.metrics.get("benchmark_group") == group]
        groups[group] = aggregate(group_scores)
    overall = aggregate(scores)
    passed = (
        overall["performance"]["errors"] == 0
        and overall["false_positives"] == 0
        and overall["confirmed_recall"] >= min_confirmed_recall
        and (bool(available_specs) or not require_available)
    )
    result = {
        "benchmark": {
            "kind": "external",
            "targets_path": str(Path(targets_path)),
            "repetitions": repeat,
            "cache_mode": cache_mode,
            "with_llm": with_llm,
            "min_confirmed_recall": min_confirmed_recall,
        },
        "available": len(available_specs),
        "skipped": skipped,
        "overall": overall,
        "groups": groups,
        "scores": [score.to_dict() for score in scores],
        "passed": passed,
    }
    print(
        "\n== External Benchmarks ==\n"
        f"available={result['available']} skipped={len(skipped)} "
        f"recall={overall['recall']} confirmed={overall['confirmed_recall']} "
        f"fp={overall['false_positives']} passed={passed}"
    )
    return result


def run_edge_https_benchmark(
    *,
    repeat: int = 1,
    cache_mode: str = "cold",
    cache_dir: str = "",
    with_llm: bool = False,
) -> dict:
    """Run the local HTTPS/CDN/WAF traffic-control benchmark."""
    from sage.evalkit.labs.edge_https_suite import start_edge_https_suite

    specs, stop = start_edge_https_suite()
    scores: list[RunScore] = []
    try:
        with _eval_llm_mode(with_llm), _cache_workspace(cache_dir) as cache_root:
            for repetition in range(1, repeat + 1):
                for spec in specs:
                    cache_enabled, cache_path = _cache_settings(
                        cache_mode=cache_mode,
                        cache_root=cache_root,
                        key=f"edge-https:{spec.target}",
                        repetition=repetition,
                    )
                    print(
                        f"[eval] edge HTTPS {spec.name} run={repetition}/{repeat} ...",
                        flush=True,
                    )
                    score = run_scored(
                        spec,
                        cache_enabled=cache_enabled,
                        cache_path=cache_path,
                    )
                    _annotate_run(score, repetition=repetition, cache_mode=cache_mode)
                    scores.append(score)
    finally:
        stop()

    overall = aggregate(scores)
    tls_intercepted = sum(
        int(score.metrics.get("network_tls_intercepted_tunnels", 0) or 0)
        for score in scores
    )
    tls_failures = sum(
        int(score.metrics.get("network_tls_interception_failures", 0) or 0)
        for score in scores
    )
    strict_egress_steps = sum(
        int(score.metrics.get("network_strict_egress_steps", 0) or 0)
        for score in scores
    )
    controls = {
        "confirmed_recall": overall["confirmed_recall"] >= 1.0,
        "false_positives": overall["false_positives"] == 0,
        "errors": overall["performance"]["errors"] == 0,
        "tls_interception": tls_intercepted >= repeat,
        "tls_interception_failures": tls_failures == 0,
        "strict_egress": strict_egress_steps >= repeat,
    }
    result = {
        "benchmark": {
            "kind": "edge_https",
            "repetitions": repeat,
            "cache_mode": cache_mode,
            "with_llm": with_llm,
        },
        "overall": overall,
        "controls": controls,
        "traffic": {
            "tls_intercepted_tunnels": tls_intercepted,
            "tls_interception_failures": tls_failures,
            "strict_egress_steps": strict_egress_steps,
        },
        "scores": [score.to_dict() for score in scores],
        "passed": all(controls.values()),
    }
    print(
        "\n== Edge HTTPS/WAF Benchmark ==\n"
        f"confirmed={overall['confirmed_recall']} fp={overall['false_positives']} "
        f"tls_intercepted={tls_intercepted} strict_egress_steps={strict_egress_steps} "
        f"passed={result['passed']}"
    )
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="sage-eval", description="SAGE detection evaluation harness")
    parser.add_argument("targets", nargs="?", default="", help="path to targets.yaml")
    parser.add_argument("--suite", action="store_true", help="run the built-in lab suite and compare passive-only vs full multi-channel recall")
    parser.add_argument("--negative-suite", action="store_true", help="run benign negative controls and fail on confirmed false positives")
    parser.add_argument("--external-suite", action="store_true", help="run authorized local third-party benchmark targets")
    parser.add_argument("--edge-suite", action="store_true", help="run the local HTTPS/CDN/WAF traffic-control benchmark")
    parser.add_argument(
        "--external-targets",
        default=str(Path(__file__).with_name("external_targets.yaml")),
        help="external benchmark target manifest",
    )
    parser.add_argument("--require-available", action="store_true", help="fail external benchmark when no target is reachable")
    parser.add_argument(
        "--external-min-confirmed-recall",
        type=float,
        default=0.0,
        help="minimum confirmed recall required for reachable external targets",
    )
    parser.add_argument("--save-baseline", default="", help="write the aggregate to this path as a baseline")
    parser.add_argument("--baseline", default="", help="compare the aggregate against this baseline json")
    parser.add_argument("--json", action="store_true", help="print the aggregate as JSON")
    parser.add_argument("--repeat", type=_positive_int, default=1, help="number of measured runs per target (default: 1)")
    parser.add_argument(
        "--cache-mode",
        choices=("cold", "warm", "off"),
        default="cold",
        help="cold uses a fresh isolated cache per run; warm reuses per target; off disables caching",
    )
    parser.add_argument(
        "--cache-dir",
        default="",
        help="directory for isolated eval caches (temporary by default)",
    )
    parser.add_argument(
        "--with-llm",
        action="store_true",
        help="include configured LLM calls and latency (disabled by default for reproducibility)",
    )
    args = parser.parse_args(argv)

    if args.edge_suite:
        result = run_edge_https_benchmark(
            repeat=args.repeat,
            cache_mode=args.cache_mode,
            cache_dir=args.cache_dir,
            with_llm=args.with_llm,
        )
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=True))
        if args.save_baseline:
            Path(args.save_baseline).write_text(
                json.dumps(result, indent=2, ensure_ascii=True),
                encoding="utf-8",
            )
        return 0 if result["passed"] else 1

    if args.negative_suite:
        result = run_negative_suite(
            repeat=args.repeat,
            cache_mode=args.cache_mode,
            cache_dir=args.cache_dir,
            with_llm=args.with_llm,
        )
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=True))
        if args.save_baseline:
            Path(args.save_baseline).write_text(json.dumps(result, indent=2, ensure_ascii=True), encoding="utf-8")
        return 0 if result["passed"] else 1

    if args.external_suite:
        result = run_external_benchmarks(
            args.external_targets,
            repeat=args.repeat,
            cache_mode=args.cache_mode,
            cache_dir=args.cache_dir,
            with_llm=args.with_llm,
            require_available=args.require_available,
            min_confirmed_recall=args.external_min_confirmed_recall,
        )
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=True))
        if args.save_baseline:
            Path(args.save_baseline).write_text(json.dumps(result, indent=2, ensure_ascii=True), encoding="utf-8")
        return 0 if result["passed"] else 1

    if args.suite:
        result = run_suite_comparison(
            repeat=args.repeat,
            cache_mode=args.cache_mode,
            cache_dir=args.cache_dir,
            with_llm=args.with_llm,
        )
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=True))
        if args.save_baseline:
            Path(args.save_baseline).write_text(
                json.dumps(result["full"], indent=2, ensure_ascii=True),
                encoding="utf-8",
            )
            print(f"[eval] baseline saved -> {args.save_baseline}")
        if args.baseline and Path(args.baseline).exists():
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
            print("\n== Before / After ==")
            print(json.dumps(compare_to_baseline(baseline, result["full"]), indent=2, ensure_ascii=True))
        return 0

    if not args.targets:
        parser.error("provide a targets.yaml path or use --suite")

    scores = _run_all(
        args.targets,
        repeat=args.repeat,
        cache_mode=args.cache_mode,
        cache_dir=args.cache_dir,
        with_llm=args.with_llm,
    )
    agg = aggregate(scores)
    agg["benchmark"] = {
        "repetitions": args.repeat,
        "cache_mode": args.cache_mode,
        "with_llm": args.with_llm,
    }
    _print_table(scores)
    print("\n== Aggregate ==")
    print(json.dumps(agg, indent=2, ensure_ascii=True) if args.json else
          f"recall={agg['recall']} confirmed_recall={agg['confirmed_recall']} "
          f"detected={agg['total_detected']}/{agg['total_expected']} "
          f"false_positives={agg['false_positives']} flag_rate={agg['flag_capture_rate']} "
          f"wall_p50={agg['performance']['wall_time_sec']['p50']}s "
          f"wall_p95={agg['performance']['wall_time_sec']['p95']}s")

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
