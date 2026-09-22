from __future__ import annotations

from sage.evalkit.scoring import (
    aggregate,
    canonical_class,
    compare_to_baseline,
    score_run,
)
from sage.evalkit.harness import TargetSpec, RunOutput, score_target


def test_canonical_class_aliases():
    assert canonical_class("sql_error_disclosure") == "SQLi"
    assert canonical_class("BooleanInjection") == "SQLi"
    assert canonical_class("AccessControlBypass") == "IDOR"
    assert canonical_class("SensitiveObjectExposure") == "IDOR"
    assert canonical_class("ReflectedXSS") == "XSS"
    assert canonical_class("arbitrary_file_read") == "LFI"
    assert canonical_class("SomethingNew") == "SomethingNew"


def test_score_run_detected_confirmed_and_missed():
    score = score_run(
        target="t",
        expected_classes=["SQLi", "IDOR", "XSS"],
        candidates=[{"vuln_class": "XSS"}],
        confirmations=[
            {"vuln_class": "BooleanInjection", "status": "confirmed"},   # -> SQLi confirmed
            {"vuln_class": "ReflectedXSS", "status": "suspected"},        # -> XSS detected (not confirmed)
        ],
    )
    assert set(score.detected) == {"SQLi", "XSS"}
    assert score.confirmed == ["SQLi"]
    assert score.missed == ["IDOR"]
    assert abs(score.recall - 2 / 3) < 1e-6
    assert abs(score.confirmed_recall - 1 / 3) < 1e-6


def test_false_positive_only_counts_confirmed_unexpected():
    score = score_run(
        target="t",
        expected_classes=["SQLi"],
        candidates=[{"vuln_class": "XSS"}],  # candidate, not a FP
        confirmations=[
            {"vuln_class": "AccessControlBypass", "status": "confirmed"},  # IDOR confirmed, not expected -> FP
            {"vuln_class": "ReflectedXSS", "status": "suspected"},          # suspected -> not a FP
        ],
    )
    assert score.false_positives == ["IDOR"]


def test_flag_capture_detected():
    score = score_run(
        target="t",
        expected_classes=["FlagCapture"],
        confirmations=[{"vuln_class": "FlagCapture", "status": "confirmed"}],
        expected_flag=True,
    )
    assert score.flag_captured is True


def test_empty_expected_yields_full_recall():
    score = score_run(target="t", expected_classes=[], candidates=[], confirmations=[])
    assert score.recall == 1.0


def test_aggregate_micro_metrics_and_per_class():
    s1 = score_run(target="a", expected_classes=["SQLi", "IDOR"],
                   confirmations=[{"vuln_class": "SQLi", "status": "confirmed"}])
    s2 = score_run(target="b", expected_classes=["SQLi"],
                   candidates=[{"vuln_class": "SQLi"}])
    agg = aggregate([s1, s2])
    assert agg["total_expected"] == 3
    assert agg["total_detected"] == 2  # SQLi in both, IDOR missed
    assert agg["total_confirmed"] == 1
    assert agg["recall"] == round(2 / 3, 4)
    assert agg["per_class"]["SQLi"] == {"expected": 2, "detected": 2, "confirmed": 1}
    assert agg["per_class"]["IDOR"]["detected"] == 0


def test_aggregate_includes_runtime_percentiles_and_tool_metrics():
    scores = [
        score_run(
            target=f"t{index}",
            expected_classes=["SQLi"],
            metrics={
                "wall_time_sec": wall,
                "tool_runs": index,
                "cache_hits": index - 1,
                "http_request_steps": 1,
                "request_count": 3,
                "active_probe_steps": 1,
                "candidate_count": 1,
                "candidate_expected_total": 1,
                "candidate_top_k_hits": {"1": 1, "3": 1, "5": 1},
                "surface_funnel": {
                    "discovered_endpoints": 1,
                    "discovered_parameters": 2,
                    "injection_points": 2,
                },
                "tool_counts": {"http_request": 1, "dom_xss_probe": index - 1},
            },
        )
        for index, wall in enumerate((1.0, 2.0, 3.0, 4.0), start=1)
    ]
    perf = aggregate(scores)["performance"]
    assert perf["wall_time_sec"] == {
        "count": 4,
        "total": 10.0,
        "min": 1.0,
        "p50": 2.5,
        "p95": 3.85,
        "max": 4.0,
    }
    assert perf["tool_runs"] == 10
    assert perf["cache_hits"] == 6
    assert perf["cache_hit_rate"] == 0.6
    assert perf["http_request_steps"] == 4
    assert perf["request_count"] == 12
    assert perf["request_count_distribution"]["p95"] == 3.0
    assert perf["active_probe_steps"] == 4
    assert perf["candidate_top_k_recall"]["3"] == 1.0
    assert perf["surface_funnel"] == {
        "discovered_endpoints": 4,
        "discovered_parameters": 8,
        "injection_points": 8,
        "active_probe_steps": 4,
        "candidates": 4,
        "confirmed_expected": 0,
    }
    assert perf["tool_counts"] == {"dom_xss_probe": 6, "http_request": 4}


def test_compare_to_baseline_deltas():
    before = {
        "recall": 0.5,
        "confirmed_recall": 0.25,
        "total_detected": 2,
        "false_positives": 1,
        "performance": {
            "wall_time_sec": {"p50": 4.0, "p95": 8.0},
            "tool_runs": 12,
            "http_request_steps": 5,
        },
    }
    after = {
        "recall": 0.75,
        "confirmed_recall": 0.5,
        "total_detected": 3,
        "false_positives": 0,
        "performance": {
            "wall_time_sec": {"p50": 3.0, "p95": 6.5},
            "tool_runs": 10,
            "http_request_steps": 4,
        },
    }
    diff = compare_to_baseline(before, after)
    assert diff["recall"]["delta"] == 0.25
    assert diff["total_detected"]["delta"] == 1
    assert diff["false_positives"]["delta"] == -1
    assert diff["wall_time_p50_sec"]["delta"] == -1.0
    assert diff["wall_time_p95_sec"]["delta"] == -1.5
    assert diff["tool_runs"]["delta"] == -2


def test_score_target_bridges_harness_and_scoring():
    spec = TargetSpec(name="demo", target="http://x", expected_classes=["SQLi"])
    output = RunOutput(
        candidates=[],
        confirmations=[{"vuln_class": "sql_error_disclosure", "status": "likely"}],
        metrics={"wall_time_sec": 1.25},
    )
    score = score_target(spec, output)
    assert score.detected == ["SQLi"]
    assert score.confirmed == []  # only 'likely', not confirmed
    assert score.metrics["wall_time_sec"] == 1.25
    assert score.metrics["candidate_count"] == 0
    assert score.metrics["candidate_top_k_recall"]["3"] == 0.0


def test_score_target_excludes_likely_only_classes_from_confirmed_recall():
    spec = TargetSpec(
        name="headers",
        target="http://x",
        expected_classes=["OpenRedirect", "SecurityMisconfiguration"],
    )
    output = RunOutput(confirmations=[
        {"vuln_class": "OpenRedirect", "status": "confirmed"},
        {"vuln_class": "SecurityMisconfiguration", "status": "likely"},
    ])

    score = score_target(spec, output)

    assert score.confirmation_expected == ["OpenRedirect"]
    assert score.confirmed_recall == 1.0


def test_score_target_reports_candidate_rank_and_request_efficiency():
    spec = TargetSpec(
        name="demo",
        target="http://x",
        expected_classes=["SQLi", "XSS"],
    )
    output = RunOutput(
        candidates=[
            {"vuln_class": "InfoLeak"},
            {"vuln_class": "SQLi"},
            {"vuln_class": "XSS"},
        ],
        confirmations=[
            {"vuln_class": "SQLi", "status": "confirmed"},
            {"vuln_class": "XSS", "status": "confirmed"},
        ],
        metrics={"request_count": 20},
    )

    score = score_target(spec, output)

    assert score.metrics["candidate_top_k_recall"] == {"1": 0.0, "3": 1.0, "5": 1.0}
    assert score.metrics["confirmed_findings_per_100_requests"] == 10.0
    assert score.metrics["requests_per_confirmed_finding"] == 10.0


def test_target_spec_from_dict_defaults():
    spec = TargetSpec.from_dict({"target": "http://x", "expected": ["XSS"], "flag": True})
    assert spec.name == "http://x"
    assert spec.profile == "normal"
    assert spec.expected_flag is True


def test_score_target_allows_explicit_out_of_case_findings():
    spec = TargetSpec(
        name="demo",
        target="http://x",
        expected_classes=["SQLi"],
        allowed_classes=["SecurityMisconfiguration"],
    )
    output = RunOutput(confirmations=[
        {"vuln_class": "SQLi", "status": "confirmed"},
        {"vuln_class": "SecurityMisconfiguration", "status": "confirmed"},
    ])
    score = score_target(spec, output)
    assert score.confirmed == ["SQLi"]
    assert score.false_positives == []
