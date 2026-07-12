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


def test_compare_to_baseline_deltas():
    before = {"recall": 0.5, "confirmed_recall": 0.25, "total_detected": 2, "false_positives": 1}
    after = {"recall": 0.75, "confirmed_recall": 0.5, "total_detected": 3, "false_positives": 0}
    diff = compare_to_baseline(before, after)
    assert diff["recall"]["delta"] == 0.25
    assert diff["total_detected"]["delta"] == 1
    assert diff["false_positives"]["delta"] == -1


def test_score_target_bridges_harness_and_scoring():
    spec = TargetSpec(name="demo", target="http://x", expected_classes=["SQLi"])
    output = RunOutput(
        candidates=[],
        confirmations=[{"vuln_class": "sql_error_disclosure", "status": "likely"}],
    )
    score = score_target(spec, output)
    assert score.detected == ["SQLi"]
    assert score.confirmed == []  # only 'likely', not confirmed


def test_target_spec_from_dict_defaults():
    spec = TargetSpec.from_dict({"target": "http://x", "expected": ["XSS"], "flag": True})
    assert spec.name == "http://x"
    assert spec.profile == "normal"
    assert spec.expected_flag is True
