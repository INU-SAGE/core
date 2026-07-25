from __future__ import annotations

from sage.evalkit.harness import run_scored
from sage.evalkit.labs.negative_suite import start_negative_suite


def test_negative_suite_specs_are_empty_ground_truth():
    specs, stop = start_negative_suite()
    try:
        assert len(specs) >= 6
        assert all(spec.expected_classes == [] for spec in specs)
        assert all(spec.benchmark_group == "negative" for spec in specs)
    finally:
        stop()


def test_operator_reflection_is_not_confirmed_as_nosqli():
    specs, stop = start_negative_suite()
    try:
        spec = next(spec for spec in specs if spec.name == "benign-operator-reflection")
        score = run_scored(spec)
        assert score.false_positives == []
        assert score.metrics.get("error") is None
    finally:
        stop()
