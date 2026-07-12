from __future__ import annotations

from sage.core.planner import AdaptivePlannerSelfCorrection


def _diff_steps(next_steps):
    return [s for s in next_steps if s.get("tool") == "differential_probe"]


def test_self_correct_generates_differential_probe_for_parameterized_endpoint():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [
        {"type": "endpoint", "value": "http://example.com/item?id=5", "confidence": 0.8},
    ]

    next_steps = planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )

    probes = _diff_steps(next_steps)
    assert probes, "expected a differential_probe step for a parameterized endpoint"
    params = probes[0]["params"]
    assert params["param"] == "id"
    assert params["baseline_value"] == "5"
    assert "boolean" in params and params["boolean"]["true"].endswith("AND 1=1")
    assert any("'" in p for p in params["payloads"])


def test_safe_profile_does_not_generate_differential_probe():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [
        {"type": "endpoint", "value": "http://example.com/item?id=5", "confidence": 0.8},
    ]

    next_steps = planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile="safe",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )

    assert _diff_steps(next_steps) == []


def test_no_differential_probe_without_query_params():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [
        {"type": "endpoint", "value": "http://example.com/about", "confidence": 0.8},
    ]

    next_steps = planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )

    assert _diff_steps(next_steps) == []
