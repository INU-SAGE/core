from sage.core.planner import AdaptivePlannerSelfCorrection


def test_planner_adds_burp_replay_only_for_interesting_http_candidate():
    planner = AdaptivePlannerSelfCorrection(burp_enabled=True)
    step = {
        "tool": "http_request",
        "target": "https://example.com/search",
        "params": {
            "method": "GET",
            "url": "https://example.com/search",
            "params": {"q": "SAGE_MARKER"},
        },
    }
    observations = [
        {"type": "parameter", "value": "q", "confidence": 0.8},
        {"type": "reflection", "value": "SAGE_MARKER", "confidence": 0.9},
    ]

    steps = planner.self_correct(
        step,
        {"exit_code": 0},
        observations=observations,
        profile="normal",
        scan_mode="balanced",
    )

    burp_steps = [item for item in steps if item.get("tool") == "burp_http_request"]
    assert len(burp_steps) == 1
    assert burp_steps[0]["params"] == step["params"]


def test_planner_does_not_add_burp_replay_when_integration_is_disabled():
    planner = AdaptivePlannerSelfCorrection(burp_enabled=False)
    steps = planner.self_correct(
        {
            "tool": "http_request",
            "target": "https://example.com/search",
            "params": {"method": "GET", "params": {"q": "marker"}},
        },
        {"exit_code": 0},
        observations=[{"type": "reflection", "value": "marker", "confidence": 0.9}],
        profile="normal",
    )

    assert all(item.get("tool") != "burp_http_request" for item in steps)

def test_planner_does_not_spend_burp_call_on_low_signal_parameter_only():
    planner = AdaptivePlannerSelfCorrection(burp_enabled=True)
    steps = planner.self_correct(
        {
            "tool": "http_request",
            "target": "https://example.com/search",
            "params": {"method": "GET", "params": {"q": "ordinary"}},
        },
        {"exit_code": 0},
        observations=[{"type": "parameter", "value": "q", "confidence": 0.8}],
        profile="normal",
    )

    assert all(item.get("tool") != "burp_http_request" for item in steps)
