from sage.core.planner import AdaptivePlannerSelfCorrection


def test_self_correction_generates_fallback_steps():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "dalfox", "target": "http://example.com", "params": {}}
    result = {"exit_code": 1}
    next_steps = planner.self_correct(step, result)
    assert any(item["tool"] == "xsstrike" for item in next_steps)
