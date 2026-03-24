from sage.core.planner import AdaptivePlannerSelfCorrection


def test_bootstrap_plan_adds_mcp_probe_from_instruction():
    planner = AdaptivePlannerSelfCorrection()
    plan = planner.bootstrap_plan("http://example.com/mcp", instruction="mcp 서버 점검")
    assert any(item["tool"] == "mcp_probe" for item in plan)


def test_httpx_self_correct_adds_mcp_probe_for_mcp_instruction():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "httpx", "target": "http://example.com/mcp", "params": {}}
    result = {"exit_code": 0}
    observations = [{"type": "service", "value": "server up", "confidence": 0.7}]
    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=observations,
        profile="safe",
        completed_tools=set(),
        pending_tools=set(),
        instruction="model context protocol exposed",
    )
    assert any(item["tool"] == "mcp_probe" for item in next_steps)
