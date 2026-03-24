from sage.core.planner import AdaptivePlannerSelfCorrection


def test_self_correction_generates_fallback_steps():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "dalfox", "target": "http://example.com", "params": {}}
    result = {"exit_code": 1}
    next_steps = planner.self_correct(step, result)
    assert any(item["tool"] == "xsstrike" for item in next_steps)


def test_self_correction_revisits_discovered_endpoints():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/login"},
        {"type": "endpoint", "value": "http://example.com/graphql"},
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    assert any(item["tool"] == "http_request" and item["params"].get("url") == "http://example.com/login" for item in next_steps)
    assert any(item["tool"] == "http_request" and item["params"].get("url") == "http://example.com/graphql" for item in next_steps)


def test_self_correction_failure_falls_back_to_http_request():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "xsstrike", "target": "http://example.com/xss", "params": {}}
    result = {"exit_code": 1}

    next_steps = planner.self_correct(step, result, observations=[])

    assert any(item["tool"] == "http_request" and item["params"].get("url") == "http://example.com/xss" for item in next_steps)


def test_self_correction_keeps_endpoint_followups_when_llm_suggests_other_tools():
    class _StubLLM:
        def generate_json(self, system_prompt: str, user_prompt: str):
            return {
                "rationale": "Use external tools after basic follow-up.",
                "next_steps": [{"tool": "whatweb", "target": "web", "params": {}}],
            }

    planner = AdaptivePlannerSelfCorrection(llm=_StubLLM())
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/login"},
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    assert any(item["tool"] == "http_request" and item["params"].get("url") == "http://example.com/login" for item in next_steps)
    assert any(item["tool"] == "whatweb" for item in next_steps)
