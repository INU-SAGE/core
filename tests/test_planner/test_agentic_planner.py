from sage.core.planner import AdaptivePlannerSelfCorrection


class _StubLLM:
    def __init__(self, response: dict):
        self.response = response

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict:
        return self.response


def test_agentic_self_correct_prefers_llm_suggestions():
    planner = AdaptivePlannerSelfCorrection(
        llm=_StubLLM(
            {
                "rationale": "web fingerprint then crawl",
                "next_steps": [
                    {"tool": "whatweb", "target": "web", "params": {}},
                    {"tool": "katana", "target": "web", "params": {}},
                ],
            }
        )
    )
    step = {"tool": "httpx", "target": "http://example.com", "params": {}}
    result = {"exit_code": 0}
    observations = [{"type": "service", "value": "nginx", "confidence": 0.7}]

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=observations,
        profile="safe",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="xss 확인",
    )
    assert [item["tool"] for item in next_steps] == ["whatweb", "katana"]


def test_agentic_self_correct_filters_high_risk_in_safe_profile():
    planner = AdaptivePlannerSelfCorrection(
        llm=_StubLLM(
            {
                "rationale": "test risky tool filtering",
                "next_steps": [
                    {"tool": "sqlmap", "target": "web", "params": {}},
                    {"tool": "katana", "target": "web", "params": {}},
                ],
            }
        )
    )
    step = {"tool": "httpx", "target": "http://example.com", "params": {}}
    result = {"exit_code": 0}

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=[{"type": "service", "value": "apache", "confidence": 0.7}],
        profile="safe",
        completed_tools=set(),
        pending_tools=set(),
    )
    assert any(item["tool"] == "katana" for item in next_steps)
    assert all(item["tool"] != "sqlmap" for item in next_steps)
