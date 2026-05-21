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


def test_self_correction_prefers_llm_steps_over_heuristic_followups():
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

    assert [item["tool"] for item in next_steps] == ["whatweb"]


def test_http_request_self_correct_skips_static_assets_and_limits_followups():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/static/app.js"},
        {"type": "endpoint", "value": "http://example.com/assets/logo.png"},
        {"type": "endpoint", "value": "http://example.com/login"},
        {"type": "endpoint", "value": "http://example.com/admin"},
        {"type": "endpoint", "value": "http://example.com/search"},
        {"type": "endpoint", "value": "http://example.com/graphql"},
        {"type": "auth_surface", "value": "http://example.com/login"},
        {"type": "api_finding", "value": "graphql_endpoint"},
    ]

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=observations,
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="graphql auth",
        force=True,
    )

    http_urls = [
        item["params"].get("url")
        for item in next_steps
        if item["tool"] == "http_request" and isinstance(item.get("params"), dict)
    ]
    assert "http://example.com/assets/logo.png" not in http_urls
    assert "http://example.com/login" in http_urls
    assert "http://example.com/graphql" in http_urls


def test_http_request_self_correct_schedules_browser_only_when_needed():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}

    without_dynamic_hints = planner.self_correct(
        step=step,
        result=result,
        observations=[{"type": "endpoint", "value": "http://example.com/docs"}],
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="",
    )
    with_auth_form = planner.self_correct(
        step=step,
        result=result,
        observations=[
            {"type": "endpoint", "value": "http://example.com/login"},
            {
                "type": "form",
                "value": "{\"action\": \"http://example.com/login\", \"method\": \"POST\", \"fields\": [\"username\", \"password\"], \"source_url\": \"http://example.com/login\"}",
            },
        ],
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="",
    )

    assert all(item["tool"] != "browser_visit" for item in without_dynamic_hints)
    assert any(item["tool"] == "browser_visit" for item in with_auth_form)


def test_http_request_self_correct_dedupes_query_variants_for_get_followups():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/login?next=/a"},
        {"type": "endpoint", "value": "http://example.com/login?next=/b"},
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    http_urls = [
        item["params"].get("url")
        for item in next_steps
        if item["tool"] == "http_request" and isinstance(item.get("params"), dict)
    ]
    assert len(http_urls) == 1


def test_http_request_browser_followup_uses_current_page_url():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "http_request", "target": "http://example.com/login?next=/graphql", "params": {"method": "GET", "url": "http://example.com/login?next=/graphql"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/login?next=/graphql"},
        {
            "type": "form",
            "value": "{\"action\": \"http://example.com/login?next=/graphql\", \"method\": \"POST\", \"fields\": [\"username\", \"password\"], \"source_url\": \"http://example.com/login?next=/graphql\"}",
        },
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    browser_steps = [item for item in next_steps if item["tool"] == "browser_visit"]
    assert browser_steps
    assert browser_steps[0]["params"].get("url") == "http://example.com/login?next=/graphql"


def test_self_correction_accepts_python_repr_form_observation():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    step = {"tool": "browser_visit", "target": "http://example.com/login", "params": {"url": "http://example.com/login"}}
    result = {"exit_code": 0}
    observations = [
        {
            "type": "form",
            "value": "{'action': 'http://example.com/login', 'method': 'POST', 'fields': ['username', 'password'], 'source_url': 'http://example.com/login'}",
        },
    ]

    next_steps = planner.self_correct(step, result, observations=observations, scan_mode="balanced")

    assert any(item["tool"] == "form_submit" for item in next_steps)
