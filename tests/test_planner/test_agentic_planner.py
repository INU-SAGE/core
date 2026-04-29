from sage.core.planner import AdaptivePlannerSelfCorrection


class _StubLLM:
    def __init__(self, response: dict):
        self.response = response

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict:
        return self.response


class _SequenceLLM:
    def __init__(self, responses: list[dict]):
        self.responses = list(responses)
        self.calls: list[tuple[str, str]] = []

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict:
        self.calls.append((system_prompt, user_prompt))
        return self.responses.pop(0)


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


def test_agentic_self_correct_normalizes_llm_command_when_forced():
    planner = AdaptivePlannerSelfCorrection(
        llm=_StubLLM(
            {
                "rationale": "run a direct probe",
                "next_steps": [
                    {"command": "curl -s {web_target}/xss?q=%3Cscript%3E1%3C/script%3E", "target": "web"},
                ],
            }
        )
    )
    step = {"tool": "httpx", "target": "http://example.com", "params": {}}
    result = {"exit_code": 0, "stdout": "ok"}

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=[{"type": "service", "value": "apache", "confidence": 0.7}],
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        force=True,
    )

    assert next_steps == [
        {
            "tool": "agent_shell",
            "target": "http://example.com",
            "params": {"command": "curl -s http://example.com/xss?q=%3Cscript%3E1%3C/script%3E"},
            "time_based": True,
            "planner_source": "agentic_primary",
            "planner_rationale": "run a direct probe",
        }
    ]


def test_agentic_self_correct_normalizes_http_request_action():
    planner = AdaptivePlannerSelfCorrection(
        llm=_StubLLM(
            {
                "rationale": "probe reflected xss with structured request",
                "next_steps": [
                    {
                        "action": "http_request",
                        "target": "web",
                        "request": {
                            "method": "GET",
                            "path": "/xss",
                            "params": {"q": "<svg/onload=alert(1)>"},
                        },
                    }
                ],
            }
        )
    )
    step = {"tool": "httpx", "target": "http://example.com", "params": {}}
    result = {"exit_code": 0, "stdout": "ok"}

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=[{"type": "service", "value": "apache", "confidence": 0.7}],
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
    )

    assert next_steps == [
        {
            "tool": "http_request",
            "target": "http://example.com",
            "params": {
                "method": "GET",
                "path": "/xss",
                "params": {"q": "<svg/onload=alert(1)>"},
            },
            "time_based": True,
            "planner_source": "agentic_primary",
            "planner_rationale": "probe reflected xss with structured request",
        }
    ]


def test_http_request_self_correct_follows_interesting_endpoints_and_graphql():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {"type": "endpoint", "value": "http://example.com/login", "confidence": 0.8},
        {"type": "endpoint", "value": "http://example.com/graphql", "confidence": 0.8},
        {"type": "api_finding", "value": "graphql_endpoint", "confidence": 0.8},
        {"type": "auth_surface", "value": "http://example.com/login", "confidence": 0.8},
    ]

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=observations,
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="graphql auth xss",
        force=True,
    )

    tools = [item["tool"] for item in next_steps]
    assert "http_request" in tools
    assert "inql" in tools
    assert "clairvoyance" in tools


def test_http_request_self_correct_generates_form_submit_for_search_form():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0}
    observations = [
        {
            "type": "form",
            "value": "{\"action\": \"http://example.com/search\", \"method\": \"GET\", \"fields\": [\"q\"], \"source_url\": \"http://example.com/\"}",
            "confidence": 0.85,
        }
    ]

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=observations,
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="xss search",
        force=True,
    )

    assert any(item["tool"] == "form_submit" for item in next_steps)


def test_agentic_self_correct_normalizes_browser_visit_action():
    planner = AdaptivePlannerSelfCorrection(
        llm=_StubLLM(
            {
                "rationale": "render the login page",
                "next_steps": [
                    {"action": "browser_visit", "target": "web", "request": {"path": "/login"}},
                ],
            }
        )
    )
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    result = {"exit_code": 0, "stdout": "ok"}

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=[],
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="deep",
        instruction="browser auth",
        force=True,
    )

    assert next_steps == [
        {
            "tool": "browser_visit",
            "target": "http://example.com",
            "params": {"path": "/login"},
            "time_based": True,
            "planner_source": "agentic_primary",
            "planner_rationale": "render the login page",
        }
    ]


def test_agentic_self_correct_normalizes_mcp_call_action():
    planner = AdaptivePlannerSelfCorrection(
        llm=_StubLLM(
            {
                "rationale": "enumerate MCP tools first",
                "next_steps": [
                    {
                        "action": "mcp_call",
                        "target": "web",
                        "request": {"method": "tools/list", "params": {}},
                    }
                ],
            }
        )
    )
    step = {"tool": "mcp_probe", "target": "http://example.com/mcp", "params": {"jsonrpc_method": "initialize", "payload": "{}"}}
    result = {"exit_code": 0, "stdout": "ok"}
    observations = [{"type": "capability", "value": "mcp_tools", "confidence": 0.7}]

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=observations,
        profile="safe",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="deep",
        instruction="mcp audit",
    )

    assert any(
        item["tool"] == "mcp_probe" and item["params"].get("jsonrpc_method") == "tools/list"
        for item in next_steps
    )


def test_agentic_self_correct_uses_secondary_planner_review():
    primary = _SequenceLLM(
        [
            {
                "rationale": "broad recon",
                "next_steps": [
                    {"tool": "whatweb", "target": "web", "params": {}},
                    {"tool": "katana", "target": "web", "params": {}},
                ],
            }
        ]
    )
    secondary = _SequenceLLM(
        [
            {
                "rationale": "remove noise and keep crawl",
                "next_steps": [
                    {"tool": "katana", "target": "web", "params": {}},
                ],
            }
        ]
    )
    planner = AdaptivePlannerSelfCorrection(llm=primary, secondary_llm=secondary)
    step = {"tool": "httpx", "target": "http://example.com", "params": {}}
    result = {"exit_code": 0}

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=[{"type": "service", "value": "nginx", "confidence": 0.7}],
        profile="safe",
        completed_tools=set(),
        pending_tools=set(),
    )

    assert [item["tool"] for item in next_steps][:1] == ["katana"]
    assert next_steps[0]["planner_source"] == "agentic_dual"
    assert "broad recon" in next_steps[0]["planner_rationale"]
    assert "remove noise" in next_steps[0]["planner_review_rationale"]
    assert len(primary.calls) == 1
    assert len(secondary.calls) == 1


def test_repo_bootstrap_can_add_llm_seed_steps(tmp_path):
    primary = _SequenceLLM(
        [
            {
                "rationale": "search for oauth handling",
                "next_steps": [
                    {"tool": "symbol_search", "target": "target", "params": {"query": "oauth"}},
                ],
            }
        ]
    )
    secondary = _SequenceLLM(
        [
            {
                "rationale": "keep the oauth query",
                "next_steps": [
                    {"tool": "symbol_search", "target": "target", "params": {"query": "oauth"}},
                ],
            }
        ]
    )
    planner = AdaptivePlannerSelfCorrection(llm=primary, secondary_llm=secondary)

    repo = tmp_path / "repo"
    repo.mkdir()
    plan = planner.bootstrap_plan(target=str(repo), scenario="default")

    assert any(item["tool"] == "symbol_search" and item["params"].get("query") == "oauth" for item in plan)
