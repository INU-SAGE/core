from sage.core.planner import AdaptivePlannerSelfCorrection


def test_bootstrap_plan_adds_mcp_probe_from_instruction():
    planner = AdaptivePlannerSelfCorrection()
    plan = planner.bootstrap_plan("http://example.com/mcp", instruction="mcp 서버 점검")
    mcp_steps = [item for item in plan if item["tool"] == "mcp_probe"]
    assert mcp_steps
    assert mcp_steps[0]["params"]["jsonrpc_method"] == "initialize"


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
    assert any(item["tool"] == "mcp_probe" and item["params"].get("jsonrpc_method") == "initialize" for item in next_steps)


def test_mcp_probe_self_correct_adds_followup_methods():
    planner = AdaptivePlannerSelfCorrection()
    step = {
        "tool": "mcp_probe",
        "target": "http://example.com/mcp",
        "params": {"jsonrpc_method": "initialize", "payload": "{}"},
    }
    result = {"exit_code": 0}
    observations = [
        {"type": "capability", "value": "mcp_tools", "confidence": 0.8},
        {"type": "capability", "value": "mcp_resources", "confidence": 0.8},
        {"type": "capability", "value": "mcp_prompts", "confidence": 0.8},
        {"type": "exposure", "value": "dangerous_tool:run_shell", "confidence": 0.9},
    ]

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=observations,
        profile="safe",
        completed_tools=set(),
        pending_tools=set(),
        instruction="mcp exposed",
        scan_mode="deep",
    )

    methods = {
        item["params"].get("jsonrpc_method")
        for item in next_steps
        if item["tool"] == "mcp_probe"
    }
    tools = {item["tool"] for item in next_steps}
    assert "tools/list" in methods
    assert "resources/list" in methods
    assert "prompts/list" in methods
    assert "http_request" in tools
    assert "whatweb" in tools


def test_mcp_probe_self_correct_adds_tools_call_from_candidate():
    planner = AdaptivePlannerSelfCorrection()
    step = {
        "tool": "mcp_probe",
        "target": "http://example.com/mcp",
        "params": {"jsonrpc_method": "tools/list", "payload": "{}"},
    }
    result = {"exit_code": 0}
    observations = [
        {
            "type": "service",
            "value": 'tool_call_candidate:{"name":"get_document","arguments":{"document_id":"company_policy"}}',
            "confidence": 0.7,
        }
    ]

    next_steps = planner.self_correct(
        step=step,
        result=result,
        observations=observations,
        profile="safe",
        completed_tools=set(),
        pending_tools=set(),
        instruction="mcp exposed",
        scan_mode="deep",
    )

    mcp_steps = [item for item in next_steps if item["tool"] == "mcp_probe"]
    assert any(
        item["params"].get("jsonrpc_method") == "tools/call"
        and item["params"]["payload"].find("company_policy") != -1
        for item in mcp_steps
    )
