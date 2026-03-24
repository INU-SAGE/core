from sage.core.orchestrator import SAGECoreOrchestrator


def test_multi_instance_http_request_steps_have_distinct_signatures():
    orchestrator = SAGECoreOrchestrator()

    step_a = {"tool": "http_request", "target": "http://example.com/login", "params": {"method": "GET", "url": "http://example.com/login"}}
    step_b = {"tool": "http_request", "target": "http://example.com/graphql", "params": {"method": "GET", "url": "http://example.com/graphql"}}

    assert orchestrator._step_signature(step_a) != orchestrator._step_signature(step_b)


def test_form_submit_and_browser_visit_are_multi_instance():
    orchestrator = SAGECoreOrchestrator()

    assert orchestrator._is_multi_instance_tool("http_request") is True
    assert orchestrator._is_multi_instance_tool("form_submit") is True
    assert orchestrator._is_multi_instance_tool("browser_visit") is True
    assert orchestrator._is_multi_instance_tool("whatweb") is False
