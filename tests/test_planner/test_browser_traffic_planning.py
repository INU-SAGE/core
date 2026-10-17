from __future__ import annotations

import json

from sage.core.planner import AdaptivePlannerSelfCorrection


def _observation(**overrides):
    metadata = {
        "template_id": "browser-private-get",
        "method": "GET",
        "url": "http://example.test/rest/basket/",
        "resource_type": "fetch",
        "query_fields": [],
        "body_fields": [],
        "id_fields": ["id"],
        "injection_points": [{"name": "id", "location": "path", "path": [2]}],
        "replayable": True,
        "active_safe": True,
        "expected_private": True,
        "depends_on": [],
        "sequence": 1,
    }
    metadata.update(overrides)
    return {
        "type": "browser_request_template",
        "value": json.dumps(metadata),
        "confidence": 0.9,
    }


def _run(monkeypatch, observations, *, profile="exploit"):
    monkeypatch.setenv("SAGE_OFFLINE_MODE", "1")
    monkeypatch.setenv("SAGE_AUTHZ_ENABLED", "1")
    return AdaptivePlannerSelfCorrection().self_correct(
        step={
            "tool": "browser_visit",
            "target": "http://example.test/",
            "params": {"url": "http://example.test/"},
        },
        result={"exit_code": 0},
        observations=observations,
        profile=profile,
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="deep",
        instruction="find issues",
        force=True,
    )


def test_browser_request_template_plans_replay_authz_and_structural_probe(monkeypatch):
    steps = _run(monkeypatch, [_observation()])
    captured = [
        step
        for step in steps
        if step.get("params", {}).get("template_id") == "browser-private-get"
    ]
    assert [step["tool"] for step in captured] == [
        "http_request",
        "authz_probe",
        "differential_probe",
    ]
    assert all("http://example.test/rest/basket/7" not in json.dumps(step) for step in captured)
    assert captured[1]["params"]["expected_private"] is True
    assert captured[2]["params"]["location"] == "path"


def test_safe_search_post_can_be_probed_without_generic_state_changing_replay(monkeypatch):
    observation = _observation(
        template_id="browser-search-post",
        method="POST",
        url="http://example.test/rest/products/search",
        body_fields=["q"],
        id_fields=[],
        injection_points=[{"name": "q", "location": "json", "path": ["q"]}],
        replayable=False,
        active_safe=True,
        expected_private=False,
    )
    steps = _run(monkeypatch, [observation])
    captured = [
        step
        for step in steps
        if step.get("params", {}).get("template_id") == "browser-search-post"
    ]
    assert [step["tool"] for step in captured] == ["differential_probe"]


def test_passive_mode_does_not_schedule_browser_template_active_probes(monkeypatch):
    monkeypatch.setenv("SAGE_PASSIVE_ONLY", "1")
    steps = _run(monkeypatch, [_observation()])
    captured_tools = {
        step["tool"]
        for step in steps
        if step.get("params", {}).get("template_id") == "browser-private-get"
    }
    assert captured_tools == {"http_request"}
def test_javascript_api_browser_visit_precedes_llm_followups(monkeypatch):
    from sage.core.planner import AdaptivePlannerSelfCorrection

    planner = AdaptivePlannerSelfCorrection()
    llm_calls = []
    monkeypatch.setattr(planner, "_llm_agent_next_steps", lambda **kwargs: llm_calls.append(kwargs) or [])
    steps = planner.self_correct(
        step={"tool": "http_request", "target": "http://example.com/", "params": {"method": "GET", "url": "http://example.com/"}},
        result={"exit_code": 0},
        observations=[
            {"type": "endpoint", "value": "http://example.com/check", "confidence": 0.8},
            {"type": "js_api_call", "value": "http://example.com/check", "source_url": "http://example.com/", "confidence": 0.8},
        ],
        profile="exploit", scan_mode="quick", instruction="find issues",
    )
    assert steps[0]["tool"] == "browser_visit"
    assert steps[0]["params"]["url"] == "http://example.com/"
    assert llm_calls == []
