"""Entering a JS API with the call shape the page uses, instead of a GET to its URL.

A POST-only handler behind ``fetch('/x', {method:'POST', ...})`` used to be reached once by
GET and counted as covered, so its real surface never produced a response to reason about.
"""

from __future__ import annotations

import json

from sage.core.planner import AdaptivePlannerSelfCorrection


def _js_call(**overrides):
    spec = {
        "url": "http://example.com/check_service",
        "method": "POST",
        "content_type": "application/json",
        "body_fields": ["service_name"],
        "body_template": "",
        "body_source": "static_json",
        "source_url": "http://example.com/dashboard",
    }
    spec.update(overrides)
    return {"type": "js_call", "value": json.dumps(spec), "confidence": 0.84}


def _run(monkeypatch, observations, *, scan_mode="balanced"):
    monkeypatch.setenv("SAGE_OFFLINE_MODE", "1")
    monkeypatch.delenv("SAGE_PASSIVE_ONLY", raising=False)
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False
    return planner.self_correct(
        step={"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}},
        result={"exit_code": 0},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode=scan_mode,
        instruction="find issues",
        force=True,
    )


def _http_steps(steps, url):
    found = []
    for step in steps:
        params = step.get("params", {})
        if step.get("tool") == "http_request" and params.get("url") == url:
            found.append(params)
    return found


def test_json_api_is_entered_with_post_and_its_key_names(monkeypatch):
    steps = _run(monkeypatch, [_js_call()])
    calls = _http_steps(steps, "http://example.com/check_service")
    assert calls, "the observed POST call shape produced no request"
    posted = [call for call in calls if call.get("method") == "POST"]
    assert posted, f"expected a POST replay, got {[c.get('method') for c in calls]}"
    call = posted[0]
    assert call["headers"]["Content-Type"] == "application/json"
    assert list(call["json"]) == ["service_name"]        # key from source
    assert call["observed_call_shape"] == "static_json"  # provenance kept on the step


def test_jquery_form_call_replays_observed_post_fields(monkeypatch):
    steps = _run(monkeypatch, [_js_call(
        url="http://example.com/register",
        content_type="application/x-www-form-urlencoded",
        body_fields=["username", "password"],
        body_source="form_fields",
    )])
    posted = [call for call in _http_steps(steps, "http://example.com/register") if call.get("method") == "POST"]
    assert posted
    assert set(posted[0]["data"]) == {"username", "password"}
    assert "json" not in posted[0]


def test_xml_body_is_replayed_verbatim(monkeypatch):
    xml = '<?xml version="1.0"?><soap:Envelope><getAccount><id>1</id></getAccount></soap:Envelope>'
    steps = _run(monkeypatch, [_js_call(
        url="http://example.com/soap_service",
        content_type="application/xml",
        body_fields=[],
        body_template=xml,
        body_source="static_literal",
    )])
    posted = [
        call for call in _http_steps(steps, "http://example.com/soap_service")
        if call.get("method") == "POST"
    ]
    assert posted, "the observed SOAP call shape produced no POST"
    assert posted[0]["data"] == xml
    assert posted[0]["headers"]["Content-Type"] == "application/xml"


def test_shaped_endpoint_does_not_also_consume_budget_as_a_bare_get(monkeypatch):
    # The endpoint arrives both as a plain URL observation and as a call spec, which is what
    # the runner really emits. Only the shaped call should be sent.
    steps = _run(monkeypatch, [
        _js_call(),
        {"type": "endpoint", "value": "http://example.com/check_service", "confidence": 0.74},
    ])
    methods = {call.get("method") for call in _http_steps(steps, "http://example.com/check_service")}
    assert "POST" in methods
    assert "GET" not in methods


def test_unshaped_endpoints_still_get_their_plain_followup(monkeypatch):
    steps = _run(monkeypatch, [
        _js_call(),
        {"type": "endpoint", "value": "http://example.com/profile", "confidence": 0.74},
    ])
    methods = {call.get("method") for call in _http_steps(steps, "http://example.com/profile")}
    assert "GET" in methods


def test_dynamic_body_still_enters_the_endpoint_with_its_method(monkeypatch):
    # The body could not be resolved statically, so none is invented - but the method and
    # content type were observed, and sending them is what reveals the handler.
    steps = _run(monkeypatch, [_js_call(body_fields=[], body_source="dynamic")])
    posted = [
        call for call in _http_steps(steps, "http://example.com/check_service")
        if call.get("method") == "POST"
    ]
    assert posted
    assert "json" not in posted[0] and "data" not in posted[0]
    assert posted[0]["observed_call_shape"] == "dynamic"


def test_cross_origin_call_spec_is_ignored(monkeypatch):
    steps = _run(monkeypatch, [_js_call(url="http://elsewhere.test/check_service")])
    assert not _http_steps(steps, "http://elsewhere.test/check_service")


def test_quick_focus_keeps_a_call_the_focused_page_issues(monkeypatch):
    # The focus is a page and what it does: an API on another path, invoked by the focused
    # page, must survive. Judging the spec by its own path discarded every such API.
    steps = _run(monkeypatch, [_js_call(source_url="http://example.com/dashboard")], scan_mode="quick")
    assert _http_steps(steps, "http://example.com/check_service")


def test_xml_call_schedules_the_entity_probe(monkeypatch):
    xml = "<GetAccountInfoRequest><account_id>1</account_id></GetAccountInfoRequest>"
    steps = _run(monkeypatch, [_js_call(
        url="http://example.com/soap_service",
        content_type="application/xml",
        body_fields=[],
        body_template=xml,
        body_source="static_literal",
    )])
    probes = [step for step in steps if step.get("tool") == "xxe_probe"]
    assert probes, "an observed XML call did not schedule the entity probe"
    assert probes[0]["params"]["xml_template"] == xml
    assert probes[0]["params"]["url"] == "http://example.com/soap_service"


def test_guessed_xml_body_does_not_schedule_the_entity_probe(monkeypatch):
    # A body that was not statically resolved would make a rejection uninterpretable.
    steps = _run(monkeypatch, [_js_call(
        url="http://example.com/soap_service",
        content_type="application/xml",
        body_fields=[],
        body_template="",
        body_source="dynamic",
    )])
    assert not [step for step in steps if step.get("tool") == "xxe_probe"]
