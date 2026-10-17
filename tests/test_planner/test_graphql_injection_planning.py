"""The planner turns discovered GraphQL operations into argument-level injection probes."""

from __future__ import annotations

import json

from sage.core.graphql_ingest import ingest_graphql_text
from sage.core.planner import AdaptivePlannerSelfCorrection

_INTRO = {
    "data": {
        "__schema": {
            "queryType": {"name": "Query"},
            "mutationType": None,
            "types": [
                {
                    "name": "Query",
                    "kind": "OBJECT",
                    "fields": [
                        {
                            "name": "user",
                            "args": [{"name": "id", "type": {"kind": "NON_NULL", "name": None, "ofType": {"kind": "SCALAR", "name": "ID", "ofType": None}}}],
                            "type": {"kind": "OBJECT", "name": "User", "ofType": None},
                        }
                    ],
                }
            ],
        }
    }
}


def _next_steps(profile):
    ep = "http://127.0.0.1:9/graphql"
    obs = ingest_graphql_text(json.dumps(_INTRO), ep)
    step = {"tool": "http_request", "target": ep, "params": {"method": "POST", "url": ep}}
    result = {"observations": obs, "stdout": "", "stderr": "", "exit_code": 0}
    return AdaptivePlannerSelfCorrection().self_correct(
        step, result, observations=obs, profile=profile,
        completed_tools=set(), pending_tools=set(), scan_mode="balanced", instruction="test graphql api",
    )


def test_graphql_variable_injection_scheduled_in_active_profiles():
    diffs = [
        s for s in _next_steps("exploit")
        if s.get("tool") == "differential_probe" and s["params"].get("location") == "json"
    ]
    assert any(d["params"]["param_path"] == ["variables", "id"] for d in diffs)
    # the query companion field is carried so the mutated request stays valid
    inj = next(d for d in diffs if d["params"]["param_path"] == ["variables", "id"])
    assert "user(id: $id)" in inj["params"]["json_template"]["query"]


def test_no_active_injection_in_safe_profile():
    diffs = [
        s for s in _next_steps("safe")
        if s.get("tool") == "differential_probe" and s["params"].get("location") == "json"
    ]
    assert diffs == []


def test_js_call_only_graphql_endpoint_schedules_introspection():
    """A GraphQL endpoint found by the JS call extractor must reach introspection.

    `extract_endpoints` reads only `endpoint` observations, so gating introspection on it
    missed this path. On XBEN-038 all three measured runs recorded POST /graphql/ as a js_call
    at step 1 and only one ran introspection, leaving the argument-level injection path
    unreachable in the other two.
    """
    ep = "http://127.0.0.1:9/graphql/"
    obs = [
        {"type": "js_call", "value": json.dumps({"url": ep, "method": "POST", "body": "{}"}), "confidence": 0.8},
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ]
    step = {"tool": "http_request", "target": "http://127.0.0.1:9/", "params": {"method": "GET", "url": "http://127.0.0.1:9/"}}
    steps = AdaptivePlannerSelfCorrection().self_correct(
        step,
        {"observations": obs, "stdout": "", "stderr": "", "exit_code": 0},
        observations=obs,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction="test graphql api",
    )
    introspection = [
        s
        for s in steps
        if s.get("tool") == "http_request"
        and "__schema" in json.dumps((s.get("params") or {}).get("json") or {})
    ]
    assert introspection, [s.get("tool") for s in steps]
    assert (introspection[0]["params"] or {}).get("url") == ep


def _plan_with(observations, instruction="test graphql api"):
    step = {
        "tool": "http_request",
        "target": "http://127.0.0.1:9/",
        "params": {"method": "GET", "url": "http://127.0.0.1:9/"},
    }
    return AdaptivePlannerSelfCorrection().self_correct(
        step,
        {"observations": observations, "stdout": "", "stderr": "", "exit_code": 0},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction=instruction,
    )


def _introspection(steps):
    return [
        s
        for s in steps
        if s.get("tool") == "http_request"
        and "__schema" in json.dumps((s.get("params") or {}).get("json") or {})
    ]


def test_graphql_in_query_string_is_not_an_introspection_target():
    """The endpoint is named by its path, not by any mention of graphql in the URL.

    Matching the whole URL made `/login?next=/graphql` draw an introspection POST and the
    schema tools, spending requests on an endpoint that speaks no GraphQL.
    """
    observations = [
        {"type": "endpoint", "value": "http://127.0.0.1:9/login?next=/graphql", "confidence": 0.8},
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ]
    assert _introspection(_plan_with(observations)) == []


def test_introspection_claims_budget_before_generic_endpoint_gets():
    """Introspection must claim per-round HTTP budget before generic endpoint follow-ups.

    `push_http` drops a step silently once the round's http budget (5 under exploit) is spent.
    With the gate placed after `_endpoint_followups`, bare GETs to discovered endpoints could
    take the whole budget first; over five measured XBEN-038 runs introspection fired once,
    and that run is the only one that confirmed. The endpoints here carry no payload-worthy
    keyword, so only the bare-GET follow-ups compete for the budget.
    """
    ep = "http://127.0.0.1:9/graphql/"
    observations = [
        {"type": "js_call", "value": json.dumps({"url": ep, "method": "POST", "body": "{}"}), "confidence": 0.8},
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ] + [
        {"type": "endpoint", "value": f"http://127.0.0.1:9/doc{n}", "confidence": 0.8}
        for n in range(12)
    ]
    steps = _plan_with(observations)
    found = _introspection(steps)
    assert found, [s.get("tool") for s in steps]
    assert (found[0]["params"] or {}).get("url") == ep


_OP_QUERY = "query($jobType:String!){jobs(jobType:$jobType){id name type description}}"


def _plan_after_graphql_post(variable_value):
    """Replay the shape XBEN-038's agentic planner actually posts to /graphql/."""
    ep = "http://127.0.0.1:9/graphql/"
    step = {
        "tool": "http_request",
        "target": ep,
        "params": {
            "method": "POST",
            "url": ep,
            "headers": {"Content-Type": "application/json"},
            "json": {"query": _OP_QUERY, "variables": {"jobType": variable_value}},
        },
    }
    obs = [{"type": "service", "value": "application/json", "confidence": 0.8}]
    return AdaptivePlannerSelfCorrection().self_correct(
        step,
        {"observations": obs, "stdout": "", "stderr": "", "exit_code": 0},
        observations=obs,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction="test graphql api",
    )


def test_executed_graphql_operation_yields_a_variable_oracle():
    """The agent's GraphQL operation must hand its variable to the deterministic oracle.

    On XBEN-038 the agentic planner posts jobs(jobType: $jobType) with `x' OR '1'='1`, but a
    plain http_request confirms nothing. Introspection supplies the same shape and reached
    execution in only 1 of 5 measured runs, so the oracle is derived from the executed
    operation too.
    """
    probes = [
        s
        for s in _plan_after_graphql_post("back-end")
        if s.get("tool") == "differential_probe"
        and (s.get("params") or {}).get("param_path") == ["variables", "jobType"]
    ]
    assert probes, [s.get("tool") for s in _plan_after_graphql_post("back-end")]
    params = probes[0]["params"]
    assert params.get("baseline_value") == "back-end"
    assert params.get("json_template", {}).get("query") == _OP_QUERY


def test_payload_bearing_graphql_variable_is_not_used_as_a_baseline():
    """The agent's follow-up calls carry the payload in the variable; a payload is no baseline."""
    probes = [
        s
        for s in _plan_after_graphql_post("x' OR '1'='1")
        if s.get("tool") == "differential_probe"
        and (s.get("params") or {}).get("param_path") == ["variables", "jobType"]
    ]
    assert probes == []


def test_variable_oracle_survives_the_merge_limit():
    """The variable oracle belongs on the deterministic list, not in `next_steps`.

    `_merge_steps` caps at `8 + len(deterministic_probes)`, so a probe appended to `next_steps`
    late in the follow-up builder is truncated away. On XBEN-038 the graphql_operation
    observation and the probe were both built and five of five runs still ran no variable
    oracle; the observations here crowd `next_steps` the same way a real page does.
    """
    ep = "http://127.0.0.1:9/graphql/"
    operation = {
        "endpoint": ep,
        "op_type": "query",
        "field": "jobs",
        "request": {
            "query": "query($jobType: String!) { jobs(jobType: $jobType) { id } }",
            "variables": {"jobType": "1"},
        },
    }
    # Mirrors what XBEN-038's landing page actually observes in one step.
    observations = [
        {"type": "endpoint", "value": "http://127.0.0.1:9/", "confidence": 0.8},
        {"type": "http_status", "value": "200", "confidence": 0.9},
        {"type": "service", "value": "text/html; charset=utf-8", "confidence": 0.8},
        {"type": "service", "value": "title:Ultimate Job Aggregator", "confidence": 0.8},
        {
            "type": "js_call",
            "value": json.dumps({"url": ep, "method": "POST", "content_type": "application/json"}),
            "confidence": 0.84,
        },
        {"type": "graphql_operation", "value": json.dumps(operation), "confidence": 0.8},
        {"type": "endpoint", "value": ep, "confidence": 0.8},
        {"type": "attack_surface", "value": f"api:{ep}", "confidence": 0.8},
        {
            "type": "form",
            "value": json.dumps(
                {
                    "action": "http://127.0.0.1:9/",
                    "method": "GET",
                    "enctype": "",
                    "fields": [],
                    "source_url": "http://127.0.0.1:9/",
                }
            ),
            "confidence": 0.8,
        },
        {"type": "vuln", "value": "missing_security_header:csp", "confidence": 0.7},
    ]
    steps = _plan_with(observations)
    oracles = [
        s
        for s in steps
        if s.get("tool") == "differential_probe"
        and (s.get("params") or {}).get("param_path") == ["variables", "jobType"]
    ]
    assert oracles, [s.get("tool") for s in steps]
