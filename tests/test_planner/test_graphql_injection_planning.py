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
