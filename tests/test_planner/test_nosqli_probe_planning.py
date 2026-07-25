from __future__ import annotations

import json

from sage.core.planner import AdaptivePlannerSelfCorrection


def _probes(next_steps):
    return [step for step in next_steps if step.get("tool") == "nosqli_probe"]


def _run(profile: str, observations: list[dict] | None = None):
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    return planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations or [{"type": "endpoint", "value": "http://example.com/users?name=guest", "confidence": 0.8}],
        profile=profile,
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )


def test_exploit_profile_generates_nosqli_probe():
    probes = _probes(_run("exploit"))
    assert probes and probes[0]["params"]["param"] == "name"


def test_normal_profile_does_not_generate_nosqli_probe():
    assert _probes(_run("normal")) == []


def test_json_form_generates_json_operator_probe():
    observations = [
        {
            "type": "form",
            "value": json.dumps(
                {
                    "action": "http://example.com/api/search",
                    "method": "POST",
                    "enctype": "application/json",
                    "fields": ["filter"],
                }
            ),
            "confidence": 0.8,
        }
    ]
    probes = _probes(_run("exploit", observations))
    assert probes and probes[0]["params"]["location"] == "json"
    assert probes[0]["params"]["method"] == "POST"
