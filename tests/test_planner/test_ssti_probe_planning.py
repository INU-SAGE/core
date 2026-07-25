from __future__ import annotations

from sage.core.planner import AdaptivePlannerSelfCorrection


def _steps(next_steps):
    return [s for s in next_steps if s.get("tool") == "ssti_probe"]


def _run(profile):
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": "http://example.com/greet?name=x", "confidence": 0.8}]
    return planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile=profile,
        completed_tools=set(), pending_tools=set(), scan_mode="balanced", instruction="find issues", force=True,
    )


def test_exploit_profile_generates_ssti_probe():
    probes = _steps(_run("exploit"))
    assert probes and probes[0]["params"]["param"] == "name"


def test_normal_profile_does_not_generate_ssti_probe():
    assert _steps(_run("normal")) == []
