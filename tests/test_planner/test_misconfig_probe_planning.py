from __future__ import annotations

from sage.core.planner import AdaptivePlannerSelfCorrection


def _steps(next_steps):
    return [s for s in next_steps if s.get("tool") == "misconfig_probe"]


def _run(profile, endpoint="http://example.com/go?next=/home"):
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [{"type": "endpoint", "value": endpoint, "confidence": 0.8}]
    return planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile=profile,
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )


def test_normal_profile_generates_misconfig_probe():
    probes = _steps(_run("normal"))
    assert probes
    p = probes[0]["params"]
    assert p["param"] == "next"
    assert set(p["checks"]) == {"open_redirect", "cors", "crlf", "host_header"}


def test_safe_profile_does_not_generate_misconfig_probe():
    assert _steps(_run("safe")) == []


def test_no_misconfig_probe_without_query_params():
    assert _steps(_run("exploit", endpoint="http://example.com/about")) == []
