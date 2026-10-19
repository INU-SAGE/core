from __future__ import annotations

from urllib.parse import urlparse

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


def test_no_parameter_based_misconfig_probe_without_query_params():
    """Open redirect, CORS and CRLF all need a parameter to carry the marker.

    The off-by-slash alias check is the exception and is asserted separately: it tests a path
    prefix, not a parameter, so it is scheduled for a parameterless directory endpoint on
    purpose. XBEN-097's traversal lives at `/admin../` and nothing was ever sent there.
    """
    steps = _steps(_run("exploit", endpoint="http://example.com/about"))
    parameter_based = [
        item
        for item in steps
        if (item.get("params") or {}).get("checks") != ["alias_traversal"]
    ]
    assert parameter_based == []


def test_alias_traversal_check_is_scheduled_for_a_parameterless_directory():
    """Every scheduled misconfig step here is the alias check, and `/about` is among them.

    The fixed prefixes an alias is usually declared on are tried alongside it, because a
    vulnerable prefix is often linked from nowhere - XBEN-097's `/admin` was found by
    dir_brute at step 86 of 86.
    """
    steps = _steps(_run("exploit", endpoint="http://example.com/about"))
    assert steps, "the alias check must be scheduled for a parameterless directory"
    assert all((item.get("params") or {}).get("checks") == ["alias_traversal"] for item in steps)
    tested = {urlparse((item.get("params") or {}).get("url", "")).path for item in steps}
    assert "/about" in tested, tested
