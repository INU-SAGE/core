from __future__ import annotations

from sage.core.planner import AdaptivePlannerSelfCorrection


def _diff_steps(next_steps):
    return [s for s in next_steps if s.get("tool") == "differential_probe"]


def test_self_correct_generates_differential_probe_for_parameterized_endpoint():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [
        {"type": "endpoint", "value": "http://example.com/item?id=5", "confidence": 0.8},
    ]

    next_steps = planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile="normal",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )

    probes = _diff_steps(next_steps)
    assert probes, "expected a differential_probe step for a parameterized endpoint"
    params = probes[0]["params"]
    assert params["param"] == "id"
    assert params["baseline_value"] == "5"
    assert "boolean" in params and params["boolean"]["true"].endswith("AND 1=1")
    assert params["boolean_variants"][0]["mode"] == "paired"
    assert params["boolean_variants"][0]["true"].endswith("AND '1'='1")
    assert params["boolean_variants"][1]["mode"] == "paired"
    assert any("'" in payload for payload in params["payloads"])


def test_quick_scan_stays_within_current_path_family():
    planner = AdaptivePlannerSelfCorrection()
    step = {
        "tool": "http_request",
        "target": "http://example.com/vulnerabilities/sqli/?id=1",
        "params": {"method": "GET", "url": "http://example.com/vulnerabilities/sqli/?id=1"},
    }
    observations = [
        {"type": "endpoint", "value": "http://example.com/vulnerabilities/sqli/?id=1"},
        {"type": "endpoint", "value": "http://example.com/vulnerabilities/fi/?page=include.php"},
        {"type": "endpoint", "value": "http://example.com/vulnerabilities/authbypass/"},
        {"type": "auth_surface", "value": "http://example.com/vulnerabilities/authbypass/"},
        {"type": "reflection", "value": "SAGE_REFLECT_7x7"},
    ]
    steps = planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction="confirm SQL injection",
        force=True,
    )
    targets = [str(item.get("target", "")) for item in steps]
    assert any("/vulnerabilities/sqli/" in target for target in targets)
    assert all("/vulnerabilities/fi/" not in target for target in targets)
    assert all("/vulnerabilities/authbypass/" not in target for target in targets)
    assert all(target != "http://example.com/" for target in targets)


def test_safe_profile_does_not_generate_differential_probe():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [
        {"type": "endpoint", "value": "http://example.com/item?id=5", "confidence": 0.8},
    ]

    next_steps = planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile="safe",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )

    assert _diff_steps(next_steps) == []


def test_differential_probes_cover_all_params_and_form_fields():
    import json

    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    form = json.dumps({"action": "http://example.com/login", "method": "POST", "fields": ["user", "pw"], "source_url": "http://example.com/"})
    observations = [
        {"type": "endpoint", "value": "http://example.com/item?id=1&cat=x", "confidence": 0.8},
        {"type": "form", "value": form, "confidence": 0.85},
    ]
    next_steps = planner.self_correct(
        step=step, result={"exit_code": 0}, observations=observations, profile="exploit",
        completed_tools=set(), pending_tools=set(), scan_mode="balanced", instruction="find issues", force=True,
    )
    probes = _diff_steps(next_steps)
    points = {(p["params"]["param"], p["params"]["location"]) for p in probes}
    # both query params AND both POST body fields are probed, not just the first query param
    assert {("id", "query"), ("cat", "query"), ("user", "data"), ("pw", "data")} <= points


def test_no_differential_probe_without_query_params():
    planner = AdaptivePlannerSelfCorrection()
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/"}}
    observations = [
        {"type": "endpoint", "value": "http://example.com/about", "confidence": 0.8},
    ]

    next_steps = planner.self_correct(
        step=step,
        result={"exit_code": 0},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find issues",
        force=True,
    )

    assert _diff_steps(next_steps) == []
