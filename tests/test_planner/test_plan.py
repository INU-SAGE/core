from sage.core.planner import AdaptivePlannerSelfCorrection


def test_bootstrap_plan_has_steps():
    planner = AdaptivePlannerSelfCorrection()
    plan = planner.bootstrap_plan("example.com")
    assert len(plan) >= 1


def test_bootstrap_plan_skips_naabu_for_local_web_targets():
    planner = AdaptivePlannerSelfCorrection()

    plan = planner.bootstrap_plan("http://localhost:5001")

    assert all(step.get("tool") != "naabu" for step in plan)


def test_bootstrap_plan_defers_http_request_until_liveness_is_observed():
    planner = AdaptivePlannerSelfCorrection()

    plan = planner.bootstrap_plan("http://localhost:5001")

    assert any(step.get("tool") == "http_request" for step in plan)


def test_bootstrap_plan_skips_naabu_for_explicit_port_in_exploit_mode():
    planner = AdaptivePlannerSelfCorrection()

    plan = planner.bootstrap_plan(
        "http://example.com:11277",
        profile="exploit",
        instruction="Context-derived hypothesis: use the local codebase as the primary guide.",
    )

    assert all(step.get("tool") != "naabu" for step in plan)
    assert all(step.get("tool") != "subfinder" for step in plan)


def _spec_paths(plan):
    return [
        step["params"].get("path")
        for step in plan
        if step.get("tool") == "http_request" and str(step.get("params", {}).get("path", "")).endswith(("api-docs", ".json"))
    ]


def test_bootstrap_plan_probes_well_known_spec_paths_for_web_targets():
    planner = AdaptivePlannerSelfCorrection()
    plan = planner.bootstrap_plan("http://localhost:5001")
    paths = _spec_paths(plan)
    assert "/openapi.json" in paths
    assert "/swagger.json" in paths


def test_quick_scan_probes_fewer_spec_paths_than_deep():
    planner = AdaptivePlannerSelfCorrection()
    quick = _spec_paths(planner.bootstrap_plan("http://localhost:5001", scan_mode="quick"))
    deep = _spec_paths(planner.bootstrap_plan("http://localhost:5001", scan_mode="deep"))
    assert 0 < len(quick) < len(deep)


def test_mcp_targets_do_not_get_spec_probes():
    planner = AdaptivePlannerSelfCorrection()
    plan = planner.bootstrap_plan("http://localhost:3304/mcp", instruction="audit this mcp server")
    # MCP audits should not be polluted with REST spec probes.
    assert "/openapi.json" not in _spec_paths(plan)
