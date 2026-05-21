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
