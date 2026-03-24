from sage.core.planner import AdaptivePlannerSelfCorrection


def test_bootstrap_plan_has_steps():
    planner = AdaptivePlannerSelfCorrection()
    plan = planner.bootstrap_plan("example.com")
    assert len(plan) >= 1


def test_bootstrap_plan_skips_naabu_for_local_web_targets():
    planner = AdaptivePlannerSelfCorrection()

    plan = planner.bootstrap_plan("http://localhost:5001")

    assert all(step.get("tool") != "naabu" for step in plan)
