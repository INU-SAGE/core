from sage.core.planner import AdaptivePlannerSelfCorrection


def test_bootstrap_plan_has_steps():
    planner = AdaptivePlannerSelfCorrection()
    plan = planner.bootstrap_plan("example.com")
    assert len(plan) >= 1
