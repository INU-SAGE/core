from pathlib import Path

from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.targets import detect_target_spec


def test_detect_target_spec_for_repo(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()

    spec = detect_target_spec(str(repo))

    assert spec.kind == "repo"
    assert spec.normalized == str(repo.resolve())


def test_bootstrap_plan_for_repo_target(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    planner = AdaptivePlannerSelfCorrection()

    plan = planner.bootstrap_plan(str(repo))

    assert plan[0]["tool"] == "repo_index"
    assert all(step["target"] == str(repo.resolve()) for step in plan)
    assert any(step["tool"] == "symbol_search" and step["params"].get("query") == "secret" for step in plan)
