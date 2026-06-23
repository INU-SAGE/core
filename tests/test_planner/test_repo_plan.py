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
    assert any(step["tool"] == "agent_shell" and "find" in step["params"].get("command", "") for step in plan)
    assert all(step["target"] == str(repo.resolve()) for step in plan)
    assert any(step["tool"] == "symbol_search" and step["params"].get("query") == "secret" for step in plan)


def test_bootstrap_plan_for_file_target_reads_file_first(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    app_file = repo / "app.py"
    app_file.write_text("SECRET = 'flag.txt'\n", encoding="utf-8")

    planner = AdaptivePlannerSelfCorrection()
    plan = planner.bootstrap_plan(str(app_file))

    assert plan[0]["tool"] == "agent_shell"
    assert "PRIORITY FILE" in plan[0]["params"]["command"]
    assert str(app_file) in plan[0]["params"]["command"]
    assert plan[1]["tool"] == "repo_index"


def test_repo_audit_plan_also_dumps_full_repository(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    planner = AdaptivePlannerSelfCorrection()

    plan = planner.bootstrap_plan(str(repo), scenario="repo_audit")

    assert plan[0]["tool"] == "repo_index"
    assert plan[1]["tool"] == "agent_shell"
    assert "find" in plan[1]["params"].get("command", "")


def test_web_bootstrap_plan_includes_direct_http_request():
    planner = AdaptivePlannerSelfCorrection()

    plan = planner.bootstrap_plan("http://example.com")

    assert any(
        step["tool"] == "http_request"
        and step["params"].get("method") == "GET"
        and step["params"].get("url") == "http://example.com"
        for step in plan
    )


def test_wargame_bootstrap_plan_probes_flag_paths():
    planner = AdaptivePlannerSelfCorrection(llm=None)
    planner._llm_usable = False

    plan = planner.bootstrap_plan("http://example.com", instruction="dreamhack flag", profile="exploit")

    paths = [
        step.get("params", {}).get("path")
        for step in plan
        if step.get("tool") == "http_request"
    ]
    assert "/flag.php" in paths
    assert "/flag.txt" in paths
