from pathlib import Path

from sage.execution.code_runner import CodeRunner


def test_code_runner_indexes_repo(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "app.py").write_text(
        "class Service:\n"
        "    pass\n\n"
        "def login_user(name: str) -> str:\n"
        "    return name\n",
        encoding="utf-8",
    )

    runner = CodeRunner()
    result = runner.run(
        {"tool": "repo_index", "target": str(repo), "params": {}},
        {"runners": {"builtin_code": {"kind": "repo_index"}}},
    )

    assert result["exit_code"] == 0
    assert any(item.get("type") == "repo" for item in result["observations"])
    assert any(item.get("type") == "symbol" for item in result["observations"])
    assert any(item.get("type") == "risky_symbol" for item in result["observations"])


def test_code_runner_searches_symbols(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "handlers.py").write_text(
        "def authenticate_user(username: str) -> bool:\n"
        "    return bool(username)\n",
        encoding="utf-8",
    )

    runner = CodeRunner()
    runner.run(
        {"tool": "repo_index", "target": str(repo), "params": {}},
        {"runners": {"builtin_code": {"kind": "repo_index"}}},
    )
    result = runner.run(
        {"tool": "symbol_search", "target": str(repo), "params": {"query": "auth"}},
        {"runners": {"builtin_code": {"kind": "symbol_search"}}},
    )

    assert result["exit_code"] == 0
    assert any(item.get("type") == "symbol_match" for item in result["observations"])
    assert any(item.get("type") == "code_snippet" for item in result["observations"])
    assert any(item.get("type") == "risky_symbol" for item in result["observations"])
