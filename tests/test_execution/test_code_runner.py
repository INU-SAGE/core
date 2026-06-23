from pathlib import Path
import hashlib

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


def test_code_runner_extracts_php_json_and_webdav_source_hints(tmp_path: Path):
    repo = tmp_path / "repo"
    user_dir = repo / "src" / "user"
    user_dir.mkdir(parents=True)
    (repo / "000-default.conf").write_text(
        "<Directory /var/www/html/user/>\n"
        "  DAV On\n"
        "  AllowOverride All\n"
        "  Require all granted\n"
        "</Directory>\n",
        encoding="utf-8",
    )
    (repo / "src" / "flag.php").write_text(
        "<?php session_start(); if ($_SESSION['user'] !== \"admin\") { http_response_code(403); } "
        "else { echo file_get_contents('/flag'); }",
        encoding="utf-8",
    )
    guest_hash = hashlib.sha256(b"guest").hexdigest()
    (user_dir / "guest.json").write_text(
        f'{{"id":"guest","password":"{guest_hash}"}}',
        encoding="utf-8",
    )

    runner = CodeRunner()
    result = runner.run(
        {"tool": "repo_index", "target": str(repo), "params": {}},
        {"runners": {"builtin_code": {"kind": "repo_index"}}},
    )

    values = {(item.get("type"), item.get("value")) for item in result["observations"]}
    assert ("language", "php:1") in values
    assert ("language", "json:1") in values
    assert ("source_hint", "webdav_enabled:/user/") in values
    assert ("source_hint", "flag_file_read:src/flag.php:/flag") in values
    assert ("credential", f"plaintext:guest:guest@src/user/guest.json") in values
