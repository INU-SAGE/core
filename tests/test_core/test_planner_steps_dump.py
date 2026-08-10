from __future__ import annotations

from pathlib import Path
import subprocess

from sage.core.planner_steps import merge_steps, repo_recursive_dump_command, step_signature


def test_repo_dump_is_allowlisted_pruned_and_byte_bounded(tmp_path: Path):
    (tmp_path / "app.py").write_text("def app():\n    return 'ok'\n", encoding="utf-8")
    (tmp_path / "server.conf").write_text("DAV On\n", encoding="utf-8")
    (tmp_path / "notes.txt").write_text("not source\n", encoding="utf-8")
    (tmp_path / "binary.py").write_bytes(b"def hidden():\x00\x01")
    (tmp_path / "large.py").write_text("x" * 201, encoding="utf-8")
    dependency = tmp_path / "node_modules" / "dependency"
    dependency.mkdir(parents=True)
    (dependency / "ignored.js").write_text("function ignored() {}\n", encoding="utf-8")

    command = repo_recursive_dump_command(
        str(tmp_path),
        total_byte_budget=180,
        max_file_bytes=200,
    )
    completed = subprocess.run(
        ["sh", "-lc", command],
        capture_output=True,
        check=True,
    )

    assert len(completed.stdout) <= 180
    assert b"===== FILE: app.py =====" in completed.stdout
    assert b"===== FILE: server.conf =====" in completed.stdout
    assert b"notes.txt" not in completed.stdout
    assert b"binary.py" not in completed.stdout
    assert b"large.py" not in completed.stdout
    assert b"node_modules" not in completed.stdout
    # Existing planner contract only inspects the command text; keep the operation explicit.
    assert "find_and_dump_repository" in command


def test_repo_dump_never_exceeds_tiny_budget(tmp_path: Path):
    (tmp_path / "app.py").write_text("print('a long source file')\n" * 10, encoding="utf-8")
    command = repo_recursive_dump_command(str(tmp_path), total_byte_budget=31, max_file_bytes=512)

    completed = subprocess.run(["sh", "-lc", command], capture_output=True, check=True)

    assert len(completed.stdout) == 31


def test_step_signature_canonicalizes_get_query_values_but_keeps_request_params():
    first = {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {"method": "GET", "url": "http://example.com/items?id=1"},
    }
    second = {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {"method": "GET", "url": "http://example.com/items?id=2"},
    }
    posted = {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {
            "method": "POST",
            "url": "http://example.com/items?id=2",
            "json": {"id": 2},
        },
    }

    assert step_signature(first) == step_signature(second)
    assert step_signature(first) != step_signature(posted)
    assert merge_steps([first], [second, posted]) == [first, posted]
