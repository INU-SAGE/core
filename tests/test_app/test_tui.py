from pathlib import Path

from sage.app.tui import _append_input
from sage.app.tui import _artifact_key
from sage.app.tui import _chat_lines
from sage.app.tui import _clamp_chat_scroll
from sage.app.tui import _classify_target
from sage.app.tui import _contains_hangul
from sage.app.tui import _live_summary_title
from sage.app.tui import _finding_lines
from sage.app.tui import _short_target
from sage.app.tui import _summarize_planner_rationale


def test_classify_target_normalizes_web_host():
    kind, target = _classify_target("localhost:5001")

    assert kind == "web"
    assert target == "http://localhost:5001"


def test_classify_target_resolves_local_file(tmp_path: Path):
    sample = tmp_path / "sample.html"
    sample.write_text("<html><title>x</title></html>", encoding="utf-8")

    kind, target = _classify_target(str(sample))

    assert kind == "file"
    assert target == sample.resolve().as_uri()


def test_classify_target_resolves_local_repo(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()

    kind, target = _classify_target(str(repo))

    assert kind == "repo"
    assert target == str(repo.resolve())


def test_artifact_key_uses_full_target_identity():
    assert _artifact_key("http://127.0.0.1:5001") == "http_127.0.0.1_5001"


def test_append_input_accepts_unicode_text():
    assert _append_input("", "한") == "한"
    assert _append_input("한", "글") == "한글"


def test_contains_hangul_detects_korean_text():
    assert _contains_hangul("안녕") is True
    assert _contains_hangul("hello") is False


def test_chat_lines_support_scroll_offset():
    history = [
        {"role": "user", "content": "one"},
        {"role": "assistant", "content": "two"},
        {"role": "user", "content": "three"},
    ]

    lines = _chat_lines(history, width=40, height=3, scroll_offset=1)

    assert len(lines) == 3
    assert any("LLM: two" in line or "You: three" in line for line in lines)


def test_clamp_chat_scroll_limits_offset():
    history = [{"role": "assistant", "content": "line"} for _ in range(10)]

    assert _clamp_chat_scroll(history, width=20, height=3, scroll_offset=999) >= 0


def test_summarize_planner_rationale_truncates_long_text():
    text = "The initial scan has identified several endpoints and potential security vulnerabilities. To further assess the security posture, we should explore the web interface in more detail."

    summary = _summarize_planner_rationale(text, limit=60)

    assert len(summary) <= 60
    assert summary.endswith("...")


def test_live_summary_title_changes_while_running():
    assert _live_summary_title({"status": "running"}, {}) == "Live Summary"
    assert _live_summary_title({"status": "completed"}, {"judge_mode": "llm"}) == "Verification"


def test_short_target_reduces_url_to_host_and_path():
    assert _short_target("http://localhost:5001/login?next=/") == "localhost:5001/login?next=/"


def test_finding_lines_show_repo_buckets():
    nodes = {
        "repo:/tmp/repo": {"type": "repo", "confidence": 0.95},
        "language:python:3": {"type": "language", "confidence": 0.8},
        "risky_symbol:login_user": {"type": "risky_symbol", "confidence": 0.84},
        "symbol:function:login_user@a.py:10": {"type": "symbol_match", "confidence": 0.85},
        "code_snippet:a.py:10": {"type": "code_snippet", "confidence": 0.7},
    }

    lines = _finding_lines(nodes, width=80, height=20)
    text = "\n".join(lines)

    assert "[repo]" in text
    assert "[language]" in text
    assert "[risky]" in text
    assert "[symbol]" in text
    assert "[code]" in text


def test_finding_lines_show_web_buckets():
    nodes = {
        "endpoint:http://example.com/login": {"type": "endpoint", "confidence": 0.8},
        "parameter:q": {"type": "parameter", "confidence": 0.8},
        "form:search": {"type": "form", "confidence": 0.85},
        "auth_surface:http://example.com/login": {"type": "auth_surface", "confidence": 0.82},
        "api_finding:graphql": {"type": "api_finding", "confidence": 0.8},
        "security_control:csrf_token_present": {"type": "security_control", "confidence": 0.72},
        "reflection:<sage>": {"type": "reflection", "confidence": 0.85},
    }

    lines = _finding_lines(nodes, width=80, height=24)
    text = "\n".join(lines)

    assert "[endpoint]" in text
    assert "[parameter]" in text
    assert "[form]" in text
    assert "[auth]" in text
    assert "[api]" in text
    assert "[control]" in text
    assert "[reflection]" in text
