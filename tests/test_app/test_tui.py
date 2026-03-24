from pathlib import Path

from sage.app.tui import _append_input
from sage.app.tui import _artifact_key
from sage.app.tui import _chat_lines
from sage.app.tui import _clamp_chat_scroll
from sage.app.tui import _classify_target
from sage.app.tui import _contains_hangul
from sage.app.tui import _live_summary_title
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
