import json
import os
from pathlib import Path

from sage.app.tui import _append_input
from sage.app.tui import _artifact_key
from sage.app.tui import _chat_lines
from sage.app.tui import _clamp_chat_scroll
from sage.app.tui import _classify_target
from sage.app.tui import _contains_hangul
from sage.app.tui import _display_width
from sage.app.tui import _live_summary_title
from sage.app.tui import _finding_lines
from sage.app.tui import _load_artifacts
from sage.app.tui import _looks_like_mcp_target
from sage.app.tui import _select_artifact_dir
from sage.app.tui import _short_target
from sage.app.tui import _should_use_mcp_audit
from sage.app.tui import _summarize_planner_rationale
from sage.app.tui import _verification_lines
from sage.app.tui import _truncate_display_width
from sage.app.tui import _wrap_display_text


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


def test_select_artifact_dir_prefers_newer_mcp_audit(monkeypatch, tmp_path: Path):
    target_root = tmp_path / "artifacts" / "http_example.com_mcp"
    latest = target_root / "latest"
    latest.mkdir(parents=True)
    (latest / "runlog.json").write_text("[]", encoding="utf-8")
    mcp_latest = target_root / "latest-mcp-audit"
    mcp_latest.mkdir(parents=True)
    (mcp_latest / "runlog.json").write_text("[]", encoding="utf-8")
    os.utime(latest, (1, 1))
    os.utime(mcp_latest, (2, 2))

    monkeypatch.setattr("sage.app.tui._target_root_dir", lambda target: target_root)

    selected, mode = _select_artifact_dir("http://example.com/mcp")

    assert selected == mcp_latest
    assert mode == "mcp"


def test_load_artifacts_uses_mcp_report_as_summary_fallback(monkeypatch, tmp_path: Path):
    target_root = tmp_path / "artifacts" / "http_example.com_mcp"
    mcp_latest = target_root / "latest-mcp-audit"
    mcp_latest.mkdir(parents=True)
    (mcp_latest / "mcp_audit.md").write_text("# SAGE MCP Audit\n\n## Summary", encoding="utf-8")
    (mcp_latest / "runlog.json").write_text("[]", encoding="utf-8")
    (mcp_latest / "snapshot.json").write_text(json.dumps({"status": "completed"}), encoding="utf-8")
    (mcp_latest / "verification.json").write_text(json.dumps({"final_score": 88}), encoding="utf-8")

    monkeypatch.setattr("sage.app.tui._target_root_dir", lambda target: target_root)

    artifacts = _load_artifacts("http://example.com/mcp")

    assert artifacts["artifact_mode"] == "mcp"
    assert "# SAGE MCP Audit" in artifacts["summary"]
    assert artifacts["snapshot"]["status"] == "completed"
    assert artifacts["verification"]["final_score"] == 88


def test_looks_like_mcp_target_matches_remote_mcp_paths():
    assert _looks_like_mcp_target("http://127.0.0.1:3304/mcp") is True
    assert _looks_like_mcp_target("https://demo.example.com/remote-mcp") is True
    assert _looks_like_mcp_target("http://example.com/login") is False


def test_should_use_mcp_audit_prefers_protocol_detection(monkeypatch):
    class _Result:
        is_mcp = True

    monkeypatch.setattr("sage.app.tui.detect_mcp_endpoint", lambda target, timeout_sec=2: _Result())

    assert _should_use_mcp_audit("http://example.com/api", "web") is True


def test_should_use_mcp_audit_falls_back_to_path_hint(monkeypatch):
    class _Result:
        is_mcp = False

    monkeypatch.setattr("sage.app.tui.detect_mcp_endpoint", lambda target, timeout_sec=2: _Result())

    assert _should_use_mcp_audit("http://example.com/remote-mcp", "web") is True
    assert _should_use_mcp_audit("http://example.com/login", "web") is False


def test_wrap_display_text_handles_hangul_width():
    wrapped = _wrap_display_text("메서드에 대한 취약점 분석 결과를 출력합니다", 12)

    assert len(wrapped) >= 2
    assert all(_display_width(line) <= 12 for line in wrapped)


def test_chat_lines_preserve_hangul_within_display_width():
    history = [{"role": "assistant", "content": "메서드에 대한 취약점 분석 결과를 출력합니다"}]

    lines = _chat_lines(history, width=14, height=10, scroll_offset=0)

    assert lines
    assert all(_display_width(_truncate_display_width(line, 14)) <= 14 for line in lines)


def test_verification_lines_prefer_verification_over_runlog_summary():
    lines = _verification_lines(
        verification={"verdict": "pass", "final_score": 88, "judge_mode": "llm"},
        summary="# RunLog Summary\n- total_steps: 8",
        width=40,
        height=10,
    )
    text = "\n".join(lines)

    assert "verdict: pass" in text
    assert "final_score: 88" in text
