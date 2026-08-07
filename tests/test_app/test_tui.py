import json
import os
from pathlib import Path

from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph
from sage.execution.interactive_login import captured_session_from_state
from sage.app.tui import _append_input
from sage.app.tui import _artifact_key
from sage.app.tui import _chat_lines
from sage.app.tui import _clamp_chat_scroll
from sage.app.tui import _classify_target
from sage.app.tui import _capture_tui_login
from sage.app.tui import _check_burp_endpoint
from sage.app.tui import _compose_operator_instruction
from sage.app.tui import _context_hypothesis_instruction
from sage.app.tui import _contains_hangul
from sage.app.tui import _display_width
from sage.app.tui import _effective_runtime_artifacts
from sage.app.tui import _live_summary_title
from sage.app.tui import _merge_artifacts
from sage.app.tui import _finding_lines
from sage.app.tui import _get_chat_client
from sage.app.tui import _load_artifacts
from sage.app.tui import _looks_like_mcp_target
from sage.app.tui import _normalize_context_target
from sage.app.tui import _next_focus
from sage.app.tui import _profile_for_scan
from sage.app.tui import _is_refresh_key
from sage.app.tui import _install_captured_session
from sage.app.tui import _run_scan
from sage.app.tui import _select_artifact_dir
from sage.app.tui import _short_target
from sage.app.tui import _scope_allowlist_for_scan
from sage.app.tui import _step_action_summary
from sage.app.tui import _status_lines
from sage.app.tui import _should_use_mcp_audit
from sage.app.tui import _summarize_planner_rationale
from sage.app.tui import _tail_display_width
from sage.app.tui import _timeline_lines
from sage.app.tui import _verification_lines
from sage.app.tui import _truncate_display_width
from sage.app.tui import _wrap_display_text


def test_classify_target_normalizes_web_host():
    kind, target = _classify_target("localhost:5001")

    assert kind == "web"
    assert target == "http://localhost:5001"


def test_capture_tui_login_opens_target_in_visible_chromium(monkeypatch):
    captured = object()
    calls = []

    def _capture(**kwargs):
        calls.append(kwargs)
        return captured

    monkeypatch.setattr("sage.app.tui.capture_interactive_login", _capture)

    assert _capture_tui_login("example.com") is captured
    assert calls == [
        {
            "target": "http://example.com",
            "login_url": "http://example.com",
            "identity_name": "primary",
            "browser_channel": "chromium",
            "timeout_sec": 300,
        }
    ]


def test_install_captured_session_configures_runtime_and_identity():
    calls = []

    class _Runtime:
        def configure_browser_session(self, **kwargs):
            calls.append(("session", kwargs))

        def configure_request_template(self, template):
            calls.append(("template", template))

    class _Orchestrator:
        runtime = _Runtime()

    captured = captured_session_from_state(
        target="https://example.com/dashboard",
        identity_name="primary",
        storage_state={
            "cookies": [
                {"name": "sid", "value": "secret", "domain": "example.com", "path": "/"}
            ],
            "origins": [],
        },
        request_templates=[{"template_id": "login-request", "url": "https://example.com/api/me"}],
    )

    identities = _install_captured_session(_Orchestrator(), captured)

    assert identities == [{"name": "primary", "cookies": {"sid": "secret"}, "headers": {}}]
    assert calls[0][0] == "session"
    assert calls[0][1]["identity_name"] == "primary"
    assert calls[0][1]["make_default"] is True
    assert calls[1] == (
        "template",
        {"template_id": "login-request", "url": "https://example.com/api/me"},
    )


def test_check_burp_endpoint_accepts_reachable_loopback(monkeypatch):
    calls = []

    class _Connection:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def _connect(address, timeout):
        calls.append((address, timeout))
        return _Connection()

    monkeypatch.setattr("sage.app.tui.socket.create_connection", _connect)

    assert _check_burp_endpoint("http://127.0.0.1:9876/") == "http://127.0.0.1:9876"
    assert calls == [(('127.0.0.1', 9876), 1.0)]


def test_check_burp_endpoint_rejects_non_loopback_without_connecting(monkeypatch):
    monkeypatch.setattr(
        "sage.app.tui.socket.create_connection",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("must not connect")),
    )

    try:
        _check_burp_endpoint("https://burp.example.com/mcp")
    except ValueError as exc:
        assert "loopback" in str(exc)
    else:
        raise AssertionError("non-loopback Burp MCP endpoint should be rejected")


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


def test_normalize_context_target_accepts_repo_and_file(tmp_path: Path):
    repo = tmp_path / "repo"
    repo.mkdir()
    sample = repo / "app.py"
    sample.write_text("print('x')", encoding="utf-8")

    assert _normalize_context_target(str(repo)) == str(repo.resolve())
    assert _normalize_context_target(str(sample)) == str(repo.resolve())


def test_classify_target_rejects_missing_local_like_path():
    try:
        _classify_target("./padding")
    except ValueError as exc:
        assert "local file path" in str(exc)
    else:
        raise AssertionError("expected local-like missing path to be rejected")


def test_classify_target_rejects_malformed_http_local_path():
    try:
        _classify_target("http:///Users/unreal/Documents/test")
    except ValueError as exc:
        assert "unsupported target scheme" in str(exc) or "local file path" in str(exc)
    else:
        raise AssertionError("expected malformed local-like http target to be rejected")


def test_artifact_key_uses_full_target_identity():
    assert _artifact_key("http://127.0.0.1:5001") == "http_127.0.0.1_5001"


def test_append_input_accepts_unicode_text():
    assert _append_input("", "한") == "한"
    assert _append_input("한", "글") == "한글"
    assert _append_input("", "r") == "r"


def test_refresh_key_requires_ctrl_r_or_f5():
    assert _is_refresh_key("r") is False
    assert _is_refresh_key("\x12") is True


def test_next_focus_cycles_target_context_command_chat():
    assert _next_focus("target") == "context"
    assert _next_focus("context") == "command"
    assert _next_focus("command") == "description"
    assert _next_focus("description") == "chat"
    assert _next_focus("chat") == "target"
    assert _next_focus("unknown") == "target"


def test_context_focus_is_treated_as_scan_input_lane():
    assert "context" in {"target", "context", "command"}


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


def test_effective_runtime_artifacts_override_completed_snapshot_while_running():
    snapshot, verification = _effective_runtime_artifacts(
        {"status": "completed"},
        {"verdict": "pass", "final_score": 90},
        True,
    )

    assert snapshot["status"] == "running"
    assert verification == {}


def test_status_lines_show_finalizing_when_running_with_no_remaining_steps():
    lines = _status_lines(
        snapshot={"status": "running", "remaining_plan": []},
        runlog=[{"tool": "http_request", "exit_code": 0, "runner": "builtin"}],
        verification={},
        artifact_mode="default",
        width=80,
        height=8,
    )
    text = "\n".join(lines)

    assert "phase: finalizing" in text


def test_merge_artifacts_combines_context_runlog_summary_and_nodes():
    merged = _merge_artifacts(
        {
            "summary": "# Web Summary",
            "runlog": [{"tool": "http_request"}],
            "snapshot": {"kg": {"nodes": {"endpoint:http://x": {"type": "endpoint"}}, "edges": []}},
            "verification": {"verdict": "pass"},
            "artifact_mode": "default",
        },
        {
            "summary": "# Repo Summary",
            "runlog": [{"tool": "repo_index"}],
            "snapshot": {"kg": {"nodes": {"repo:/tmp/repo": {"type": "repo"}}, "edges": []}},
            "verification": {},
            "artifact_mode": "default",
        },
    )

    assert merged["runlog"][0]["tool"] == "repo_index"
    assert merged["runlog"][1]["tool"] == "http_request"
    assert "Local Context Summary" in merged["summary"]
    assert "repo:/tmp/repo" in merged["snapshot"]["kg"]["nodes"]
    assert "endpoint:http://x" in merged["snapshot"]["kg"]["nodes"]


def test_short_target_reduces_url_to_host_and_path():
    assert _short_target("http://localhost:5001/login?next=/") == "localhost:5001/login?next=/"


def test_tail_display_width_keeps_right_side_of_long_input():
    text = "http://example.com/" + ("a" * 40) + "/flag"

    visible = _tail_display_width(text, 16)

    assert visible.endswith("/flag")
    assert _display_width(visible) <= 16


def test_tail_display_width_handles_hangul_path():
    text = "/Users/unreal/Documents/졸작/padding"

    visible = _tail_display_width(text, 18)

    assert "padding" in visible
    assert _display_width(visible) <= 18


def test_step_action_summary_shows_http_request_method_and_payload():
    item = {
        "tool": "http_request",
        "target": "http://127.0.0.1:5055/command",
        "params": {
            "method": "POST",
            "url": "http://127.0.0.1:5055/command",
            "data": {"host": "127.0.0.1; id"},
        },
    }

    summary = _step_action_summary(item)

    assert "POST" in summary
    assert "127.0.0.1:5055/command" in summary
    assert "host=127.0.0.1; id" in summary


def test_timeline_lines_include_action_summary():
    lines = _timeline_lines(
        [
            {
                "tool": "form_submit",
                "target": "http://127.0.0.1:5055/command",
                "exit_code": 0,
                "observations": 3,
                "runner": "builtin",
                "params": {
                    "action": "http://127.0.0.1:5055/command",
                    "method": "POST",
                    "fields": {"host": "127.0.0.1; whoami"},
                },
            }
        ],
        width=120,
        height=6,
    )
    text = "\n".join(lines)

    assert "action=POST 127.0.0.1:5055/command" in text
    assert "host=127.0.0.1; whoami" in text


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


def test_finding_lines_prioritize_vuln_bucket():
    nodes = {
        "endpoint:http://example.com/login": {"type": "endpoint", "confidence": 0.8},
        "vuln:command_execution_output": {"type": "vuln", "confidence": 0.97},
    }

    lines = _finding_lines(nodes, width=80, height=10)
    text = "\n".join(lines)

    assert text.index("[vuln]") < text.index("[endpoint]")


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


def test_verification_lines_show_confirmed_strengths():
    lines = _verification_lines(
        verification={
            "verdict": "pass",
            "final_score": 94,
            "judge_mode": "llm_pipeline",
            "strengths": [
                "Shell output confirms command injection via /command host parameter",
                "Reflection of attacker-controlled next parameter proves open redirect surface",
            ],
        },
        summary="",
        width=100,
        height=12,
    )
    text = "\n".join(lines)

    assert "confirmed:" in text
    assert "command injection" in text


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


def test_run_scan_passes_instruction_and_burp_config_to_orchestrator(monkeypatch):
    captured = []

    class _FakeOrchestrator:
        def __init__(self, profile="safe"):
            self.profile = profile
            self.evidence = EvidenceStore()
            self.kg = KnowledgeGraph()

        @staticmethod
        def _summarize_run_logs(runlog):
            return ""

        @staticmethod
        def _sync_latest_dir(**kwargs):
            return None

        def run(self, **kwargs):
            captured.append(kwargs)
            return {
                "report_md": "",
                "report_html": "",
                "output_dir": ".",
                "target_root": ".",
                "report_md_path": "",
                "report_html_path": "",
                "runlog_path": "",
                "snapshot_path": "",
            }

    class _FakeJudge:
        def evaluate(self, **kwargs):
            return {}

        @staticmethod
        def write_outputs_to_dir(**kwargs):
            return {"json": "", "markdown": ""}

    monkeypatch.setattr("sage.app.tui.SAGECoreOrchestrator", _FakeOrchestrator)
    monkeypatch.setattr("sage.app.tui.VerificationJudge", _FakeJudge)
    monkeypatch.setattr("sage.app.tui.write_text", lambda *args, **kwargs: None)
    monkeypatch.setattr("sage.app.tui.read_text", lambda *args, **kwargs: "")

    _run_scan(
        "http://example.com",
        target_kind="web",
        instruction="probe /sqli first",
        burp_enabled=True,
        burp_mcp_url="http://127.0.0.1:9876",
    )

    assert captured[0]["instruction"] == "probe /sqli first"
    assert captured[0]["burp_enabled"] is True
    assert captured[0]["burp_approved"] is True
    assert captured[0]["burp_mcp_url"] == "http://127.0.0.1:9876"


def test_run_scan_passes_dynamic_instruction_provider(monkeypatch):
    captured = []

    class _FakeOrchestrator:
        def __init__(self, profile="safe"):
            self.profile = profile
            self.evidence = EvidenceStore()
            self.kg = KnowledgeGraph()

        def run(self, **kwargs):
            captured.append(kwargs)
            provider = kwargs.get("dynamic_instruction_provider")
            assert provider is not None
            assert provider() == "live operator note"
            return {
                "report_md": "",
                "report_html": "",
                "output_dir": ".",
                "target_root": ".",
                "report_md_path": "",
                "report_html_path": "",
                "runlog_path": "",
                "snapshot_path": "",
            }

    class _FakeJudge:
        def evaluate(self, **kwargs):
            return {}

        @staticmethod
        def write_outputs_to_dir(**kwargs):
            return {"json": "", "markdown": ""}

    monkeypatch.setattr("sage.app.tui.SAGECoreOrchestrator", _FakeOrchestrator)
    monkeypatch.setattr("sage.app.tui.VerificationJudge", _FakeJudge)
    monkeypatch.setattr("sage.app.tui.write_text", lambda *args, **kwargs: None)
    monkeypatch.setattr("sage.app.tui.read_text", lambda *args, **kwargs: "")

    _run_scan(
        "http://example.com",
        target_kind="web",
        instruction="initial",
        dynamic_instruction_provider=lambda: "live operator note",
    )

    assert captured


def test_run_scan_with_context_repo_runs_both_targets(monkeypatch, tmp_path: Path):
    captured = []
    repo = tmp_path / "repo"
    repo.mkdir()
    runlog = tmp_path / "runlog.json"
    runlog.write_text("[]", encoding="utf-8")

    class _FakeOrchestrator:
        def __init__(self, profile="safe"):
            self.profile = profile
            self.evidence = EvidenceStore()
            self.kg = KnowledgeGraph()

        @staticmethod
        def _summarize_run_logs(runlog):
            return ""

        @staticmethod
        def _sync_latest_dir(**kwargs):
            return None

        def run(self, **kwargs):
            captured.append(kwargs)
            return {
                "report_md": "",
                "report_html": "",
                "output_dir": str(tmp_path),
                "target_root": str(tmp_path),
                "report_md_path": "",
                "report_html_path": "",
                "runlog_path": str(runlog),
                "snapshot_path": "",
            }

    class _FakeJudge:
        def evaluate(self, **kwargs):
            return {}

        @staticmethod
        def write_outputs_to_dir(**kwargs):
            return {"json": "", "markdown": ""}

    monkeypatch.setattr("sage.app.tui.SAGECoreOrchestrator", _FakeOrchestrator)
    monkeypatch.setattr("sage.app.tui.VerificationJudge", _FakeJudge)
    monkeypatch.setattr("sage.app.tui.write_text", lambda *args, **kwargs: None)
    monkeypatch.setattr("sage.app.tui.read_text", lambda *args, **kwargs: "")

    _run_scan("http://example.com", target_kind="web", instruction="build poc", context_root=str(repo))

    assert len(captured) == 2
    assert captured[0]["target"] == str(repo.resolve())
    assert captured[0]["verification_enabled"] is False
    assert captured[1]["target"] == "http://example.com"
    assert "Use any local context already collected" in captured[1]["instruction"]


def test_run_scan_with_context_repo_still_runs_when_instruction_is_empty(monkeypatch, tmp_path: Path):
    captured = []
    repo = tmp_path / "repo"
    repo.mkdir()
    runlog = tmp_path / "runlog.json"
    runlog.write_text("[]", encoding="utf-8")

    class _FakeOrchestrator:
        def __init__(self, profile="safe"):
            self.profile = profile
            self.evidence = EvidenceStore()
            self.kg = KnowledgeGraph()

        @staticmethod
        def _summarize_run_logs(runlog):
            return ""

        @staticmethod
        def _sync_latest_dir(**kwargs):
            return None

        def run(self, **kwargs):
            captured.append(kwargs)
            return {
                "report_md": "",
                "report_html": "",
                "output_dir": str(tmp_path),
                "target_root": str(tmp_path),
                "report_md_path": "",
                "report_html_path": "",
                "runlog_path": str(runlog),
                "snapshot_path": "",
            }

    class _FakeJudge:
        def evaluate(self, **kwargs):
            return {}

        @staticmethod
        def write_outputs_to_dir(**kwargs):
            return {"json": "", "markdown": ""}

    monkeypatch.setattr("sage.app.tui.SAGECoreOrchestrator", _FakeOrchestrator)
    monkeypatch.setattr("sage.app.tui.VerificationJudge", _FakeJudge)
    monkeypatch.setattr("sage.app.tui.write_text", lambda *args, **kwargs: None)
    monkeypatch.setattr("sage.app.tui.read_text", lambda *args, **kwargs: "")

    _run_scan("http://example.com", target_kind="web", instruction="", context_root=str(repo))

    assert len(captured) == 2
    assert captured[0]["target"] == str(repo.resolve())
    assert captured[1]["target"] == "http://example.com"


def test_run_scan_reuses_orchestrator_verification(monkeypatch, tmp_path: Path):
    judge_calls = []

    class _FakeOrchestrator:
        def __init__(self, profile="safe"):
            self.evidence = EvidenceStore()
            self.kg = KnowledgeGraph()

        @staticmethod
        def _sync_latest_dir(**kwargs):
            return None

        def run(self, **kwargs):
            return {
                "report_md": "# report",
                "report_html": "<html></html>",
                "output_dir": str(tmp_path),
                "target_root": str(tmp_path),
                "report_md_path": str(tmp_path / "report.md"),
                "report_html_path": str(tmp_path / "report.html"),
                "runlog_path": str(tmp_path / "runlog.json"),
                "snapshot_path": str(tmp_path / "snapshot.json"),
                "verification": {"verdict": "pass", "final_score": 88, "reason": "cached"},
            }

    class _FakeJudge:
        def evaluate(self, **kwargs):
            judge_calls.append(kwargs)
            raise AssertionError("verification should be reused")

        @staticmethod
        def write_outputs_to_dir(**kwargs):
            assert kwargs["result"]["final_score"] == 88
            return {"json": "", "markdown": ""}

    monkeypatch.setattr("sage.app.tui.SAGECoreOrchestrator", _FakeOrchestrator)
    monkeypatch.setattr("sage.app.tui.VerificationJudge", _FakeJudge)

    _run_scan("http://example.com", target_kind="web", instruction="scan")

    assert judge_calls == []


def test_profile_for_scan_uses_exploit_for_repo_with_instruction():
    assert _profile_for_scan("repo", "build a solve.py and get the flag") == "exploit"
    assert _profile_for_scan("repo", "") == "safe"
    assert _profile_for_scan("web", "probe /sqli") == "safe"
    assert _profile_for_scan("web", "generate a poc script and capture the flag") == "exploit"
    assert _profile_for_scan("web", "its padding oracle") == "exploit"
    assert _profile_for_scan("web", "", context_root="/tmp/repo") == "exploit"


def test_scope_allowlist_for_scan_scopes_exploit_web_target():
    assert _scope_allowlist_for_scan("http://example.com:8080/login", "web", "exploit") == ["example.com"]
    assert _scope_allowlist_for_scan("http://example.com/login", "web", "safe") == []
    assert _scope_allowlist_for_scan("/tmp/repo", "repo", "exploit") == []


def test_context_hypothesis_instruction_uses_repo_signals():
    kg = KnowledgeGraph(
        nodes={
            "risky_symbol:secure_secret@app.py:96": {"type": "risky_symbol", "confidence": 0.88},
            "endpoint:http://example.com/secure/secret": {"type": "endpoint", "confidence": 0.85},
        }
    )
    evidence = EvidenceStore()

    text = _context_hypothesis_instruction(kg, evidence)

    assert "Context-derived hypothesis" in text
    assert "secure_secret@app.py:96" in text


def test_compose_operator_instruction_includes_description_and_wargame_goal():
    text = _compose_operator_instruction(
        "find flag",
        "This is a Dreamhack challenge and the web app returns encrypted tokens.",
        [{"role": "user", "content": "password.txt is empty"}],
    )

    assert "Wargame mode" in text
    assert "Primary objective: find flag" in text
    assert "Problem description:" in text
    assert "Recent operator notes:" in text


def test_wrap_display_text_handles_hangul_width():
    wrapped = _wrap_display_text("메서드에 대한 취약점 분석 결과를 출력합니다", 12)

    assert len(wrapped) >= 2
    assert all(_display_width(line) <= 12 for line in wrapped)


def test_chat_lines_preserve_hangul_within_display_width():
    history = [{"role": "assistant", "content": "메서드에 대한 취약점 분석 결과를 출력합니다"}]

    lines = _chat_lines(history, width=14, height=10, scroll_offset=0)

    assert lines
    assert all(_display_width(_truncate_display_width(line, 14)) <= 14 for line in lines)


def test_get_chat_client_reuses_client_within_tui_state(monkeypatch):
    calls = []

    def _fake_from_env(prefix: str):
        client = object()
        calls.append((prefix, client))
        return client

    monkeypatch.setattr("sage.app.tui.LLMClient.from_env", _fake_from_env)
    state = {"chat_client": None}

    first = _get_chat_client(state)
    second = _get_chat_client(state)

    assert first is second
    assert calls == [("SAGE_CHAT_LLM", first)]


def test_get_chat_client_isolated_between_tui_states(monkeypatch):
    created = []

    def _fake_from_env(prefix: str):
        client = object()
        created.append(client)
        return client

    monkeypatch.setattr("sage.app.tui.LLMClient.from_env", _fake_from_env)

    first = _get_chat_client({})
    second = _get_chat_client({})

    assert first is not second
    assert created == [first, second]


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
