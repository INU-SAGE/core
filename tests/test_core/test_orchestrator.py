import json

import pytest

from sage.core.mcp_audit import MCPAuditRunner
from sage.core.orchestrator import SAGECoreOrchestrator


def test_multi_instance_http_request_steps_have_distinct_signatures():
    orchestrator = SAGECoreOrchestrator()

    step_a = {"tool": "http_request", "target": "http://example.com/login", "params": {"method": "GET", "url": "http://example.com/login"}}
    step_b = {"tool": "http_request", "target": "http://example.com/graphql", "params": {"method": "GET", "url": "http://example.com/graphql"}}

    assert orchestrator._step_signature(step_a) != orchestrator._step_signature(step_b)


def test_http_request_signature_canonicalizes_same_get_url():
    orchestrator = SAGECoreOrchestrator()

    step_a = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET", "path": "/robots.txt"}}
    step_b = {"tool": "http_request", "target": "example.com", "params": {"method": "GET", "url": "http://example.com/robots.txt"}}

    assert orchestrator._step_signature(step_a) == orchestrator._step_signature(step_b)


def test_form_submit_and_browser_visit_are_multi_instance():
    orchestrator = SAGECoreOrchestrator()

    assert orchestrator._is_multi_instance_tool("http_request") is True
    assert orchestrator._is_multi_instance_tool("form_submit") is True
    assert orchestrator._is_multi_instance_tool("browser_visit") is True
    assert orchestrator._is_multi_instance_tool("whatweb") is False


def test_orchestrator_requires_scope_for_remote_exploit(monkeypatch):
    monkeypatch.setattr(
        "sage.core.orchestrator.load_tools_manifest",
        lambda: {"tools": {}, "settings": {"safety": {"allowlist": [], "max_concurrency": 1}}},
    )

    with pytest.raises(RuntimeError, match="explicit --scope"):
        SAGECoreOrchestrator(profile="exploit").run(target="http://example.com")


def test_orchestrator_allows_scoped_remote_exploit(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "sage.core.orchestrator.load_tools_manifest",
        lambda: {"tools": {}, "settings": {"safety": {"allowlist": [], "max_concurrency": 1}}},
    )
    monkeypatch.setattr(
        SAGECoreOrchestrator,
        "_target_root_dir",
        classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "target"),
    )

    class _StubPlanner:
        _retry_count = {}

        def bootstrap_plan(self, **kwargs):
            return []

    class _StubJudge:
        def evaluate(self, **kwargs):
            return {"verdict": "pass", "final_score": 75, "reason": "ok", "next_actions": []}

    monkeypatch.setattr("sage.core.orchestrator.VerificationJudge", _StubJudge)

    result = SAGECoreOrchestrator(profile="exploit", planner=_StubPlanner()).run(
        target="http://example.com",
        scope_allowlist=["example.com"],
    )

    assert result["target"] == "http://example.com"


def test_runlog_summary_includes_dual_planner_step_metadata():
    summary = SAGECoreOrchestrator._summarize_run_logs(
        [
            {
                "tool": "katana",
                "exit_code": 0,
                "planner_source": "agentic_dual",
                "planner_rationale": "broad recon",
                "planner_review_rationale": "remove noise and keep crawl",
            }
        ]
    )

    assert "katana: runs=1 failures=0" in summary


def test_mcp_audit_sync_helper_is_available(tmp_path):
    target_root = tmp_path / "artifacts" / "target"
    out_dir = target_root / "mcp-audit-001"
    out_dir.mkdir(parents=True)
    (out_dir / "runlog.json").write_text("[]", encoding="utf-8")

    MCPAuditRunner.sync_latest_artifacts(
        target_root=target_root,
        out_dir=out_dir,
        file_names=["runlog.json"],
    )

    assert (target_root / "latest-mcp-audit" / "runlog.json").exists()


def test_mcp_audit_writes_running_snapshot_early(tmp_path, monkeypatch):
    seen = {"value": False}

    class _StubPlanner:
        def _render_mcp_probe_step(self, target: str):
            return {"tool": "mcp_probe", "target": target, "params": {"jsonrpc_method": "initialize"}}

        def self_correct(self, **kwargs):
            return []

    class _StubRuntime:
        def execute(self, step, manifest):
            latest_snapshot = tmp_path / "artifacts" / "http_example.com_mcp" / "latest-mcp-audit" / "snapshot.json"
            if latest_snapshot.exists():
                seen["value"] = True
            return {"observations": [], "runner": "builtin", "exit_code": 0, "cached": False}

    monkeypatch.setattr("sage.core.mcp_audit.load_tools_manifest", lambda: {})
    monkeypatch.setattr(MCPAuditRunner, "_target_root_dir", classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "http_example.com_mcp"))

    runner = MCPAuditRunner(planner=_StubPlanner(), runtime=_StubRuntime())
    runner.run("http://example.com/mcp")

    assert seen["value"] is True


def test_mcp_audit_report_llm_prefers_poc_role(monkeypatch):
    calls: list[tuple[str, str | None]] = []

    class _StubClient:
        pass

    def _fake_from_env(prefix: str = "SAGE_LLM", fallback_prefix: str | None = "SAGE_LLM"):
        calls.append((prefix, fallback_prefix))
        return _StubClient()

    monkeypatch.setenv("SAGE_POC_LLM_MODEL", "codex")
    monkeypatch.setattr("sage.core.mcp_audit.LLMClient.from_env", _fake_from_env)

    client = MCPAuditRunner._report_llm()

    assert isinstance(client, _StubClient)
    assert calls == [("SAGE_POC_LLM", "SAGE_VERIFY_LLM")]


def test_mcp_audit_report_llm_falls_back_to_verify_role(monkeypatch):
    calls: list[tuple[str, str | None]] = []

    class _StubClient:
        pass

    def _fake_from_env(prefix: str = "SAGE_LLM", fallback_prefix: str | None = "SAGE_LLM"):
        calls.append((prefix, fallback_prefix))
        return _StubClient()

    monkeypatch.delenv("SAGE_POC_LLM_MODEL", raising=False)
    monkeypatch.delenv("SAGE_REVIEW_PRIMARY_LLM_MODEL", raising=False)
    monkeypatch.setattr("sage.core.mcp_audit.LLMClient.from_env", _fake_from_env)

    client = MCPAuditRunner._report_llm()

    assert isinstance(client, _StubClient)
    assert calls == [("SAGE_VERIFY_LLM", "SAGE_LLM")]


def test_orchestrator_continues_from_verification_next_actions(monkeypatch, tmp_path):
    monkeypatch.setenv("SAGE_VERIFY_LLM_MODEL", "claude-verify")
    monkeypatch.setenv("SAGE_VERIFY_DRIVEN_MAX_LOOPS", "1")
    monkeypatch.setattr("sage.core.orchestrator.load_tools_manifest", lambda: {"tools": {"httpx": {"outputs": []}, "http_request": {"outputs": []}}, "settings": {"safety": {"allowlist": []}}})
    monkeypatch.setattr(SAGECoreOrchestrator, "_target_root_dir", classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "target"))

    class _StubPlanner:
        def __init__(self):
            self.feedback_calls = 0
            self._retry_count = {}

        def bootstrap_plan(self, **kwargs):
            return [{"tool": "httpx", "target": kwargs["target"], "params": {}}]

        def ingest_result(self, step, result):
            return list(result.get("observations", []))

        def self_correct(self, step, result, **kwargs):
            if step.get("tool") == "verification_feedback":
                self.feedback_calls += 1
                return [{"tool": "http_request", "target": step["target"], "params": {"method": "GET", "url": step["target"] + "/command"}}]
            return []

    class _StubRuntime:
        def __init__(self):
            self.calls = []

        def execute(self, step, manifest):
            self.calls.append(step["tool"])
            return {"observations": [], "runner": "builtin", "exit_code": 0, "cached": False, "stdout": "", "stderr": ""}

    class _StubJudge:
        calls = 0

        def evaluate(self, **kwargs):
            _StubJudge.calls += 1
            if _StubJudge.calls == 1:
                return {"verdict": "fail", "final_score": 55, "reason": "need command validation", "next_actions": ["Probe /command with concrete payloads"]}
            return {"verdict": "pass", "final_score": 80, "reason": "good", "next_actions": []}

    orchestrator = SAGECoreOrchestrator(planner=_StubPlanner(), runtime=_StubRuntime())
    monkeypatch.setattr("sage.core.orchestrator.VerificationJudge", _StubJudge)

    orchestrator.run(target="http://example.com", scenario="default")

    assert orchestrator.runtime.calls == ["httpx", "http_request"]
    assert orchestrator.planner.feedback_calls == 1


def test_verification_followup_instruction_includes_structured_handoff():
    orchestrator = SAGECoreOrchestrator(profile="exploit")
    orchestrator.evidence.add(
        step={"tool": "repo_index", "target": "/tmp/repo", "params": {}},
        result={"runner": "builtin_code", "exit_code": 0, "stdout": "password = secret", "stderr": ""},
        observations=[{"type": "risky_symbol", "value": "secure_secret@app.py:96 score=5", "confidence": 0.88}],
    )

    steps = orchestrator._verification_feedback_steps(
        target="http://example.com",
        verification={"verdict": "fail", "final_score": 60, "reason": "need poc", "next_actions": ["Use the recovered secret in a live request"]},
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        force=True,
    )

    # No configured verifier LLM means no actual step generation, but the payload helper should still be derivable.
    handoff = orchestrator._verification_handoff_payload(
        {"verdict": "fail", "final_score": 60, "reason": "need poc", "next_actions": ["Use the recovered secret in a live request"]}
    )
    assert handoff["execution_required"] is True
    assert handoff["phase"] in {"extract_values", "build_payload", "execute_poc", "validate_response"}
    assert any("secret" in item.lower() for item in handoff["known_values"])
    assert steps == []


def test_orchestrator_writes_candidate_driven_crs_candidates(monkeypatch, tmp_path):
    monkeypatch.setattr("sage.core.orchestrator.load_tools_manifest", lambda: {"tools": {"http_request": {"outputs": [], "policy": {}}}, "settings": {"safety": {"allowlist": [], "max_concurrency": 1}}})
    monkeypatch.setattr(SAGECoreOrchestrator, "_target_root_dir", classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "target"))

    class _StubPlanner:
        _retry_count = {}

        def bootstrap_plan(self, **kwargs):
            return [{"tool": "http_request", "target": kwargs["target"], "params": {"url": kwargs["target"] + "/search", "params": {"q": "x"}}}]

        def ingest_result(self, step, result):
            return list(result.get("observations", []))

        def self_correct(self, *args, **kwargs):
            return []

    class _StubRuntime:
        def execute(self, step, manifest):
            return {
                "runner": "builtin",
                "exit_code": 0,
                "stdout": "reflected marker",
                "stderr": "",
                "observations": [{"type": "reflection", "value": "q=<marker>", "confidence": 0.82}],
            }

    class _StubJudge:
        def evaluate(self, **kwargs):
            return {"verdict": "pass", "final_score": 75, "reason": "ok", "next_actions": []}

    monkeypatch.setattr("sage.core.orchestrator.VerificationJudge", _StubJudge)

    orchestrator = SAGECoreOrchestrator(planner=_StubPlanner(), runtime=_StubRuntime())
    result = orchestrator.run(target="http://example.com", max_candidates=1, llm_budget_usd=0.1)

    payload = json.loads((tmp_path / "artifacts" / "target" / "latest" / "candidates.json").read_text(encoding="utf-8"))
    assert result["candidate_count"] == 1
    assert payload["mode"] == "candidate_driven_crs"
    assert payload["budget"]["llm_budget_usd"] == 0.1
    assert payload["candidates"][0]["vuln_class"] == "XSS"
    runlog = json.loads((tmp_path / "artifacts" / "target" / "latest" / "runlog.json").read_text(encoding="utf-8"))
    assert runlog[0]["execution_step"]["tool"] == "http_request"
    assert runlog[0]["execution_step"]["status"] == "completed"


def test_orchestrator_applies_llm_call_budget_to_planner(monkeypatch, tmp_path):
    monkeypatch.setenv("SAGE_MAX_LLM_CALLS", "0")
    monkeypatch.setattr("sage.core.orchestrator.load_tools_manifest", lambda: {"tools": {}, "settings": {"safety": {"allowlist": [], "max_concurrency": 1}}})
    monkeypatch.setattr(SAGECoreOrchestrator, "_target_root_dir", classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "target"))

    class _StubPlanner:
        max_llm_steps = 7
        _llm_usable = True
        _secondary_llm_usable = True
        _retry_count = {}

        def bootstrap_plan(self, **kwargs):
            return []

    class _StubJudge:
        def evaluate(self, **kwargs):
            return {"verdict": "pass", "final_score": 75, "reason": "ok", "next_actions": []}

    planner = _StubPlanner()
    monkeypatch.setattr("sage.core.orchestrator.VerificationJudge", _StubJudge)

    SAGECoreOrchestrator(planner=planner).run(target="http://example.com")

    assert planner.max_llm_steps == 0
    assert planner._llm_usable is False
    assert planner._secondary_llm_usable is False


def test_orchestrator_uses_dynamic_instruction_for_followups(monkeypatch, tmp_path):
    monkeypatch.setattr("sage.core.orchestrator.load_tools_manifest", lambda: {"tools": {"httpx": {"outputs": [], "policy": {}}}, "settings": {"safety": {"allowlist": [], "max_concurrency": 1}}})
    monkeypatch.setattr(SAGECoreOrchestrator, "_target_root_dir", classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "target"))
    seen: list[str] = []

    class _StubPlanner:
        _retry_count = {}

        def bootstrap_plan(self, **kwargs):
            return [{"tool": "httpx", "target": kwargs["target"], "params": {}}]

        def ingest_result(self, step, result):
            return []

        def self_correct(self, step, result, **kwargs):
            seen.append(kwargs.get("instruction", ""))
            return []

    class _StubRuntime:
        def execute(self, step, manifest):
            return {"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": "", "observations": []}

    class _StubJudge:
        def evaluate(self, **kwargs):
            return {"verdict": "pass", "final_score": 75, "reason": "ok", "next_actions": []}

    monkeypatch.setattr("sage.core.orchestrator.VerificationJudge", _StubJudge)

    orchestrator = SAGECoreOrchestrator(planner=_StubPlanner(), runtime=_StubRuntime())
    orchestrator.run(
        target="http://example.com",
        instruction="initial objective",
        dynamic_instruction_provider=lambda: "operator says check flag.txt",
    )

    assert seen
    assert "initial objective" in seen[0]
    assert "Live operator update" in seen[0]
    assert "flag.txt" in seen[0]
