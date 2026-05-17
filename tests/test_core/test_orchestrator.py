from sage.core.mcp_audit import MCPAuditRunner
from sage.core.orchestrator import SAGECoreOrchestrator


def test_multi_instance_http_request_steps_have_distinct_signatures():
    orchestrator = SAGECoreOrchestrator()

    step_a = {"tool": "http_request", "target": "http://example.com/login", "params": {"method": "GET", "url": "http://example.com/login"}}
    step_b = {"tool": "http_request", "target": "http://example.com/graphql", "params": {"method": "GET", "url": "http://example.com/graphql"}}

    assert orchestrator._step_signature(step_a) != orchestrator._step_signature(step_b)


def test_form_submit_and_browser_visit_are_multi_instance():
    orchestrator = SAGECoreOrchestrator()

    assert orchestrator._is_multi_instance_tool("http_request") is True
    assert orchestrator._is_multi_instance_tool("form_submit") is True
    assert orchestrator._is_multi_instance_tool("browser_visit") is True
    assert orchestrator._is_multi_instance_tool("whatweb") is False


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
