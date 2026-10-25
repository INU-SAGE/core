import json
import os
from pathlib import Path

import pytest

from sage.core.mcp_audit import MCPAuditRunner
from sage.core.orchestrator import RunConfig, SAGECoreOrchestrator


def test_add_auto_idor_identities_feeds_authz_probe_identity_list(monkeypatch):
    # --auto-idor's self-provisioned attacker/victim pair must reach authz_probe's identity
    # list (so its anon+A+B replay also covers whatever the crawler discovers later in the
    # run, not just bola.py's own fixed template list), appended to — not replacing — any
    # operator-provided --identities-file identities already configured.
    monkeypatch.delenv("SAGE_AUTHZ_ENABLED", raising=False)
    orchestrator = SAGECoreOrchestrator()
    orchestrator._configure_identities([{"name": "operator", "headers": {"Authorization": "Bearer op"}}])

    orchestrator._add_auto_idor_identities(
        {"token": "attacker-tok", "user_id": 101, "email": "a@test.local"},
        {"token": "victim-tok", "user_id": 102, "email": "b@test.local"},
    )

    names = [identity.name for identity in orchestrator.runtime.http.identities]
    assert names == ["operator", "auto_idor_a", "auto_idor_b"]
    tokens = {identity.name: identity.headers.get("Authorization") for identity in orchestrator.runtime.http.identities}
    assert tokens["auto_idor_a"] == "Bearer attacker-tok"
    assert tokens["auto_idor_b"] == "Bearer victim-tok"
    assert os.environ.get("SAGE_AUTHZ_ENABLED") == "1"


def test_auto_idor_uses_confirmed_form_flow_before_json_guess(monkeypatch):
    orchestrator = SAGECoreOrchestrator()
    monkeypatch.setattr("sage.core.form_idor.find_form_idor", lambda *args, **kwargs: (
        {"vuln_class": "IDOR", "status": "confirmed", "endpoint": "http://target.test/profile/1"}, []
    ))
    monkeypatch.setattr("sage.core.bola.provision_bola_pair", lambda *args: pytest.fail("JSON registration must not run"))
    orchestrator._run_autonomous_auth("http://target.test", ["target.test"], auto_auth=False, auto_idor=True)
    assert any(item for item in orchestrator.evidence.to_list() if item.get("step", {}).get("tool") == "auto_idor_form")


def test_auto_idor_falls_back_to_json_when_no_forms_work(monkeypatch):
    orchestrator = SAGECoreOrchestrator()
    monkeypatch.setattr("sage.core.form_idor.find_form_idor", lambda *args, **kwargs: (None, []))
    monkeypatch.setattr("sage.core.bola.provision_bola_pair", lambda *args: (
        {"token": "a-token", "user_id": 1}, {"token": "b-token", "user_id": 2}
    ))
    monkeypatch.setattr("sage.core.bola.find_bola_with_pair", lambda *args: None)
    orchestrator._run_autonomous_auth("http://target.test", ["target.test"], auto_auth=False, auto_idor=True)
    assert [identity.name for identity in orchestrator.runtime.http.identities] == ["auto_idor_a", "auto_idor_b"]


def test_write_untested_candidates_writes_file_with_stable_ids(tmp_path, monkeypatch):
    monkeypatch.setattr("sage.core.orchestrator.triage_candidates", lambda points, *, client: [
        {**p, "suspected_class": "SQLi", "priority": "high", "rationale": "looks like an id lookup"}
        for p in points
    ])
    orchestrator = SAGECoreOrchestrator()
    orchestrator.planner.pending_candidates = [
        {"url": "http://x/a?id=1", "param": "id", "location": "query", "method": "GET", "baseline_value": "1"},
    ]

    orchestrator._write_untested_candidates(tmp_path)

    written = json.loads((tmp_path / "candidates_untested.json").read_text())
    assert len(written["candidates"]) == 1
    entry = written["candidates"][0]
    assert entry["suspected_class"] == "SQLi"
    assert entry["candidate_id"] == orchestrator._candidate_id(
        {"url": "http://x/a?id=1", "param": "id", "location": "query"}
    )


def test_write_untested_candidates_noop_when_nothing_pending(tmp_path):
    orchestrator = SAGECoreOrchestrator()
    assert orchestrator.planner.pending_candidates == []

    orchestrator._write_untested_candidates(tmp_path)

    assert not (tmp_path / "candidates_untested.json").exists()


def test_plan_from_selected_candidates_only_builds_steps_for_selected_ids(tmp_path):
    orchestrator = SAGECoreOrchestrator(profile="exploit")
    kept = {"url": "http://x/a?id=1", "param": "id", "location": "query", "method": "GET", "baseline_value": "1"}
    dropped = {"url": "http://x/b?name=1", "param": "name", "location": "query", "method": "GET", "baseline_value": "1"}
    candidates_file = tmp_path / "candidates_untested.json"
    candidates_file.write_text(json.dumps({
        "candidates": [
            {**kept, "candidate_id": "cand-keep"},
            {**dropped, "candidate_id": "cand-drop"},
        ]
    }))

    plan, run_logs = orchestrator._plan_from_selected_candidates(
        candidates_file=str(candidates_file), only_candidates=["cand-keep"],
    )

    assert run_logs == []
    urls = {step.get("params", {}).get("url") or step.get("target") for step in plan}
    assert any("id=1" in str(u) for u in urls if u)
    assert not any("name=1" in str(u) for u in urls if u)


def test_imported_request_bootstrap_uses_only_opaque_template_metadata(tmp_path):
    orchestrator = SAGECoreOrchestrator()

    class _Planner:
        def bootstrap_plan(self, **kwargs):
            return []

    class _Scheduler:
        def schedule(self, steps, profile):
            return steps

    orchestrator.planner = _Planner()
    orchestrator.scheduler = _Scheduler()
    config = RunConfig(
        imported_request={
            "template_id": "req-safe",
            "method": "POST",
            "headers": {"Authorization": "Bearer secret"},
            "body": {"order": {"id": "17"}, "password": "private"},
            "injection_points": [
                {"name": "id", "location": "json", "path": ["order", "id"]}
            ],
        }
    )

    plan, _ = orchestrator._bootstrap_or_resume_plan(
        target="https://example.test/api/orders",
        cfg=config,
        snapshot_path=tmp_path / "missing.json",
    )

    serialized = json.dumps(list(plan))
    assert [step["tool"] for step in plan] == ["http_request", "differential_probe"]
    assert "req-safe" in serialized
    assert "Bearer secret" not in serialized
    assert "private" not in serialized
    assert plan[1]["params"]["adaptive_sql"] is True
    assert plan[1]["params"]["method"] == "POST"


def test_authenticated_bootstrap_enables_bounded_browser_crawl(tmp_path):
    orchestrator = SAGECoreOrchestrator()

    class _Planner:
        def bootstrap_plan(self, **kwargs):
            return [
                {
                    "tool": "browser_visit",
                    "target": "https://example.test",
                    "params": {"path": "/"},
                }
            ]

    class _Scheduler:
        def schedule(self, steps, profile):
            return steps

    orchestrator.planner = _Planner()
    orchestrator.scheduler = _Scheduler()
    orchestrator.runtime.browser.default_identity = "primary"

    plan, _ = orchestrator._bootstrap_or_resume_plan(
        target="https://example.test",
        cfg=RunConfig(scan_mode="deep"),
        snapshot_path=tmp_path / "missing.json",
    )

    params = plan[0]["params"]
    assert params["identity"] == "primary"
    assert params["authenticated_crawl"] is True
    assert params["max_pages"] == 18
    assert params["max_button_clicks"] == 30
    assert params["max_stateful_clicks"] == 3
    assert params["max_request_templates"] == 120


def test_operator_authorized_dangerous_browser_actions_are_bounded_in_plan(tmp_path):
    orchestrator = SAGECoreOrchestrator(profile="exploit")

    class _Planner:
        def bootstrap_plan(self, **kwargs):
            return []

    class _Scheduler:
        def schedule(self, steps, profile):
            return steps

    orchestrator.planner = _Planner()
    orchestrator.scheduler = _Scheduler()

    plan, _ = orchestrator._bootstrap_or_resume_plan(
        target="https://example.test",
        cfg=RunConfig(
            scan_mode="balanced",
            allow_dangerous_browser_actions=True,
            max_dangerous_browser_clicks=4,
        ),
        snapshot_path=tmp_path / "missing.json",
    )

    browser_steps = [step for step in plan if step["tool"] == "browser_visit"]
    assert len(browser_steps) == 1
    params = browser_steps[0]["params"]
    assert params["authenticated_crawl"] is True
    assert params["allow_dangerous_actions"] is True
    assert params["max_dangerous_clicks"] == 4
    assert params["max_button_clicks"] >= 12
    assert browser_steps[0]["planner_source"] == "operator_authorized_browser_actions"


def test_login_browser_memory_templates_become_opaque_followups(tmp_path):
    orchestrator = SAGECoreOrchestrator(profile="exploit")

    class _Planner:
        def bootstrap_plan(self, **kwargs):
            return [
                {"tool": "http_request", "target": "https://example.test", "params": {"path": "/"}},
                {"tool": "browser_visit", "target": "https://example.test", "params": {"path": "/"}},
            ]

    class _Scheduler:
        def schedule(self, steps, profile):
            return steps

    orchestrator.planner = _Planner()
    orchestrator.scheduler = _Scheduler()
    orchestrator.runtime.browser.default_identity = "primary"
    orchestrator.runtime.http.configure_request_template(
        {
            "template_id": "browser-basket",
            "source": "browser",
            "sequence": 2,
            "method": "GET",
            "url": "https://example.test/rest/basket/17?token=must-stay-memory",
            "headers": {"Authorization": "Bearer must-stay-memory"},
            "body_kind": "none",
            "body": None,
            "replayable": True,
            "active_safe": True,
            "expected_private": True,
            "injection_points": [{"name": "id", "location": "path", "path": [2]}],
        }
    )

    plan, _ = orchestrator._bootstrap_or_resume_plan(
        target="https://example.test",
        cfg=RunConfig(scan_mode="deep", identities=[{"name": "primary", "headers": {"Authorization": "secret"}}]),
        snapshot_path=tmp_path / "missing.json",
    )

    tools = [step["tool"] for step in plan]
    assert tools[:4] == ["browser_visit", "http_request", "authz_probe", "differential_probe"]
    serialized = json.dumps(list(plan))
    assert "browser-basket" in serialized
    assert "must-stay-memory" not in serialized


def test_interactive_login_adds_authenticated_browser_visit_to_balanced_plan(tmp_path):
    orchestrator = SAGECoreOrchestrator()

    class _Planner:
        def bootstrap_plan(self, **kwargs):
            return [{"tool": "http_request", "target": "https://example.test", "params": {"path": "/"}}]

    class _Scheduler:
        def schedule(self, steps, profile):
            return steps

    orchestrator.planner = _Planner()
    orchestrator.scheduler = _Scheduler()
    orchestrator.runtime.browser.default_identity = "primary"

    plan, _ = orchestrator._bootstrap_or_resume_plan(
        target="https://example.test",
        cfg=RunConfig(scan_mode="balanced"),
        snapshot_path=tmp_path / "missing.json",
    )

    assert plan[0]["tool"] == "browser_visit"
    assert plan[0]["params"]["authenticated_crawl"] is True
    assert plan[0]["params"]["identity"] == "primary"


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


def test_active_probe_signature_uses_route_and_parameter_not_payload_baseline():
    first = {
        "tool": "differential_probe",
        "target": "http://example.com/item?id=1",
        "params": {"url": "http://example.com/item?id=1", "param": "id", "location": "query", "baseline_value": "1"},
    }
    second = {
        "tool": "differential_probe",
        "target": "http://example.com/item?id=changed",
        "params": {"url": "http://example.com/item?id=changed", "param": "id", "location": "query", "baseline_value": "changed"},
    }

    assert SAGECoreOrchestrator._step_signature(first) == SAGECoreOrchestrator._step_signature(second)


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


def test_orchestrator_rejects_unsafe_dangerous_browser_action_configuration():
    with pytest.raises(RuntimeError, match="require the exploit profile"):
        SAGECoreOrchestrator(profile="normal").run(
            target="http://example.com",
            scope_allowlist=["example.com"],
            allow_dangerous_browser_actions=True,
        )

    with pytest.raises(RuntimeError, match="click limit must be between 1 and 20"):
        SAGECoreOrchestrator(profile="exploit").run(
            target="http://example.com",
            scope_allowlist=["example.com"],
            allow_dangerous_browser_actions=True,
            max_dangerous_browser_clicks=0,
        )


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


def test_web_scan_without_explicit_scope_is_restricted_to_target_host_not_left_open(monkeypatch, tmp_path):
    # An empty scope_allowlist disables scope checking entirely downstream (see
    # execution/counting_proxy.py's `not self.allowlist or ...` fail-open checks), so the one
    # safety net in run() that auto-fills the target host when --scope is omitted must never
    # regress into leaving the allowlist empty.
    monkeypatch.setattr(
        "sage.core.orchestrator.load_tools_manifest",
        lambda: {
            "tools": {"http_request": {"outputs": [], "policy": {}}},
            "settings": {"safety": {"allowlist": [], "max_concurrency": 1}},
        },
    )
    monkeypatch.setattr(
        SAGECoreOrchestrator,
        "_target_root_dir",
        classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "target"),
    )

    class _StubPlanner:
        _retry_count = {}

        def bootstrap_plan(self, **kwargs):
            return [{"tool": "http_request", "target": kwargs["target"], "params": {"url": kwargs["target"] + "/"}}]

        def ingest_result(self, step, result):
            return list(result.get("observations", []))

        def self_correct(self, *args, **kwargs):
            return []

    captured = {}

    class _StubRuntime:
        def execute(self, step, manifest):
            captured["scope_allowlist"] = step.get("scope_allowlist")
            return {"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": "", "observations": []}

    class _StubJudge:
        def evaluate(self, **kwargs):
            return {"verdict": "pass", "final_score": 75, "reason": "ok", "next_actions": []}

    monkeypatch.setattr("sage.core.orchestrator.VerificationJudge", _StubJudge)

    orchestrator = SAGECoreOrchestrator(planner=_StubPlanner(), runtime=_StubRuntime())
    orchestrator.run(target="http://example.com")

    assert captured["scope_allowlist"] == ["example.com"]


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
    monkeypatch.setattr(SAGECoreOrchestrator, "_target_root_dir", classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "http_example.com_mcp"))

    runner = MCPAuditRunner(planner=_StubPlanner(), runtime=_StubRuntime())
    runner.run("http://example.com/mcp")

    assert seen["value"] is True


def test_mcp_audit_shares_llm_budget_and_writes_metrics(tmp_path, monkeypatch):
    monkeypatch.setenv("SAGE_MAX_LLM_CALLS", "0")
    monkeypatch.setenv("SAGE_VERIFY_LLM_MODEL", "verify-model")
    generated = []

    class _StubPlanner:
        def _render_mcp_probe_step(self, target: str):
            return {"tool": "mcp_probe", "target": target, "params": {"jsonrpc_method": "initialize"}}

        def self_correct(self, **kwargs):
            return []

    class _StubRuntime:
        def execute(self, step, manifest):
            return {
                "observations": [],
                "runner": "builtin",
                "exit_code": 0,
                "cached": False,
                "http_requests": 1,
            }

    class _StubClient:
        def generate_json(self, **kwargs):
            generated.append(kwargs)
            return {"summary": "must not run"}

    monkeypatch.setattr("sage.core.mcp_audit.load_tools_manifest", lambda: {})
    monkeypatch.setattr("sage.core.mcp_audit.LLMClient.from_env", lambda *args, **kwargs: _StubClient())
    monkeypatch.setattr(
        SAGECoreOrchestrator,
        "_target_root_dir",
        classmethod(lambda cls, project_root, target: tmp_path / "artifacts" / "mcp"),
    )

    result = MCPAuditRunner(planner=_StubPlanner(), runtime=_StubRuntime()).run("http://example.com/mcp")

    assert generated == []
    assert result["metrics"]["http_requests"] == 1
    assert result["metrics"]["llm"]["used_calls"] == 0
    assert result["metrics"]["llm"]["denied_by_purpose"] == {"mcp_report": 1}
    assert Path(result["metrics_path"]).is_file()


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

    for prefix in ("SAGE_POC_LLM", "SAGE_REVIEW_PRIMARY_LLM"):
        for suffix in ("BASE_URL", "MODEL", "API_KEY", "PROVIDER"):
            monkeypatch.delenv(f"{prefix}_{suffix}", raising=False)
    monkeypatch.setenv("SAGE_VERIFY_LLM_MODEL", "verify-model")
    monkeypatch.setattr("sage.core.mcp_audit.LLMClient.from_env", _fake_from_env)

    client = MCPAuditRunner._report_llm()

    assert isinstance(client, _StubClient)
    assert calls == [("SAGE_VERIFY_LLM", "SAGE_LLM")]


def test_mcp_audit_report_llm_is_disabled_without_provider_config(monkeypatch):
    prefixes = ["SAGE_POC_LLM", "SAGE_REVIEW_PRIMARY_LLM", "SAGE_VERIFY_LLM", "SAGE_LLM"]
    for prefix in prefixes:
        for suffix in ("BASE_URL", "MODEL", "API_KEY", "PROVIDER"):
            monkeypatch.delenv(f"{prefix}_{suffix}", raising=False)
    monkeypatch.setenv("SAGE_VERIFY_LLM_TIMEOUT_SEC", "1")
    monkeypatch.setenv("SAGE_VERIFY_LLM_MAX_OUTPUT_TOKENS", "128")
    calls = []

    def _fake_from_env(*args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("LLMClient.from_env should not be called")

    monkeypatch.setattr("sage.core.mcp_audit.LLMClient.from_env", _fake_from_env)

    assert MCPAuditRunner._report_llm() is None
    assert calls == []


def test_mcp_audit_report_llm_uses_shared_config(monkeypatch):
    for prefix in ("SAGE_POC_LLM", "SAGE_REVIEW_PRIMARY_LLM", "SAGE_VERIFY_LLM"):
        for suffix in ("BASE_URL", "MODEL", "API_KEY", "PROVIDER"):
            monkeypatch.delenv(f"{prefix}_{suffix}", raising=False)
    monkeypatch.setenv("SAGE_LLM_BASE_URL", "https://llm.example/v1")
    calls: list[tuple[str, str | None]] = []
    client = object()

    def _fake_from_env(prefix: str = "SAGE_LLM", fallback_prefix: str | None = "SAGE_LLM"):
        calls.append((prefix, fallback_prefix))
        return client

    monkeypatch.setattr("sage.core.mcp_audit.LLMClient.from_env", _fake_from_env)

    assert MCPAuditRunner._report_llm() is client
    assert calls == [("SAGE_LLM", None)]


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


def test_verification_handoff_preserves_structured_blackbox_probes():
    orchestrator = SAGECoreOrchestrator(profile="safe")
    verification = {
        "verdict": "fail",
        "final_score": 58,
        "reason": "Reflection needs an execution control",
        "analysis_mode": "blackbox",
        "candidate_assessments": [
            {
                "candidate_id": "candidate-xss",
                "verdict": "inconclusive",
                "evidence_basis": ["marker reflected"],
                "contradictions": ["execution not observed"],
                "exploit_conditions": ["HTML context must be executable"],
                "missing_evidence": ["browser execution"],
            }
        ],
        "probe_recommendations": [
            {
                "goal": "Check whether the reflected marker executes in a browser",
                "tool": "dom_xss_probe",
                "target": "same",
                "params": {"url": "http://example.com/search?q={{payload}}"},
                "success_criteria": "browser callback or controlled DOM marker",
                "safety": "non-destructive marker only",
            }
        ],
    }

    handoff = orchestrator._verification_handoff_payload(verification)
    instruction = orchestrator._verification_followup_instruction(verification)

    assert handoff["analysis_mode"] == "blackbox"
    assert handoff["candidate_assessments"][0]["candidate_id"] == "candidate-xss"
    assert handoff["probe_recommendations"][0]["tool"] == "dom_xss_probe"
    assert "Structured probe recommendations" in instruction
    assert "dom_xss_probe" in instruction
    assert orchestrator._should_continue_from_verification(verification, loop_index=0) is True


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

    # max_llm_steps limits response breadth, not call count; the shared call budget disables
    # requests without permanently mutating the reusable planner.
    assert planner.max_llm_steps == 7
    assert planner._llm_usable is False
    assert planner._secondary_llm_usable is False

    monkeypatch.setenv("SAGE_MAX_LLM_CALLS", "2")
    SAGECoreOrchestrator(planner=planner).run(target="http://example.com")
    assert planner._llm_usable is None
    assert planner._secondary_llm_usable is None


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


def test_orchestrator_reuses_final_analysis_and_writes_metrics(monkeypatch, tmp_path):
    monkeypatch.setenv("SAGE_MAX_LLM_CALLS", "0")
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
        calls = 0

        def evaluate(self, **kwargs):
            self.__class__.calls += 1
            return {"verdict": "pass", "final_score": 80, "reason": "ok", "next_actions": []}

    monkeypatch.setattr("sage.core.orchestrator.VerificationJudge", _StubJudge)

    result = SAGECoreOrchestrator(planner=_StubPlanner()).run(target="http://example.com")

    assert _StubJudge.calls == 1
    assert result["metrics"]["analysis_count"] == 1
    assert result["metrics"]["llm"]["max_calls"] == 0
    metrics_path = tmp_path / "artifacts" / "target" / "run-001" / "metrics.json"
    latest_metrics = tmp_path / "artifacts" / "target" / "latest" / "metrics.json"
    assert json.loads(metrics_path.read_text(encoding="utf-8"))["analysis_count"] == 1
    assert metrics_path.samefile(latest_metrics)


def test_context_only_run_skips_verification(monkeypatch, tmp_path):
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

    class _ExplodingJudge:
        def evaluate(self, **kwargs):
            raise AssertionError("context-only run must not invoke verification")

    monkeypatch.setattr("sage.core.orchestrator.VerificationJudge", _ExplodingJudge)

    result = SAGECoreOrchestrator(planner=_StubPlanner()).run(
        target="http://example.com",
        verification_enabled=False,
    )

    assert result["verification"]["verdict"] == "not_run"
    assert result["metrics"]["analysis_count"] == 1


def test_quick_scan_schedules_browser_for_javascript_api_call():
    from sage.core.planner import AdaptivePlannerSelfCorrection

    observations = [{"type": "js_api_call", "value": "http://example.com/check", "confidence": 0.8}]
    assert AdaptivePlannerSelfCorrection._should_schedule_browser(observations, "quick", set())
