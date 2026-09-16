import json

import pytest

from sage.app import cli
from sage.execution.interactive_login import captured_session_from_state
from sage.core.program_policy import ProgramPolicy


def test_run_parser_accepts_http_budget_and_early_stop_options():
    args = cli._build_parser().parse_args(
        [
            "run",
            "http://example.com",
            "--max-requests",
            "80",
            "--max-rps",
            "4.5",
            "--max-wall-time",
            "30",
            "--max-network-concurrency",
            "2",
            "--max-retries",
            "1",
            "--retry-backoff",
            "0.25",
            "--insecure-tls",
            "--no-stop-on-confirmed",
        ]
    )

    assert args.max_requests == 80
    assert args.max_rps == 4.5
    assert args.max_wall_time == 30
    assert args.max_network_concurrency == 2
    assert args.max_retries == 1
    assert args.retry_backoff == 0.25
    assert args.insecure_tls is True
    assert args.stop_on_confirmed is False


def test_passive_only_forces_offline_mode(monkeypatch):
    # By default, plain --passive-only still implies --offline (only --triage-with-llm opts
    # out of this - see test_passive_only_with_triage_with_llm_does_not_force_offline below).
    monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)
    monkeypatch.delenv("SAGE_PASSIVE_ONLY", raising=False)
    seen = {}

    def _fake_main_impl(args):
        seen["offline"] = args.offline
        seen["SAGE_OFFLINE_MODE"] = cli.os.environ.get("SAGE_OFFLINE_MODE")
        seen["SAGE_PASSIVE_ONLY"] = cli.os.environ.get("SAGE_PASSIVE_ONLY")
        return 0

    monkeypatch.setattr(cli, "_main_impl", _fake_main_impl)
    rc = cli.main(["run", "http://example.com", "--passive-only"])

    assert rc == 0
    assert seen["offline"] is True
    assert seen["SAGE_OFFLINE_MODE"] == "1"
    assert seen["SAGE_PASSIVE_ONLY"] == "1"
    # both env vars are restored after main() returns, same as plain --offline already does
    assert cli.os.environ.get("SAGE_OFFLINE_MODE") is None
    assert cli.os.environ.get("SAGE_PASSIVE_ONLY") is None


def test_passive_only_with_triage_with_llm_does_not_force_offline(monkeypatch):
    # --triage-with-llm opts out of --passive-only's default --offline so
    # candidate_triage.py's batched annotation pass can use a real LLM client. This is only
    # safe because core/planner.py blocks the planner's free-form step-suggestion call
    # outright under SAGE_PASSIVE_ONLY, regardless of offline mode.
    monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)
    monkeypatch.delenv("SAGE_PASSIVE_ONLY", raising=False)
    seen = {}

    def _fake_main_impl(args):
        seen["offline"] = args.offline
        seen["SAGE_OFFLINE_MODE"] = cli.os.environ.get("SAGE_OFFLINE_MODE")
        seen["SAGE_PASSIVE_ONLY"] = cli.os.environ.get("SAGE_PASSIVE_ONLY")
        return 0

    monkeypatch.setattr(cli, "_main_impl", _fake_main_impl)
    rc = cli.main(["run", "http://example.com", "--passive-only", "--triage-with-llm"])

    assert rc == 0
    assert seen["offline"] is False
    assert seen["SAGE_OFFLINE_MODE"] is None
    assert seen["SAGE_PASSIVE_ONLY"] == "1"


def test_run_parser_accepts_staged_verification_flags():
    args = cli._build_parser().parse_args(
        [
            "run", "http://example.com",
            "--passive-only",
            "--candidates-file", "candidates_untested.json",
            "--only-candidates", "cand-aaa,cand-bbb",
        ]
    )
    assert args.passive_only is True
    assert args.candidates_file == "candidates_untested.json"
    assert args.only_candidates == "cand-aaa,cand-bbb"


def test_parse_candidate_ids_splits_and_strips():
    assert cli._parse_candidate_ids("cand-aaa, cand-bbb ,cand-ccc") == ["cand-aaa", "cand-bbb", "cand-ccc"]


def test_parse_candidate_ids_none_or_empty_returns_none():
    assert cli._parse_candidate_ids(None) is None
    assert cli._parse_candidate_ids("") is None
    assert cli._parse_candidate_ids("   ") is None


def test_run_parser_accepts_natural_language_program_rules():
    args = cli._build_parser().parse_args(
        ["run", "https://api.example.com", "--program-rules", "초당 2회, DoS 금지"]
    )

    assert args.program_rules == "초당 2회, DoS 금지"


def test_reviewed_program_policy_loads_without_llm(tmp_path):
    path = tmp_path / "program_policy.json"
    path.write_text(
        json.dumps(
            {
                "in_scope": ["api.example.com"],
                "prohibited_test_types": ["dos"],
                "limits": {"max_rps": 2},
            }
        ),
        encoding="utf-8",
    )
    args = cli._build_parser().parse_args(
        ["run", "https://api.example.com", "--program-policy", str(path)]
    )

    policy = cli._load_program_policy(args)

    assert isinstance(policy, ProgramPolicy)
    assert policy.in_scope == ("api.example.com",)
    assert policy.prohibited_test_types == ("denial_of_service",)
    assert policy.max_rps == 2.0


def test_ambiguous_program_policy_fails_closed(monkeypatch):
    class _Interpreter:
        def interpret(self, text):
            return ProgramPolicy(ambiguities=("대량 자동화의 정확한 속도가 불명확함",))

    monkeypatch.setattr(cli, "ProgramPolicyInterpreter", _Interpreter)
    args = cli._build_parser().parse_args(
        ["run", "https://api.example.com", "--program-rules", "대량 자동화는 자제"]
    )

    with pytest.raises(SystemExit, match="contains ambiguities"):
        cli._load_program_policy(args)


def test_dangerous_browser_actions_require_exploit_profile_and_explicit_scope():
    with pytest.raises(SystemExit, match="requires --profile exploit"):
        cli.main(
            [
                "run",
                "http://example.com",
                "--scope",
                "example.com",
                "--allow-dangerous-browser-actions",
            ]
        )

    with pytest.raises(SystemExit, match="requires at least one explicit --scope"):
        cli.main(
            [
                "run",
                "http://example.com",
                "--profile",
                "exploit",
                "--allow-dangerous-browser-actions",
            ]
        )


def test_dangerous_browser_action_limit_is_forwarded_to_orchestrator(monkeypatch, tmp_path):
    calls: list[dict] = []

    class _StubOrchestrator:
        def __init__(self, profile):
            assert profile == "exploit"

        def run(self, **kwargs):
            calls.append(kwargs)
            return {"report_md": "", "output_dir": str(tmp_path), "target_root": str(tmp_path)}

    monkeypatch.setattr(cli, "SAGECoreOrchestrator", _StubOrchestrator)

    assert cli.main(
        [
            "run",
            "http://example.com",
            "--profile",
            "exploit",
            "--scope",
            "example.com",
            "--allow-dangerous-browser-actions",
            "--max-dangerous-browser-clicks",
            "5",
        ]
    ) == 0

    assert calls[0]["allow_dangerous_browser_actions"] is True
    assert calls[0]["max_dangerous_browser_clicks"] == 5


def test_run_parser_accepts_two_interactive_browser_identities_without_legacy_flag():
    args = cli._build_parser().parse_args(
        [
            "run",
            "https://example.test/orders/17",
            "--interactive-identity",
            "attacker=https://example.test/login",
            "--interactive-identity",
            "victim=https://example.test/sign-in",
        ]
    )

    assert cli._interactive_login_specs(args) == [
        ("attacker", "https://example.test/login"),
        ("victim", "https://example.test/sign-in"),
    ]


def test_interactive_identity_validation_rejects_duplicates_and_more_than_two():
    duplicate = cli._build_parser().parse_args(
        ["run", "https://example.test", "--interactive-identity", "attacker", "--interactive-identity", "attacker"]
    )
    with pytest.raises(ValueError, match="duplicate interactive identity"):
        cli._interactive_login_specs(duplicate)

    excessive = cli._build_parser().parse_args(
        [
            "run",
            "https://example.test",
            "--interactive-identity",
            "one",
            "--interactive-identity",
            "two",
            "--interactive-identity",
            "three",
        ]
    )
    with pytest.raises(ValueError, match="at most 2"):
        cli._interactive_login_specs(excessive)

    invalid = cli._build_parser().parse_args(
        ["run", "https://example.test", "--interactive-identity", "victim account"]
    )
    with pytest.raises(ValueError, match="letters, numbers"):
        cli._interactive_login_specs(invalid)


def test_multi_identity_login_is_sequential_isolated_and_safe_in_output(monkeypatch, capsys):
    captures: list[dict] = []
    configured: list[dict] = []

    def capture(**kwargs):
        captures.append(kwargs)
        name = kwargs["identity_name"]
        return captured_session_from_state(
            target="https://example.test/orders/17",
            identity_name=name,
            storage_state={
                "cookies": [
                    {
                        "name": "sid",
                        "value": f"{name}-cookie-secret",
                        "domain": "example.test",
                        "path": "/",
                    }
                ],
                "origins": [],
            },
            session_storage={"https://example.test": {"temporary": f"{name}-storage-secret"}},
        )

    class _Runtime:
        def configure_browser_session(self, **kwargs):
            configured.append(kwargs)

        def clear_sensitive_state(self):
            configured.append({"cleared": True})

    class _Orchestrator:
        runtime = _Runtime()

    monkeypatch.setattr(cli, "capture_interactive_login", capture)
    args = cli._build_parser().parse_args(
        [
            "run",
            "https://example.test/orders/17",
            "--interactive-identity",
            "attacker=https://example.test/login",
            "--interactive-identity",
            "victim=https://example.test/login",
        ]
    )

    identities, _ = cli._capture_login_for_run(
        orchestrator=_Orchestrator(),
        args=args,
        target=args.target,
        identities=[{"name": "victim", "cookies": {"sid": "stale"}, "headers": {}}],
    )

    assert [call["identity_name"] for call in captures] == ["attacker", "victim"]
    assert [call["login_url"] for call in captures] == [
        "https://example.test/login",
        "https://example.test/login",
    ]
    assert [call["make_default"] for call in configured] == [True, False]
    assert [identity["name"] for identity in identities] == ["attacker", "victim"]
    assert identities[0]["cookies"]["sid"] == "attacker-cookie-secret"
    assert identities[1]["cookies"]["sid"] == "victim-cookie-secret"
    output = capsys.readouterr().err
    assert "attacker-cookie-secret" not in output
    assert "victim-cookie-secret" not in output
    assert "storage-secret" not in output


def test_second_interactive_login_failure_clears_first_captured_session(monkeypatch):
    configured: list[dict] = []
    capture_count = 0

    def capture(**kwargs):
        nonlocal capture_count
        capture_count += 1
        if capture_count == 2:
            raise RuntimeError("second browser closed")
        return captured_session_from_state(
            target="https://example.test/account",
            identity_name=kwargs["identity_name"],
            storage_state={
                "cookies": [{"name": "sid", "value": "first-secret", "domain": "example.test", "path": "/"}],
                "origins": [],
            },
        )

    class _Runtime:
        def configure_browser_session(self, **kwargs):
            configured.append(kwargs)

        def clear_sensitive_state(self):
            configured.append({"cleared": True})

    class _Orchestrator:
        runtime = _Runtime()

    monkeypatch.setattr(cli, "capture_interactive_login", capture)
    args = cli._build_parser().parse_args(
        [
            "run",
            "https://example.test/account",
            "--interactive-identity",
            "attacker",
            "--interactive-identity",
            "victim",
        ]
    )

    with pytest.raises(SystemExit, match="second browser closed"):
        cli._capture_login_for_run(
            orchestrator=_Orchestrator(),
            args=args,
            target=args.target,
            identities=[],
        )

    assert configured[0]["identity_name"] == "attacker"
    assert configured[-1] == {"cleared": True}


def test_run_request_imports_raw_request_without_passing_secrets_in_target_or_instruction(tmp_path, monkeypatch, capsys):
    request = tmp_path / "request.txt"
    request.write_text(
        "POST /api/orders HTTP/1.1\n"
        "Host: example.test\n"
        "Authorization: Bearer private-token\n"
        "Content-Type: application/json\n\n"
        '{"id":"17","password":"hidden"}',
        encoding="utf-8",
    )
    calls = []

    class _StubOrchestrator:
        def __init__(self, profile):
            assert profile == "exploit"

        def run(self, **kwargs):
            calls.append(kwargs)
            return {"output_dir": str(tmp_path), "handoff_artifacts": []}

    monkeypatch.setattr(cli, "SAGECoreOrchestrator", _StubOrchestrator)

    assert cli.main(["run-request", str(request), "--scope", "example.test", "--poc"]) == 0

    assert calls[0]["target"] == "http://example.test/api/orders"
    assert calls[0]["imported_request"]["headers"]["Authorization"] == "Bearer private-token"
    printed = capsys.readouterr().out
    assert "private-token" not in printed
    assert "hidden" not in printed
    assert '"body_kind": "json"' in printed


def test_run_request_interactive_login_replaces_stale_auth_and_clears_runtime(tmp_path, monkeypatch, capsys):
    request = tmp_path / "request.txt"
    request.write_text(
        "GET /account HTTP/1.1\nHost: example.test\n"
        "Authorization: Bearer stale-token\nCookie: sid=stale-cookie\n\n",
        encoding="utf-8",
    )
    captured = captured_session_from_state(
        target="http://example.test/account",
        identity_name="attacker",
        storage_state={
            "cookies": [{"name": "sid", "value": "fresh-cookie-secret", "domain": "example.test", "path": "/"}],
            "origins": [
                {
                    "origin": "http://example.test",
                    "localStorage": [{"name": "token", "value": "fresh-token-secret"}],
                }
            ],
        },
        token_key="token",
    )
    monkeypatch.setattr(cli, "capture_interactive_login", lambda **kwargs: captured)
    calls: list[dict] = []
    runtime_calls: list[dict] = []

    class _Runtime:
        def configure_browser_session(self, **kwargs):
            runtime_calls.append(kwargs)

        def clear_sensitive_state(self):
            runtime_calls.append({"cleared": True})

    class _StubOrchestrator:
        def __init__(self, profile):
            self.runtime = _Runtime()

        def run(self, **kwargs):
            calls.append(kwargs)
            return {"output_dir": str(tmp_path), "handoff_artifacts": []}

    monkeypatch.setattr(cli, "SAGECoreOrchestrator", _StubOrchestrator)

    assert cli.main(
        [
            "run-request",
            str(request),
            "--interactive-login",
            "--login-token-key",
            "token",
            "--scope",
            "example.test",
        ]
    ) == 0

    assert calls[0]["imported_request"]["headers"] == {}
    assert calls[0]["identities"][0]["name"] == "attacker"
    assert calls[0]["identities"][0]["cookies"]["sid"] == "fresh-cookie-secret"
    assert runtime_calls[-1] == {"cleared": True}
    captured_output = capsys.readouterr()
    output = captured_output.out + captured_output.err
    assert "stale-token" not in output
    assert "stale-cookie" not in output
    assert "fresh-token-secret" not in output
    assert "fresh-cookie-secret" not in output


def test_main_loads_local_env_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("SAGE_CHAT_LLM_MODEL=codex-test\n", encoding="utf-8")
    monkeypatch.delenv("SAGE_CHAT_LLM_MODEL", raising=False)
    monkeypatch.setattr(cli, "run_tui", lambda target="": None)

    rc = cli.main([])

    assert rc == 0
    assert cli.os.environ["SAGE_CHAT_LLM_MODEL"] == "codex-test"


def test_main_loads_project_env_file_outside_project_cwd(tmp_path, monkeypatch):
    fake_project = tmp_path / "proj"
    fake_project.mkdir()
    fake_app_dir = fake_project / "app"
    fake_app_dir.mkdir()
    (fake_project / ".env").write_text("SAGE_CHAT_LLM_MODEL=project-codex\n", encoding="utf-8")

    original_file = cli.__file__
    monkeypatch.setattr(cli, "__file__", str(fake_app_dir / "cli.py"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("SAGE_CHAT_LLM_MODEL", raising=False)
    monkeypatch.setattr(cli, "run_tui", lambda target="": None)

    rc = cli.main([])

    assert rc == 0
    assert cli.os.environ["SAGE_CHAT_LLM_MODEL"] == "project-codex"
    monkeypatch.setattr(cli, "__file__", original_file)


def test_main_without_command_opens_tui(monkeypatch):
    called = {"value": False}

    def _fake_run_tui(target: str = "") -> None:
        called["value"] = True

    monkeypatch.setattr(cli, "run_tui", _fake_run_tui)

    rc = cli.main([])

    assert rc == 0
    assert called["value"] is True


def test_mcp_audit_command_runs_runner(monkeypatch):
    called = {"value": False}

    class _StubRunner:
        def __init__(self, profile: str, max_steps: int):
            assert profile == "safe"
            assert max_steps == 4

        def run(self, target: str, instruction: str = "", max_steps: int | None = None):
            called["value"] = True
            return {
                "report_md": "# SAGE MCP Audit\n## Summary\n## Evidence",
                "report_md_path": "/tmp/mcp_audit.md",
                "evidence_json_path": "/tmp/mcp_evidence.json",
                "runlog_path": "/tmp/runlog.json",
                "output_dir": ".",
                "steps_run": 3,
            }

        @property
        def evidence(self):
            class _Evidence:
                def to_list(self):
                    return []

                def claims_list(self):
                    return []

            return _Evidence()

        @property
        def kg(self):
            class _KG:
                nodes = {}

            return _KG()

        @classmethod
        def sync_latest_artifacts(cls, target_root, out_dir, file_names):
            return None

    class _StubJudge:
        def evaluate(self, **kwargs):
            return {"final_score": 90}

        def write_outputs_to_dir(self, **kwargs):
            return {"json": "/tmp/verification.json", "markdown": "/tmp/verification.md"}

    monkeypatch.setattr(cli, "MCPAuditRunner", _StubRunner)
    monkeypatch.setattr(cli, "VerificationJudge", _StubJudge)

    rc = cli.main(["mcp-audit", "http://example.com/mcp", "--max-steps", "4"])

    assert rc == 0
    assert called["value"] is True


def test_llm_check_prints_configured_and_resolved_models(monkeypatch, capsys):
    class _StubClient:
        provider = "openai"
        base_url = "https://api.openai.com/v1"
        model = "codex"

        def _resolve_runtime_config(self):
            return ("openai", "https://api.openai.com/v1", "codex-mini-latest")

        def generate_json(self, system_prompt: str, user_prompt: str):
            return {"ok": True, "model": "GPT-4", "provider": "OpenAI"}

    seen = {"prefix": None}

    def _fake_from_env(prefix):
        seen["prefix"] = prefix
        return _StubClient()

    monkeypatch.setattr(cli.LLMClient, "from_env", _fake_from_env)

    rc = cli.main(["llm-check"])

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert rc == 0
    assert seen["prefix"] == "SAGE_VERIFY_LLM"
    assert payload["configured"]["role"] == "verify"
    assert payload["configured"]["model"] == "codex"
    assert payload["resolved"]["model"] == "codex-mini-latest"
    assert payload["response"]["model"] == "GPT-4"


def test_llm_check_can_target_planner_role(monkeypatch, capsys):
    class _StubClient:
        provider = "openai"
        base_url = "https://api.openai.com/v1"
        model = "gpt-5.1-codex-mini"

        def _resolve_runtime_config(self):
            return ("openai", "https://api.openai.com/v1", "gpt-5.1-codex-mini")

        def generate_json(self, system_prompt: str, user_prompt: str):
            return {"ok": True, "model": "planner-self-report", "provider": "OpenAI"}

    seen = {"prefix": None}

    def _fake_from_env(prefix):
        seen["prefix"] = prefix
        return _StubClient()

    monkeypatch.setattr(cli.LLMClient, "from_env", _fake_from_env)

    rc = cli.main(["llm-check", "--role", "planner"])

    out = capsys.readouterr().out
    payload = json.loads(out)
    assert rc == 0
    assert seen["prefix"] == "SAGE_PLANNER_LLM"
    assert payload["configured"]["role"] == "planner"
    assert payload["resolved"]["model"] == "gpt-5.1-codex-mini"


def test_run_command_with_context_reads_context_before_web(monkeypatch, tmp_path):
    context_file = tmp_path / "app.py"
    context_file.write_text("FLAG_PATH='flag.txt'\n", encoding="utf-8")
    calls: list[dict] = []

    class _StubOrchestrator:
        def __init__(self, profile: str):
            self.profile = profile

        def run(self, **kwargs):
            calls.append(kwargs)
            return {"report_md": "", "output_dir": str(tmp_path), "target_root": str(tmp_path)}

    monkeypatch.setattr(cli, "SAGECoreOrchestrator", _StubOrchestrator)

    rc = cli.main(
        [
            "run",
            "http://example.com",
            "--context",
            str(context_file),
            "--description",
            "Dreamhack token challenge",
            "--instruction",
            "find flag",
        ]
    )

    assert rc == 0
    assert len(calls) == 2
    assert calls[0]["target"] == str(context_file.resolve())
    assert "priority source of truth" in calls[0]["instruction"]
    assert calls[1]["target"] == "http://example.com"
    assert "Problem description: Dreamhack token challenge" in calls[1]["instruction"]
    assert "Local context priority" in calls[1]["instruction"]


def test_wargame_and_poc_enable_handoff(monkeypatch, tmp_path):
    calls: list[dict] = []

    class _StubOrchestrator:
        def __init__(self, profile: str):
            pass

        def run(self, **kwargs):
            calls.append(kwargs)
            return {"report_md": "", "output_dir": str(tmp_path), "target_root": str(tmp_path)}

    monkeypatch.setattr(cli, "SAGECoreOrchestrator", _StubOrchestrator)

    assert cli.main(["run", "http://example.com", "--wargame"]) == 0
    assert calls[-1]["handoff_enabled"] is True
    assert calls[-1]["wargame_mode"] is True

    assert cli.main(["run", "http://example.com", "--poc"]) == 0
    assert calls[-1]["handoff_enabled"] is True


def test_offline_run_disables_planner_llms_and_defaults_local_baron(monkeypatch, tmp_path):
    calls: list[dict] = []

    for key in [
        "SAGE_OFFLINE_MODE",
        "SAGE_MAX_LLM_CALLS",
        "SAGE_ENABLE_SECONDARY_PLANNER",
        "SAGE_ENABLE_EVIDENCE_SUMMARY",
        "SAGE_LLM_PROVIDER",
        "SAGE_LLM_BASE_URL",
        "SAGE_LLM_MODEL",
        "SAGE_LLM_API_KEY",
        "SAGE_PLANNER_LLM_PROVIDER",
        "SAGE_PLANNER_LLM_BASE_URL",
        "SAGE_PLANNER_LLM_MODEL",
        "SAGE_VERIFY_LLM_PROVIDER",
        "SAGE_VERIFY_LLM_BASE_URL",
        "SAGE_VERIFY_LLM_MODEL",
        "SAGE_REVIEW_PRIMARY_LLM_PROVIDER",
        "SAGE_REVIEW_PRIMARY_LLM_BASE_URL",
        "SAGE_REVIEW_PRIMARY_LLM_MODEL",
        "SAGE_POC_LLM_PROVIDER",
        "SAGE_POC_LLM_BASE_URL",
        "SAGE_POC_LLM_MODEL",
    ]:
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("SAGE_LLM_PROVIDER", "openai")
    monkeypatch.setenv("SAGE_LLM_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setenv("SAGE_LLM_MODEL", "gpt-5.1-codex-mini")
    monkeypatch.setenv("SAGE_PLANNER_LLM_PROVIDER", "openai")
    monkeypatch.setenv("SAGE_PLANNER_LLM_BASE_URL", "https://api.openai.com/v1")
    monkeypatch.setenv("SAGE_PLANNER_LLM_MODEL", "gpt-5.1-codex-mini")

    class _StubOrchestrator:
        def __init__(self, profile: str):
            pass

        def run(self, **kwargs):
            record = dict(kwargs)
            record["_env"] = {
                "SAGE_OFFLINE_MODE": cli.os.environ.get("SAGE_OFFLINE_MODE"),
                "SAGE_MAX_LLM_CALLS": cli.os.environ.get("SAGE_MAX_LLM_CALLS"),
                "SAGE_LLM_PROVIDER": cli.os.environ.get("SAGE_LLM_PROVIDER"),
                "SAGE_PLANNER_LLM_PROVIDER": cli.os.environ.get("SAGE_PLANNER_LLM_PROVIDER"),
                "SAGE_VERIFY_LLM_PROVIDER": cli.os.environ.get("SAGE_VERIFY_LLM_PROVIDER"),
                "SAGE_REVIEW_PRIMARY_LLM_MODEL": cli.os.environ.get("SAGE_REVIEW_PRIMARY_LLM_MODEL"),
                "SAGE_POC_LLM_MODEL": cli.os.environ.get("SAGE_POC_LLM_MODEL"),
            }
            calls.append(record)
            return {"report_md": "", "output_dir": str(tmp_path), "target_root": str(tmp_path)}

    monkeypatch.setattr(cli, "SAGECoreOrchestrator", _StubOrchestrator)

    assert cli.main(["run", "http://example.com", "--offline"]) == 0
    assert calls
    env = calls[-1]["_env"]
    assert env["SAGE_OFFLINE_MODE"] == "1"
    assert env["SAGE_MAX_LLM_CALLS"] == "0"
    assert env["SAGE_LLM_PROVIDER"] is None
    assert env["SAGE_PLANNER_LLM_PROVIDER"] is None
    assert env["SAGE_VERIFY_LLM_PROVIDER"] == "ollama"
    assert env["SAGE_REVIEW_PRIMARY_LLM_MODEL"] == cli.BARON_OLLAMA_MODEL
    assert env["SAGE_POC_LLM_MODEL"] == cli.BARON_OLLAMA_MODEL
    assert "SAGE_OFFLINE_MODE" not in cli.os.environ
    assert cli.os.environ["SAGE_LLM_PROVIDER"] == "openai"
    assert cli.os.environ["SAGE_PLANNER_LLM_PROVIDER"] == "openai"
    assert "Offline safe mode" in calls[-1]["instruction"]


def test_offline_run_with_context_still_reads_local_context(monkeypatch, tmp_path):
    context_file = tmp_path / "app.py"
    context_file.write_text("route = '/admin'\n", encoding="utf-8")
    calls: list[dict] = []
    monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)

    class _StubOrchestrator:
        def __init__(self, profile: str):
            pass

        def run(self, **kwargs):
            record = dict(kwargs)
            record["_offline_mode"] = cli.os.environ.get("SAGE_OFFLINE_MODE")
            calls.append(record)
            return {"report_md": "", "output_dir": str(tmp_path), "target_root": str(tmp_path)}

    monkeypatch.setattr(cli, "SAGECoreOrchestrator", _StubOrchestrator)

    assert cli.main(["run", "http://example.com", "--offline", "--context", str(context_file)]) == 0
    assert len(calls) == 2
    assert calls[0]["target"] == str(context_file.resolve())
    assert calls[1]["target"] == "http://example.com"
    assert calls[0]["_offline_mode"] == "1"
    assert calls[1]["_offline_mode"] == "1"
    assert "SAGE_OFFLINE_MODE" not in cli.os.environ


def test_offline_poc_instruction_marks_explicit_poc_mode(monkeypatch, tmp_path):
    calls: list[dict] = []
    monkeypatch.delenv("SAGE_OFFLINE_MODE", raising=False)

    class _StubOrchestrator:
        def __init__(self, profile: str):
            pass

        def run(self, **kwargs):
            calls.append(kwargs)
            return {"report_md": "", "output_dir": str(tmp_path), "target_root": str(tmp_path)}

    monkeypatch.setattr(cli, "SAGECoreOrchestrator", _StubOrchestrator)

    assert cli.main(["run", "http://example.com", "--offline", "--poc"]) == 0
    assert calls[-1]["handoff_enabled"] is True
    assert "Offline PoC mode" in calls[-1]["instruction"]


def test_burp_requires_explicit_approval_without_tty(monkeypatch):
    args = cli._build_parser().parse_args(["run", "https://example.com", "--burp"])
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: False)

    try:
        cli._approve_burp_for_run(args, args.target)
    except SystemExit as exc:
        assert "--approve-burp" in str(exc)
    else:
        raise AssertionError("Burp approval should be required")


def test_burp_noninteractive_approval_flag():
    args = cli._build_parser().parse_args(
        ["run", "https://example.com", "--burp", "--approve-burp"]
    )

    assert cli._approve_burp_for_run(args, args.target) is True
