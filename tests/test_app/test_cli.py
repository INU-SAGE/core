import json

from sage.app import cli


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
