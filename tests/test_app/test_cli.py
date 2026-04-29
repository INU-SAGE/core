from sage.app import cli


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
