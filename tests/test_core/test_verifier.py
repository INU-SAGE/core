from sage.core.verifier import VerificationJudge
from sage.llm.client import LLMClientError
from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph


class _StubLLM:
    def generate_json(self, system_prompt: str, user_prompt: str):
        return {
            "verdict": "pass",
            "final_score": 88,
            "reason": "evidence is sufficient",
        }


class _InvalidStubLLM:
    def generate_json(self, system_prompt: str, user_prompt: str):
        return {
            "kg_node_count": 49,
            "evidence": [],
            "mcp_focus": {"exposures": ["tool_output_instruction_injection"]},
        }


class _LooseStubLLM:
    def generate_json(self, system_prompt: str, user_prompt: str):
        return {
            "verdict": "pass",
            "final_score": 77,
        }


class _TextRecoveryStubLLM:
    def generate_json(self, system_prompt: str, user_prompt: str):
        return {"unexpected": "shape"}

    def generate_text(self, system_prompt: str, user_prompt: str):
        return "VERDICT: pass\nSCORE: 83\nREASON: text fallback worked"


class _StageStubLLM:
    def __init__(self, name: str, fail: bool = False):
        self.name = name
        self.fail = fail

    def generate_json(self, system_prompt: str, user_prompt: str):
        if self.fail:
            raise LLMClientError(f"{self.name} unavailable")
        return {
            "verdict": "pass",
            "final_score": 80 if self.name == "triage" else 90 if self.name == "peer_review" else 95,
            "reason": f"{self.name} ok",
        }


class _CaptureStageLLM(_StageStubLLM):
    def __init__(self, name: str, sink: list[tuple[str, str]]):
        super().__init__(name)
        self.sink = sink

    def generate_json(self, system_prompt: str, user_prompt: str):
        self.sink.append((system_prompt, user_prompt))
        return super().generate_json(system_prompt, user_prompt)


def test_verifier_uses_llm_result_when_available():
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "httpx", "target": "http://example.com", "params": {}},
        result={"runner": "local", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{"type": "service", "value": "nginx", "confidence": 0.75}],
    )
    judge = VerificationJudge(llm=_StubLLM())
    result = judge.evaluate(
        target="example.com",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )
    assert result["judge_mode"] == "llm"
    assert result["final_score"] == 88


def test_verifier_falls_back_when_llm_schema_is_invalid():
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "httpx", "target": "http://example.com", "params": {}},
        result={"runner": "local", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{"type": "service", "value": "nginx", "confidence": 0.75}],
    )
    judge = VerificationJudge(llm=_InvalidStubLLM())
    result = judge.evaluate(
        target="example.com",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["judge_mode"] == "heuristic"
    assert result["final_score"] >= 0
    assert "invalid verification schema" in result["llm_error"]


def test_verifier_accepts_minimal_llm_result_and_synthesizes_reason():
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "httpx", "target": "http://example.com", "params": {}},
        result={"runner": "local", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{"type": "service", "value": "nginx", "confidence": 0.75}],
    )
    judge = VerificationJudge(llm=_LooseStubLLM())
    result = judge.evaluate(
        target="example.com",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["judge_mode"] == "llm"
    assert result["final_score"] == 77
    assert result["reason"]


def test_verifier_recovers_from_text_format_when_json_is_invalid():
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "httpx", "target": "http://example.com", "params": {}},
        result={"runner": "local", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{"type": "service", "value": "nginx", "confidence": 0.75}],
    )
    judge = VerificationJudge(llm=_TextRecoveryStubLLM())
    result = judge.evaluate(
        target="example.com",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["judge_mode"] == "llm"
    assert result["final_score"] == 83
    assert result["reason"] == "text fallback worked"


def test_verifier_runs_multi_stage_pipeline(monkeypatch):
    monkeypatch.setenv("SAGE_REVIEW_PRIMARY_LLM_MODEL", "gpt-stage")
    monkeypatch.setenv("SAGE_REVIEW_SECONDARY_LLM_MODEL", "claude-stage")
    monkeypatch.setenv("SAGE_POC_LLM_MODEL", "gpt-poc-stage")

    def _fake_from_env(prefix: str):
        mapping = {
            "SAGE_REVIEW_PRIMARY_LLM": _StageStubLLM("triage"),
            "SAGE_REVIEW_SECONDARY_LLM": _StageStubLLM("peer_review"),
            "SAGE_POC_LLM": _StageStubLLM("poc_review"),
        }
        return mapping[prefix]

    monkeypatch.setattr("sage.core.verifier.LLMClient.from_env", _fake_from_env)

    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "httpx", "target": "http://example.com", "params": {}},
        result={"runner": "local", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{"type": "service", "value": "nginx", "confidence": 0.75}],
    )
    judge = VerificationJudge()
    result = judge.evaluate(
        target="example.com",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["judge_mode"] == "llm_pipeline"
    assert result["final_score"] == 95
    assert len(result["verification_stages"]) == 3
    assert result["verification_stages"][0]["stage"] == "triage"
    assert result["verification_stages"][-1]["stage"] == "poc_review"


def test_verifier_returns_last_success_when_pipeline_stage_fails(monkeypatch):
    monkeypatch.setenv("SAGE_REVIEW_PRIMARY_LLM_MODEL", "gpt-stage")
    monkeypatch.setenv("SAGE_REVIEW_SECONDARY_LLM_MODEL", "claude-stage")

    def _fake_from_env(prefix: str):
        mapping = {
            "SAGE_REVIEW_PRIMARY_LLM": _StageStubLLM("triage"),
            "SAGE_REVIEW_SECONDARY_LLM": _StageStubLLM("peer_review", fail=True),
            "SAGE_POC_LLM": _StageStubLLM("poc_review"),
        }
        return mapping[prefix]

    monkeypatch.setattr("sage.core.verifier.LLMClient.from_env", _fake_from_env)

    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "httpx", "target": "http://example.com", "params": {}},
        result={"runner": "local", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{"type": "service", "value": "nginx", "confidence": 0.75}],
    )
    judge = VerificationJudge()
    result = judge.evaluate(
        target="example.com",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["judge_mode"] == "llm_pipeline"
    assert result["final_score"] == 80
    assert "peer_review unavailable" in result["llm_error"]
    assert result["verification_stages"][-1]["status"] == "error"


def test_verifier_pipeline_falls_back_when_stage_schema_is_invalid(monkeypatch):
    monkeypatch.setenv("SAGE_REVIEW_PRIMARY_LLM_MODEL", "gpt-stage")

    class _BadStage:
        def generate_json(self, system_prompt: str, user_prompt: str):
            return {"mcp_focus": {"tools": ["get_document"]}}

    monkeypatch.setattr("sage.core.verifier.LLMClient.from_env", lambda prefix: _BadStage())

    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "httpx", "target": "http://example.com", "params": {}},
        result={"runner": "local", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{"type": "service", "value": "nginx", "confidence": 0.75}],
    )
    judge = VerificationJudge()
    result = judge.evaluate(
        target="example.com",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["judge_mode"] == "heuristic"
    assert "invalid verification schema" in result["llm_error"]
    assert result["verification_stages"][-1]["status"] == "error"


def test_verifier_includes_mcp_context_in_stage_prompt(monkeypatch):
    prompts: list[tuple[str, str]] = []
    monkeypatch.setenv("SAGE_REVIEW_PRIMARY_LLM_MODEL", "gpt-stage")
    monkeypatch.setenv("SAGE_REVIEW_SECONDARY_LLM_MODEL", "claude-stage")
    monkeypatch.setenv("SAGE_POC_LLM_MODEL", "gpt-poc-stage")

    def _fake_from_env(prefix: str):
        mapping = {
            "SAGE_REVIEW_PRIMARY_LLM": _CaptureStageLLM("triage", prompts),
            "SAGE_REVIEW_SECONDARY_LLM": _CaptureStageLLM("peer_review", prompts),
            "SAGE_POC_LLM": _CaptureStageLLM("poc_review", prompts),
        }
        return mapping[prefix]

    monkeypatch.setattr("sage.core.verifier.LLMClient.from_env", _fake_from_env)

    evidence = EvidenceStore(
        items=[
            {
                "evidence_id": "evi-1",
                "step": {"tool": "mcp_probe", "target": "http://example.com/mcp", "params": {}},
                "runner": "builtin",
                "exit_code": 0,
                "observations": [{"type": "exposure", "value": "tool_output_instruction_injection", "confidence": 0.95}],
            }
        ]
    )
    kg = KnowledgeGraph(
        nodes={
            "exposure:tool_output_instruction_injection": {"type": "exposure", "confidence": 0.95},
            "capability:tool:get_document": {"type": "capability", "confidence": 0.8},
            "mcp_method:tools/call": {"type": "mcp_method", "confidence": 0.8},
        }
    )
    judge = VerificationJudge()
    judge.evaluate(
        target="http://example.com/mcp",
        profile="safe",
        report_md="# SAGE MCP Audit\n## Summary\n## Evidence",
        evidence=evidence,
        kg=kg,
    )

    assert prompts
    assert any("MCP audit" in system_prompt or "MCP" in system_prompt for system_prompt, _ in prompts)
    assert any("mcp_audit" in user_prompt and "tool_output_instruction_injection" in user_prompt for _, user_prompt in prompts)


def test_verifier_uses_only_configured_stage_roles(monkeypatch):
    monkeypatch.setenv("SAGE_REVIEW_PRIMARY_LLM_MODEL", "claude-stage")
    monkeypatch.delenv("SAGE_REVIEW_SECONDARY_LLM_MODEL", raising=False)
    monkeypatch.setenv("SAGE_POC_LLM_MODEL", "codex-stage")

    calls: list[str] = []

    def _fake_from_env(prefix: str):
        calls.append(prefix)
        mapping = {
            "SAGE_REVIEW_PRIMARY_LLM": _StageStubLLM("triage"),
            "SAGE_POC_LLM": _StageStubLLM("poc_review"),
        }
        return mapping[prefix]

    monkeypatch.setattr("sage.core.verifier.LLMClient.from_env", _fake_from_env)

    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "httpx", "target": "http://example.com", "params": {}},
        result={"runner": "local", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=[{"type": "service", "value": "nginx", "confidence": 0.75}],
    )
    judge = VerificationJudge()
    result = judge.evaluate(
        target="example.com",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["judge_mode"] == "llm_pipeline"
    assert result["final_score"] == 95
    assert [item["stage"] for item in result["verification_stages"]] == ["triage", "poc_review"]
    assert calls == ["SAGE_REVIEW_PRIMARY_LLM", "SAGE_POC_LLM"]
