import json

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


def test_verifier_downgrades_exploit_pass_without_dynamic_validation():
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "repo_index", "target": "/tmp/repo", "params": {}},
        result={"runner": "builtin_code", "exit_code": 0, "stdout": "{}", "stderr": ""},
        observations=[{"type": "risky_symbol", "value": "secure_secret@app.py:96 score=5", "confidence": 0.88}],
    )
    evidence.add(
        step={"tool": "agent_shell", "target": "/tmp/repo", "params": {"command": "cat app.py"}},
        result={"runner": "local", "exit_code": 0, "stdout": "def secure_secret(): pass", "stderr": ""},
        observations=[],
    )
    judge = VerificationJudge(llm=_StubLLM())
    result = judge.evaluate(
        target="http://example.com",
        profile="exploit",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["judge_mode"] == "llm"
    assert result["verdict"] == "fail"
    assert result["final_score"] == 69
    assert "live PoC execution evidence" in result["reason"]
    assert any("Execute the PoC against the live target" in item for item in result["next_actions"])


def test_verifier_keeps_exploit_pass_with_dynamic_validation():
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "http_request", "target": "http://example.com/secret", "params": {"method": "GET"}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "URL: http://example.com/secret\nStatus: 200\nBody:\nflag{test}", "stderr": ""},
        observations=[{"type": "vuln", "value": "flag_disclosure", "confidence": 0.97}],
    )
    judge = VerificationJudge(llm=_StubLLM())
    result = judge.evaluate(
        target="http://example.com/secret",
        profile="exploit",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["judge_mode"] == "llm"
    assert result["verdict"] == "pass"
    assert result["final_score"] == 88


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
    monkeypatch.setenv("SAGE_ENABLE_SECONDARY_REVIEW", "1")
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


def test_verifier_continues_to_poc_reviewer_when_pipeline_stage_fails(monkeypatch):
    monkeypatch.setenv("SAGE_ENABLE_SECONDARY_REVIEW", "1")
    monkeypatch.setenv("SAGE_REVIEW_PRIMARY_LLM_MODEL", "gpt-stage")
    monkeypatch.setenv("SAGE_REVIEW_SECONDARY_LLM_MODEL", "claude-stage")
    monkeypatch.setenv("SAGE_POC_LLM_MODEL", "gpt-poc-stage")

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
    assert result["final_score"] == 95
    assert "peer_review unavailable" in result["llm_error"]
    assert [item["status"] for item in result["verification_stages"]] == ["ok", "error", "ok"]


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
    monkeypatch.setenv("SAGE_ENABLE_SECONDARY_REVIEW", "1")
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


def test_verifier_skips_secondary_review_without_opt_in(monkeypatch):
    monkeypatch.delenv("SAGE_ENABLE_SECONDARY_REVIEW", raising=False)
    monkeypatch.setenv("SAGE_REVIEW_PRIMARY_LLM_MODEL", "claude-stage")
    monkeypatch.setenv("SAGE_REVIEW_SECONDARY_LLM_MODEL", "unused-stage")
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
    assert [item["stage"] for item in result["verification_stages"]] == ["triage", "poc_review"]
    assert calls == ["SAGE_REVIEW_PRIMARY_LLM", "SAGE_POC_LLM"]


def test_summarizer_prompts_include_raw_stdout_for_evidence():
    judge = VerificationJudge()
    evidence = EvidenceStore(
        items=[
            {
                "evidence_id": "evi-1",
                "step": {"tool": "form_submit"},
                "runner": "builtin",
                "exit_code": 0,
                "observations": [{"type": "vuln", "value": "command_execution_output", "confidence": 0.97}],
                "stdout": "URL: http://example.com/command\nStatus: 200\nBody:\nuid=1000(user) gid=1000(user)",
                "stderr": "",
            }
        ]
    )
    kg = KnowledgeGraph()

    _, user_prompt = judge._build_summarizer_prompts(
        target="http://example.com/command",
        profile="safe",
        report_md="# SAGE Report",
        evidence=evidence,
        kg=kg,
    )

    assert "raw_evidence" in user_prompt
    assert "stdout" in user_prompt
    assert "uid=1000(user)" in user_prompt


def test_blackbox_stage_prompt_contains_causal_evidence_and_probe_contract():
    judge = VerificationJudge()
    evidence = EvidenceStore()
    evidence.add(
        step={
            "tool": "differential_probe",
            "target": "http://example.com/search",
            "params": {"param": "q", "location": "query", "baseline_value": "safe"},
        },
        result={
            "runner": "builtin",
            "exit_code": 0,
            "stdout": "baseline q='safe' -> 200\ntest q=\"'\" -> 500",
            "stderr": "",
        },
        observations=[
            {
                "type": "diff_finding",
                "value": "SQLi",
                "confidence": 0.72,
                "status": "likely",
                "why": "SQL error appeared only for crafted input",
                "proof": {"baseline_status": 200, "test_status": 500},
            }
        ],
    )

    system_prompt, user_prompt = judge._build_stage_prompts(
        stage_name="triage",
        stage_goal="Review black-box evidence.",
        target="http://example.com/search",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
        prior_stages=[],
    )
    payload = json.loads(user_prompt)
    focus = payload["offline_focus"]

    assert "black-box vulnerability analyst" in system_prompt
    assert "probe_recommendations" in system_prompt
    assert focus["analysis_mode"] == "blackbox"
    assert focus["blackbox_evidence_quality"]["has_baseline_test_pair"] is True
    proof = focus["candidates"][0]["evidence_slices"][0]["observations"][0]["proof"]
    assert proof == {"baseline_status": 200, "test_status": 500}


def test_probe_recommendations_become_backward_compatible_next_actions():
    result = VerificationJudge._normalize_verification_result(
        {
            "verdict": "fail",
            "final_score": 55,
            "reason": "Needs a negative control",
            "probe_recommendations": [
                {
                    "goal": "Compare tautology and contradiction responses twice",
                    "tool": "differential_probe",
                    "target": "same",
                    "params": {"param": "id"},
                    "success_criteria": "stable response split",
                    "safety": "read-only payloads",
                }
            ],
        }
    )

    assert VerificationJudge._is_valid_verification_result(result)
    assert result["probe_recommendations"][0]["tool"] == "differential_probe"
    assert "stable response split" in result["next_actions"][0]


def test_pipeline_preserves_claude_blackbox_analysis_for_poc_stage(monkeypatch):
    monkeypatch.setenv("SAGE_REVIEW_PRIMARY_LLM_MODEL", "claude-stage")
    monkeypatch.delenv("SAGE_REVIEW_SECONDARY_LLM_MODEL", raising=False)
    monkeypatch.setenv("SAGE_POC_LLM_MODEL", "codex-stage")

    class _ClaudeTriage:
        def generate_json(self, system_prompt: str, user_prompt: str):
            return {
                "verdict": "fail",
                "final_score": 60,
                "reason": "A paired control is still required",
                "analysis_mode": "blackbox",
                "candidate_assessments": [
                    {
                        "candidate_id": "candidate-sqli",
                        "verdict": "inconclusive",
                        "evidence_basis": ["crafted input caused an SQL error"],
                        "contradictions": [],
                        "exploit_conditions": ["input reaches a query"],
                        "missing_evidence": ["paired boolean control"],
                    }
                ],
                "probe_recommendations": [
                    {
                        "goal": "Run a paired boolean control",
                        "tool": "differential_probe",
                        "target": "same",
                        "params": {"param": "id"},
                        "success_criteria": "repeatable true/false split",
                        "safety": "read-only",
                    }
                ],
            }

    class _CodexPocReview:
        def generate_json(self, system_prompt: str, user_prompt: str):
            return {"verdict": "fail", "final_score": 65, "reason": "PoC not complete"}

    def _fake_from_env(prefix: str):
        return _ClaudeTriage() if prefix == "SAGE_REVIEW_PRIMARY_LLM" else _CodexPocReview()

    monkeypatch.setattr("sage.core.verifier.LLMClient.from_env", _fake_from_env)
    evidence = EvidenceStore()
    evidence.add(
        step={"tool": "http_request", "target": "http://example.com", "params": {}},
        result={"runner": "builtin", "exit_code": 0, "stdout": "Status: 500", "stderr": ""},
        observations=[{"type": "candidate_signal", "value": "SQLi:/item?id=1", "confidence": 0.6}],
    )

    result = VerificationJudge().evaluate(
        target="http://example.com",
        profile="safe",
        report_md="# SAGE Report\n## Summary\n## Evidence",
        evidence=evidence,
        kg=KnowledgeGraph(),
    )

    assert result["analysis_mode"] == "blackbox"
    assert result["candidate_assessments"][0]["verdict"] == "inconclusive"
    assert result["probe_recommendations"][0]["tool"] == "differential_probe"
    assert result["next_actions"]


def test_build_stage_prompts_use_summarized_evidence_only():
    judge = VerificationJudge()
    evidence = EvidenceStore(
        items=[
            {
                "evidence_id": "evi-1",
                "step": {"tool": "form_submit"},
                "runner": "builtin",
                "exit_code": 0,
                "observations": [{"type": "vuln", "value": "command_execution_output", "confidence": 0.97}],
                "stdout": "URL: http://example.com/command\nStatus: 200\nBody:\nCOMMAND_INJECTION_TEST",
                "stderr": "",
            }
        ]
    )
    kg = KnowledgeGraph()
    summary = {
        "evidence_brief": "Command output marker observed in HTTP body.",
        "key_markers": ["COMMAND_INJECTION_TEST"],
        "proof_candidates": ["/command host parameter"],
        "risks": ["PoC still needs stronger payload"],
        "followup_focus": ["Submit crafted host payload"],
    }

    _, user_prompt = judge._build_stage_prompts(
        stage_name="triage",
        stage_goal="review evidence",
        target="http://example.com/command",
        profile="safe",
        report_md="# SAGE Report",
        evidence=evidence,
        kg=kg,
        prior_stages=[],
        evidence_summary=summary,
    )

    assert "evidence_summary" in user_prompt
    assert "COMMAND_INJECTION_TEST" in user_prompt
