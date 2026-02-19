from sage.core.verifier import VerificationJudge
from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph


class _StubLLM:
    def generate_json(self, system_prompt: str, user_prompt: str):
        return {
            "verdict": "pass",
            "final_score": 88,
            "dimension_scores": {
                "run_health": 80,
                "evidence_quality": 90,
                "report_quality": 85,
                "autonomy": 90,
            },
            "strengths": ["good evidence coverage"],
            "risks": ["tool availability variance"],
            "next_actions": ["add e2e test suite"],
        }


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
