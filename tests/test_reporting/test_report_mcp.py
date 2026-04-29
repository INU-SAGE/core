from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph
from sage.reporting.report_mcp import build_mcp_markdown_report


class _StubLLM:
    def generate_json(self, system_prompt: str, user_prompt: str):
        return {
            "summary": "MCP tool output에 간접 프롬프트 인젝션 정황이 확인되었습니다.",
            "vulnerabilities": ["간접 프롬프트 인젝션 가능성", "원격 Tool 열거 가능"],
            "evidence": ["tools/list 성공", "tools/call 결과에서 instruction marker 감지"],
            "impact": ["LLM 클라이언트가 악성 지시를 신뢰할 수 있음"],
            "remediation": ["tool output을 신뢰 경계 밖 데이터로 처리"],
        }


def test_build_mcp_markdown_report_includes_tools_and_findings():
    kg = KnowledgeGraph(
        nodes={
            "service:mcp_sse": {"type": "service", "value": "mcp_sse", "confidence": 0.9},
            "service:mcp_server:demo": {"type": "service", "value": "mcp_server:demo", "confidence": 0.8},
            "mcp_method:tools/list": {"type": "mcp_method", "value": "tools/list", "confidence": 0.9},
            "capability:tool:get_document": {"type": "capability", "value": "tool:get_document", "confidence": 0.7},
            "exposure:mcp_tools_listed": {"type": "exposure", "value": "mcp_tools_listed", "confidence": 0.9},
            "exposure:tool_output_instruction_injection": {"type": "exposure", "value": "tool_output_instruction_injection", "confidence": 0.95},
        }
    )
    evidence = EvidenceStore(
        items=[
            {
                "evidence_id": "evi-1",
                "step": {"tool": "mcp_probe", "params": {"jsonrpc_method": "tools/list"}},
                "exit_code": 0,
                "observations": [{"type": "mcp_method", "value": "tools/list", "confidence": 0.9}],
            }
        ],
        claims=[
            {
                "claim_id": "clm-1",
                "statement": "exposure=tool_output_instruction_injection",
                "confidence": 0.95,
                "evidence_links": ["evi-1"],
            }
        ],
    )

    report = build_mcp_markdown_report(
        target="http://example.com/mcp",
        kg=kg,
        evidence=evidence,
        run_logs=[{"tool": "mcp_probe", "exit_code": 0}],
        instruction="mcp audit",
        llm=_StubLLM(),
    )

    assert "## Listed Tools" in report
    assert "- get_document" in report
    assert "tool_output_instruction_injection" in report
    assert "## 발견된 취약점" in report
    assert "간접 프롬프트 인젝션 가능성" in report
    assert "원격 Tool 열거 가능" in report
    assert "## AI 한글 요약" in report
    assert "tools/list 성공" in report
