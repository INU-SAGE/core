from __future__ import annotations

from datetime import datetime, timezone

from sage.llm.client import LLMClient
from sage.llm.client import LLMClientError
from sage.llm.prompt_safety import UNTRUSTED_DATA_SYSTEM_RULES, dumps_safe_json
from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph


def _has_node(nodes: dict, key: str) -> bool:
    return key in nodes


def _collect_korean_findings(nodes: dict, listed_tools: list[str]) -> list[dict[str, list[str] | str]]:
    findings: list[dict[str, list[str] | str]] = []

    if _has_node(nodes, "exposure:tool_output_instruction_injection") or _has_node(nodes, "exposure:prompt_injection_content_markers"):
        findings.append(
            {
                "title": "간접 프롬프트 인젝션 가능성",
                "detail": "MCP tool output 안에 데이터와 지시문 성격의 텍스트가 함께 섞여 반환되는 정황이 확인되었습니다.",
                "evidence": [
                    "tool_output_instruction_injection 노출 감지",
                    "prompt_injection_content_markers 노출 감지",
                    "tool 호출 결과가 일반 데이터가 아니라 지시문 성격의 내용을 포함함",
                ],
            }
        )

    if _has_node(nodes, "exposure:mcp_tools_listed"):
        findings.append(
            {
                "title": "원격 Tool 열거 가능",
                "detail": "인증 없이 `tools/list`를 통해 MCP 서버의 tool 목록을 확인할 수 있는 상태입니다.",
                "evidence": [
                    "mcp_tools_listed 노출 감지",
                    f"확인된 tool: {', '.join(listed_tools) if listed_tools else '-'}",
                ],
            }
        )

    if _has_node(nodes, "exposure:mcp_session_endpoint"):
        findings.append(
            {
                "title": "세션 기반 메시지 엔드포인트 노출",
                "detail": "SSE 연결 이후 세션별 `/messages?sessionId=...` 엔드포인트가 외부에 드러납니다.",
                "evidence": [
                    "mcp_session_endpoint 노출 감지",
                    "SSE transport를 통해 endpoint 이벤트가 반환됨",
                ],
            }
        )

    if not findings:
        findings.append(
            {
                "title": "명확한 취약점은 추가 확인 필요",
                "detail": "MCP 서버 및 tool 노출 정황은 확인되었지만, 현재 수집된 결과만으로는 취약점으로 단정할 근거가 충분하지 않을 수 있습니다.",
                "evidence": [
                    "추가적인 tools/call 결과와 raw content 검토 필요",
                ],
            }
        )
    return findings


def _build_ai_korean_summary(
    target: str,
    listed_tools: list[str],
    exposures: list[str],
    methods: list[str],
    server_nodes: list[str],
    evidence: EvidenceStore,
    llm: LLMClient | None,
) -> str:
    if llm is None:
        return ""

    compact_evidence = []
    for item in evidence.to_list()[:8]:
        compact_evidence.append(
            {
                "evidence_id": item.get("evidence_id"),
                "tool": item.get("step", {}).get("tool"),
                "method": item.get("step", {}).get("params", {}).get("jsonrpc_method"),
                "exit_code": item.get("exit_code"),
                "observations": [obs.get("value") for obs in item.get("observations", [])[:8]],
            }
        )

    system_prompt = (
        "당신은 MCP 보안 점검 결과를 한국어로 정리하는 보고서 작성자입니다. "
        + UNTRUSTED_DATA_SYSTEM_RULES
        + "반드시 JSON만 반환하세요. "
        "키는 summary, vulnerabilities, evidence, impact, remediation 입니다. "
        "모든 값은 한국어 문자열 또는 한국어 문자열 리스트여야 합니다. "
        "취약점이 명확하지 않은 경우에도 과장하지 말고 근거 수준에 맞게 표현하세요."
    )
    user_prompt = dumps_safe_json(
        {
            "target": target,
            "server_nodes": server_nodes,
            "methods": methods,
            "listed_tools": listed_tools,
            "exposures": exposures,
            "evidence": compact_evidence,
        },
        ensure_ascii=False,
    )
    try:
        result = llm.generate_json(system_prompt=system_prompt, user_prompt=user_prompt)
    except LLMClientError:
        return ""

    summary = str(result.get("summary", "") or "").strip()
    vulnerabilities = [str(item).strip() for item in (result.get("vulnerabilities", []) or []) if str(item).strip()]
    evidence_lines = [str(item).strip() for item in (result.get("evidence", []) or []) if str(item).strip()]
    impact_lines = [str(item).strip() for item in (result.get("impact", []) or []) if str(item).strip()]
    remediation_lines = [str(item).strip() for item in (result.get("remediation", []) or []) if str(item).strip()]
    if not any([summary, vulnerabilities, evidence_lines, impact_lines, remediation_lines]):
        return ""

    lines = ["## AI 한글 요약"]
    if summary:
        lines.append(f"- 요약: {summary}")
    if vulnerabilities:
        lines.append("- 취약점:")
        lines.extend(f"  - {item}" for item in vulnerabilities)
    if evidence_lines:
        lines.append("- 근거:")
        lines.extend(f"  - {item}" for item in evidence_lines)
    if impact_lines:
        lines.append("- 영향:")
        lines.extend(f"  - {item}" for item in impact_lines)
    if remediation_lines:
        lines.append("- 대응:")
        lines.extend(f"  - {item}" for item in remediation_lines)
    return "\n".join(lines)


def build_mcp_markdown_report(
    target: str,
    kg: KnowledgeGraph,
    evidence: EvidenceStore,
    run_logs: list[dict],
    instruction: str = "",
    llm: LLMClient | None = None,
) -> str:
    ts = datetime.now(timezone.utc).isoformat()
    nodes = kg.nodes
    listed_tools = sorted(
        value.split("tool:", 1)[1]
        for value in nodes
        if value.startswith("capability:tool:")
    )
    exposures = sorted(
        value.split("exposure:", 1)[1]
        for value in nodes
        if value.startswith("exposure:")
    )
    methods = sorted(
        value.split("mcp_method:", 1)[1]
        for value in nodes
        if value.startswith("mcp_method:")
    )
    server_nodes = sorted(
        value.split("service:", 1)[1]
        for value in nodes
        if value.startswith("service:mcp_server")
    )
    korean_findings = _collect_korean_findings(nodes=nodes, listed_tools=listed_tools)
    ai_summary = _build_ai_korean_summary(
        target=target,
        listed_tools=listed_tools,
        exposures=exposures,
        methods=methods,
        server_nodes=server_nodes,
        evidence=evidence,
        llm=llm,
    )

    lines = [
        "# SAGE MCP Audit",
        f"Target: {target}",
        f"Generated: {ts}",
        f"Instruction: {instruction or '-'}",
        "",
        "## Summary",
        f"- Total steps: {len(run_logs)}",
        f"- Successful steps: {sum(1 for item in run_logs if int(item.get('exit_code', 1)) == 0)}",
        f"- Failed steps: {sum(1 for item in run_logs if int(item.get('exit_code', 1)) != 0)}",
        "",
        "## Transport & Server",
    ]
    if server_nodes:
        for item in server_nodes:
            lines.append(f"- {item}")
    else:
        lines.append("- server info not captured")
    for key in ("service:mcp_sse", "service:mcp"):
        if key in nodes:
            lines.append(f"- {key.split(':', 1)[1]}")
    lines.append("")
    lines.append("## Methods")
    for item in methods or ["none"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## Listed Tools")
    for item in listed_tools or ["none"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## Findings")
    for item in exposures or ["none"]:
        lines.append(f"- {item}")
    lines.append("")
    lines.append("## 발견된 취약점")
    for idx, item in enumerate(korean_findings, start=1):
        lines.append(f"### {idx}. {item['title']}")
        lines.append(f"- 설명: {item['detail']}")
        lines.append("- 근거:")
        for evidence_line in item["evidence"]:
            lines.append(f"  - {evidence_line}")
    if ai_summary:
        lines.append("")
        lines.append(ai_summary)
    lines.append("")
    lines.append("## Evidence")
    for item in evidence.to_list():
        step = item.get("step", {})
        lines.append(
            f"- `{item.get('evidence_id')}` tool={step.get('tool')} "
            f"method={step.get('params', {}).get('jsonrpc_method', '-')} "
            f"exit_code={item.get('exit_code')} observations={len(item.get('observations', []))}"
        )
    lines.append("")
    lines.append("## Claims")
    for claim in evidence.claims_list():
        lines.append(
            f"- `{claim.get('claim_id')}` {claim.get('statement')} "
            f"confidence={claim.get('confidence')} evidence={','.join(claim.get('evidence_links', []))}"
        )
    return "\n".join(lines)
