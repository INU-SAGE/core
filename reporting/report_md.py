from __future__ import annotations

from datetime import datetime, timezone

from sage.memory.kg import KnowledgeGraph
from sage.memory.evidence_store import EvidenceStore


def build_markdown_report(target: str, kg: KnowledgeGraph, evidence: EvidenceStore) -> str:
    ts = datetime.now(timezone.utc).isoformat()
    evidence_items = evidence.to_list()
    total_steps = len(evidence_items)
    successful_steps = sum(1 for item in evidence_items if int(item.get("exit_code") or 0) == 0)
    failed_steps = total_steps - successful_steps

    lines = [
        f"# SAGE Report",
        f"Target: {target}",
        f"Generated: {ts}",
        "",
        "## Summary",
        f"- Total steps: {total_steps}",
        f"- Success: {successful_steps}",
        f"- Failed: {failed_steps}",
        "",
        "## Assets & Insights",
    ]
    for key, node in kg.nodes.items():
        lines.append(f"- {key} ({node.get('confidence', 0)})")
    lines.append("")
    lines.append("## Evidence")
    for item in evidence_items:
        step = item.get("step", {})
        tool = step.get("tool", "unknown")
        lines.append(
            f"- `{item.get('evidence_id')}` tool={tool} runner={item.get('runner')} "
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
