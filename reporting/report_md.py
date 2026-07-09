from __future__ import annotations

from datetime import datetime, timezone

from sage.core.candidates import CandidateQueue
from sage.memory.kg import KnowledgeGraph
from sage.memory.evidence_store import EvidenceStore


def _excerpt(text: str, limit: int = 600) -> str:
    compact = " ".join(str(text or "").split())
    if len(compact) <= limit:
        return compact
    return compact[: max(0, limit - 3)].rstrip() + "..."


def _escape_cell(text: str) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _rank_vuln_class(vuln_class: str) -> tuple[int, str]:
    order = {
        "RCE": 0,
        "SQLi": 1,
        "SSRF": 2,
        "OpenRedirect": 3,
        "LFI": 4,
        "AuthZ": 5,
        "AuthN": 6,
        "IDOR": 7,
        "XSS": 8,
        "Upload": 9,
        "InfoLeak": 10,
        "InputValidation": 11,
        "Other": 12,
    }
    return (order.get(vuln_class, 99), vuln_class)


def _group_candidates(candidates: list[dict[str, object]]) -> list[dict[str, object]]:
    grouped: dict[str, dict[str, object]] = {}
    for item in candidates:
        surface = str(item.get("surface") or "-")
        bucket = grouped.setdefault(
            surface,
            {
                "surface": surface,
                "classes": set(),
                "score": 0.0,
                "parameter": set(),
                "count": 0,
                "evidence_ids": set(),
            },
        )
        vuln_class = str(item.get("vuln_class") or "Other")
        bucket["classes"].add(vuln_class)
        try:
            bucket["score"] = max(float(bucket["score"]), float(item.get("score") or 0.0))
        except (TypeError, ValueError):
            pass
        parameter = item.get("parameter")
        if parameter not in (None, "", "None"):
            bucket["parameter"].add(str(parameter))
        for evidence_id in item.get("evidence_ids") or []:
            bucket["evidence_ids"].add(str(evidence_id))
        bucket["count"] = int(bucket["count"]) + 1
    rows = []
    for bucket in grouped.values():
        rows.append(
            {
                "surface": bucket["surface"],
                "classes": ", ".join(sorted(bucket["classes"], key=_rank_vuln_class)),
                "score": float(bucket["score"]),
                "parameter": ", ".join(sorted(bucket["parameter"])) if bucket["parameter"] else "-",
                "count": int(bucket["count"]),
                "evidence_ids": ", ".join(sorted(bucket["evidence_ids"])) if bucket["evidence_ids"] else "-",
            }
        )
    rows.sort(key=lambda item: (-float(item["score"]), str(item["surface"])))
    return rows


def build_markdown_report(
    target: str,
    kg: KnowledgeGraph,
    evidence: EvidenceStore,
    candidates: list[dict[str, object]] | None = None,
) -> str:
    ts = datetime.now(timezone.utc).isoformat()
    evidence_items = evidence.to_list()
    total_steps = len(evidence_items)
    successful_steps = sum(1 for item in evidence_items if int(item.get("exit_code") or 0) == 0)
    failed_steps = total_steps - successful_steps
    candidate_rows = _group_candidates(candidates or CandidateQueue.from_evidence(target=target, evidence=evidence).to_dict().get("candidates", []))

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
        "## Surface / Candidate Map",
        "| Surface | Likely classes | Score | Parameter | Count | Evidence |",
        "| --- | --- | ---: | --- | ---: | --- |",
    ]
    if candidate_rows:
        for row in candidate_rows:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _escape_cell(row["surface"]),
                        _escape_cell(row["classes"]),
                        f"{float(row['score']):.3f}",
                        _escape_cell(row["parameter"]),
                        str(row["count"]),
                        _escape_cell(row["evidence_ids"]),
                    ]
                )
                + " |"
            )
    else:
        lines.append("| - | - | 0.000 | - | 0 | - |")
    lines.extend(["", "## Evidence Highlights"])
    for item in evidence_items[:8]:
        step = item.get("step", {})
        tool = step.get("tool", "unknown")
        lines.append(
            f"- `{item.get('evidence_id')}` tool={tool} runner={item.get('runner')} "
            f"exit_code={item.get('exit_code')} observations={len(item.get('observations', []))}"
        )
        stdout_excerpt = _excerpt(item.get("stdout", ""))
        stderr_excerpt = _excerpt(item.get("stderr", ""))
        if stdout_excerpt:
            lines.append(f"  stdout: {stdout_excerpt}")
        if stderr_excerpt:
            lines.append(f"  stderr: {stderr_excerpt}")
    lines.append("")
    lines.append("## Claims")
    for claim in evidence.claims_list()[:12]:
        lines.append(
            f"- `{claim.get('claim_id')}` {claim.get('statement')} "
            f"confidence={claim.get('confidence')} evidence={','.join(claim.get('evidence_links', []))}"
        )
    return "\n".join(lines)
