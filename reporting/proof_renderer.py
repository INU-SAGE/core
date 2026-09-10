"""Created: 2026-09-10 10:00 KST

Purpose: Render deterministic control-pair proof as compact Markdown tables. Inputs are
a finding and referenced evidence records; output is Markdown lines. Dependencies:
Python standard library only.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping


def _row(label: str, item: Mapping[str, Any]) -> str:
    json_count = item.get("json_item_count")
    return "| {} | {} | {} | {} | {} | {} |".format(
        label,
        item.get("status", "-"),
        item.get("length", "-"),
        json_count if json_count is not None else "-",
        str(item.get("canonical_sha256", item.get("body_sha256", "-")))[:16],
        item.get("elapsed_ms", "-"),
    )


def render_finding_proof(finding: Mapping[str, Any], evidence_items: Iterable[Mapping[str, Any]]) -> list[str]:
    wanted = {str(value) for value in finding.get("evidence_ids", []) or []}
    if not wanted or str(finding.get("vuln_class", "")) != "SQLi":
        return []
    lines: list[str] = []
    for evidence in evidence_items:
        if wanted and str(evidence.get("evidence_id", "")) not in wanted:
            continue
        proof = evidence.get("poc_evidence", {})
        if not isinstance(proof, Mapping):
            continue
        oracle = proof.get("selected_boolean_oracle") or proof.get("boolean_oracle")
        if not isinstance(oracle, Mapping):
            continue
        classes = {str(value) for value in oracle.get("finding_classes", []) or []}
        if not classes.intersection({"SQLi", "BooleanInjection", "TimeBasedInjection"}):
            continue
        lines.extend([
            "| Control | Status | Bytes | JSON items | Response hash | Time (ms) |",
            "|---|---:|---:|---:|---|---:|",
        ])
        baseline = proof.get("baseline")
        if isinstance(baseline, Mapping):
            lines.append(_row("baseline", baseline))
        true_values = oracle.get("true_responses") or ([oracle.get("true", {}).get("response")] if isinstance(oracle.get("true"), Mapping) else [])
        false_values = oracle.get("false_responses") or ([oracle.get("false", {}).get("response")] if isinstance(oracle.get("false"), Mapping) else [])
        for index, response in enumerate(true_values or [], 1):
            if isinstance(response, Mapping):
                lines.append(_row(f"true #{index}", response))
        for index, response in enumerate(false_values or [], 1):
            if isinstance(response, Mapping):
                lines.append(_row(f"false #{index}", response))
        lines.append(f"- Repetitions: true={len(true_values or [])}, false={len(false_values or [])}")
        return lines
    return lines
