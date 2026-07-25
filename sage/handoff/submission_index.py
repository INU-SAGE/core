"""Confirmed-first triage index for a handoff run."""

from __future__ import annotations

from hashlib import sha256
import json
from pathlib import Path
from typing import Any

from sage.handoff.poc_exporter import dumps_redacted_json, redact_poc_text
from sage.utils.io import write_text


def _relative(root: Path, value: str) -> str:
    try:
        return str(Path(value).resolve().relative_to(root.resolve()))
    except (OSError, ValueError):
        return str(value)


def write_submission_index(root: str | Path, items: list[dict[str, Any]]) -> dict[str, str]:
    root = Path(root)
    submission = root / "submission"
    confirmed_dir = submission / "confirmed"
    confirmed_dir.mkdir(parents=True, exist_ok=True)
    index_json = submission / "index.json"
    previous: list[dict[str, Any]] = []
    if index_json.is_file():
        try:
            payload = json.loads(index_json.read_text(encoding="utf-8"))
            for item in payload.get("findings", []) or []:
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                report = str(item.get("report", "") or "")
                previous.append(
                    {
                        "id": item["id"],
                        "vuln_class": item.get("vuln_class", "Other"),
                        "target": item.get("target", ""),
                        "method": item.get("method", ""),
                        "parameter": item.get("parameter", ""),
                        "proof_type": item.get("proof_type", ""),
                        "poc_confidence": item.get("confidence", 0.0),
                        "poc_status": item.get("result", "planned"),
                        "bug_bounty_report": str(root / report) if report else "",
                    }
                )
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            previous = []
    by_id = {str(item.get("id", "")): item for item in previous if item.get("id")}
    for item in items:
        if item.get("id"):
            by_id[str(item["id"])] = item
    items = list(by_id.values())
    normalized: list[dict[str, Any]] = []
    first_by_key: dict[str, str] = {}
    for item in items:
        result = str(item.get("poc_status", "planned") or "planned")
        category = "confirmed" if result == "confirmed" else "inconclusive" if result in {"inconclusive", "not_reproduced", "blocked"} else "planned"
        dedupe_material = "\0".join(
            str(item.get(key, "") or "")
            for key in ("vuln_class", "target", "method", "parameter", "proof_type")
        )
        dedupe_key = sha256(dedupe_material.encode("utf-8")).hexdigest()[:16]
        duplicate_of = first_by_key.get(dedupe_key, "") if category == "confirmed" else ""
        if category == "confirmed" and not duplicate_of:
            first_by_key[dedupe_key] = str(item.get("id", ""))
        normalized.append(
            {
                "id": str(item.get("id", "")),
                "category": category,
                "result": result,
                "vuln_class": str(item.get("vuln_class", "Other")),
                "target": redact_poc_text(item.get("target", "")),
                "method": str(item.get("method", "")),
                "parameter": str(item.get("parameter", "")),
                "proof_type": str(item.get("proof_type", "")),
                "confidence": float(item.get("poc_confidence", 0.0) or 0.0),
                "report": _relative(root, str(item.get("bug_bounty_report", ""))) if item.get("bug_bounty_report") else "",
                "duplicate_of": duplicate_of,
                "dedupe_key": dedupe_key,
            }
        )
    unique_confirmed = [item for item in normalized if item["category"] == "confirmed" and not item["duplicate_of"]]
    for item in unique_confirmed:
        report = item["report"] or f"../{item['id']}/04_poc_result.md"
        write_text(
            str(confirmed_dir / f"{item['id']}.md"),
            "\n".join(
                [
                    f"# {item['id']} — {item['vuln_class']}",
                    "",
                    f"- Result: `{item['result']}`",
                    f"- Target: `{item['target']}`",
                    f"- Proof: `{item['proof_type'] or 'unknown'}`",
                    f"- Report: [{report}](../../{report})",
                    "",
                ]
            ),
        )
    counts = {
        category: sum(1 for item in normalized if item["category"] == category)
        for category in ("confirmed", "inconclusive", "planned")
    }
    lines = [
        "# SAGE submission index",
        "",
        f"- Confirmed: {counts['confirmed']} ({len(unique_confirmed)} unique)",
        f"- Inconclusive/not reproduced: {counts['inconclusive']}",
        f"- Planned/gated: {counts['planned']}",
        "",
        "## Confirmed findings",
        "",
        "| ID | Class | Target | Proof | Confidence | Report |",
        "|---|---|---|---|---:|---|",
    ]
    for item in unique_confirmed:
        report_link = f"[{item['report']}]({Path('..') / item['report']})" if item["report"] else "-"
        lines.append(
            f"| {item['id']} | {item['vuln_class']} | `{item['target']}` | {item['proof_type'] or '-'} | {item['confidence']:.2f} | {report_link} |"
        )
    if not unique_confirmed:
        lines.append("| - | - | - | - | - | No confirmed findings |")
    lines.extend(["", "## Non-submission candidates", "", "These remain available in the machine-readable index but are excluded from the confirmed submission list.", ""])
    index_md = submission / "index.md"
    write_text(str(index_md), "\n".join(lines))
    write_text(
        str(index_json),
        dumps_redacted_json({"schema_version": "sage.submission.index.v1", "counts": counts, "findings": normalized}),
    )
    return {"submission_index": str(index_md), "submission_index_json": str(index_json)}
