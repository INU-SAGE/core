from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

from sage.core.candidates import CandidateQueue
from sage.core.confirmation import confirm_findings, summarize as confirmation_summarize
from sage.memory.kg import KnowledgeGraph
from sage.memory.evidence_store import EvidenceStore, redact_sensitive_text, redact_sensitive_value
from sage.reporting.proof_renderer import render_finding_proof

_STATUS_ORDER = {"confirmed": 0, "likely": 1, "suspected": 2}
_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_CODE_REF_RE = re.compile(
    r"(?P<path>[A-Za-z0-9_./\\-]+\.(?:py|js|jsx|ts|tsx|java|go|rs|php|rb|c|cc|cpp|h|hpp|vue|jsp|html|yaml|yml|toml|ini|conf)):(?P<line>\d+)"
)

_IMPACT_AND_FIX = {
    "RCE": (
        "An attacker may execute commands in the application security context, affecting confidentiality, integrity, and availability.",
        "Avoid shell construction from request data; use fixed argument APIs, strict allowlists, and least-privileged execution.",
    ),
    "SQLi": (
        "An attacker may alter database queries and potentially read or modify data available to the application account.",
        "Use parameterized queries for every data value and keep dynamic identifiers behind strict allowlists.",
    ),
    "SSRF": (
        "An attacker may cause the server to reach unintended internal or external services from a trusted network position.",
        "Allowlist destinations, validate every redirect, and block private, link-local, and metadata ranges after DNS resolution.",
    ),
    "IDOR": (
        "A user may access another user's object when ownership or authorization is not enforced consistently.",
        "Authorize every object lookup against the authenticated subject and requested object.",
    ),
    "BrokenAccessControl": (
        "A user may perform an operation outside the permissions intended for their identity.",
        "Enforce authorization server-side at each sensitive operation and test across roles and object owners.",
    ),
    "ReflectedXSS": (
        "Attacker-controlled script may execute in a victim's browser in the affected origin.",
        "Apply context-aware output encoding and avoid executable HTML or JavaScript sinks.",
    ),
    "SSTI": (
        "Template expressions may execute in the server-side rendering context and expose data or code execution.",
        "Do not evaluate user-controlled template source; pass untrusted values only as inert template data.",
    ),
    "NoSQLi": (
        "Operator injection may change query semantics and bypass filters or authentication controls.",
        "Reject operator-shaped input, validate request schemas, and construct queries from typed server-controlled fields.",
    ),
    "ArbitraryFileRead": (
        "An attacker may read files accessible to the application process.",
        "Resolve paths against a fixed root and reject traversal after canonicalization.",
    ),
}


def _excerpt(text: object, limit: int = 600) -> str:
    compact = " ".join(redact_sensitive_text(text).split())
    if len(compact) <= limit:
        return compact
    return compact[: max(0, limit - 3)].rstrip() + "..."


def _escape_cell(text: object) -> str:
    return redact_sensitive_text(text).replace("|", "\\|").replace("\n", " ").strip()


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


def _group_candidates(
    candidates: list[dict[str, object]],
    findings: list[dict[str, Any]] | None = None,
) -> list[dict[str, object]]:
    grouped: dict[str, dict[str, object]] = {}
    finding_items = list(findings or [])

    def surface_key(value: object) -> str:
        raw = str(value or "").strip()
        try:
            parsed = urlsplit(raw)
        except ValueError:
            return raw.split("?", 1)[0]
        if parsed.scheme and parsed.netloc:
            return urlunsplit(
                (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path or "/", "", "")
            )
        return raw.split("?", 1)[0]

    def matched_status(candidate: dict[str, object], vuln_class: str) -> str:
        candidate_evidence = {
            str(value) for value in candidate.get("evidence_ids", []) or []
        }
        candidate_surface = surface_key(candidate.get("surface"))
        candidate_parameter = str(candidate.get("parameter") or "")
        matches: list[dict[str, Any]] = []
        for finding in finding_items:
            if str(finding.get("vuln_class", "")) != vuln_class:
                continue
            finding_evidence = {
                str(value) for value in finding.get("evidence_ids", []) or []
            }
            same_evidence = bool(candidate_evidence & finding_evidence)
            same_surface = (
                bool(candidate_surface)
                and candidate_surface == surface_key(finding.get("surface"))
            )
            finding_parameter = str(finding.get("parameter") or "")
            same_parameter = (
                not finding_parameter
                or not candidate_parameter
                or finding_parameter == candidate_parameter
            )
            if same_evidence or (same_surface and same_parameter):
                matches.append(finding)
        if not matches:
            return str(candidate.get("state") or "discovered")
        return min(
            (str(item.get("status", "suspected")) for item in matches),
            key=lambda value: _STATUS_ORDER.get(value, 9),
        )
    for item in candidates:
        surface = str(item.get("surface") or "-")
        bucket = grouped.setdefault(
            surface,
            {
                "surface": surface,
                "classes": set(),
                "class_statuses": {},
                "score": 0.0,
                "parameter": set(),
                "count": 0,
                "evidence_ids": set(),
            },
        )
        vuln_class = str(item.get("vuln_class") or "Other")
        bucket["classes"].add(vuln_class)
        bucket["class_statuses"][vuln_class] = matched_status(item, vuln_class)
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
                "status": "; ".join(
                    f"{vuln_class}={bucket['class_statuses'][vuln_class]}"
                    for vuln_class in sorted(bucket["classes"], key=_rank_vuln_class)
                ),
                "score": float(bucket["score"]),
                "parameter": ", ".join(sorted(bucket["parameter"])) if bucket["parameter"] else "-",
                "count": int(bucket["count"]),
                "evidence_ids": ", ".join(sorted(bucket["evidence_ids"])) if bucket["evidence_ids"] else "-",
            }
        )
    rows.sort(key=lambda item: (-float(item["score"]), str(item["surface"])))
    return rows


def _confirmed_findings_lines(evidence: EvidenceStore) -> list[str]:
    """Render the deterministic (LLM-free) confirmation findings as a prominent section.

    Surfaces what SAGE *proved* — command execution, file read, OOB callbacks, injection
    oracles — separate from the (broader, noisier) candidate map below. Confirmations come
    from ``core.confirmation`` and merge passive rule-based, differential and OOB findings.
    """
    findings = confirm_findings(evidence)
    lines = ["## Findings by Evidence Status"]
    if not findings:
        lines.append("- No deterministic findings confirmed (no proven impact, OOB callback, or injection oracle).")
        return lines
    counts = confirmation_summarize(findings)
    lines.append(
        f"- confirmed: {counts.get('confirmed', 0)}, likely: {counts.get('likely', 0)}, suspected: {counts.get('suspected', 0)}"
    )
    lines.append("")
    lines.append("| Class | Severity | Status | Confidence | Evidence | Rationale |")
    lines.append("| --- | --- | --- | ---: | --- | --- |")
    for finding in sorted(
        findings,
        key=lambda f: (
            _STATUS_ORDER.get(str(f.get("status", "")), 9),
            _SEVERITY_ORDER.get(str(f.get("severity", "")), 9),
            -float(f.get("confidence", 0.0)),
        ),
    ):
        evidence_ids = ", ".join(str(e) for e in (finding.get("evidence_ids") or [])) or "-"
        lines.append(
            "| "
            + " | ".join(
                [
                    _escape_cell(str(finding.get("vuln_class", ""))),
                    _escape_cell(str(finding.get("severity", ""))),
                    _escape_cell(str(finding.get("status", ""))),
                    f"{float(finding.get('confidence', 0.0)):.2f}",
                    _escape_cell(evidence_ids),
                    _escape_cell(_excerpt(str(finding.get("rationale", "")), 200)),
                ]
            )
            + " |"
        )
    return lines


def _overall_risk(findings: list[dict[str, Any]]) -> str:
    severities = [
        str(item.get("severity", "low")).lower()
        for item in findings
        if str(item.get("status", "")).lower() in {"confirmed", "likely"}
    ]
    if not severities:
        return "No proven risk"
    return min(severities, key=lambda value: _SEVERITY_ORDER.get(value, 9)).title()


def _candidate_surface(vuln_class: str, candidates: list[dict[str, object]], target: str) -> str:
    matches = [item for item in candidates if str(item.get("vuln_class", "")) == vuln_class]
    if not matches:
        return target
    matches.sort(key=lambda item: -float(item.get("score", 0.0) or 0.0))
    return str(matches[0].get("surface") or target)


def _request_summary(item: dict[str, Any]) -> str:
    step = item.get("step", {}) if isinstance(item.get("step"), dict) else {}
    params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
    method = str(params.get("method") or "").upper()
    target = str(params.get("url") or step.get("target") or "-")
    interesting = {
        key: value
        for key, value in params.items()
        if key in {"param", "location", "path", "params", "data", "json", "headers"}
    }
    detail = ""
    if interesting:
        detail = " params=" + json.dumps(redact_sensitive_value(interesting), ensure_ascii=True, sort_keys=True, default=str)
    return _excerpt(f"{method + ' ' if method else ''}{target}{detail}", 420)


def _finding_details(
    findings: list[dict[str, Any]],
    candidates: list[dict[str, object]],
    evidence: EvidenceStore,
    target: str,
) -> list[str]:
    if not findings:
        return []
    evidence_by_id = {
        str(item.get("evidence_id", "")): item
        for item in evidence.to_list()
        if str(item.get("evidence_id", ""))
    }
    lines = ["## Finding Details"]
    ordered = sorted(
        findings,
        key=lambda item: (
            _STATUS_ORDER.get(str(item.get("status", "")), 9),
            _SEVERITY_ORDER.get(str(item.get("severity", "")), 9),
        ),
    )
    for index, finding in enumerate(ordered, start=1):
        vuln_class = str(finding.get("vuln_class", "Other"))
        severity = str(finding.get("severity", "unknown"))
        status = str(finding.get("status", "suspected"))
        evidence_ids = [str(value) for value in finding.get("evidence_ids", []) if str(value)]
        impact, remediation = _IMPACT_AND_FIX.get(
            vuln_class,
            (
                "The practical impact depends on the affected data, privilege boundary, and reachable operation.",
                "Validate the affected trust boundary server-side and add a regression test for the observed behavior.",
            ),
        )
        lines.extend(
            [
                "",
                f"### {index}. [{severity.upper()}] {vuln_class} ({status})",
                f"- Affected surface: `{_escape_cell(finding.get('surface') or _candidate_surface(vuln_class, candidates, target))}`",
                f"- Confidence: `{float(finding.get('confidence', 0.0)):.2f}`",
                f"- Evidence: {', '.join(f'`{_escape_cell(value)}`' for value in evidence_ids) or '-'}",
                "",
                "**What was established**",
                "",
                _excerpt(finding.get("rationale", "No rationale recorded."), 900),
            ]
        )
        signals = [str(value) for value in finding.get("signals", []) if str(value)]
        if signals:
            lines.extend(["", "**Proof signals**", ""])
            lines.extend(f"- `{_escape_cell(value)}`" for value in signals[:12])
        requests = [_request_summary(evidence_by_id[value]) for value in evidence_ids if value in evidence_by_id]
        if requests:
            lines.extend(["", "**Evidence-linked reproduction context**", ""])
            lines.extend(f"- `{_escape_cell(value)}`" for value in requests[:6])
        if vuln_class == "RCE" and status == "confirmed" and evidence_ids:
            proof_item = evidence_by_id.get(evidence_ids[0], {})
            proof_step = proof_item.get("step", {}) if isinstance(proof_item, dict) else {}
            proof_params = proof_step.get("params", {}) if isinstance(proof_step, dict) else {}
            proof_url = str(proof_params.get("url") or proof_step.get("target") or "")
            proof_method = str(proof_params.get("method", "GET")).upper()
            comparable = []
            for item in evidence.to_list():
                step = item.get("step", {}) or {}
                params = step.get("params", {}) or {}
                if (step.get("tool") == "http_request"
                    and str(params.get("url") or step.get("target") or "") == proof_url
                    and str(params.get("method", "GET")).upper() == proof_method):
                    comparable.append(item)
            if comparable:
                lines.extend(["", "**Same-surface responses (compare controls; not independent proof)**", ""])
                for item in comparable[-6:]:
                    params = (item.get("step", {}) or {}).get("params", {}) or {}
                    submitted = params.get("json") or params.get("data") or params.get("params") or {}
                    lines.append(
                        f"- `{_escape_cell(item.get('evidence_id', '-'))}` "
                        f"input=`{_escape_cell(_excerpt(json.dumps(redact_sensitive_value(submitted), ensure_ascii=True, default=str), 120))}` "
                        f"response=`{_escape_cell(_excerpt(item.get('stdout', ''), 220))}`"
                    )
        proof_lines = render_finding_proof(finding, evidence.to_list())
        if proof_lines:
            lines.extend(["", "**Deterministic response controls**", "", *proof_lines])
        if finding.get("impact_basis"):
            lines.extend(["", f"- Severity basis: {_excerpt(finding.get('impact_basis'), 500)}"])
        lines.extend(
            [
                "",
                "**Security impact**",
                "",
                impact,
                "",
                "**Recommended remediation**",
                "",
                remediation,
            ]
        )
    return lines


def _verification_lines(verification: dict[str, Any] | None) -> list[str]:
    lines = ["## Independent Verification"]
    if not verification:
        lines.append("- Verification result was not available when this report was generated.")
        return lines
    lines.extend(
        [
            f"- Finding outcome: `{_escape_cell((verification.get('finding_outcome') or {}).get('status', verification.get('finding_verdict', 'inconclusive')))}`",
            f"- Run-quality verdict: `{_escape_cell((verification.get('run_quality') or {}).get('verdict', verification.get('verdict', 'unknown')))}` (not a vulnerability confirmation)",
            f"- Quality score: `{_escape_cell((verification.get('run_quality') or {}).get('score', verification.get('final_score', '-')))}/100`",
            f"- Judge mode: `{_escape_cell(verification.get('judge_mode', 'unknown'))}`",
            f"- Rationale: {_excerpt(verification.get('reason', ''), 1000) or 'No verifier rationale was returned.'}",
        ]
    )
    dimensions = verification.get("dimension_scores", {})
    if isinstance(dimensions, dict) and dimensions:
        lines.extend(["", "| Dimension | Score |", "| --- | ---: |"])
        for name, value in dimensions.items():
            lines.append(f"| {_escape_cell(str(name).replace('_', ' ').title())} | {_escape_cell(value)} |")
    for title, key in (("Verifier risks", "risks"), ("Recommended next actions", "next_actions")):
        values = verification.get(key, [])
        if isinstance(values, list) and values:
            lines.extend(["", f"**{title}**", ""])
            lines.extend(f"- {_excerpt(value, 500)}" for value in values[:10])
    assessments = verification.get("candidate_assessments", [])
    if isinstance(assessments, list) and assessments:
        lines.extend(["", "**Candidate assessments**", ""])
        for item in assessments[:10]:
            if not isinstance(item, dict):
                continue
            basis = _excerpt(item.get("evidence_basis", ""), 500)
            lines.append(
                f"- `{_escape_cell(item.get('candidate_id', 'candidate'))}` "
                f"verdict=`{_escape_cell(item.get('verdict', 'unknown'))}`{f': {basis}' if basis else ''}"
            )
    recommendations = verification.get("probe_recommendations", [])
    if isinstance(recommendations, list) and recommendations:
        lines.extend(["", "**Bounded follow-up probes**", ""])
        for item in recommendations[:8]:
            if isinstance(item, dict):
                lines.append(
                    f"- `{_escape_cell(item.get('tool', 'unknown'))}` on `{_escape_cell(item.get('target', '-'))}`: "
                    f"{_excerpt(item.get('goal', item.get('success_criteria', '')), 400)}"
                )
    return lines


def _code_evidence_lines(evidence: EvidenceStore) -> list[str]:
    refs: dict[tuple[str, int], set[str]] = {}
    for item in evidence.to_list():
        evidence_id = str(item.get("evidence_id", ""))
        for observation in item.get("observations", []) or []:
            if str(observation.get("type", "")) not in {
                "code_snippet",
                "symbol_match",
                "risky_symbol",
                "source_hint",
                "source_route",
            }:
                continue
            for match in _CODE_REF_RE.finditer(str(observation.get("value", ""))):
                refs.setdefault((match.group("path"), int(match.group("line"))), set()).add(evidence_id)
    lines = ["## Source Code Evidence"]
    if not refs:
        lines.append("- No source-code line references were captured for this run.")
        return lines
    lines.extend(["| Location | Evidence |", "| --- | --- |"])
    for (path, line), evidence_ids in sorted(refs.items())[:40]:
        lines.append(f"| `{_escape_cell(path)}:{line}` | {_escape_cell(', '.join(sorted(evidence_ids)))} |")
    lines.extend(["", "Source-code observations support investigation but do not independently prove runtime exploitability."])
    return lines


def build_markdown_report(
    target: str,
    kg: KnowledgeGraph,
    evidence: EvidenceStore,
    candidates: list[dict[str, object]] | None = None,
    verification: dict[str, Any] | None = None,
) -> str:
    del kg  # The complete graph remains available in snapshot.json; this report is evidence-led.
    ts = datetime.now(timezone.utc).isoformat()
    evidence_items = evidence.to_list()
    total_steps = len(evidence_items)
    successful_steps = sum(1 for item in evidence_items if int(item.get("exit_code") or 0) == 0)
    failed_steps = total_steps - successful_steps
    candidate_items = candidates or CandidateQueue.from_evidence(target=target, evidence=evidence).to_dict().get("candidates", [])
    findings = confirm_findings(evidence)
    counts = confirmation_summarize(findings)
    confirmed_impact_count = sum(
        finding.get("finding_kind") == "impact_evidence" and finding.get("status") == "confirmed"
        for finding in findings
    )
    candidate_rows = _group_candidates(candidate_items, findings)

    lines = [
        "# SAGE Security Assessment",
        "",
        f"- Target: `{_escape_cell(target)}`",
        f"- Generated: `{ts}`",
        f"- Overall risk: **{_overall_risk(findings)}**",
        f"- Root-cause findings: `{counts.get('confirmed', 0)} confirmed`, `{counts.get('likely', 0)} likely`, `{counts.get('suspected', 0)} suspected`",
        f"- Confirmed impact evidence: `{confirmed_impact_count}`",
        f"- Candidate surfaces: `{len(candidate_rows)}`",
        "",
        "## Executive Summary",
    ]
    if counts.get("confirmed", 0):
        lines.append(
            f"SAGE confirmed {counts['confirmed']} finding(s) using execution-linked evidence. "
            "The sections below separate proven behavior from unverified candidates and reviewer judgment."
        )
    elif confirmed_impact_count:
        lines.append(
            f"SAGE captured {confirmed_impact_count} confirmed impact evidence item(s), but the associated root cause remains unconfirmed. "
            "Complete the listed causal verification before disclosure."
        )
    elif counts.get("likely", 0):
        lines.append(
            "The run found behavior likely to be vulnerable, but the evidence did not establish full impact. "
            "Complete the listed follow-up work before disclosure."
        )
    else:
        lines.append(
            "No vulnerability was deterministically confirmed. Candidate entries are investigation leads, not reportable findings, "
            "until the missing runtime evidence is collected."
        )
    lines.extend(
        [
            "",
            "## Summary",
            f"- Total steps: {total_steps}",
            f"- Success: {successful_steps}",
            f"- Failed: {failed_steps}",
            f"- Evidence-linked claims: {len(evidence.claims_list())}",
            "- Confirmation authority: deterministic runtime evidence",
            "- LLM role: evidence review and follow-up guidance; it cannot override finding status",
            "",
            *_confirmed_findings_lines(evidence),
            "",
            *_finding_details(findings, candidate_items, evidence, target),
            "",
            *_verification_lines(verification),
            "",
            *_code_evidence_lines(evidence),
            "",
            "## Surface / Candidate Map",
            "Candidates are triage leads. Displayed status is synchronized with deterministic findings of the same class.",
            "",
            "| Surface | Likely classes | Status | Score | Parameter | Count | Evidence |",
            "| --- | --- | --- | ---: | --- | ---: | --- |",
        ]
    )
    if candidate_rows:
        for row in candidate_rows:
            lines.append(
                "| "
                + " | ".join(
                    [
                        _escape_cell(row["surface"]),
                        _escape_cell(row["classes"]),
                        _escape_cell(row["status"]),
                        f"{float(row['score']):.3f}",
                        _escape_cell(row["parameter"]),
                        str(row["count"]),
                        _escape_cell(row["evidence_ids"]),
                    ]
                )
                + " |"
            )
    else:
        lines.append("| - | - | - | 0.000 | - | 0 | - |")

    lines.extend(
        [
            "",
            "## Evidence Highlights",
            "| Evidence | Tool | Result | Observations | Request / target |",
            "| --- | --- | --- | ---: | --- |",
        ]
    )
    if evidence_items:
        for item in evidence_items[:20]:
            step = item.get("step", {}) if isinstance(item.get("step"), dict) else {}
            result = "success" if int(item.get("exit_code") or 0) == 0 else f"failed ({item.get('exit_code')})"
            lines.append(
                "| "
                + " | ".join(
                    [
                        f"`{_escape_cell(item.get('evidence_id', '-'))}`",
                        f"`{_escape_cell(step.get('tool', 'unknown'))}`",
                        _escape_cell(result),
                        str(len(item.get("observations", []) or [])),
                        _escape_cell(_request_summary(item)),
                    ]
                )
                + " |"
            )
    else:
        lines.append("| - | - | - | 0 | - |")

    lines.extend(["", "## Claims"])
    claims = evidence.claims_list()
    if not claims:
        lines.append("- No evidence-linked claims were produced.")
    else:
        for claim in claims[:30]:
            links = ",".join(str(value) for value in claim.get("evidence_links", [])) or "-"
            lines.append(
                f"- `{_escape_cell(claim.get('claim_id', '-'))}` {_excerpt(claim.get('statement', ''), 500)} "
                f"confidence=`{_escape_cell(claim.get('confidence', '-'))}` evidence=`{_escape_cell(links)}`"
            )

    lines.extend(
        [
            "",
            "## Limitations and Reviewer Notes",
            "- Automated findings describe only the tested scope, identities, request budget, and reachable application state.",
            "- `suspected` and candidate-only entries require controlled reproduction before disclosure.",
            "- CWE/CVSS, business impact, and final severity should be recalculated for the target program.",
            "- Credentials, common secret fields, tokens, and flag-like values are redacted from text output; screenshots require manual review.",
            "- Machine-readable evidence, full execution history, budgets, and graph state remain in the adjacent JSON artifacts.",
        ]
    )
    return "\n".join(lines).rstrip() + "\n"
