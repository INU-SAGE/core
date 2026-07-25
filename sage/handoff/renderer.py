from __future__ import annotations

from dataclasses import is_dataclass
from typing import Any

from sage.handoff.models import FindingCandidate, PocPlan, PocResult, ValidationDecision, to_plain_data


def _value(value: Any) -> str:
    if value is None:
        return "null"
    if value == "":
        return "unknown"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    return str(value)


def _yaml_scalar(value: Any) -> str:
    text = _value(value)
    if text in {"true", "false", "null"}:
        return text
    if "\n" in text or ": " in text or text.startswith(("-", "{", "[")):
        return repr(text)
    return text


def _frontmatter(data: dict[str, Any], keys: list[str]) -> str:
    lines = ["---"]
    for key in keys:
        lines.append(f"{key}: {_yaml_scalar(data.get(key))}")
    lines.append("---")
    return "\n".join(lines)


def _bullets(items: list[Any]) -> str:
    if not items:
        return "- unknown"
    return "\n".join(f"- {_value(item)}" for item in items)


def _checklist(items: list[Any]) -> str:
    if not items:
        return "- [ ] unknown"
    return "\n".join(f"- [ ] {_value(item)}" for item in items)


def _field_lines(mapping: dict[str, Any]) -> str:
    return "\n".join(f"- {key}: {_value(value)}" for key, value in mapping.items())


def _request_block(text: str) -> str:
    return f"```http\n{_value(text)}\n```"


def _text_block(text: str, lang: str = "text") -> str:
    return f"```{lang}\n{_value(text)}\n```"


def render_candidate(candidate: FindingCandidate) -> str:
    data = candidate.to_dict()
    front = _frontmatter(
        data,
        [
            "handoff_type",
            "id",
            "stage",
            "created_by",
            "target_type",
            "target",
            "scope_status",
            "confidence",
            "risk_guess",
            "vuln_class",
            "status",
        ],
    )
    surface = data["affected_surface"]
    flow = data["data_flow"]
    controls = data["security_controls"]
    evidence = data["evidence"]
    evidence_lines = "\n".join(
        f"- `{item.get('id')}` {item.get('type')}: {item.get('summary')} "
        f"({item.get('path') or 'null'}:{item.get('line_start') or 'null'}-{item.get('line_end') or 'null'})"
        for item in evidence
    ) or "- unknown"
    transform_lines = "\n".join(
        f"- {item.get('location', 'unknown')}: {item.get('operation', 'unknown')}"
        for item in flow.get("transforms", [])
    ) or "- unknown"
    control_lines = "\n".join(
        f"- {name}: present={_value(item.get('present'))}; notes={_value(item.get('notes'))}"
        for name, item in controls.items()
    )
    return "\n\n".join(
        [
            front,
            f"# Finding Candidate: {candidate.id}",
            "## 1. Summary\n\n"
            + f"- Target: `{candidate.target}`\n"
            + f"- Vulnerability class: `{candidate.vuln_class}`\n"
            + f"- Risk guess: `{candidate.risk_guess}`\n"
            + f"- Confidence: `{candidate.confidence}`",
            "## 2. Scope Check\n\n"
            + f"- Scope status: `{candidate.scope_status}`\n"
            + "- Required caution: Validate scope before PoC.",
            "## 3. Affected Surface\n\n" + _field_lines(surface),
            "## 4. Evidence\n\n" + evidence_lines,
            "### 4.1 Data Flow\n\n"
            + _text_block(
                "\n".join(
                    [
                        f"Source: {flow.get('source', {}).get('type', 'unknown')} at {flow.get('source', {}).get('location', 'unknown')}",
                        "Transforms:",
                        transform_lines,
                        f"Sanitizer: present={_value(flow.get('sanitizer', {}).get('present'))}, "
                        f"name={_value(flow.get('sanitizer', {}).get('name'))}, "
                        f"sufficient={_value(flow.get('sanitizer', {}).get('sufficient'))}",
                        f"Sink: {flow.get('sink', {}).get('type', 'unknown')} at {flow.get('sink', {}).get('location', 'unknown')}",
                    ]
                )
            ),
            "## 5. Security Controls Observed\n\n" + control_lines,
            "## 6. Why This May Be Vulnerable\n\n" + _value(candidate.why_vulnerable),
            "## 7. Why This May Be False Positive\n\n" + _value(candidate.why_false_positive),
            "## 8. Missing Evidence\n\n" + _bullets(candidate.missing_evidence),
            "## 9. Validation Questions for Claude\n\n" + _checklist(candidate.validation_questions),
            "## 10. Recommended Next Checks\n\n" + _checklist(candidate.recommended_next_checks),
            "## 11. Do Not Do\n\n" + _bullets(candidate.do_not_do),
        ]
    )


def render_validation(decision: ValidationDecision) -> str:
    data = decision.to_dict()
    front = _frontmatter(
        data,
        [
            "handoff_type",
            "id",
            "stage",
            "created_by",
            "input_finding_id",
            "decision",
            "confidence",
            "risk",
            "poc_allowed",
            "requires_human_approval",
        ],
    )
    constraints = data["safety_constraints"]
    final = data["final_recommendation"]
    return "\n\n".join(
        [
            front,
            f"# Validation Decision: {decision.id}",
            f"## 1. Decision\n\n판정: `{decision.decision}`\n\n{_value(decision.reasoning_summary)}",
            "## 2. Exploitability Conditions\n\n" + _field_lines(data["exploitability_conditions"]),
            "## 3. Non-Exploitability Conditions\n\n" + _bullets(decision.non_exploitability_conditions),
            "## 4. Missing Evidence\n\n" + _bullets(decision.missing_evidence),
            "## 5. Recommended PoC Plan for Codex\n\n"
            + f"### Safe PoC Goal\n\n{_value(data['recommended_poc_plan'].get('safe_poc_goal'))}\n\n"
            + "### Minimal Test Steps\n\n"
            + _checklist(data["recommended_poc_plan"].get("minimal_test_steps", []))
            + "\n\n### Suggested Payload Class\n\n"
            + _bullets(data["recommended_poc_plan"].get("suggested_payload_class", [])),
            "## 6. Safety Constraints\n\n"
            + f"- Maximum request count: {_value(constraints.get('max_request_count'))}\n"
            + f"- Rate limit: {_value(constraints.get('rate_limit'))}\n"
            + f"- Allowed methods: {', '.join(constraints.get('allowed_methods') or ['unknown'])}\n"
            + f"- Disallowed methods: {', '.join(constraints.get('disallowed_methods') or ['unknown'])}\n"
            + f"- Data access limit: {_value(constraints.get('data_access_limit'))}\n"
            + "- Stop conditions:\n"
            + _bullets(constraints.get("stop_conditions", [])),
            "## 7. Expected Evidence from PoC\n\n" + _text_block("\n".join(decision.expected_evidence_from_poc)),
            "## 8. Final Recommendation\n\n"
            + f"- PoC priority: {_value(final.get('poc_priority'))}\n"
            + f"- Proceed: {_value(final.get('proceed'))}\n"
            + f"- Human review needed: {_value(final.get('human_review_needed'))}\n"
            + f"- Notes: {_value(final.get('notes'))}",
        ]
    )


def render_poc_plan(plan: PocPlan) -> str:
    data = plan.to_dict()
    front = _frontmatter(
        data,
        [
            "handoff_type",
            "id",
            "finding_id",
            "stage",
            "created_by",
            "based_on_validation",
            "scope_status",
            "approval_status",
            "risk",
            "vuln_class",
            "proof_strategy",
            "execution_tool",
        ],
    )
    return "\n\n".join(
        [
            front,
            f"# PoC Plan: {plan.id}",
            "## 1. Objective\n\n" + _value(plan.objective),
            "## 2. Preconditions\n\n" + _field_lines(data["preconditions"]),
            "## 3. Baseline Request\n\n" + _request_block(plan.baseline_request),
            "Expected baseline:\n\n" + _text_block(plan.expected_baseline),
            "## 4. Test Request\n\n" + _request_block(plan.test_request),
            "Marker:\n\n" + _text_block(plan.marker),
            "## 5. Proof Strategy\n\n"
            + f"- Vulnerability class: `{_value(plan.vuln_class)}`\n"
            + f"- Strategy: `{_value(plan.proof_strategy)}`\n"
            + f"- Execution tool: `{_value(plan.execution_tool)}`",
            "## 6. Reproduction Commands\n\n" + _text_block("\n".join(plan.reproduction_commands), "bash"),
            "## 7. Evidence to Collect\n\n" + _checklist(plan.evidence_to_collect),
            "## 8. Safety Guardrails\n\n" + _bullets(plan.safety_guardrails),
            "## 9. Success Criteria\n\n" + _checklist(plan.success_criteria),
            "## 10. Failure Criteria\n\n" + _checklist(plan.failure_criteria),
        ]
    )


def render_poc_result(result: PocResult) -> str:
    data = result.to_dict()
    front = _frontmatter(
        data,
        ["handoff_type", "id", "finding_id", "stage", "created_by", "result", "confidence", "risk"],
    )
    return "\n\n".join(
        [
            front,
            f"# PoC Result: {result.id}",
            f"## 1. Result Summary\n\n결과: `{result.result}`\n\n{_value(result.result_summary)}",
            "Proof type: `" + _value(result.proof_type) + "`\n\nObserved signals:\n\n" + _bullets(result.observed_signals),
            "## 2. Test Context\n\n" + _field_lines(data["test_context"]),
            "## 3. Baseline Observation\n\nRequest:\n\n"
            + _request_block(data["baseline_observation"].get("request"))
            + "\n\nResponse summary:\n\n"
            + _text_block(data["baseline_observation"].get("response_summary")),
            "## 4. Test Observation\n\nRequest:\n\n"
            + _request_block(data["test_observation"].get("request"))
            + "\n\nResponse summary:\n\n"
            + _text_block(data["test_observation"].get("response_summary"))
            + "\n\nMarker location:\n\n"
            + _text_block(data["test_observation"].get("marker_location")),
            "## 5. Diff\n\n" + _text_block(result.diff, "diff"),
            "## 6. Evidence References\n\n" + _bullets(result.evidence_refs),
            "## 7. Impact Analysis\n\n" + _field_lines(data["impact_analysis"]),
            "## 8. Limitations\n\n" + _bullets(result.limitations),
            "## 9. Recommended Fix\n\n" + _bullets(result.recommended_fix),
            "## 10. Next Step\n\n" + _checklist(result.next_steps),
            "## 11. Reproduction Commands\n\n" + _text_block("\n".join(result.reproduction_commands), "bash"),
        ]
    )


def render_handoff(obj: Any) -> str:
    if isinstance(obj, FindingCandidate):
        return render_candidate(obj)
    if isinstance(obj, ValidationDecision):
        return render_validation(obj)
    if isinstance(obj, PocPlan):
        return render_poc_plan(obj)
    if isinstance(obj, PocResult):
        return render_poc_result(obj)
    typename = type(obj).__name__ if not is_dataclass(obj) else obj.__class__.__name__
    raise TypeError(f"unsupported handoff object: {typename}")
