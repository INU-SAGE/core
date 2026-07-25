"""Pure handoff-domain logic extracted from SAGECoreOrchestrator.

Stateless functions: candidate-signal extraction, validation-decision and PoC-plan
derivation, id/classification helpers, and redacted artifact writers. Everything they
need is passed as arguments, so the orchestrator stays a thin coordinator.
"""

from __future__ import annotations

import re
from pathlib import Path
from sage.memory.evidence_store import EvidenceStore

from sage.utils.io import write_text

from sage.handoff.models import (
    utc_now_iso,
    BaselineObservation,
    ExploitabilityConditions,
    FinalRecommendation,
    FindingCandidate,
    ImpactAnalysis,
    PocPlan,
    PocPreconditions,
    PocResult,
    RecommendedPocPlan,
    SafetyConstraints,
    TestContext,
    TestObservation,
    ValidationDecision,
)
from sage.handoff.poc_exporter import (
    build_poc_recipe,
    build_submission_bundle,
    dumps_redacted_json,
    render_bug_bounty_report,
    render_reproduction_script,
)
from sage.handoff.store import (
    HandoffStore,
)


def validation_decision_from_verification(candidate: FindingCandidate, verification: dict) -> ValidationDecision:
    score = int(verification.get("final_score", 0) or 0)
    verdict = str(verification.get("verdict", "") or "").lower()
    if verdict == "pass" and score >= 85:
        decision = "confirmed"
    elif verdict == "pass" and score >= 70:
        decision = "likely"
    elif verdict == "fail":
        decision = "inconclusive"
    else:
        decision = "inconclusive"
    poc_allowed = decision in {"confirmed", "likely"}
    poc_guidance = {
        "XSS": (
            "Prove harmless JavaScript execution with a unique browser marker.",
            ["Capture a clean baseline", "Render one marker-setting payload in a browser", "Save execution log, DOM, and screenshot"],
            ["browser_window_marker"],
        ),
        "SQLi": (
            "Prove a stable boolean response oracle without extracting database records.",
            ["Capture a benign baseline", "Send one true and one false predicate", "Compare status, length, and bounded body"],
            ["boolean_true_false_pair"],
        ),
        "SSRF": (
            "Prove server-side reachability using one unique authorized collaborator token.",
            ["Prepare a unique OOB callback", "Inject the callback once", "Correlate token and timestamp"],
            ["oob_callback_token"],
        ),
        "IDOR": (
            "Prove object-level authorization failure using owned test identities without recording credentials.",
            ["Request as the expected identity", "Replay as a second same-role identity", "Compare access decision and bounded response metadata"],
            ["cross_identity_diff"],
        ),
        "AuthZ": (
            "Prove authorization failure using owned test identities without recording credentials.",
            ["Request as the authorized identity", "Replay as a lower-privilege identity", "Compare access decisions"],
            ["cross_identity_diff"],
        ),
        "SSTI": (
            "Prove template evaluation using unique arithmetic only.",
            ["Send a harmless arithmetic expression", "Verify only the computed product appears", "Save response evidence"],
            ["template_arithmetic"],
        ),
        "NoSQLi": (
            "Prove operator injection with a literal/$eq/$ne three-way oracle.",
            ["Capture literal behavior", "Compare $eq behavior", "Confirm bounded $ne divergence"],
            ["nosql_three_way_oracle"],
        ),
    }.get(
        candidate.vuln_class,
        (
            "Use a harmless marker to compare baseline and test behavior.",
            ["Capture baseline", "Send one marker-based test", "Capture diff"],
            ["harmless_marker"],
        ),
    )
    return ValidationDecision(
        id=f"{candidate.id}-VALIDATION",
        input_finding_id=candidate.id,
        decision=decision,
        confidence=max(0.0, min(score / 100.0, 1.0)),
        risk=candidate.risk_guess,
        poc_allowed=poc_allowed,
        requires_human_approval=not poc_allowed,
        reasoning_summary=str(verification.get("reason", "") or "Verifier output was converted into a handoff decision."),
        exploitability_conditions=ExploitabilityConditions(
            required_authentication="unknown",
            required_role="unknown",
            required_configuration="unknown",
            required_user_interaction="unknown",
            required_environment="authorized test environment",
            required_version="unknown",
            browser_or_client_condition="unknown",
            network_condition="target must remain in scope",
        ),
        non_exploitability_conditions=[str(item) for item in verification.get("risks", []) or []],
        missing_evidence=[str(item) for item in verification.get("next_actions", []) or []],
        recommended_poc_plan=RecommendedPocPlan(
            safe_poc_goal=poc_guidance[0],
            minimal_test_steps=poc_guidance[1],
            suggested_payload_class=poc_guidance[2],
        ),
        safety_constraints=SafetyConstraints(
            max_request_count=5 if candidate.vuln_class == "SQLi" else 3,
            rate_limit="manual single-request pace",
            allowed_methods=["GET", "POST"],
            disallowed_methods=["DELETE", "PUT", "PATCH"],
            data_access_limit="Do not extract credentials, secrets, personal data, or bulk records.",
            stop_conditions=[
                "Stop on sensitive information exposure.",
                "Stop on repeated unexpected 5xx responses.",
                "No destructive payloads.",
                "No credential extraction.",
                "No persistence.",
                "No mass scanning.",
            ],
        ),
        expected_evidence_from_poc=[
            "baseline_request",
            "baseline_response_summary",
            "test_request",
            "test_response_summary",
            "diff",
            "status_code",
            "headers",
            "body_marker_location",
            "auth_context",
            "timestamp",
            "tool_output",
        ],
        final_recommendation=FinalRecommendation(
            poc_priority="medium" if poc_allowed else "low",
            proceed=poc_allowed,
            human_review_needed=not poc_allowed,
            notes="Converted from SAGE verification output.",
        ),
    )


def poc_plan_from_decision(
    candidate: FindingCandidate,
    decision: ValidationDecision,
    evidence: EvidenceStore | None = None,
) -> PocPlan:
    marker = f"SAGE_MARKER_{candidate.id}_SAFE"
    source_proof: dict | None = None
    canonical_candidate_class = str(candidate.vuln_class or "").lower()
    if evidence is not None and (canonical_candidate_class == "sqli" or "xss" in canonical_candidate_class):
        source_ids = {ref.id for ref in candidate.evidence}
        for item in evidence.to_list():
            if str(item.get("evidence_id", "")) not in source_ids:
                continue
            step = item.get("step", {}) if isinstance(item.get("step"), dict) else {}
            step_params = step.get("params", {}) if isinstance(step.get("params"), dict) else {}
            for observation in item.get("observations", []) or []:
                if (
                    canonical_candidate_class == "sqli"
                    and
                    str(observation.get("type", "")) == "diff_finding"
                    and str(observation.get("value", "")) == "BooleanInjection"
                    and str(observation.get("status", "")) == "confirmed"
                    and isinstance(observation.get("proof"), dict)
                ):
                    source_proof = dict(observation["proof"])
                    break
                if (
                    "xss" in canonical_candidate_class
                    and str(observation.get("type", "")) == "diff_finding"
                    and str(observation.get("value", "")).lower() in {"reflectedxss", "storedxss", "domxss"}
                    and str(observation.get("status", "")) == "confirmed"
                ):
                    source_proof = {
                        "actions": list(step_params.get("actions", []) or []),
                        "xss_mode": (
                            "stored"
                            if str(observation.get("value", "")).lower() == "storedxss"
                            else str(step_params.get("xss_mode", "reflected") or "reflected")
                        ),
                    }
                    break
            if source_proof is not None:
                break
    recipe = build_poc_recipe(candidate, marker, source_proof=source_proof)
    return PocPlan(
        id=f"{candidate.id}-POC-PLAN",
        finding_id=candidate.id,
        based_on_validation=decision.id,
        scope_status=candidate.scope_status,
        approval_status="approved",
        risk=decision.risk,
        objective=decision.recommended_poc_plan.safe_poc_goal,
        preconditions=PocPreconditions(
            target=candidate.target,
            environment="authorized test environment",
            auth_context="unknown",
            test_account=None,
            required_role=None,
            version=None,
            feature_flag_or_config=None,
        ),
        baseline_request=recipe.baseline_request,
        expected_baseline=recipe.expected_baseline,
        test_request=recipe.test_request,
        marker=recipe.marker,
        evidence_to_collect=decision.expected_evidence_from_poc,
        safety_guardrails=decision.safety_constraints.stop_conditions,
        success_criteria=recipe.success_criteria,
        failure_criteria=recipe.failure_criteria,
        vuln_class=recipe.vuln_class,
        proof_strategy=recipe.proof_strategy,
        execution_tool=recipe.execution_tool,
        execution_params=recipe.execution_params,
        reproduction_commands=recipe.reproduction_commands,
    )


def poc_result_from_existing_evidence(candidate: FindingCandidate, plan: PocPlan, evidence: EvidenceStore) -> PocResult:
    evidence_refs = [str(item.get("evidence_id")) for item in evidence.to_list() if item.get("evidence_id")]
    return PocResult(
        id=f"{candidate.id}-POC-RESULT",
        finding_id=candidate.id,
        result="inconclusive",
        confidence=0.0,
        risk=plan.risk,
        result_summary="No separate PoC runner was executed by the handoff MVP; plan and existing evidence were preserved.",
        test_context=TestContext(
            target=candidate.target,
            environment="authorized test environment",
            timestamp=utc_now_iso(),
            auth_context="unknown",
            test_account_role=None,
            version=None,
            tool_used="handoff_mvp",
        ),
        baseline_observation=BaselineObservation(request=plan.baseline_request, response_summary="not executed"),
        test_observation=TestObservation(request=plan.test_request, response_summary="not executed", marker_location=None),
        diff="not executed",
        evidence_refs=evidence_refs,
        impact_analysis=ImpactAnalysis(),
        limitations=["PoC execution was not automated in this safe handoff MVP path."],
        recommended_fix=["Validate input handling and output encoding for the affected surface."],
        next_steps=["Run an approved harmless marker PoC if policy permits."],
    )


def write_bug_bounty_artifacts(
    store: HandoffStore,
    candidate: FindingCandidate,
    decision: ValidationDecision,
    plan: PocPlan,
    result: PocResult,
) -> dict[str, str]:
    finding_dir = store.get_finding_dir(candidate.id)
    report_path = finding_dir / "05_bug_bounty_report.md"
    bundle_path = finding_dir / "poc_bundle.json"
    script_path = finding_dir / "reproduce.sh"
    result.evidence_refs.extend([str(bundle_path), str(script_path)])
    write_text(str(report_path), render_bug_bounty_report(candidate, decision, plan, result))
    write_text(str(bundle_path), dumps_redacted_json(build_submission_bundle(candidate, decision, plan, result)))
    write_text(str(script_path), render_reproduction_script(plan))
    try:
        script_path.chmod(0o700)
    except OSError:
        pass
    return {
        "bug_bounty_report": str(report_path),
        "poc_bundle": str(bundle_path),
        "reproduction_script": str(script_path),
    }


def next_handoff_id(store: HandoffStore) -> str:
    highest = 0
    for path in store.list_handoffs():
        name = path.name
        if not name.startswith("SAGE-FINDING-"):
            continue
        try:
            highest = max(highest, int(name.rsplit("-", 1)[1]))
        except ValueError:
            continue
    return f"SAGE-FINDING-{highest + 1:04d}"


def handoff_id_at(base_id: str, offset: int) -> str:
    try:
        prefix, number = base_id.rsplit("-", 1)
        return f"{prefix}-{int(number) + offset:04d}"
    except Exception:
        return f"{base_id}-{offset + 1}"


def request_surface(step: dict, target: str) -> tuple[str | None, str, str | None]:
    params = step.get("params", {}) if isinstance(step.get("params", {}), dict) else {}
    route = None
    if params.get("url"):
        route = str(params.get("url"))
    elif params.get("path"):
        route = str(params.get("path"))
    method = str(params.get("method", "unknown")) if params else "unknown"
    parameter = None
    for key in ("params", "data", "json"):
        mapping = params.get(key)
        if isinstance(mapping, dict) and mapping:
            parameter = str(next(iter(mapping.keys())))
            break
    if parameter is None and params.get("param"):
        parameter = str(params.get("param"))
    return route or target, method, parameter


def candidate_signal_from_observations(step: dict, observations: list[dict], stdout: str) -> list[dict]:
    signals: list[dict] = []
    obs_types = {str(obs.get("type", "")) for obs in observations}
    obs_text = " ".join(str(obs.get("value", "") or "") for obs in observations).lower()
    stdout_lower = str(stdout or "").lower()

    for obs in observations:
        obs_type = str(obs.get("type", "") or "")
        value = str(obs.get("value", "") or "unknown")
        confidence = float(obs.get("confidence", 0.5) or 0.5)
        if obs_type in {"diff_finding", "oob_finding"}:
            status = str(obs.get("status", "") or "suspected")
            signals.append(
                {
                    "class": vuln_class_from_value(value),
                    "confidence": confidence,
                    "summary": f"{status} deterministic finding: {value}",
                    "why": str(obs.get("rationale", "") or f"A class-specific probe reported {value} as {status}."),
                    "missing": [] if status == "confirmed" else ["class-specific deterministic confirmation"],
                }
            )
        elif obs_type == "vuln":
            signals.append(
                {
                    "class": vuln_class_from_value(value),
                    "confidence": max(confidence, 0.72),
                    "summary": f"positive vulnerability signal: {value}",
                    "why": f"Tool or runtime output reported a vulnerability signal: {value}.",
                }
            )
        elif obs_type == "exposure":
            signals.append(
                {
                    "class": "InfoLeak",
                    "confidence": max(confidence, 0.65),
                    "summary": f"exposure signal: {value}",
                    "why": f"Exposure marker was observed: {value}.",
                }
            )
        elif obs_type == "api_finding" and any(token in value.lower() for token in ("graphql", "schema", "json_response")):
            signals.append(
                {
                    "class": "InfoLeak",
                    "confidence": max(confidence, 0.45),
                    "summary": f"API exposure candidate: {value}",
                    "why": "API or GraphQL behavior may expose schema, data, or unintended unauthenticated surface.",
                }
            )

    if "reflection" in obs_types:
        reflected = ", ".join(obs_values(observations, "reflection")[:3])
        signals.append(
            {
                "class": "XSS",
                "confidence": 0.62,
                "summary": f"reflected input observed: {reflected or 'unknown'}",
                "why": "Request-controlled input was reflected in the response; output escaping still needs validation.",
                "missing": ["context-aware escaping check", "harmless script-breaking marker diff"],
            }
        )

    if "form" in obs_types and "parameter" in obs_types and any(
        token in obs_text for token in ("search", "query", "q", "redirect", "next", "url")
    ):
        signals.append(
            {
                "class": "XSS" if any(token in obs_text for token in ("search", "query", "q")) else "SSRF",
                "confidence": 0.42,
                "summary": "form parameter reaches interesting input surface",
                "why": "A form exposes parameters commonly associated with injection or redirect/URL handling.",
            }
        )

    if any(token in obs_text or token in stdout_lower for token in ("command_execution_output", "uid=", "gid=", "shell_command_execution")):
        signals.append(
            {
                "class": "RCE",
                "confidence": 0.9,
                "summary": "command execution output marker observed",
                "why": "Response contains command-output-like markers such as uid/gid or shell execution capability.",
                "missing": ["single harmless command marker reproduction", "baseline/test diff"],
            }
        )

    if any(token in obs_text or token in stdout_lower for token in ("file_read_output", "root:x:0:0", "/bin/bash")):
        signals.append(
            {
                "class": "LFI",
                "confidence": 0.88,
                "summary": "file read output marker observed",
                "why": "Response contains file-content-like markers consistent with arbitrary file read.",
                "missing": ["non-sensitive harmless file read proof", "path traversal normalization analysis"],
            }
        )

    route = request_surface(step, "")[0] or ""
    route_lower = route.lower()
    if any(token in route_lower for token in ("/user/", "/users/", "/account/", "/order/", "/invoice/")) or re.search(r"/\d+(?:[/?#]|$)", route_lower):
        signals.append(
            {
                "class": "IDOR",
                "confidence": 0.38,
                "summary": "object identifier surface observed",
                "why": "Route contains user or object identifiers; authorization behavior needs validation.",
                "missing": ["second-user authorization check", "same-role cross-object baseline/test"],
            }
        )

    if str(step.get("tool", "")) in {"repo_index", "symbol_search"}:
        risky_values = [
            str(obs.get("value", ""))
            for obs in observations
            if str(obs.get("type", "")) in {"risky_symbol", "code_snippet", "symbol_match"}
        ]
        risky_text = " ".join(risky_values).lower()
        repo_map = [
            (("exec", "system", "subprocess", "command", "shell"), "RCE"),
            (("sql", "query"), "SQLi"),
            (("auth", "role", "permission", "admin"), "AuthZ"),
            (("secret", "token", "password", "jwt", "session"), "InfoLeak"),
            (("open", "read", "file", "path"), "LFI"),
        ]
        for tokens, vuln_class in repo_map:
            if any(token in risky_text for token in tokens):
                signals.append(
                    {
                        "class": vuln_class,
                        "confidence": 0.5,
                        "summary": f"repo risky symbol suggests {vuln_class}",
                        "why": "Repository symbol search found security-sensitive code paths that need validation.",
                        "missing": ["source-to-sink proof", "runtime reproduction"],
                    }
                )
                break

    deduped: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for signal in signals:
        key = (str(signal.get("class")), str(signal.get("summary")))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(signal)
    return deduped


def obs_values(observations: list[dict], obs_type: str) -> list[str]:
    values: list[str] = []
    for obs in observations:
        if str(obs.get("type", "")) == obs_type:
            value = str(obs.get("value", "") or "").strip()
            if value:
                values.append(value)
    return values


def handoff_target_type(target: str) -> str:
    lowered = str(target or "").lower()
    if "mcp" in lowered:
        return "mcp"
    if lowered.startswith(("http://", "https://")):
        return "web"
    if Path(str(target or "")).expanduser().exists():
        return "repo"
    return "unknown"


def risk_from_confidence(confidence: float) -> str:
    if confidence >= 0.9:
        return "critical"
    if confidence >= 0.75:
        return "high"
    if confidence >= 0.5:
        return "medium"
    if confidence >= 0.25:
        return "low"
    return "info"


def vuln_class_from_value(value: str) -> str:
    lowered = str(value or "").lower()
    if "xss" in lowered:
        return "XSS"
    if "nosql" in lowered:
        return "NoSQLi"
    if "sqli" in lowered or "sql" in lowered:
        return "SQLi"
    if "booleaninjection" in lowered or "timebasedinjection" in lowered:
        return "SQLi"
    if "ssti" in lowered or "template" in lowered:
        return "SSTI"
    if "lfi" in lowered or "file_read" in lowered:
        return "LFI"
    if "ssrf" in lowered:
        return "SSRF"
    if "idor" in lowered or "accesscontrol" in lowered or "brokenaccess" in lowered:
        return "IDOR"
    if "authz" in lowered or "authorization" in lowered:
        return "AuthZ"
    if "csrf" in lowered:
        return "CSRF"
    if "rce" in lowered or "command" in lowered or "shell" in lowered:
        return "RCE"
    if "info" in lowered or "leak" in lowered:
        return "InfoLeak"
    return "Other"


def write_poc_evidence_files(store: HandoffStore, finding_id: str, files: dict[str, str]) -> list[str]:
    evidence_dir = store.get_finding_dir(finding_id) / "evidence"
    refs: list[str] = []
    for name, content in files.items():
        path = evidence_dir / name
        write_text(str(path), content)
        refs.append(str(path))
    return refs


def url_from_get_request(request_text: str, fallback: str) -> str:
    parts = str(request_text or "").strip().split()
    if len(parts) >= 2 and parts[0].upper() == "GET":
        return parts[1]
    return fallback
