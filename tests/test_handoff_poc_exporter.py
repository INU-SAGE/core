import json

import pytest

from sage.handoff.models import (
    AffectedSurface,
    BaselineObservation,
    ImpactAnalysis,
    PocResult,
    TestContext as PocTestContext,
    TestObservation as PocTestObservation,
)
from sage.handoff.poc_exporter import (
    build_poc_recipe,
    build_submission_bundle,
    confirmation_signals,
    redact_poc_data,
    redact_poc_text,
    render_bug_bounty_report,
    vulnerability_taxonomy,
)
from tests.test_handoff_models import sample_candidate, sample_decision


@pytest.mark.parametrize(
    ("vuln_class", "parameter", "tool", "strategy"),
    [
        ("XSS", "q", "dom_xss_probe", "browser_javascript_execution"),
        ("SQLi", "id", "differential_probe", "boolean_response_oracle"),
        ("SSRF", "url", "oob_probe", "oob_callback_correlation"),
        ("IDOR", "id", "authz_probe", "cross_identity_response_diff"),
        ("SSTI", "template", "ssti_probe", "template_arithmetic_evaluation"),
        ("NoSQLi", "filter", "nosqli_probe", "nosql_three_way_oracle"),
    ],
)
def test_builds_class_specific_bounded_recipe(vuln_class, parameter, tool, strategy):
    candidate = sample_candidate(
        vuln_class=vuln_class,
        target=f"https://example.com/items?{parameter}=1",
        affected_surface=AffectedSurface(
            route=f"https://example.com/items?{parameter}=1",
            method="GET",
            parameter=parameter,
        ),
    )

    recipe = build_poc_recipe(candidate, "SAGE_MARKER_TEST_SAFE")

    assert recipe.execution_tool == tool
    assert recipe.proof_strategy == strategy
    assert recipe.reproduction_commands
    assert "example.com" in recipe.test_request
    if vuln_class == "SQLi":
        assert recipe.execution_params["payloads"] == []
        assert set(recipe.execution_params["boolean"]) == {"true", "false"}
        assert len(recipe.reproduction_commands) == 3
    if vuln_class == "IDOR":
        assert recipe.execution_params["max_identities"] == 2
    if vuln_class == "SSRF":
        assert any('${SAGE_OOB_URL}' in command for command in recipe.reproduction_commands)
        assert any("--data-urlencode" in command for command in recipe.reproduction_commands)


def test_confirmation_requires_deterministic_confirmed_observation():
    confirmed = {
        "observations": [
            {"type": "diff_finding", "value": "BooleanInjection", "status": "confirmed", "confidence": 0.93}
        ]
    }
    likely = {
        "observations": [
            {"type": "diff_finding", "value": "SQLi", "status": "likely", "confidence": 0.75}
        ]
    }

    assert confirmation_signals("SQLi", confirmed) == ["diff_finding:BooleanInjection:confirmed"]
    assert confirmation_signals("SQLi", likely) == []


def test_sqli_recipe_inherits_confirmed_paired_payload_context():
    candidate = sample_candidate(
        vuln_class="SQLi",
        target="https://example.com/search?q=apple",
        affected_surface=AffectedSurface(
            route="https://example.com/search?q=apple",
            method="GET",
            parameter="q",
        ),
    )
    proof = {
        "mode": "paired",
        "baseline_value": "apple",
        "true": "apple')) OR 1=1--",
        "false": "apple')) OR 1=2--",
    }

    recipe = build_poc_recipe(candidate, "SAGE_MARKER_TEST_SAFE", source_proof=proof)

    assert "boolean" not in recipe.execution_params
    assert recipe.execution_params["boolean_variants"] == [
        {"mode": "paired", "true": proof["true"], "false": proof["false"]}
    ]


def test_sqli_recipe_preserves_bounded_generator_lineage():
    candidate = sample_candidate(
        vuln_class="SQLi",
        target="https://example.com/search?q=apple",
        affected_surface=AffectedSurface(
            route="https://example.com/search?q=apple",
            method="GET",
            parameter="q",
        ),
    )
    proof = {
        "mode": "paired",
        "baseline_value": "apple",
        "true": "apple')) OR 1=1--",
        "false": "apple')) OR 1=2--",
        "lineage": {
            "generator": "bounded_boolean_grammar_v1",
            "context": "single_quote_nested_parentheses",
            "non_extractive": True,
        },
    }
    recipe = build_poc_recipe(candidate, "marker", source_proof=proof)
    assert recipe.execution_params["boolean_variants"][0]["lineage"] == proof["lineage"]
    assert len(recipe.reproduction_commands) == 5
    assert recipe.reproduction_commands[1] == recipe.reproduction_commands[3]


def test_xss_recipe_inherits_confirmed_multistep_browser_actions():
    candidate = sample_candidate(
        vuln_class="XSS",
        target="https://example.com/editor",
        affected_surface=AffectedSurface(route="https://example.com/editor", method="POST", parameter="comment"),
    )
    source = {
        "xss_mode": "stored",
        "actions": [
            {"action": "fill", "selector": "#comment", "value": "{{payload}}"},
            {"action": "click", "selector": "#save"},
            {"action": "navigate", "value": "/comments"},
        ],
    }
    recipe = build_poc_recipe(candidate, "SAGE_XSS_MARKER", source_proof=source)
    assert recipe.execution_params["xss_mode"] == "stored"
    assert recipe.execution_params["actions"] == source["actions"]
    assert recipe.execution_params["interaction_fallback"] is False
    assert "BROWSER ACTIONS" in recipe.test_request
    assert recipe.reproduction_commands == []


def test_submission_taxonomy_maps_cwe_and_marks_cvss_as_suggestion():
    assert vulnerability_taxonomy("SQLi")["cwe"] == "CWE-89"
    assert vulnerability_taxonomy("ReflectedXSS")["cwe"] == "CWE-79"
    assert vulnerability_taxonomy("Other")["suggested_cvss_vector"] == "environment-dependent"


def test_poc_text_redacts_headers_query_secrets_and_flags():
    raw = (
        "Authorization: Bearer abcdefghijklmnop\n"
        "Set-Cookie: session=supersecret; HttpOnly\n"
        "GET https://example.com/?access_token=abcdef123456&x=1\n"
        "flag{do-not-export}"
    )

    redacted = redact_poc_text(raw)

    for secret in ("abcdefghijklmnop", "supersecret", "abcdef123456", "flag{do-not-export}"):
        assert secret not in redacted
    assert "[REDACTED]" in redacted


def test_recursive_redaction_uses_sensitive_mapping_keys_but_keeps_oob_correlation_id():
    exported = redact_poc_data(
        {
            "headers": {"Authorization": "short", "X-Trace": "safe"},
            "cookies": {"sid": "tiny"},
            "token": "ordinary-api-token",
            "probe": {"type": "oob_probe", "token": "correlation-123"},
        }
    )

    assert exported["headers"]["Authorization"] == "[REDACTED]"
    assert exported["cookies"] == "[REDACTED]"
    assert exported["token"] == "[REDACTED]"
    assert exported["probe"]["token"] == "correlation-123"


def test_submission_bundle_and_report_are_redacted():
    candidate = sample_candidate(
        target="https://example.com/search?access_token=abcdef123456",
        affected_surface=AffectedSurface(route="/search", method="GET", parameter="q"),
    )
    decision = sample_decision()
    recipe = build_poc_recipe(candidate, "SAGE_MARKER_TEST_SAFE")
    from sage.handoff.models import PocPlan, PocPreconditions

    plan = PocPlan(
        id="SAGE-FINDING-0001-POC-PLAN",
        finding_id=candidate.id,
        based_on_validation=decision.id,
        scope_status="in_scope",
        approval_status="approved",
        risk="medium",
        objective="browser proof",
        preconditions=PocPreconditions(target=candidate.target, environment="authorized", auth_context="Bearer abcdefghijklmnop"),
        baseline_request=recipe.baseline_request,
        expected_baseline=recipe.expected_baseline,
        test_request=recipe.test_request,
        marker=recipe.marker,
        evidence_to_collect=["browser log"],
        safety_guardrails=["no secrets"],
        success_criteria=recipe.success_criteria,
        failure_criteria=recipe.failure_criteria,
        vuln_class=recipe.vuln_class,
        proof_strategy=recipe.proof_strategy,
        execution_tool=recipe.execution_tool,
        execution_params=recipe.execution_params,
        reproduction_commands=recipe.reproduction_commands,
    )
    result = PocResult(
        id="SAGE-FINDING-0001-POC-RESULT",
        finding_id=candidate.id,
        result="confirmed",
        confidence=0.95,
        risk="medium",
        result_summary="flag{do-not-export}",
        test_context=PocTestContext(candidate.target, "authorized", "now", "Bearer abcdefghijklmnop", None, None, "dom_xss_probe"),
        baseline_observation=BaselineObservation(plan.baseline_request, "clean"),
        test_observation=PocTestObservation(plan.test_request, "Set-Cookie: session=supersecret", "browser"),
        diff="flag{do-not-export}",
        evidence_refs=[],
        impact_analysis=ImpactAnalysis(),
        limitations=[],
        recommended_fix=["encode output"],
        next_steps=[],
        proof_type=plan.proof_strategy,
        observed_signals=["diff_finding:ReflectedXSS:confirmed"],
        reproduction_commands=plan.reproduction_commands,
    )

    bundle_text = json.dumps(build_submission_bundle(candidate, decision, plan, result))
    report = render_bug_bounty_report(candidate, decision, plan, result)

    for exported in (bundle_text, report):
        assert "abcdef123456" not in exported
        assert "abcdefghijklmnop" not in exported
        assert "supersecret" not in exported
        assert "flag{do-not-export}" not in exported
    assert "CWE-79" in report
    assert "CVSS v3.1 vector suggestion" in report
