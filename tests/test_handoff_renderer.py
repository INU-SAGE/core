from tests.test_handoff_models import sample_candidate, sample_decision
from sage.handoff.models import PocPlan, PocPreconditions
from sage.handoff.renderer import render_candidate, render_poc_plan, render_validation


def test_candidate_renderer_frontmatter_sections_and_unknowns():
    candidate = sample_candidate(affected_surface={"route": "/search", "method": "", "auth_required": "unknown"})

    rendered = render_candidate(candidate)

    assert rendered.startswith("---\nhandoff_type: finding_candidate")
    assert "## 3. Affected Surface" in rendered
    assert "method: unknown" in rendered
    assert "## 9. Validation Questions for Claude" in rendered


def test_validation_renderer_contains_expected_evidence_block():
    rendered = render_validation(sample_decision())

    assert "handoff_type: validation_decision" in rendered
    assert "```text\nbaseline_request\ndiff\n```" in rendered


def test_poc_plan_renderer_wraps_http_requests():
    plan = PocPlan(
        id="SAGE-FINDING-0001-POC-PLAN",
        finding_id="SAGE-FINDING-0001",
        based_on_validation="SAGE-FINDING-0001-VALIDATION",
        scope_status="in_scope",
        approval_status="approved",
        risk="medium",
        objective="marker test",
        preconditions=PocPreconditions(target="http://example.com", environment="test", auth_context="none"),
        baseline_request="GET / HTTP/1.1",
        expected_baseline="no marker",
        test_request="GET /?x=SAGE_MARKER HTTP/1.1",
        marker="SAGE_MARKER",
        evidence_to_collect=["baseline_request"],
        safety_guardrails=["no destructive payloads"],
        success_criteria=["marker reflected"],
        failure_criteria=["marker absent"],
    )

    rendered = render_poc_plan(plan)

    assert "```http\nGET / HTTP/1.1\n```" in rendered
    assert "```http\nGET /?x=SAGE_MARKER HTTP/1.1\n```" in rendered
