import pytest

from sage.handoff.models import (
    AffectedSurface,
    DataFlow,
    EvidenceRef,
    FindingCandidate,
    SecurityControls,
    ValidationDecision,
    ExploitabilityConditions,
    RecommendedPocPlan,
    SafetyConstraints,
    FinalRecommendation,
)


def sample_candidate(**overrides):
    data = {
        "id": "SAGE-FINDING-0001",
        "target_type": "web",
        "target": "http://example.com/search",
        "scope_status": "in_scope",
        "confidence": 0.6,
        "risk_guess": "medium",
        "vuln_class": "XSS",
        "affected_surface": AffectedSurface(route="/search", method="GET"),
        "data_flow": DataFlow(),
        "security_controls": SecurityControls(),
        "evidence": [EvidenceRef(id="evi-1", type="tool_output", summary="reflected marker")],
        "why_vulnerable": "marker is reflected",
        "why_false_positive": "escaping is unknown",
        "missing_evidence": ["diff"],
        "validation_questions": ["is it exploitable?"],
        "recommended_next_checks": ["capture baseline"],
        "do_not_do": ["no credential extraction"],
    }
    data.update(overrides)
    return FindingCandidate(**data)


def sample_decision(**overrides):
    data = {
        "id": "SAGE-FINDING-0001-VALIDATION",
        "input_finding_id": "SAGE-FINDING-0001",
        "decision": "likely",
        "confidence": 0.7,
        "risk": "medium",
        "poc_allowed": True,
        "requires_human_approval": False,
        "reasoning_summary": "enough evidence for marker PoC",
        "exploitability_conditions": ExploitabilityConditions(),
        "non_exploitability_conditions": [],
        "missing_evidence": [],
        "recommended_poc_plan": RecommendedPocPlan(safe_poc_goal="marker test"),
        "safety_constraints": SafetyConstraints(
            disallowed_methods=["DELETE"],
            data_access_limit="No credential extraction.",
            stop_conditions=["No destructive payloads.", "No mass scanning."],
        ),
        "expected_evidence_from_poc": ["baseline_request", "diff"],
        "final_recommendation": FinalRecommendation(
            poc_priority="medium",
            proceed=True,
            human_review_needed=False,
        ),
    }
    data.update(overrides)
    return ValidationDecision(**data)


def test_finding_candidate_creation_and_dict():
    candidate = sample_candidate()

    assert candidate.handoff_type == "finding_candidate"
    assert candidate.stage == "recon"
    assert candidate.to_dict()["evidence"][0]["id"] == "evi-1"


def test_required_fields_missing_fails():
    with pytest.raises(TypeError):
        FindingCandidate(id="SAGE-FINDING-0001")


def test_scope_status_enum_validation():
    with pytest.raises(ValueError):
        sample_candidate(scope_status="external")


def test_decision_enum_validation():
    with pytest.raises(ValueError):
        sample_decision(decision="maybe")


def test_confidence_range_validation():
    with pytest.raises(ValueError):
        sample_candidate(confidence=1.2)
    with pytest.raises(ValueError):
        sample_decision(confidence=-0.1)
