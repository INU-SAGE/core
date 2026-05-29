from sage.handoff.validator import HandoffValidator, ValidationStatus
from tests.test_handoff_models import sample_candidate, sample_decision


def test_out_of_scope_blocks_poc():
    result = HandoffValidator().check_poc_allowed(sample_candidate(scope_status="out_of_scope"), sample_decision())
    assert result.status == ValidationStatus.BLOCKED


def test_rejected_or_unlikely_blocks_poc():
    validator = HandoffValidator()
    assert validator.check_poc_allowed(sample_candidate(), sample_decision(decision="rejected")).status == ValidationStatus.BLOCKED
    assert validator.check_poc_allowed(sample_candidate(), sample_decision(decision="unlikely")).status == ValidationStatus.BLOCKED


def test_inconclusive_needs_human_approval():
    result = HandoffValidator().check_poc_allowed(sample_candidate(), sample_decision(decision="inconclusive"))
    assert result.status == ValidationStatus.NEEDS_HUMAN_APPROVAL


def test_poc_allowed_false_blocks():
    result = HandoffValidator().check_poc_allowed(sample_candidate(), sample_decision(poc_allowed=False))
    assert result.status == ValidationStatus.BLOCKED


def test_candidate_without_evidence_is_invalid():
    result = HandoffValidator().check_candidate_for_validation(sample_candidate(evidence=[]))
    assert result.status == ValidationStatus.INVALID


def test_confirmed_in_scope_poc_allowed_is_allowed():
    result = HandoffValidator().check_poc_allowed(sample_candidate(), sample_decision(decision="confirmed"))
    assert result.status == ValidationStatus.ALLOWED
