from __future__ import annotations

from sage.core.confirmation import CONFIRMED, LIKELY, SUSPECTED, confirm_findings, summarize
from sage.memory.evidence_store import EvidenceStore


def _evidence(*observation_groups):
    store = EvidenceStore()
    for observations in observation_groups:
        store.add(step={"tool": "http_request"}, result={"exit_code": 0}, observations=list(observations))
    return store


def _by_class(findings):
    return {f["vuln_class"]: f for f in findings}


def test_confirms_rce_from_command_execution_capability():
    ev = _evidence([
        {"type": "vuln", "value": "command_execution_output", "confidence": 0.98},
        {"type": "capability", "value": "shell_command_execution", "confidence": 0.97},
    ])
    findings = _by_class(confirm_findings(ev))
    assert findings["RCE"]["status"] == CONFIRMED
    assert findings["RCE"]["severity"] == "critical"
    assert findings["RCE"]["evidence_ids"]


def test_possible_command_output_is_only_suspected_rce():
    ev = _evidence([{"type": "vuln", "value": "possible_command_output", "confidence": 0.88}])
    findings = _by_class(confirm_findings(ev))
    assert findings["RCE"]["status"] == SUSPECTED


def test_sql_error_is_likely_not_confirmed():
    ev = _evidence([{"type": "vuln", "value": "sql_error_disclosure", "confidence": 0.9}])
    findings = _by_class(confirm_findings(ev))
    assert findings["SQLi"]["status"] == LIKELY


def test_reflection_is_only_suspected_xss():
    ev = _evidence([{"type": "reflection", "value": "q=<marker>", "confidence": 0.85}])
    findings = _by_class(confirm_findings(ev))
    assert findings["ReflectedXSS"]["status"] == SUSPECTED


def test_json_reflection_is_not_reported_as_xss():
    ev = _evidence([{"type": "reflection", "value": "service_name",
                     "content_type": "application/json", "confidence": 0.85}])
    assert "ReflectedXSS" not in _by_class(confirm_findings(ev))


def test_html_reflection_remains_suspected_xss():
    ev = _evidence([{"type": "reflection", "value": "<marker>",
                     "content_type": "text/html; charset=utf-8", "confidence": 0.85}])
    assert _by_class(confirm_findings(ev))["ReflectedXSS"]["status"] == SUSPECTED


def test_confirms_sensitive_object_exposure_and_flag():
    ev = _evidence(
        [{"type": "exposure", "value": "privileged_document_id:255", "confidence": 0.92}],
        [{"type": "vuln", "value": "flag_like_secret_disclosed", "confidence": 0.99}],
    )
    findings = _by_class(confirm_findings(ev))
    assert findings["SensitiveObjectExposure"]["status"] == CONFIRMED
    assert findings["FlagCapture"]["status"] == CONFIRMED


def test_summarize_counts_by_tier_and_sort_order():
    ev = _evidence(
        [{"type": "capability", "value": "shell_command_execution", "confidence": 0.97}],
        [{"type": "vuln", "value": "sql_error_disclosure", "confidence": 0.9}],
        [{"type": "reflection", "value": "x", "confidence": 0.85}],
    )
    findings = confirm_findings(ev)
    summary = summarize(findings)
    assert summary == {CONFIRMED: 1, LIKELY: 1, SUSPECTED: 1}
    # confirmed findings sort ahead of weaker tiers
    assert findings[0]["status"] == CONFIRMED


def test_no_findings_for_benign_evidence():
    ev = _evidence([{"type": "endpoint", "value": "http://x/", "confidence": 0.9}])
    assert confirm_findings(ev) == []


def test_verifier_attaches_confirmations():
    from sage.core.verifier import VerificationJudge
    from sage.memory.kg import KnowledgeGraph

    ev = _evidence([{"type": "capability", "value": "shell_command_execution", "confidence": 0.97}])
    result = VerificationJudge().evaluate(
        target="http://example.com",
        profile="safe",
        report_md="## Summary\n## Evidence\n",
        evidence=ev,
        kg=KnowledgeGraph(),
    )
    assert result["confirmation_summary"]["confirmed"] == 1
    assert any(f["vuln_class"] == "RCE" for f in result["confirmations"])
    assert result["finding_verdict"] == "confirmed"
    assert result["finding_decision_policy"]["llm_can_override"] is False
    assert all(f["authority"] == "deterministic_confirmation" for f in result["confirmations"])
    assert all(f["llm_overridable"] is False for f in result["confirmations"])
