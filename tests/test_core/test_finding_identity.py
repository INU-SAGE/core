"""Created: 2026-09-10 10:00 KST; purpose: verify root-cause finding identity and severity.
Inputs: synthetic findings/evidence. Outputs: assertions. Dependencies: pytest/runtime modules.
"""

from sage.core.finding_identity import merge_root_findings


def test_sql_aliases_merge_on_same_surface_and_keep_strongest_status():
    evidence = [{"evidence_id": "e1", "step": {"target": "http://app/rest/search?q=x", "params": {"method": "GET", "param": "q"}}}]
    findings = [
        {"vuln_class": "BooleanInjection", "status": "confirmed", "confidence": 0.96, "severity": "high", "signals": ["paired_control"], "evidence_ids": ["e1"]},
        {"vuln_class": "SQLi", "status": "likely", "confidence": 0.7, "severity": "high", "signals": ["sql_error_disclosure"], "evidence_ids": ["e1"]},
    ]
    result = merge_root_findings(findings, evidence)
    assert len(result) == 1
    assert result[0]["vuln_class"] == "SQLi"
    assert result[0]["status"] == "confirmed"
    assert result[0]["severity"] == "medium"
    assert set(result[0]["aliases"]) == {"BooleanInjection"}


def test_same_class_on_distinct_routes_is_not_collapsed():
    evidence = [
        {"evidence_id": "e1", "step": {"target": "http://app/a", "params": {"param": "q"}}},
        {"evidence_id": "e2", "step": {"target": "http://app/b", "params": {"param": "q"}}},
    ]
    findings = [{"vuln_class": "SQLi", "status": "likely", "confidence": 0.7, "evidence_ids": [evidence_id]} for evidence_id in ("e1", "e2")]
    assert len(merge_root_findings(findings, evidence)) == 2


def test_finding_without_evidence_is_not_attached_to_unrelated_request():
    evidence = [{"evidence_id": "e1", "step": {"target": "http://unrelated.test/path"}}]
    result = merge_root_findings(
        [{"vuln_class": "SQLi", "status": "suspected", "confidence": 0.4}],
        evidence,
    )
    assert result[0]["surface"] == ""
