"""Created: 2026-09-10 10:00 KST; purpose: verify response-control report rendering.
Inputs: synthetic proof records. Outputs: assertions. Dependencies: runtime modules.
"""

from sage.reporting.proof_renderer import render_finding_proof


def test_renders_repeated_true_false_controls():
    snapshot = {"status": 200, "length": 10, "json_item_count": 2, "canonical_sha256": "a" * 64, "elapsed_ms": 3}
    evidence = [{"evidence_id": "e1", "poc_evidence": {"baseline": snapshot, "selected_boolean_oracle": {"true_responses": [snapshot, snapshot], "false_responses": [snapshot, snapshot]}}}]
    evidence[0]["poc_evidence"]["selected_boolean_oracle"]["finding_classes"] = ["BooleanInjection"]
    text = "\n".join(render_finding_proof({"vuln_class": "SQLi", "evidence_ids": ["e1"]}, evidence))
    assert "true #2" in text
    assert "false #2" in text
    assert "Repetitions: true=2, false=2" in text


def test_does_not_attach_boolean_proof_to_another_finding():
    evidence = [{"evidence_id": "e1", "poc_evidence": {"boolean_oracle": {"finding_classes": ["BooleanInjection"]}}}]
    assert render_finding_proof({"vuln_class": "ReflectedXSS", "evidence_ids": ["e1"]}, evidence) == []
