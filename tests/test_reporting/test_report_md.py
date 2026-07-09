from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph
from sage.reporting.report_md import build_markdown_report


def test_build_markdown_report_groups_surface_candidates():
    kg = KnowledgeGraph(
        nodes={
            "endpoint:http://example.com/rest/user/login": {"type": "endpoint", "confidence": 0.9},
            "attack_surface:auth:http://example.com/rest/user/login": {"type": "attack_surface", "confidence": 0.8},
        }
    )
    evidence = EvidenceStore(
        items=[
            {
                "evidence_id": "evi-1",
                "step": {"tool": "http_request", "target": "http://example.com", "params": {}},
                "runner": "builtin",
                "exit_code": 0,
                "stdout": "ok",
                "stderr": "",
                "observations": [
                    {"type": "candidate_signal", "value": "AuthZ:http://example.com/rest/user/login", "confidence": 0.82},
                    {"type": "candidate_signal", "value": "IDOR:http://example.com/rest/user/login", "confidence": 0.78},
                ],
            }
        ],
        claims=[],
    )

    report = build_markdown_report("http://example.com", kg, evidence)

    assert "## Surface / Candidate Map" in report
    assert "http://example.com/rest/user/login" in report
    assert "AuthZ, IDOR" in report
    assert "## Evidence Highlights" in report

