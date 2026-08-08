from __future__ import annotations

from sage.memory.kg import KnowledgeGraph


def _evidence(evidence_id: str, *, step: dict, observations: list[dict]) -> dict:
    return {
        "evidence_id": evidence_id,
        "step": step,
        "runner": "builtin",
        "exit_code": 0,
        "observations": observations,
    }


def test_apply_evidence_builds_probe_evidence_and_observation_chain():
    kg = KnowledgeGraph()
    kg.apply_evidence(
        _evidence(
            "evi-1",
            step={"tool": "http_request", "target": "http://example.com/search"},
            observations=[
                {"type": "endpoint", "value": "http://example.com/search", "confidence": 0.9},
                {"type": "parameter", "value": "q", "confidence": 0.8},
            ],
        )
    )

    assert "probe:evi-1" in kg.nodes
    assert "evidence:evi-1" in kg.nodes
    assert {edge["relation"] for edge in kg.edges} >= {"produced", "supports", "accepts_parameter"}
    assert kg.summary()["evidence_ids"] == ["evi-1"]


def test_apply_evidence_links_cited_evidence_to_hypothesis_and_probe():
    kg = KnowledgeGraph()
    kg.apply_evidence(
        _evidence(
            "evi-1",
            step={"tool": "http_request", "target": "http://example.com/search"},
            observations=[{"type": "reflection", "value": "q=SAGE", "confidence": 0.8}],
        )
    )
    kg.apply_evidence(
        _evidence(
            "evi-2",
            step={
                "tool": "dom_xss_probe",
                "target": "http://example.com/search",
                "evidence_refs": ["evi-1", "invented-id"],
                "hypothesis": "Reflected input may execute in a browser",
                "hypothesis_confidence": 0.76,
                "preconditions": ["q is reflected"],
                "expected_observations": ["browser marker executes"],
            },
            observations=[
                {"type": "diff_finding", "value": "ReflectedXSS", "confidence": 0.97},
            ],
        )
    )

    summary = kg.summary()
    hypothesis_id = summary["attack_graph"]["hypotheses"][0]["node_id"]
    edges = {(edge["source"], edge["target"], edge["relation"]) for edge in kg.edges}

    assert ("evidence:evi-1", hypothesis_id, "supports_hypothesis") in edges
    assert (hypothesis_id, "probe:evi-2", "tested_by") in edges
    assert ("probe:evi-2", "evidence:evi-2", "produced") in edges
    assert kg.nodes["probe:evi-2"]["evidence_refs"] == ["evi-1"]
    assert summary["evidence_ids"] == ["evi-1", "evi-2"]
