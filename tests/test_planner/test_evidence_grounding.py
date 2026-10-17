from __future__ import annotations

from sage.core.planner_normalize import normalize_llm_steps
from sage.registry.loader import load_tools_manifest


def _normalize(next_step: dict) -> list[dict]:
    return normalize_llm_steps(
        llm_result={"rationale": "validate reflected input", "next_steps": [next_step]},
        host_target="example.com",
        web_target="http://example.com",
        completed_tools=set(),
        pending_tools=set(),
        profile="exploit",
        force=True,
        tools_manifest=load_tools_manifest(),
        max_llm_steps=5,
        available_evidence_ids={"evi-real"},
    )


def test_llm_step_is_rejected_when_existing_evidence_is_not_cited():
    assert _normalize(
        {
            "action": "http_request",
            "target": "web",
            "request": {"method": "GET", "path": "/search", "params": {"q": "SAGE"}},
        }
    ) == []


def test_llm_step_is_rejected_when_it_cites_invented_evidence():
    assert _normalize(
        {
            "action": "http_request",
            "target": "web",
            "request": {"method": "GET", "path": "/search", "params": {"q": "SAGE"}},
            "evidence_refs": ["evi-invented"],
        }
    ) == []


def test_normalizer_counts_grounding_rejection_without_recording_payload():
    diagnostics = {}
    steps = normalize_llm_steps(
        llm_result={"next_steps": [{"action": "http_request", "target": "web",
                                    "request": {"method": "GET", "path": "/secret"},
                                    "evidence_refs": ["evi-invented"]}]},
        host_target="example.com", web_target="http://example.com",
        completed_tools=set(), pending_tools=set(), profile="exploit", force=True,
        tools_manifest=load_tools_manifest(), max_llm_steps=5,
        available_evidence_ids={"evi-real"}, diagnostics=diagnostics,
    )
    assert steps == []
    assert diagnostics == {"proposed": 1, "rejected_evidence_refs": 1, "normalized": 0}


def test_llm_step_preserves_valid_grounding_metadata():
    steps = _normalize(
        {
            "action": "http_request",
            "target": "web",
            "request": {"method": "GET", "path": "/search", "params": {"q": "SAGE"}},
            "evidence_refs": ["evi-real"],
            "hypothesis": "The q parameter is reflected without encoding",
            "hypothesis_confidence": 0.82,
            "preconditions": ["reflection was observed"],
            "expected_observations": ["marker appears in an executable context"],
        }
    )

    assert len(steps) == 1
    assert steps[0]["evidence_refs"] == ["evi-real"]
    assert steps[0]["hypothesis"] == "The q parameter is reflected without encoding"
    assert steps[0]["hypothesis_confidence"] == 0.82
    assert steps[0]["preconditions"] == ["reflection was observed"]
    assert steps[0]["expected_observations"] == ["marker appears in an executable context"]
