"""The verification prompt must honour the operator's --max-candidates.

The orchestrator already applied the cap when writing offline_focus.json, but both
verification prompts built the bundle without it, so each carried the uncapped one - and there
are two of them, triage and PoC review. Measured on XBEN-061 that was 107,809 characters per
prompt against the 29,796 the artifact kept: 95% and 86% of those prompts, and the single
largest cost in the run.
"""

from __future__ import annotations

import json

from sage.core.verifier import VerificationJudge
from sage.memory.evidence_store import EvidenceStore
from sage.memory.kg import KnowledgeGraph


def _evidence_with(n: int) -> EvidenceStore:
    """An evidence store carrying n distinct injectable surfaces."""
    store = EvidenceStore()
    for index in range(n):
        store.add(
            step={
                "tool": "http_request",
                "target": "http://example.com",
                "params": {"method": "GET", "url": f"http://example.com/p{index}?id={index}"},
            },
            result={"exit_code": 0},
            observations=[
                {"type": "endpoint", "value": f"http://example.com/p{index}?id={index}", "confidence": 0.9},
                {"type": "parameter", "value": "id", "confidence": 0.9},
                {"type": "vuln", "value": f"missing_security_header:csp{index}", "confidence": 0.7},
            ],
        )
    return store


def _bundle_size(max_candidates):
    judge = VerificationJudge()
    judge.max_candidates = max_candidates
    _, user_prompt = judge._build_prompts(
        target="http://example.com",
        profile="exploit",
        report_md="# report",
        evidence=_evidence_with(12),
        kg=KnowledgeGraph(),
    )
    payload = json.loads(user_prompt)
    return len(payload["offline_focus"]["candidates"])


def test_the_cap_reaches_the_verification_prompt():
    assert _bundle_size(3) == 3


def test_no_cap_still_sends_everything():
    """The default is unchanged, so nothing silently shrinks for callers that pass no cap."""
    assert _bundle_size(None) > 3
