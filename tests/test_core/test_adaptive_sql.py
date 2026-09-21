"""Created: 2026-09-21 21:10 KST.

Purpose: Verify bounded adaptive SQL Boolean-pair generation and safety rejection.
Input/Output: Pure unit checks; no external input or output.
Dependencies: pytest and :mod:`sage.core.adaptive_sql`.
"""

from __future__ import annotations

from sage.core.adaptive_sql import adaptive_boolean_pairs
from sage.core.budget import CandidateCRSBudget
from sage.core.sql_payloads import generate_boolean_pairs


def test_mixed_case_fallback_is_general_and_interleaved():
    source = generate_boolean_pairs("sage", limit=6)
    expanded = adaptive_boolean_pairs(source, signals=["status=500"], limit=8)
    assert expanded[0] == source[0]
    assert expanded[1]["true"] == "sage' aNd '1'='1"
    assert any(pair["true"] == "sage' oR '1'='1'-- " for pair in expanded)
    assert all(pair["lineage"].get("non_extractive") for pair in expanded)


def test_unsafe_llm_pair_is_rejected_in_favour_of_fallback():
    class _LLM:
        def generate_json(self, system, user):
            return {
                "pairs": [
                    {
                        "source_index": 0,
                        "true": "1 UNION SELECT 1",
                        "false": "1 UNION SELECT 2",
                        "strategy": "unsafe",
                    }
                ]
            }

    expanded = adaptive_boolean_pairs(
        generate_boolean_pairs("1", limit=1), signals=["status=403"], llm=_LLM(), limit=2
    )
    assert len(expanded) == 2
    assert "UNION" not in str(expanded)
    assert expanded[1]["lineage"]["strategy"] == "mixed_case_keywords"


def test_safe_llm_pair_is_prioritized_and_keeps_lineage():
    class _LLM:
        def generate_json(self, system, user):
            assert "Never use UNION" in system
            assert "status=500" in user
            return {
                "pairs": [
                    {
                        "source_index": 0,
                        "true": "sage' AnD '1'='1",
                        "false": "sage' AnD '1'='2",
                        "strategy": "case_variant",
                    }
                ]
            }

    expanded = adaptive_boolean_pairs(
        generate_boolean_pairs("sage", limit=1), signals=["status=500"], llm=_LLM(), limit=3
    )
    assert expanded[0]["true"] == "sage' AnD '1'='1"
    assert expanded[0]["lineage"]["strategy"] == "case_variant"
    assert expanded[0]["lineage"]["non_extractive"] is True


def test_default_call_budget_leaves_one_adaptive_call_and_two_verification_calls(monkeypatch):
    monkeypatch.delenv("SAGE_MAX_LLM_CALLS", raising=False)
    budget = CandidateCRSBudget.from_env()
    assert budget.max_llm_calls == 7
