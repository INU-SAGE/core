"""Created: 2026-09-10 10:00 KST; purpose: verify provider token/cost accounting.
Inputs: synthetic provider envelopes. Outputs: assertions. Dependencies: runtime modules.
"""

from sage.llm.usage_ledger import LLMUsageLedger


def test_openai_usage_and_cost_are_aggregated():
    ledger = LLMUsageLedger(max_cost_usd=1.0)
    ledger.record(envelope={"usage": {"input_tokens": 10, "output_tokens": 4, "input_tokens_details": {"cached_tokens": 6}, "output_tokens_details": {"reasoning_tokens": 2}}, "cost": 0.02}, provider="openai", model="m", role="planner", latency_ms=12.3, status="ok")
    summary = ledger.summary()
    assert summary["request_count"] == 1
    assert summary["cached_input_tokens"] == 6
    assert summary["reasoning_tokens"] == 2
    assert summary["provider_cost_usd"] == 0.02
    assert summary["cost_enforcement"] == "enforced_from_provider_reported_cost"


def test_missing_provider_cost_is_reported_honestly():
    ledger = LLMUsageLedger(max_cost_usd=1.0)
    ledger.record(envelope={"usage": {"prompt_tokens": 3}}, provider="openai", model="m", role="review", latency_ms=1, status="ok")
    assert ledger.summary()["provider_cost_usd"] is None
    assert ledger.summary()["known_provider_cost_usd"] == 0.0
    assert ledger.summary()["provider_cost_complete"] is False
    assert ledger.summary()["cost_enforcement"] == "lower_bound_only_provider_cost_missing"


def test_known_model_uses_versioned_rate_card_when_provider_omits_cost():
    ledger = LLMUsageLedger(max_cost_usd=1.0)
    ledger.record(
        envelope={"usage": {"input_tokens": 1_000_000, "output_tokens": 100_000, "input_tokens_details": {"cached_tokens": 100_000}}},
        provider="openai",
        model="gpt-5.6-luna",
        role="planner",
        latency_ms=1,
        status="ok",
    )
    summary = ledger.summary()
    assert summary["provider_cost_usd"] is None
    assert summary["estimated_cost_usd"] == 0.302
    assert summary["rate_card_version"] == "2026-10-10"
    assert summary["cost_enforcement"] == "enforced_from_rate_card_estimate"
