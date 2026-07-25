from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor

import pytest

from sage.core.budget import BudgetedLLMClient, LLMCallBudget


def test_llm_budget_preserves_final_verification_capacity():
    budget = LLMCallBudget(max_calls=3, verification_reserve=1)

    assert budget.try_acquire("planner", preserve_verification_reserve=True)
    assert budget.try_acquire("planner", preserve_verification_reserve=True)
    assert not budget.try_acquire("planner", preserve_verification_reserve=True)
    assert budget.try_acquire("verification")
    assert not budget.try_acquire("verification")

    snapshot = budget.to_dict()
    assert snapshot["used_calls"] == 3
    assert snapshot["calls_by_purpose"] == {"planner": 2, "verification": 1}
    assert snapshot["denied_by_purpose"] == {"planner": 1, "verification": 1}


def test_llm_budget_is_thread_safe():
    budget = LLMCallBudget(max_calls=7, verification_reserve=0)

    with ThreadPoolExecutor(max_workers=12) as pool:
        acquired = list(pool.map(lambda _: budget.try_acquire("parallel"), range(50)))

    assert sum(acquired) == 7
    assert budget.used_calls == 7


def test_budgeted_client_does_not_call_delegate_after_exhaustion():
    class _Client:
        calls = 0

        def generate_json(self, **kwargs):
            self.calls += 1
            return {"ok": True}

    delegate = _Client()
    client = BudgetedLLMClient(
        client=delegate,
        budget=LLMCallBudget(max_calls=1, verification_reserve=0),
        purpose="escalation",
    )

    assert client.generate_json(system_prompt="s", user_prompt="u") == {"ok": True}
    with pytest.raises(RuntimeError, match="budget exhausted"):
        client.generate_json(system_prompt="s", user_prompt="u")
    assert delegate.calls == 1
