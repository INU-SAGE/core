from __future__ import annotations

import pytest

from sage.core.budget import HTTPRequestBudget, HTTPRequestBudgetExceeded


def test_request_budget_enforces_hard_request_limit():
    budget = HTTPRequestBudget(max_requests=2)

    budget.acquire()
    budget.acquire()
    with pytest.raises(HTTPRequestBudgetExceeded, match="max_requests"):
        budget.acquire()

    snapshot = budget.to_dict()
    assert snapshot["used_requests"] == 2
    assert snapshot["remaining_requests"] == 0
    assert snapshot["denied_requests"] == 1
    assert snapshot["exhausted"] is True
    assert snapshot["exhausted_reason"] == "max_requests"


def test_request_budget_applies_shared_rps_spacing_without_real_sleep():
    now = [10.0]
    sleeps: list[float] = []

    def clock() -> float:
        return now[0]

    def sleeper(seconds: float) -> None:
        sleeps.append(seconds)
        now[0] += seconds

    budget = HTTPRequestBudget(max_requests=3, max_rps=2, clock=clock, sleeper=sleeper)
    budget.acquire()
    budget.acquire()
    budget.acquire()

    assert sleeps == pytest.approx([0.5, 0.5])
    assert budget.to_dict()["used_requests"] == 3


def test_request_budget_rejects_rate_wait_beyond_wall_limit():
    now = [0.0]
    budget = HTTPRequestBudget(
        max_requests=10,
        max_rps=1,
        max_wall_time_sec=0.5,
        clock=lambda: now[0],
        sleeper=lambda seconds: now.__setitem__(0, now[0] + seconds),
    )
    budget.acquire()

    with pytest.raises(HTTPRequestBudgetExceeded, match="wall_time"):
        budget.acquire()


def test_request_budget_uses_scan_defaults_for_invalid_environment(monkeypatch):
    monkeypatch.setenv("SAGE_MAX_REQUESTS", "invalid")
    monkeypatch.setenv("SAGE_MAX_RPS", "invalid")
    monkeypatch.setenv("SAGE_MAX_WALL_TIME_SEC", "invalid")

    snapshot = HTTPRequestBudget.from_env(scan_mode="quick").to_dict()

    assert snapshot["max_requests"] == 500
    assert snapshot["max_rps"] == 5.0
    assert snapshot["max_wall_time_sec"] == 60.0
    assert snapshot["max_concurrency"] == 2
    assert snapshot["max_retries"] == 1
    assert snapshot["retry_backoff_sec"] == 0.5


def test_request_budget_tracks_channels_under_one_shared_limit():
    budget = HTTPRequestBudget(max_requests=3)

    budget.acquire("builtin_http")
    budget.acquire("browser")
    budget.acquire("external_tool_http")

    snapshot = budget.to_dict()
    assert snapshot["used_requests"] == 3
    assert snapshot["requests_by_channel"] == {
        "browser": 1,
        "builtin_http": 1,
        "external_tool_http": 1,
    }


def test_request_budget_limits_in_flight_requests_and_tracks_peak():
    budget = HTTPRequestBudget(max_requests=3, max_concurrency=1)
    first = budget.open_request("builtin_http")
    acquired = []

    import threading

    thread = threading.Thread(
        target=lambda: (
            acquired.append(budget.open_request("browser")),
        )
    )
    thread.start()
    thread.join(timeout=0.05)
    assert acquired == []
    first.close()
    thread.join(timeout=1)
    assert len(acquired) == 1
    acquired[0].close()
    snapshot = budget.to_dict()
    assert snapshot["used_requests"] == 2
    assert snapshot["peak_active_requests"] == 1


def test_request_budget_nowait_denial_does_not_exhaust_run():
    budget = HTTPRequestBudget(max_requests=3, max_concurrency=1)
    first = budget.try_open_request_nowait("browser")
    assert first is not None
    assert budget.try_open_request_nowait("browser") is None
    snapshot = budget.to_dict()
    assert snapshot["concurrency_denied_requests"] == 1
    assert snapshot["denied_by_channel"] == {"browser": 1}
    assert snapshot["exhausted"] is False
    first.close()
    second = budget.try_open_request_nowait("browser")
    assert second is not None
    second.close()


def test_request_budget_tracks_retry_backoff():
    budget = HTTPRequestBudget(max_retries=2, retry_backoff_sec=0.25)
    budget.record_retry()
    assert budget.retry_delay(1) == 0.25
    assert budget.retry_delay(2) == 0.5
    assert budget.to_dict()["retry_attempts"] == 1
