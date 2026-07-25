from __future__ import annotations

from dataclasses import dataclass, field
import os
import time
from threading import Condition, Lock
from typing import Any, Callable


class HTTPRequestBudgetExceeded(RuntimeError):
    """Raised before a network request when the run-scoped HTTP budget is exhausted."""


class HTTPRequestLease:
    def __init__(self, budget: "HTTPRequestBudget") -> None:
        self._budget = budget
        self._closed = False

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._budget.finish_request()

    def __enter__(self) -> "HTTPRequestLease":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> bool:
        self.close()
        return False


@dataclass
class HTTPRequestBudget:
    """Thread-safe request, rate, and wall-clock limiter shared by network runners."""

    max_requests: int | None = None
    max_rps: float | None = None
    max_wall_time_sec: float | None = None
    max_concurrency: int | None = None
    max_retries: int = 1
    retry_backoff_sec: float = 0.5
    used_requests: int = 0
    denied_requests: int = 0
    exhausted_reason: str = ""
    requests_by_channel: dict[str, int] = field(default_factory=dict)
    denied_by_channel: dict[str, int] = field(default_factory=dict)
    concurrency_denied_requests: int = 0
    retry_attempts: int = 0
    active_requests: int = 0
    peak_active_requests: int = 0
    clock: Callable[[], float] = field(default=time.monotonic, repr=False)
    sleeper: Callable[[float], None] = field(default=time.sleep, repr=False)
    _lock: Lock = field(default_factory=Lock, init=False, repr=False)
    _started_at: float = field(init=False, repr=False)
    _next_request_at: float = field(init=False, repr=False)
    _condition: Condition = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.max_requests = self._positive_int_or_none(self.max_requests)
        self.max_rps = self._positive_float_or_none(self.max_rps)
        self.max_wall_time_sec = self._positive_float_or_none(self.max_wall_time_sec)
        self.max_concurrency = self._positive_int_or_none(self.max_concurrency)
        self.max_retries = self._non_negative_int(self.max_retries, fallback=1)
        self.retry_backoff_sec = self._non_negative_float(self.retry_backoff_sec, fallback=0.5)
        self._started_at = self.clock()
        self._next_request_at = self._started_at
        self._condition = Condition(self._lock)

    @staticmethod
    def _positive_int_or_none(value: Any) -> int | None:
        try:
            parsed = int(value)
        except (TypeError, ValueError):
            return None
        return parsed if parsed > 0 else None

    @staticmethod
    def _positive_float_or_none(value: Any) -> float | None:
        try:
            parsed = float(value)
        except (TypeError, ValueError):
            return None
        return parsed if parsed > 0 else None

    @staticmethod
    def _non_negative_int(value: Any, *, fallback: int) -> int:
        try:
            return max(0, int(value))
        except (TypeError, ValueError):
            return fallback

    @staticmethod
    def _non_negative_float(value: Any, *, fallback: float) -> float:
        try:
            return max(0.0, float(value))
        except (TypeError, ValueError):
            return fallback

    @classmethod
    def from_env(
        cls,
        *,
        scan_mode: str = "balanced",
        max_requests: int | None = None,
        max_rps: float | None = None,
        max_wall_time_sec: float | None = None,
        max_concurrency: int | None = None,
        max_retries: int | None = None,
        retry_backoff_sec: float | None = None,
    ) -> "HTTPRequestBudget":
        defaults = {
            "quick": (500, 5.0, 60.0, 2, 1, 0.5),
            "balanced": (2000, 10.0, 300.0, 4, 2, 0.75),
            "deep": (10000, 20.0, 900.0, 6, 2, 1.0),
        }
        (
            default_requests,
            default_rps,
            default_wall,
            default_concurrency,
            default_retries,
            default_backoff,
        ) = defaults.get(str(scan_mode), defaults["balanced"])

        def env_value(name: str, fallback: Any, cast: Callable[[str], Any]) -> Any:
            raw = os.environ.get(name)
            if raw is None or not raw.strip():
                return fallback
            try:
                return cast(raw)
            except (TypeError, ValueError):
                return fallback

        return cls(
            max_requests=(
                max_requests
                if max_requests is not None
                else env_value("SAGE_MAX_REQUESTS", default_requests, int)
            ),
            max_rps=max_rps if max_rps is not None else env_value("SAGE_MAX_RPS", default_rps, float),
            max_wall_time_sec=(
                max_wall_time_sec
                if max_wall_time_sec is not None
                else env_value("SAGE_MAX_WALL_TIME_SEC", default_wall, float)
            ),
            max_concurrency=(
                max_concurrency
                if max_concurrency is not None
                else env_value("SAGE_MAX_NETWORK_CONCURRENCY", default_concurrency, int)
            ),
            max_retries=(
                max_retries
                if max_retries is not None
                else env_value("SAGE_MAX_RETRIES", default_retries, int)
            ),
            retry_backoff_sec=(
                retry_backoff_sec
                if retry_backoff_sec is not None
                else env_value("SAGE_RETRY_BACKOFF_SEC", default_backoff, float)
            ),
        )

    @staticmethod
    def _channel_name(channel: str) -> str:
        return str(channel or "builtin_http").strip() or "builtin_http"

    def _deny(self, reason: str, channel: str) -> None:
        self.denied_requests += 1
        self.denied_by_channel[channel] = self.denied_by_channel.get(channel, 0) + 1
        self.exhausted_reason = self.exhausted_reason or reason
        raise HTTPRequestBudgetExceeded(f"HTTP request budget exhausted: {reason}")

    def acquire(self, channel: str = "builtin_http") -> None:
        """Reserve one request, sleeping only when an RPS limit requires it."""
        channel = self._channel_name(channel)
        while True:
            with self._lock:
                now = self.clock()
                elapsed = max(0.0, now - self._started_at)
                if self.max_wall_time_sec is not None and elapsed >= self.max_wall_time_sec:
                    self._deny("wall_time", channel)
                if self.max_requests is not None and self.used_requests >= self.max_requests:
                    self._deny("max_requests", channel)

                wait_sec = max(0.0, self._next_request_at - now) if self.max_rps else 0.0
                if wait_sec <= 0:
                    self.used_requests += 1
                    self.requests_by_channel[channel] = self.requests_by_channel.get(channel, 0) + 1
                    if self.max_rps:
                        self._next_request_at = max(now, self._next_request_at) + (1.0 / self.max_rps)
                    return

                if self.max_wall_time_sec is not None:
                    remaining = self.max_wall_time_sec - elapsed
                    if wait_sec >= remaining:
                        self._deny("wall_time", channel)
            self.sleeper(wait_sec)

    def try_acquire(self, channel: str = "builtin_http") -> bool:
        try:
            self.acquire(channel=channel)
            return True
        except HTTPRequestBudgetExceeded:
            return False

    def open_request(self, channel: str = "builtin_http") -> HTTPRequestLease:
        """Acquire a global in-flight slot and charge one request before transmission."""
        if self.max_concurrency is not None:
            with self._condition:
                while self.active_requests >= self.max_concurrency:
                    elapsed = max(0.0, self.clock() - self._started_at)
                    if self.max_wall_time_sec is not None:
                        remaining = self.max_wall_time_sec - elapsed
                        if remaining <= 0:
                            self._deny("wall_time", self._channel_name(channel))
                        self._condition.wait(timeout=min(remaining, 0.1))
                    else:
                        self._condition.wait(timeout=0.1)
                self.active_requests += 1
                self.peak_active_requests = max(self.peak_active_requests, self.active_requests)
        try:
            self.acquire(channel=channel)
        except Exception:
            self.finish_request()
            raise
        return HTTPRequestLease(self)

    def try_open_request_nowait(self, channel: str = "builtin_http") -> HTTPRequestLease | None:
        """Charge a request only when an in-flight slot is immediately available.

        Synchronous browser routing callbacks cannot wait for a slot because doing so would
        also prevent Playwright from dispatching the completion event that releases it.
        Temporary concurrency rejections are observable without exhausting the whole run.
        """
        channel = self._channel_name(channel)
        if self.max_concurrency is not None:
            with self._condition:
                if self.active_requests >= self.max_concurrency:
                    self.denied_requests += 1
                    self.concurrency_denied_requests += 1
                    self.denied_by_channel[channel] = self.denied_by_channel.get(channel, 0) + 1
                    return None
                self.active_requests += 1
                self.peak_active_requests = max(self.peak_active_requests, self.active_requests)
        try:
            self.acquire(channel=channel)
        except Exception:
            self.finish_request()
            raise
        return HTTPRequestLease(self)

    def finish_request(self) -> None:
        if self.max_concurrency is None:
            return
        with self._condition:
            self.active_requests = max(0, self.active_requests - 1)
            self._condition.notify()

    def record_retry(self) -> None:
        with self._lock:
            self.retry_attempts += 1

    def retry_delay(self, attempt: int) -> float:
        return self.retry_backoff_sec * (2 ** max(0, int(attempt) - 1))

    @property
    def exhausted(self) -> bool:
        with self._lock:
            return bool(self.exhausted_reason)

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            elapsed = max(0.0, self.clock() - self._started_at)
            remaining = None
            if self.max_requests is not None:
                remaining = max(0, self.max_requests - self.used_requests)
            return {
                "max_requests": self.max_requests,
                "used_requests": self.used_requests,
                "remaining_requests": remaining,
                "denied_requests": self.denied_requests,
                "concurrency_denied_requests": self.concurrency_denied_requests,
                "max_rps": self.max_rps,
                "max_wall_time_sec": self.max_wall_time_sec,
                "max_concurrency": self.max_concurrency,
                "max_retries": self.max_retries,
                "retry_backoff_sec": self.retry_backoff_sec,
                "retry_attempts": self.retry_attempts,
                "active_requests": self.active_requests,
                "peak_active_requests": self.peak_active_requests,
                "elapsed_sec": round(elapsed, 6),
                "exhausted": bool(self.exhausted_reason),
                "exhausted_reason": self.exhausted_reason,
                "requests_by_channel": dict(sorted(self.requests_by_channel.items())),
                "denied_by_channel": dict(sorted(self.denied_by_channel.items())),
            }


@dataclass(frozen=True)
class CandidateCRSBudget:
    max_candidates: int = 5
    max_llm_calls: int = 6
    llm_budget_usd: float | None = None
    patch_generation: bool = False

    @classmethod
    def from_env(
        cls,
        max_candidates: int | None = None,
        llm_budget_usd: float | None = None,
    ) -> "CandidateCRSBudget":
        raw_candidates = os.environ.get("SAGE_MAX_CANDIDATES", "5")
        raw_calls = os.environ.get("SAGE_MAX_LLM_CALLS", "6")
        try:
            default_candidates = max(0, int(raw_candidates))
        except ValueError:
            default_candidates = 5
        try:
            default_calls = max(0, int(raw_calls))
        except ValueError:
            default_calls = 6
        return cls(
            max_candidates=max_candidates if max_candidates is not None else default_candidates,
            max_llm_calls=default_calls,
            llm_budget_usd=llm_budget_usd,
            patch_generation=os.environ.get("SAGE_ENABLE_PATCH_GENERATION", "").strip().lower()
            in {"1", "true", "yes", "on"},
        )

    def to_dict(self) -> dict:
        return {
            "max_candidates": self.max_candidates,
            "max_llm_calls": self.max_llm_calls,
            "llm_budget_usd": self.llm_budget_usd,
            "patch_generation": self.patch_generation,
        }


@dataclass
class LLMCallBudget:
    """Thread-safe, run-scoped limiter shared by every LLM role.

    Planner and escalation calls leave a small reserve for final verification. Verification
    calls themselves can consume the reserve. A call is charged when it starts, including
    failed requests, because failures still consume latency and often provider quota.
    """

    max_calls: int
    verification_reserve: int = 2
    used_calls: int = 0
    calls_by_purpose: dict[str, int] = field(default_factory=dict)
    denied_by_purpose: dict[str, int] = field(default_factory=dict)
    _lock: Lock = field(default_factory=Lock, init=False, repr=False)

    def try_acquire(self, purpose: str, *, preserve_verification_reserve: bool = False) -> bool:
        purpose = str(purpose or "unknown")
        with self._lock:
            reserve = min(max(0, self.verification_reserve), max(0, self.max_calls))
            limit = max(0, self.max_calls - reserve) if preserve_verification_reserve else max(0, self.max_calls)
            if self.used_calls >= limit:
                self.denied_by_purpose[purpose] = self.denied_by_purpose.get(purpose, 0) + 1
                return False
            self.used_calls += 1
            self.calls_by_purpose[purpose] = self.calls_by_purpose.get(purpose, 0) + 1
            return True

    @property
    def remaining_calls(self) -> int:
        with self._lock:
            return max(0, self.max_calls - self.used_calls)

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            return {
                "max_calls": self.max_calls,
                "used_calls": self.used_calls,
                "remaining_calls": max(0, self.max_calls - self.used_calls),
                "verification_reserve": min(max(0, self.verification_reserve), max(0, self.max_calls)),
                "calls_by_purpose": dict(self.calls_by_purpose),
                "denied_by_purpose": dict(self.denied_by_purpose),
            }


@dataclass
class BudgetedLLMClient:
    """Small proxy used by optional escalation channels."""

    client: Any
    budget: LLMCallBudget
    purpose: str
    preserve_verification_reserve: bool = True

    def _acquire(self) -> None:
        if not self.budget.try_acquire(
            self.purpose,
            preserve_verification_reserve=self.preserve_verification_reserve,
        ):
            # Keep the same error contract as real providers so callers can use their normal
            # deterministic fallback when the run budget is exhausted.
            from sage.llm.client import LLMClientError

            raise LLMClientError("LLM call budget exhausted")

    def generate_json(self, system_prompt: str, user_prompt: str) -> dict[str, Any]:
        self._acquire()
        return self.client.generate_json(system_prompt=system_prompt, user_prompt=user_prompt)

    def generate_text(self, system_prompt: str, user_prompt: str) -> str:
        self._acquire()
        return self.client.generate_text(system_prompt=system_prompt, user_prompt=user_prompt)
