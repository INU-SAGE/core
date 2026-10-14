"""Created: 2026-09-10 10:00 KST

Purpose: Record per-call LLM usage, latency, provider-reported cost, and budget
enforceability. Inputs are provider response envelopes and call metadata; outputs are a
JSON-serializable call ledger and aggregate summary. Dependencies: standard library.

Rate card: 2026-09-24 public standard API prices. Provider-reported cost remains the
authoritative billing value; estimates make token-only responses comparable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock
from typing import Any, Mapping


_RATE_CARD_VERSION = "2026-10-13"
_RATE_CARD: dict[tuple[str, str], tuple[float, float, float]] = {
    # input, cached input, output USD per million tokens
    ("openai", "gpt-6-luna"): (0.10, 0.01, 0.50),
    ("openai", "gpt-5.6-luna"): (0.20, 0.02, 1.20),
    ("anthropic", "claude-haiku-4-5"): (1.00, 0.10, 5.00),
    ("anthropic", "claude-sonnet-4-6"): (3.00, 0.30, 15.00),
    ("anthropic", "claude-sonnet-5-5"): (2.00, 0.20, 10.00),
    ("anthropic", "claude-sonnet-5"): (2.00, 0.20, 10.00),
}


def _number(value: object) -> int:
    try:
        return max(0, int(value or 0))
    except (TypeError, ValueError):
        return 0


def _usage(envelope: Mapping[str, Any]) -> dict[str, int]:
    raw = envelope.get("usage", {}) if isinstance(envelope.get("usage"), Mapping) else {}
    details_in = raw.get("input_tokens_details", raw.get("prompt_tokens_details", {}))
    details_out = raw.get("output_tokens_details", raw.get("completion_tokens_details", {}))
    details_in = details_in if isinstance(details_in, Mapping) else {}
    details_out = details_out if isinstance(details_out, Mapping) else {}
    return {
        "input_tokens": _number(raw.get("input_tokens", raw.get("prompt_tokens"))),
        "cached_input_tokens": _number(details_in.get("cached_tokens", raw.get("cache_read_input_tokens"))),
        "output_tokens": _number(raw.get("output_tokens", raw.get("completion_tokens"))),
        "reasoning_tokens": _number(details_out.get("reasoning_tokens")),
    }


def _provider_cost(envelope: Mapping[str, Any]) -> float | None:
    candidates = [envelope.get("cost"), envelope.get("response_cost")]
    hidden = envelope.get("_hidden_params", {})
    if isinstance(hidden, Mapping):
        candidates.append(hidden.get("response_cost"))
    for value in candidates:
        try:
            if value is not None:
                return max(0.0, float(value))
        except (TypeError, ValueError):
            continue
    return None


def _rate_card_estimate(provider: str, model: str, usage: Mapping[str, int]) -> float | None:
    rates = _RATE_CARD.get((provider.lower(), model.lower()))
    if rates is None:
        return None
    input_rate, cached_rate, output_rate = rates
    cached = min(usage["input_tokens"], usage["cached_input_tokens"])
    cost = (usage["input_tokens"] - cached) * input_rate + cached * cached_rate + usage["output_tokens"] * output_rate
    return round(cost / 1_000_000, 9)


@dataclass
class LLMUsageLedger:
    max_cost_usd: float | None = None
    calls: list[dict[str, Any]] = field(default_factory=list)
    _lock: Lock = field(default_factory=Lock, init=False, repr=False)

    def can_start(self) -> bool:
        summary = self.summary()
        return not (
            self.max_cost_usd is not None
            and summary["known_accounted_cost_usd"] >= self.max_cost_usd
        )

    def record(self, *, envelope: Mapping[str, Any] | None, provider: str, model: str, role: str, latency_ms: float, status: str, error: str = "") -> None:
        parsed = envelope or {}
        usage = _usage(parsed)
        item: dict[str, Any] = {
            "provider": provider,
            "model": model,
            "role": role,
            "latency_ms": round(max(0.0, latency_ms), 3),
            "status": status,
            **usage,
        }
        cost = _provider_cost(parsed)
        item["provider_cost_usd"] = cost
        item["estimated_cost_usd"] = _rate_card_estimate(provider, model, usage)
        item["rate_card_version"] = _RATE_CARD_VERSION if item["estimated_cost_usd"] is not None else None
        if error:
            item["error"] = status
        with self._lock:
            self.calls.append(item)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            calls = list(self.calls)
        known_costs = [item["provider_cost_usd"] for item in calls if item.get("provider_cost_usd") is not None]
        estimates = [item["estimated_cost_usd"] for item in calls if item.get("estimated_cost_usd") is not None]
        accounted_costs = [
            item["provider_cost_usd"] if item.get("provider_cost_usd") is not None else item.get("estimated_cost_usd")
            for item in calls
        ]
        accounted_costs = [value for value in accounted_costs if value is not None]
        known_total = round(sum(known_costs), 9)
        cost_complete = bool(calls) and len(known_costs) == len(calls)
        total_cost = known_total if cost_complete else None
        estimate_complete = bool(calls) and len(estimates) == len(calls)
        estimated_total = round(sum(estimates), 9) if estimate_complete else None
        accounted_complete = bool(calls) and len(accounted_costs) == len(calls)
        accounted_total = round(sum(accounted_costs), 9)
        totals = {name: sum(_number(item.get(name)) for item in calls) for name in ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_tokens")}
        if self.max_cost_usd is None:
            enforcement = "not_configured"
        elif cost_complete:
            enforcement = "enforced_from_provider_reported_cost"
        elif accounted_complete and not known_costs:
            enforcement = "enforced_from_rate_card_estimate"
        elif accounted_complete:
            enforcement = "enforced_from_mixed_provider_and_rate_card_cost"
        else:
            enforcement = "lower_bound_only_provider_cost_missing"
        return {
            "request_count": len(calls),
            **totals,
            "provider_cost_usd": total_cost,
            "known_provider_cost_usd": known_total,
            "known_accounted_cost_usd": accounted_total,
            "provider_cost_complete": cost_complete,
            "estimated_cost_usd": estimated_total,
            "rate_card_version": _RATE_CARD_VERSION if estimate_complete else None,
            "max_cost_usd": self.max_cost_usd,
            "cost_enforcement": enforcement,
        }

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            calls = [dict(item) for item in self.calls]
        return {"summary": self.summary(), "calls": calls}
