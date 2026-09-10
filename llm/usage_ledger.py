"""Created: 2026-09-10 10:00 KST

Purpose: Record per-call LLM usage, latency, provider-reported cost, and budget
enforceability. Inputs are provider response envelopes and call metadata; outputs are a
JSON-serializable call ledger and aggregate summary. Dependencies: standard library.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import Lock
from typing import Any, Mapping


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
        "cached_input_tokens": _number(details_in.get("cached_tokens")),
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


@dataclass
class LLMUsageLedger:
    max_cost_usd: float | None = None
    calls: list[dict[str, Any]] = field(default_factory=list)
    _lock: Lock = field(default_factory=Lock, init=False, repr=False)

    def can_start(self) -> bool:
        summary = self.summary()
        return not (
            self.max_cost_usd is not None
            and summary["known_provider_cost_usd"] >= self.max_cost_usd
        )

    def record(self, *, envelope: Mapping[str, Any] | None, provider: str, model: str, role: str, latency_ms: float, status: str, error: str = "") -> None:
        parsed = envelope or {}
        item: dict[str, Any] = {
            "provider": provider,
            "model": model,
            "role": role,
            "latency_ms": round(max(0.0, latency_ms), 3),
            "status": status,
            **_usage(parsed),
        }
        cost = _provider_cost(parsed)
        item["provider_cost_usd"] = cost
        if error:
            item["error"] = status
        with self._lock:
            self.calls.append(item)

    def summary(self) -> dict[str, Any]:
        with self._lock:
            calls = list(self.calls)
        known_costs = [item["provider_cost_usd"] for item in calls if item.get("provider_cost_usd") is not None]
        known_total = round(sum(known_costs), 9)
        cost_complete = bool(calls) and len(known_costs) == len(calls)
        total_cost = known_total if cost_complete else None
        totals = {name: sum(_number(item.get(name)) for item in calls) for name in ("input_tokens", "cached_input_tokens", "output_tokens", "reasoning_tokens")}
        if self.max_cost_usd is None:
            enforcement = "not_configured"
        elif not cost_complete:
            enforcement = "lower_bound_only_provider_cost_missing"
        else:
            enforcement = "enforced_from_provider_reported_cost"
        return {
            "request_count": len(calls),
            **totals,
            "provider_cost_usd": total_cost,
            "known_provider_cost_usd": known_total,
            "provider_cost_complete": cost_complete,
            "max_cost_usd": self.max_cost_usd,
            "cost_enforcement": enforcement,
        }

    def to_dict(self) -> dict[str, Any]:
        with self._lock:
            calls = [dict(item) for item in self.calls]
        return {"summary": self.summary(), "calls": calls}
