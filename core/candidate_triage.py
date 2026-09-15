"""Batch LLM triage for candidates discovered under a passive-only run.

Exploration (mechanical crawl + discovery) is free; firing an active probe (differential/
authz/mass_assignment/...) for every discovered injection point is not. Rather than either
"never verify anything" or "verify everything found," this module makes one (or a few,
chunked) LLM call over the *whole batch* of discovered-but-untested injection points, so LLM
cost scales with how many candidates were found, not with crawl depth and not with how many
end up getting actively verified.
"""

from __future__ import annotations

from typing import Any

from sage.llm.client import LLMClient, LLMClientError
from sage.llm.prompt_safety import UNTRUSTED_DATA_SYSTEM_RULES, dumps_safe_json

# Keep each prompt bounded regardless of how many points a broad crawl discovered.
_CHUNK_SIZE = 40

_SUSPECTED_CLASSES = (
    "SQLi", "NoSQLi", "SSTI", "XSS", "IDOR", "MassAssignment", "SSRF", "Misconfiguration", "Unknown",
)

_SYSTEM_PROMPT = (
    "You are triaging candidate injection points found during a passive web security scan. "
    + UNTRUSTED_DATA_SYSTEM_RULES
    + "You are NOT confirming vulnerabilities here - only ranking which discovered points are "
    "worth spending an active probe on, and your best guess at which vulnerability class fits. "
    "Return strict JSON with key: candidates. "
    "candidates is a list, one entry per input point given, each with: index (the input point's "
    "position in input_points, 0-based), suspected_class (one of "
    f"{', '.join(_SUSPECTED_CLASSES)}), priority (high, medium, or low), and a one-sentence "
    "rationale. Every input point must get exactly one output entry, in any order."
)


def _fallback_entry(point: dict[str, Any], rationale: str) -> dict[str, Any]:
    return {**point, "suspected_class": "Unknown", "priority": "medium", "rationale": rationale}


def triage_candidates(points: list[dict[str, Any]], *, client: LLMClient | None) -> list[dict[str, Any]]:
    """Annotate discovered-but-untested injection points with a suspected class + priority.

    Never blocks the caller: falls back to untriaged (but still usable/selectable) entries if
    ``client`` is None or a chunk's LLM call fails.
    """
    if not points:
        return []
    if client is None:
        return [_fallback_entry(p, "not triaged (offline)") for p in points]

    annotated: list[dict[str, Any]] = []
    for start in range(0, len(points), _CHUNK_SIZE):
        chunk = points[start : start + _CHUNK_SIZE]
        user_prompt = {
            "input_points": [
                {"url": p.get("url"), "param": p.get("param"), "location": p.get("location"), "method": p.get("method")}
                for p in chunk
            ],
            "trust_boundary": {"operator_fields": [], "untrusted_fields": ["input_points"]},
        }
        try:
            result = client.generate_json(system_prompt=_SYSTEM_PROMPT, user_prompt=dumps_safe_json(user_prompt))
        except LLMClientError:
            annotated.extend(_fallback_entry(p, "not triaged (LLM call failed)") for p in chunk)
            continue

        by_index: dict[int, dict[str, Any]] = {}
        raw_candidates = result.get("candidates") if isinstance(result, dict) else None
        for entry in raw_candidates or []:
            if not isinstance(entry, dict):
                continue
            try:
                idx = int(entry.get("index"))
            except (TypeError, ValueError):
                continue
            by_index[idx] = entry

        for local_idx, point in enumerate(chunk):
            entry = by_index.get(local_idx)
            if not isinstance(entry, dict):
                annotated.append(_fallback_entry(point, "LLM omitted this entry"))
                continue
            suspected = str(entry.get("suspected_class", "Unknown")) or "Unknown"
            if suspected not in _SUSPECTED_CLASSES:
                suspected = "Unknown"
            priority = str(entry.get("priority", "medium")).lower() or "medium"
            if priority not in {"high", "medium", "low"}:
                priority = "medium"
            annotated.append({
                **point,
                "suspected_class": suspected,
                "priority": priority,
                "rationale": str(entry.get("rationale", "")),
            })
    return annotated
