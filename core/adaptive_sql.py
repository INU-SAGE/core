"""Created: 2026-09-21 21:10 KST.

Purpose: Build bounded, non-extractive Boolean SQL pairs when an input filter or parser
appears to have rejected the ordinary grammar.
Input/Output: Accepts safe Boolean-pair dictionaries plus terse response signals and returns
an interleaved list of original and filter-evasion pairs.
Dependencies: Python standard library and :mod:`sage.core.sql_payloads`.
"""

from __future__ import annotations

import json
import re
from typing import Any

from sage.core.sql_payloads import is_safe_boolean_pair


_KEYWORD_CASES = {"and": "aNd", "or": "oR"}


def _mixed_case(value: str) -> str:
    return re.sub(
        r"\b(?:and|or)\b",
        lambda match: _KEYWORD_CASES[match.group(0).lower()],
        value,
        flags=re.IGNORECASE,
    )


def _llm_pairs(
    pairs: list[dict[str, Any]], signals: list[str], llm: Any, limit: int
) -> list[dict[str, Any]]:
    system = """You propose bounded SQL Boolean filter-evasion pairs for an authorized test.
Return JSON only: {"pairs":[{"source_index":0,"true":"...","false":"...","strategy":"..."}]}.
Each true/false pair must differ only in one tautology versus contradiction. Preserve the
original quoting, parentheses, and comments. Prefer syntax-preserving case, whitespace,
comment, or equivalent Boolean-expression changes supported by the supplied dialect signal.
Never use UNION, SELECT, stacked statements, data extraction, file access, commands, writes,
or time delays. Return at most the requested number of pairs."""
    user = json.dumps(
        {
            "response_signals": signals[:8],
            "candidate_pairs": [
                {"source_index": index, "true": pair.get("true"), "false": pair.get("false")}
                for index, pair in enumerate(pairs[:8])
            ],
            "max_pairs": limit,
        },
        ensure_ascii=True,
        sort_keys=True,
    )
    try:
        result = llm.generate_json(system, user)
    except Exception:
        return []
    raw = result.get("pairs") if isinstance(result, dict) else None
    return [item for item in raw if isinstance(item, dict)] if isinstance(raw, list) else []


def adaptive_boolean_pairs(
    pairs: list[dict[str, Any]],
    *,
    signals: list[str],
    llm: Any | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Try up to two model proposals, then interleave ordinary and deterministic pairs."""
    source = [pair for pair in pairs if isinstance(pair, dict)]
    if any("dialect=unknown" in signal for signal in signals):
        source.sort(
            key=lambda pair: 0
            if pair.get("lineage", {}).get("context") == "single_quote_or_comment"
            else 1
        )
    proposed = _llm_pairs(source, signals, llm, min(limit, 2)) if llm is not None else []
    llm_pairs: list[dict[str, Any]] = []
    for item in proposed:
        try:
            source_index = int(item.get("source_index"))
        except (TypeError, ValueError):
            continue
        true_value, false_value = str(item.get("true", "")), str(item.get("false", ""))
        if source_index not in range(len(source)) or not is_safe_boolean_pair(true_value, false_value):
            continue
        llm_pairs.append(
            {
                "mode": source[source_index].get("mode", "paired"),
                "true": true_value,
                "false": false_value,
                "lineage": {
                    "generator": "adaptive_boolean_filter_v1",
                    "strategy": str(item.get("strategy", "llm_filter_evasion")),
                    "source_candidate_id": source[source_index].get("lineage", {}).get("candidate_id"),
                    "non_extractive": True,
                },
            },
        )

    expanded: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    ordered: list[dict[str, Any]] = list(llm_pairs)
    evasion_first = any("dialect=unknown" in signal for signal in signals)
    for index, pair in enumerate(source):
        true_value, false_value = _mixed_case(str(pair.get("true", ""))), _mixed_case(str(pair.get("false", "")))
        fallback = {
            "mode": pair.get("mode", "paired"),
            "true": true_value,
            "false": false_value,
            "lineage": {
                "generator": "adaptive_boolean_filter_v1",
                "strategy": "mixed_case_keywords",
                "source_candidate_id": pair.get("lineage", {}).get("candidate_id"),
                "non_extractive": True,
            },
        }
        ordered.extend((fallback, pair) if evasion_first else (pair, fallback))
    for candidate in ordered:
        key = (str(candidate.get("true", "")), str(candidate.get("false", "")))
        if key in seen or not is_safe_boolean_pair(*key):
            continue
        seen.add(key)
        expanded.append(candidate)
        if len(expanded) >= max(1, min(int(limit), 10)):
            return expanded
    return expanded
