"""WAF / input-filter bypass escalation for the differential prober.

When a crafted payload is *blocked* (a WAF 403/406, or a "request blocked" page) rather than
processed, the deterministic diff engine sees nothing — the injection may still be there,
just filtered on that one payload shape. This module proposes filter-evasion mutations of the
blocked payload; the diff engine then re-scores them, so a bypass that lands is still
*confirmed deterministically* (LLM proposes, diff engine disposes — no new false positives).

LLM-first with a deterministic mutation fallback, so it works with or without a model.
"""

from __future__ import annotations

from typing import Any

# Status codes and body markers that indicate a request was blocked/filtered, not processed.
_BLOCK_STATUSES = {403, 406, 429, 501}
_BLOCK_MARKERS = (
    "request blocked", "access denied", "forbidden", "not acceptable", "web application firewall",
    "mod_security", "modsecurity", "blocked by", "malicious", "waf", "incapsula", "cloudflare",
)


def looks_blocked(status: int, body: str) -> bool:
    """True if the response looks like a WAF/filter block rather than normal handling."""
    if status in _BLOCK_STATUSES:
        return True
    lowered = (body or "").lower()
    return any(marker in lowered for marker in _BLOCK_MARKERS)


def _heuristic_mutations(payload: str) -> list[str]:
    variants: list[str] = []

    def add(value: str) -> None:
        if value and value != payload and value not in variants:
            variants.append(value)

    # Case toggling of SQL keywords, inline comments, whitespace and encoding tricks.
    add("".join(c.upper() if i % 2 else c for i, c in enumerate(payload)))
    for kw in ("SELECT", "UNION", "OR", "AND", "FROM", "WHERE"):
        payload = payload.replace(kw, kw[0] + "/**/" + kw[1:]) if kw in payload else payload
    add(payload.replace(" ", "/**/"))
    add(payload.replace(" ", "%20").replace("'", "%27"))
    add(payload.replace("'", "%2527"))  # double URL-encoded quote
    add(payload.replace(" ", "\t"))
    add(payload.replace("=", "%3d").replace(" ", "+"))
    return variants


def _llm_mutations(payload: str, llm: Any, max_payloads: int) -> list[str]:
    system = (
        "You are a WAF-bypass assistant in an authorized security test. Given a payload that a "
        "web application firewall blocked, return functionally-equivalent variants that evade "
        "common filters (case/comment/encoding/whitespace tricks). Respond ONLY as JSON: "
        '{"payloads": ["..."]}.'
    )
    user = f"Blocked payload: {payload}\nReturn up to {max_payloads} evasion variants that keep the same injection semantics."
    result = llm.generate_json(system, user)
    raw = result.get("payloads") if isinstance(result, dict) else None
    if not isinstance(raw, list):
        return []
    return [str(p) for p in raw if isinstance(p, str) and p.strip()]


def bypass_payloads(payload: str, *, llm: Any | None = None, max_payloads: int = 6) -> list[str]:
    """Return filter-evasion variants of ``payload`` (LLM-first, heuristic fallback)."""
    variants: list[str] = []
    if llm is not None:
        try:
            variants = _llm_mutations(payload, llm, max_payloads)
        except Exception:
            variants = []
    if not variants:
        variants = _heuristic_mutations(payload)

    deduped: list[str] = []
    for variant in variants:
        if variant and variant not in deduped:
            deduped.append(variant)
    return deduped[:max_payloads]
