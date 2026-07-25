"""Deterministic Content-Security-Policy weakness analysis (no LLM).

Whether an XSS is exploitable, and how severe it is, often hinges on the page's CSP. Parsing
the policy and applying well-known bypass rules (the same class of checks Google's CSP
Evaluator does) is fully deterministic, so SAGE can say "this CSP is trivially bypassable
because X" or "this CSP is strong (nonce + strict-dynamic), so the XSS is mitigated" without
any model. Used to enrich XSS severity and to flag weak policies as misconfigurations.
"""

from __future__ import annotations

from typing import Any

# Host-source values that make a script-src effectively wildcard / gadget-prone.
_WILDCARDISH = {"*", "http:", "https:", "data:", "blob:"}


def _directives(header: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for chunk in (header or "").split(";"):
        parts = chunk.split()
        if not parts:
            continue
        out[parts[0].lower()] = [p for p in parts[1:]]
    return out


def analyze_csp(header: str) -> dict[str, Any]:
    """Return ``{present, bypassable, strength, weaknesses}`` for a CSP header value.

    ``strength`` is one of ``none``/``weak``/``moderate``/``strong``. ``bypassable`` is True
    when a trivial script-execution bypass exists (no CSP, unsafe-inline without nonce/hash,
    or a wildcard script source).
    """
    header = (header or "").strip()
    if not header:
        return {"present": False, "bypassable": True, "strength": "none", "weaknesses": ["no_csp"]}

    directives = _directives(header)
    weaknesses: list[str] = []
    bypassable = False

    script_src = directives.get("script-src")
    effective = script_src if script_src is not None else directives.get("default-src")

    if effective is None:
        weaknesses.append("no_script_src")
        bypassable = True
    else:
        values = [v.lower() for v in effective]
        has_nonce_or_hash = any(v.startswith("'nonce-") or v.startswith("'sha") for v in values)
        strict_dynamic = "'strict-dynamic'" in values
        if "'unsafe-inline'" in values and not (has_nonce_or_hash or strict_dynamic):
            weaknesses.append("script_unsafe_inline")
            bypassable = True
        if any(v in _WILDCARDISH for v in values):
            weaknesses.append("script_wildcard")
            bypassable = True
        if "'unsafe-eval'" in values:
            weaknesses.append("unsafe_eval")

    # Missing object-src / base-uri enable <object> and <base> based bypasses (no default-src
    # fallback covers base-uri; object-src falls back to default-src).
    if "object-src" not in directives and "default-src" not in directives:
        weaknesses.append("missing_object_src")
    if "base-uri" not in directives:
        weaknesses.append("missing_base_uri")

    if bypassable:
        strength = "weak"
    elif weaknesses:
        strength = "moderate"
    else:
        strength = "strong"
    return {"present": True, "bypassable": bypassable, "strength": strength, "weaknesses": weaknesses}
