"""Deterministic Server-Side Template Injection (SSTI) oracle.

If user input is concatenated into a server-side template, an arithmetic expression in the
template's own syntax gets *evaluated*: ``{{1731*1733}}`` comes back as ``2999223``. That is a
clean, engine-agnostic, zero-false-positive signal — the computed product only appears if the
expression was evaluated (not merely reflected). We try the common syntaxes (Jinja2/Twig,
FreeMarker/Mako/EL, ERB, …) with unique operands so the product is unlikely to occur by chance.
"""

from __future__ import annotations

from typing import Any

CONFIRMED = "confirmed"


def ssti_payloads(a: int, b: int) -> list[tuple[str, str]]:
    """Return ``(payload, expected_product)`` pairs across common template engines."""
    expr = f"{a}*{b}"
    product = str(a * b)
    payloads = [
        "{{" + expr + "}}",     # Jinja2 / Twig / Nunjucks
        "${" + expr + "}",      # FreeMarker / Mako / Thymeleaf / JSP EL
        "#{" + expr + "}",      # Ruby string / some EL
        f"<%= {expr} %>",       # ERB
        "${{" + expr + "}}",    # Smarty-ish / nested
        "*{" + expr + "}",      # Spring EL selection
    ]
    return [(p, product) for p in payloads]


def ssti_probe_params_at(url: str, param: str, location: str, baseline_value: str, method: str = "GET") -> dict[str, Any]:
    """Build ``ssti_probe`` params for a specific injection point (operands are minted at run time)."""
    return {"method": method, "url": url, "param": param, "location": location, "baseline_value": baseline_value or "1"}


def ssti_signal(body: str, payload: str, product: str) -> dict[str, Any] | None:
    """Confirm SSTI: the product appears in the response but the raw template expression does
    not (i.e. it was evaluated, not just reflected verbatim)."""
    body = body or ""
    if product in body and payload not in body:
        return {
            "vuln_class": "SSTI",
            "status": CONFIRMED,
            "confidence": 0.9,
            "rationale": f"A template expression ({payload}) was evaluated server-side to {product}, proving template injection.",
            "signals": ["template_expression_evaluated"],
            "source": "ssti",
        }
    return None
