"""Deterministic NoSQL (MongoDB-style) operator-injection oracle.

Frameworks that parse ``param[$ne]=x`` query/body syntax into a nested object feed Mongo an
*operator* instead of a literal. The probe compares three equivalent-looking requests:

``param=x`` (literal baseline), ``param[$eq]=x`` (operator equivalent), and
``param[$ne]=x`` (operator inverse).

Only when the ``$eq`` response tracks the literal baseline and the ``$ne`` response diverges
do we confirm operator interpretation. Requiring that three-way relationship avoids treating
ordinary reflection of the different parameter names as a vulnerability. Mongo driver errors
introduced only by an operator request are retained as a weaker, likely signal.
"""

from __future__ import annotations

from typing import Any

from sage.core.diff_scorer import ResponseSnapshot, body_similarity

CONFIRMED = "confirmed"
LIKELY = "likely"

_NOSQL_ERROR_TOKENS = (
    "mongoerror",
    "mongonetworkerror",
    "mongoservererror",
    "bsonerror",
    "e11000 duplicate",
    "cast to objectid failed",
    "unknown top level operator",
)


def _finding(status, confidence, rationale, signals):
    return {
        "vuln_class": "NoSQLi",
        "status": status,
        "confidence": confidence,
        "rationale": rationale,
        "signals": signals,
        "source": "nosqli",
    }


def nosqli_signal(
    baseline: ResponseSnapshot,
    ne_test: ResponseSnapshot,
    eq_test: ResponseSnapshot,
    *,
    min_gap: float = 0.25,
    min_equivalent_similarity: float = 0.72,
) -> dict[str, Any] | None:
    """Score a literal / ``$ne`` / ``$eq`` three-way operator oracle.

    A confirmed result requires ``$eq`` to behave like the literal baseline while ``$ne``
    behaves differently. A status transition (for example 401/401/200) is the strongest
    form; same-status responses additionally need stable body similarity.
    """
    baseline_lower = (baseline.body or "").lower()
    introduced_errors = [
        token
        for token in _NOSQL_ERROR_TOKENS
        if token not in baseline_lower
        and any(token in (snap.body or "").lower() for snap in (ne_test, eq_test))
    ]
    if introduced_errors:
        return _finding(
            LIKELY,
            0.72,
            "A NoSQL driver error absent from the literal baseline was triggered by an operator request.",
            ["nosql_error"],
        )

    eq_similarity = body_similarity(baseline.body, eq_test.body)
    ne_similarity = body_similarity(baseline.body, ne_test.body)
    equivalent_matches = baseline.status == eq_test.status and eq_similarity >= min_equivalent_similarity
    inverse_status_bypass = ne_test.status in range(200, 300) and ne_test.status != baseline.status
    inverse_body_gap = ne_test.status == baseline.status and (eq_similarity - ne_similarity) >= min_gap

    if equivalent_matches and ne_test.length > 0 and (inverse_status_bypass or inverse_body_gap):
        return _finding(
            CONFIRMED,
            0.9,
            "The $eq operator matched the literal baseline while $ne diverged, proving that "
            "the input was interpreted as a NoSQL query operator.",
            [
                f"eq_baseline_similarity:{eq_similarity:.2f}",
                f"ne_baseline_similarity:{ne_similarity:.2f}",
                f"status:{baseline.status}/{eq_test.status}/{ne_test.status}",
            ],
        )
    return None


def nosqli_probe_params_at(url: str, param: str, location: str, baseline_value: str, method: str = "GET") -> dict[str, Any]:
    """Build ``nosqli_probe`` params for a specific injection point."""
    return {"method": method, "url": url, "param": param, "location": location, "baseline_value": baseline_value or "1"}
