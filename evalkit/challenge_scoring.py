"""Score a SAGE run's confirmed findings against a per-challenge ground truth (see
``juice_shop_challenges.py``). Additive to ``scoring.py``'s class-level recall — this answers
a different, more specific question: not "did SAGE ever confirm a SQLi somewhere" but
"did it confirm *this* known challenge's SQLi, on *this* route."
"""

from __future__ import annotations

from typing import Any, Mapping, Sequence

from sage.core.confirmation import CONFIRMED
from sage.reporting.report_md import _candidate_surface


def score_challenges(
    findings: Sequence[Mapping[str, Any]],
    candidates: Sequence[Mapping[str, Any]],
    target: str,
    challenge_map: Mapping[str, Any],
    challenge_rows: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Match ``confirm_findings()`` output against the ground-truth challenge map.

    ``challenge_rows`` are Juice Shop's own ``/api/Challenges/`` entries (for name/category
    display); ``challenge_map`` is ``CHALLENGE_MAP`` from ``juice_shop_challenges.py``.
    """
    confirmed_surfaces: dict[str, list[str]] = {}
    for finding in findings:
        if str(finding.get("status")) != CONFIRMED:
            continue
        vuln_class = str(finding.get("vuln_class", ""))
        # A finding may already carry its own surface (as SAGE's verification output does);
        # only fall back to matching it against candidates by class when it doesn't — same
        # precedence reporting/report_md.py uses to display "Affected surface".
        surface = finding.get("surface") or _candidate_surface(vuln_class, list(candidates), target)
        confirmed_surfaces.setdefault(vuln_class, []).append(str(surface))

    rows_by_key = {str(row.get("key")): row for row in challenge_rows}
    solved: list[dict[str, Any]] = []
    unsolved: list[dict[str, Any]] = []
    out_of_scope: list[dict[str, Any]] = []

    for key, mapping in challenge_map.items():
        row = rows_by_key.get(key, {})
        name = row.get("name", key)
        category = row.get("category", "")
        if not mapping.in_scope:
            out_of_scope.append({"key": key, "name": name, "category": category, "reason": mapping.reason})
            continue
        surfaces = confirmed_surfaces.get(mapping.sage_class, [])
        # An empty `match` means the ground-truth table can't yet distinguish this challenge
        # from siblings sharing the same sage_class by URL alone (e.g. six different XSS
        # challenges all confirm as "ReflectedXSS"). Crediting every such challenge off one
        # shared-class confirmation would be a false positive multiplied N times — so a
        # challenge only ever counts as solved when its `match` pattern is present *and*
        # actually found in a confirmed surface.
        match = next((s for s in surfaces if mapping.match and mapping.match in s), None) if mapping.match else None
        entry = {
            "key": key,
            "name": name,
            "category": category,
            "sage_class": mapping.sage_class,
            "note": mapping.reason,
        }
        if match is not None:
            entry["evidence_surface"] = match
            solved.append(entry)
        else:
            unsolved.append(entry)

    total_in_scope = len(solved) + len(unsolved)
    return {
        "solved": solved,
        "unsolved": unsolved,
        "out_of_scope": out_of_scope,
        "summary": f"{len(solved)}/{total_in_scope} in-scope challenges confirmed "
        f"({len(out_of_scope)} out of scope by design)",
    }
