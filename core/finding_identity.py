"""Created: 2026-09-10 10:00 KST

Purpose: Canonicalize aliases and merge findings by root cause and attack surface.
Inputs are finding dictionaries plus optional evidence records; output is a stable list
of merged findings. Dependencies: standard library and severity_assessment.
"""

from __future__ import annotations

from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit, urlunsplit

from sage.core.severity_assessment import assess_severity


_STATUS_RANK = {"suspected": 0, "likely": 1, "confirmed": 2}
_ALIASES = {"BooleanInjection": "SQLi", "TimeBasedInjection": "SQLi", "SQLInjection": "SQLi"}


def canonical_family(vuln_class: object) -> str:
    name = str(vuln_class or "").strip()
    return _ALIASES.get(name, name)


def _surface(value: object) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw
    if not parts.scheme or not parts.netloc:
        return raw.split("?", 1)[0]
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/", "", ""))


def _evidence_context(finding: Mapping[str, Any], evidence_items: Iterable[Mapping[str, Any]]) -> tuple[str, str, str]:
    wanted = {str(item) for item in finding.get("evidence_ids", []) or []}
    explicit = (
        _surface(finding.get("surface")),
        str(finding.get("method", "")).upper(),
        str(finding.get("parameter", "")),
    )
    if not wanted:
        return explicit
    for item in evidence_items:
        if wanted and str(item.get("evidence_id", "")) not in wanted:
            continue
        step = item.get("step", {}) if isinstance(item.get("step"), Mapping) else {}
        params = step.get("params", {}) if isinstance(step.get("params"), Mapping) else {}
        surface = _surface(finding.get("surface") or params.get("url") or params.get("path") or step.get("target"))
        method = str(finding.get("method") or params.get("method") or "").upper()
        parameter = str(finding.get("parameter") or params.get("param") or "")
        if surface or method or parameter:
            return surface, method, parameter
    return explicit


def merge_root_findings(findings: Iterable[Mapping[str, Any]], evidence_items: Iterable[Mapping[str, Any]] = ()) -> list[dict[str, Any]]:
    evidence_list = list(evidence_items)
    merged: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    for original in findings:
        family = canonical_family(original.get("vuln_class"))
        if not family:
            continue
        surface, method, parameter = _evidence_context(original, evidence_list)
        key = (family, surface, method, parameter)
        candidate = dict(original)
        alias = str(candidate.get("vuln_class", ""))
        candidate["vuln_class"] = family
        candidate["surface"] = surface
        candidate["method"] = method
        candidate["parameter"] = parameter
        candidate["aliases"] = [alias] if alias and alias != family else []
        current = merged.get(key)
        score = (_STATUS_RANK.get(str(candidate.get("status", "")), 0), float(candidate.get("confidence", 0.0)))
        if current is None:
            candidate["_score"] = score
            merged[key] = candidate
            continue
        strongest, weaker = (candidate, current) if score > current["_score"] else (current, candidate)
        strongest["_score"] = max(score, current["_score"])
        for field in ("evidence_ids", "signals", "aliases"):
            strongest[field] = list(dict.fromkeys(list(strongest.get(field, []) or []) + list(weaker.get(field, []) or [])))
        merged[key] = strongest

    result: list[dict[str, Any]] = []
    for finding in merged.values():
        finding.pop("_score", None)
        result.append(assess_severity(finding))
    return result
