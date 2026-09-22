"""Deterministic detection scoring for the SAGE evaluation harness.

Given a SAGE run's output (candidate queue + verification confirmations) and a target's
ground-truth expected vulnerability classes, this computes recall / misses / false
positives so detection performance can be tracked as a number across changes.

The point is *before/after* measurement: save a baseline aggregate, then after adding a
new detector/probe re-run and compare. All pure functions — no I/O, no live requests.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import re
import statistics
from typing import Any

# Canonical vuln classes and the many labels SAGE emits for each (candidates + confirmations
# + signal-pack observation values). Keys are normalized (lowercase, alphanumerics only).
_ALIASES: dict[str, str] = {}


def _register(canonical: str, *labels: str) -> None:
    for label in (canonical, *labels):
        _ALIASES[re.sub(r"[^a-z0-9]", "", label.lower())] = canonical


_register("SQLi", "sql", "sqlinjection", "sqlerrordisclosure", "sqlinputreachesparser",
          "booleaninjection", "blindsqli", "timebasedinjection")
_register("XSS", "reflectedxss", "inputreflection", "crosssitescripting", "storedxss", "domxss")
_register("IDOR", "bola", "sensitiveobjectexposure", "accesscontrolbypass",
          "brokenaccesscontrol", "authz", "brokenobjectlevelauthorization")
_register("RCE", "commandinjection", "commandexecutionoutput", "shellcommandexecution",
          "os_command_injection", "oscommandinjection")
_register("LFI", "pathtraversal", "arbitraryfileread", "filereadoutput", "directorytraversal")
_register("SSRF", "serversiderequestforgery")
_register("OpenRedirect", "openredirect", "unvalidatedredirect")
_register("CORSMisconfiguration", "cors", "corsmisconfig")
_register("CRLFInjection", "crlf", "httpresponsesplitting", "headerinjection")
_register("HostHeaderInjection", "hostheader", "hostheaderinjection")
_register("XSS", "domxsssink", "unescapedoutput", "domxss", "clientsidexss")
_register("RCE", "codeinjectionsink", "unsafedeserialization", "deserialization")
_register("XXE", "xmlexternalentity", "externalentity")
_register("SSTI", "serversidetemplateinjection", "templateinjection")
_register("NoSQLi", "nosql", "nosqlinjection", "mongoinjection", "mongodboperatorinjection")
_register("AuthBypass", "authn", "authenticationbypass")
_register("InfoLeak", "exposure", "debuginfodisclosure", "informationdisclosure",
          "debugerror", "servererrorfrominput")
_register("SecretExposure", "secretleak", "credentialleak", "keyleak")
_register("SensitiveFileExposure", "exposedfile", "envfileexposure", "gitexposure")
_register("SecurityMisconfiguration", "securitymisconfig", "missingsecurityheaders",
          "insecurecookie", "cookieflags")
_register("FlagCapture", "flag", "challengegoalreached")
_register("ValidCredentials", "validcredentialsfound", "credentialstuffing", "defaultcredentials")
_register("Upload", "fileupload", "unrestrictedupload")


def canonical_class(label: str) -> str:
    """Map any vuln-class label to its canonical form (unknowns returned title-normalized)."""
    key = re.sub(r"[^a-z0-9]", "", str(label or "").lower())
    if key in _ALIASES:
        return _ALIASES[key]
    return str(label or "").strip() or "Unknown"


@dataclass
class RunScore:
    target: str
    expected: list[str]
    confirmation_expected: list[str] | None = None
    detected: list[str] = field(default_factory=list)          # expected classes seen (any tier)
    confirmed: list[str] = field(default_factory=list)         # expected classes confirmed
    missed: list[str] = field(default_factory=list)
    false_positives: list[str] = field(default_factory=list)   # confirmed classes not expected
    flag_expected: bool = False
    flag_captured: bool = False
    metrics: dict[str, Any] = field(default_factory=dict)

    @property
    def recall(self) -> float:
        return len(self.detected) / len(self.expected) if self.expected else 1.0

    @property
    def confirmed_recall(self) -> float:
        expected = self.expected if self.confirmation_expected is None else self.confirmation_expected
        return len(self.confirmed) / len(expected) if expected else 1.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "expected": self.expected,
            "confirmation_expected": self.confirmation_expected,
            "detected": self.detected,
            "confirmed": self.confirmed,
            "missed": self.missed,
            "false_positives": self.false_positives,
            "flag_expected": self.flag_expected,
            "flag_captured": self.flag_captured,
            "recall": round(self.recall, 4),
            "confirmed_recall": round(self.confirmed_recall, 4),
            "metrics": self.metrics,
        }


def _classes_from_candidates(candidates: list[dict[str, Any]]) -> set[str]:
    return {canonical_class(c.get("vuln_class", "")) for c in candidates or [] if c.get("vuln_class")}


def _classes_from_confirmations(confirmations: list[dict[str, Any]], *, only_confirmed: bool) -> set[str]:
    out: set[str] = set()
    for finding in confirmations or []:
        if only_confirmed and str(finding.get("status", "")) != "confirmed":
            continue
        vuln_class = finding.get("vuln_class")
        if vuln_class:
            out.add(canonical_class(vuln_class))
    return out


def score_run(
    *,
    target: str,
    expected_classes: list[str],
    confirmation_expected_classes: list[str] | None = None,
    candidates: list[dict[str, Any]] | None = None,
    confirmations: list[dict[str, Any]] | None = None,
    expected_flag: bool = False,
    metrics: dict[str, Any] | None = None,
) -> RunScore:
    """Score one target run against its ground-truth expected classes.

    ``detected`` counts an expected class found at any tier (candidate or confirmation).
    ``confirmed`` counts it only if a confirmation reached the ``confirmed`` tier.
    ``false_positives`` counts *confirmed* classes that were not expected (exploratory
    candidates/likely/suspected are not penalized).
    """
    expected = [canonical_class(c) for c in expected_classes]
    expected_set = set(expected)
    confirmation_expected = (
        None
        if confirmation_expected_classes is None
        else [canonical_class(c) for c in confirmation_expected_classes]
    )

    detected_any = _classes_from_candidates(candidates) | _classes_from_confirmations(confirmations, only_confirmed=False)
    confirmed_set = _classes_from_confirmations(confirmations, only_confirmed=True)

    detected = sorted(expected_set & detected_any)
    confirmed_scope = expected if confirmation_expected is None else confirmation_expected
    confirmed = sorted(set(confirmed_scope) & confirmed_set)
    missed = sorted(expected_set - detected_any)
    false_positives = sorted(confirmed_set - expected_set)

    flag_captured = "FlagCapture" in detected_any
    return RunScore(
        target=target,
        expected=expected,
        confirmation_expected=confirmation_expected,
        detected=detected,
        confirmed=confirmed,
        missed=missed,
        false_positives=false_positives,
        flag_expected=expected_flag,
        flag_captured=flag_captured,
        metrics=dict(metrics or {}),
    )


def _percentile(values: list[float], percentile: float) -> float | None:
    if not values:
        return None
    if len(values) == 1:
        return values[0]
    return statistics.quantiles(values, n=100, method="inclusive")[round(percentile * 100) - 1]


def _distribution(values: list[float]) -> dict[str, Any]:
    if not values:
        return {"count": 0, "total": 0.0, "min": None, "p50": None, "p95": None, "max": None}
    return {
        "count": len(values),
        "total": round(sum(values), 6),
        "min": round(min(values), 6),
        "p50": round(float(_percentile(values, 0.50)), 6),
        "p95": round(float(_percentile(values, 0.95)), 6),
        "max": round(max(values), 6),
    }


def aggregate(scores: list[RunScore]) -> dict[str, Any]:
    """Aggregate per-target scores into overall (micro) detection metrics."""
    total_expected = sum(len(s.expected) for s in scores)
    total_detected = sum(len(s.detected) for s in scores)
    total_confirmed = sum(len(s.confirmed) for s in scores)
    total_confirmation_expected = sum(
        len(s.expected if s.confirmation_expected is None else s.confirmation_expected)
        for s in scores
    )
    total_fp = sum(len(s.false_positives) for s in scores)
    flags_expected = [s for s in scores if s.flag_expected]
    flags_captured = sum(1 for s in flags_expected if s.flag_captured)
    wall_times = [
        float(s.metrics["wall_time_sec"])
        for s in scores
        if isinstance(s.metrics.get("wall_time_sec"), (int, float))
    ]
    tool_runs = sum(int(s.metrics.get("tool_runs", 0) or 0) for s in scores)
    cache_hits = sum(int(s.metrics.get("cache_hits", 0) or 0) for s in scores)
    http_request_steps = sum(int(s.metrics.get("http_request_steps", 0) or 0) for s in scores)
    request_counts = [
        int(s.metrics["request_count"])
        for s in scores
        if isinstance(s.metrics.get("request_count"), (int, float))
    ]
    active_probe_steps = sum(int(s.metrics.get("active_probe_steps", 0) or 0) for s in scores)
    failed_steps = sum(int(s.metrics.get("failed_steps", 0) or 0) for s in scores)
    candidate_count = sum(int(s.metrics.get("candidate_count", 0) or 0) for s in scores)
    discovery_funnel = {
        key: sum(
            int((s.metrics.get("surface_funnel", {}) or {}).get(key, 0) or 0)
            for s in scores
        )
        for key in ("discovered_endpoints", "discovered_parameters", "injection_points")
    }
    discovery_funnel.update(
        {
            "active_probe_steps": active_probe_steps,
            "candidates": candidate_count,
            "confirmed_expected": total_confirmed,
        }
    )
    ranked_expected_total = sum(
        int(s.metrics.get("candidate_expected_total", 0) or 0)
        for s in scores
    )
    candidate_top_k_recall = {
        str(cutoff): (
            round(
                sum(
                    int((s.metrics.get("candidate_top_k_hits", {}) or {}).get(str(cutoff), 0) or 0)
                    for s in scores
                )
                / ranked_expected_total,
                4,
            )
            if ranked_expected_total
            else None
        )
        for cutoff in (1, 3, 5)
    }
    tool_counts: dict[str, int] = {}
    for score in scores:
        for tool, count in (score.metrics.get("tool_counts", {}) or {}).items():
            tool_counts[str(tool)] = tool_counts.get(str(tool), 0) + int(count)

    per_class: dict[str, dict[str, int]] = {}
    for s in scores:
        for cls in s.expected:
            bucket = per_class.setdefault(cls, {"expected": 0, "detected": 0, "confirmed": 0})
            bucket["expected"] += 1
            if cls in s.detected:
                bucket["detected"] += 1
            if cls in s.confirmed:
                bucket["confirmed"] += 1

    return {
        "targets": len(scores),
        "total_expected": total_expected,
        "total_detected": total_detected,
        "total_confirmed": total_confirmed,
        "false_positives": total_fp,
        "recall": round(total_detected / total_expected, 4) if total_expected else 1.0,
        "confirmed_recall": (
            round(total_confirmed / total_confirmation_expected, 4)
            if total_confirmation_expected
            else 1.0
        ),
        "flag_capture_rate": round(flags_captured / len(flags_expected), 4) if flags_expected else None,
        "per_class": per_class,
        "performance": {
            "wall_time_sec": _distribution(wall_times),
            "tool_runs": tool_runs,
            "cache_hits": cache_hits,
            "cache_hit_rate": round(cache_hits / tool_runs, 4) if tool_runs else 0.0,
            "http_request_steps": http_request_steps,
            "request_count": sum(request_counts) if request_counts else None,
            "request_count_distribution": _distribution([float(value) for value in request_counts]),
            "active_probe_steps": active_probe_steps,
            "failed_steps": failed_steps,
            "confirmed_findings_per_100_requests": (
                round(total_confirmed * 100 / sum(request_counts), 4)
                if request_counts and sum(request_counts)
                else None
            ),
            "requests_per_confirmed_finding": (
                round(sum(request_counts) / total_confirmed, 4)
                if request_counts and total_confirmed
                else None
            ),
            "candidate_top_k_recall": candidate_top_k_recall,
            "surface_funnel": discovery_funnel,
            "tool_counts": dict(sorted(tool_counts.items())),
            "errors": sum(1 for s in scores if s.metrics.get("error")),
        },
    }


def compare_to_baseline(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Return the before/after deltas for the headline detection metrics."""
    def delta(key: str) -> float | None:
        b, c = baseline.get(key), current.get(key)
        if b is None or c is None:
            return None
        return round(c - b, 4)

    def performance_value(data: dict[str, Any], *path: str) -> Any:
        value: Any = data.get("performance", {})
        for key in path:
            if not isinstance(value, dict):
                return None
            value = value.get(key)
        return value

    def performance_delta(*path: str) -> dict[str, Any]:
        before = performance_value(baseline, *path)
        after = performance_value(current, *path)
        difference = None
        if isinstance(before, (int, float)) and isinstance(after, (int, float)):
            difference = round(after - before, 6)
        return {"before": before, "after": after, "delta": difference}

    return {
        "recall": {"before": baseline.get("recall"), "after": current.get("recall"), "delta": delta("recall")},
        "confirmed_recall": {"before": baseline.get("confirmed_recall"), "after": current.get("confirmed_recall"), "delta": delta("confirmed_recall")},
        "total_detected": {"before": baseline.get("total_detected"), "after": current.get("total_detected"), "delta": delta("total_detected")},
        "false_positives": {"before": baseline.get("false_positives"), "after": current.get("false_positives"), "delta": delta("false_positives")},
        "wall_time_p50_sec": performance_delta("wall_time_sec", "p50"),
        "wall_time_p95_sec": performance_delta("wall_time_sec", "p95"),
        "tool_runs": performance_delta("tool_runs"),
        "http_request_steps": performance_delta("http_request_steps"),
        "request_count": performance_delta("request_count"),
        "active_probe_steps": performance_delta("active_probe_steps"),
        "confirmed_findings_per_100_requests": performance_delta("confirmed_findings_per_100_requests"),
        "candidate_top_3_recall": performance_delta("candidate_top_k_recall", "3"),
    }
