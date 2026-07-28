"""Single source of truth for what SAGE can actually detect, and at what confidence tier.

Detection logic is spread across ``confirmation.py``, ``diff_scorer``, ``probe_scorer``, the
per-class scorers (``ssti_scorer``, ``nosqli_scorer``, ...), and the OOB collaborator. That
scattering makes coverage easy to misjudge: a class can look undetected because it lacks a
dedicated ``*_probe`` kind, when in fact a shared multi-class probe confirms it (SQLi and
path-traversal both run through ``differential_probe``; open-redirect/CORS/CRLF/host-header
all run through ``misconfig_probe``).

This module records, per vulnerability class, the mechanism that produces the signal and the
strongest tier it can reach. ``tests/test_detection_coverage.py`` keeps the table in sync with
the declared severity table so coverage can never silently drift, and ``coverage_gaps`` surfaces
the high/critical classes that only ever reach ``suspected`` — the honest detection backlog.
"""

from __future__ import annotations

from dataclasses import dataclass

CONFIRMED = "confirmed"
SUSPECTED = "suspected"
_TIERS = {CONFIRMED, SUSPECTED}


@dataclass(frozen=True)
class Coverage:
    """How a single vulnerability class is detected."""

    mechanism: str  # component(s) that produce the signal
    max_tier: str  # strongest tier reachable for this class
    notes: str = ""


# Keyed by the same class names as confirmation._SEVERITY_BY_CLASS. A test enforces that the
# two sets stay identical, so adding a severity entry forces documenting its detection status.
DETECTION_COVERAGE: dict[str, Coverage] = {
    # --- Injection, confirmed by deterministic oracles ---
    "SQLi": Coverage("differential_probe (boolean/error oracle) + oob_probe", CONFIRMED),
    "BooleanInjection": Coverage("differential_probe boolean oracle", CONFIRMED),
    "TimeBasedInjection": Coverage("differential_probe timing oracle + oob_probe", CONFIRMED),
    "NoSQLi": Coverage("nosqli_probe literal/$eq/$ne three-way oracle", CONFIRMED),
    "SSTI": Coverage("ssti_probe arithmetic evaluation oracle", CONFIRMED),
    "RCE": Coverage("oob_probe callback + command-output confirmation", CONFIRMED),
    "SSRF": Coverage("oob_probe collaborator token callback", CONFIRMED),
    "XXE": Coverage("oob_probe external-entity callback", CONFIRMED),
    "ArbitraryFileRead": Coverage("differential_probe path-traversal system-file oracle", CONFIRMED),
    "CRLFInjection": Coverage("misconfig_probe header-split oracle", CONFIRMED),
    # --- XSS, confirmed by real browser execution ---
    "ReflectedXSS": Coverage("dom_xss_probe browser JS execution", CONFIRMED),
    # --- Access control, confirmed by identity replay ---
    "IDOR": Coverage("authz_probe identity/anonymous replay", CONFIRMED),
    "BrokenAccessControl": Coverage("authz_probe / differential_probe", CONFIRMED),
    "AccessControlBypass": Coverage("differential_probe access-control divergence", CONFIRMED),
    # --- Misconfiguration, confirmed by response-shape oracles ---
    "OpenRedirect": Coverage("misconfig_probe Location-host oracle", CONFIRMED),
    "CORSMisconfiguration": Coverage("misconfig_probe reflected-origin oracle", CONFIRMED),
    "HostHeaderInjection": Coverage("misconfig_probe host-reflection oracle", CONFIRMED),
    # --- Passive / rule-based, confirmed by direct observation ---
    "FlagCapture": Coverage("wargame flag-marker match", CONFIRMED),
    "JWTAlgNone": Coverage("jwt_analyzer alg:none header inspection", CONFIRMED),
    "MassAssignment": Coverage("mass_assignment_probe privileged-field reflection oracle", CONFIRMED),
    "SecretExposure": Coverage("confirmation passive secret detector", CONFIRMED),
    "SensitiveFileExposure": Coverage("confirmation exposed-file detector", CONFIRMED),
    "SensitiveObjectExposure": Coverage("confirmation exposed-object detector", CONFIRMED),
    "ValidCredentials": Coverage("confirmation authenticated-response detector", CONFIRMED),
    "DebugInfoDisclosure": Coverage("confirmation debug-artifact detector", CONFIRMED),
    "SecurityMisconfiguration": Coverage("confirmation misconfiguration detector", CONFIRMED),

    # --- Suspected only: SAST/heuristic reachability, no dynamic confirmation ---
    "CodeInjectionSink": Coverage(
        "sast_scanner dangerous-sink reachability", SUSPECTED,
        "High severity but never dynamically confirmed; needs an OOB/oracle probe.",
    ),
    "UnsafeDeserialization": Coverage(
        "sast_scanner sink reachability + response deserialization-error signatures", SUSPECTED,
        "Detected black-box via error signatures too, but never dynamically confirmed; a "
        "proven gadget chain needs a framework-specific OOB deserialization probe.",
    ),
    "DOMXSSSink": Coverage(
        "sast_scanner / browser sink hint", SUSPECTED,
        "Sink hint; ReflectedXSS is the confirmed browser-execution outcome.",
    ),
    "UnescapedOutput": Coverage("sast_scanner unescaped-output sink", SUSPECTED),
    "InputReflection": Coverage("response reflection heuristic", SUSPECTED),
    "BehavioralDivergence": Coverage("differential response-divergence heuristic", SUSPECTED),
    "ServerErrorFromInput": Coverage("input-induced 5xx heuristic", SUSPECTED),
}


def confirmable_classes() -> set[str]:
    """Classes SAGE can raise to the ``confirmed`` tier."""
    return {c for c, cov in DETECTION_COVERAGE.items() if cov.max_tier == CONFIRMED}


def suspected_only_classes() -> set[str]:
    """Classes that never exceed ``suspected`` (heuristic/SAST reachability only)."""
    return {c for c, cov in DETECTION_COVERAGE.items() if cov.max_tier == SUSPECTED}


def coverage_gaps() -> list[str]:
    """High/critical classes stuck at ``suspected`` — the honest detection backlog."""
    from sage.core.confirmation import _SEVERITY_BY_CLASS

    return sorted(
        c
        for c in suspected_only_classes()
        if _SEVERITY_BY_CLASS.get(c) in {"high", "critical"}
    )


def report_markdown() -> str:
    """Render the coverage table as Markdown, grouped by tier."""
    from sage.core.confirmation import _SEVERITY_BY_CLASS

    lines = ["# SAGE detection coverage", ""]
    for tier, title in ((CONFIRMED, "Confirmed (deterministic)"), (SUSPECTED, "Suspected only")):
        lines += [f"## {title}", "", "| class | severity | mechanism | notes |", "|---|---|---|---|"]
        rows = sorted(
            (c, cov) for c, cov in DETECTION_COVERAGE.items() if cov.max_tier == tier
        )
        for c, cov in rows:
            sev = _SEVERITY_BY_CLASS.get(c, "?")
            lines.append(f"| {c} | {sev} | {cov.mechanism} | {cov.notes} |")
        lines.append("")
    gaps = coverage_gaps()
    if gaps:
        lines += ["## Gaps (high/critical but suspected-only)", "", *(f"- {c}" for c in gaps), ""]
    return "\n".join(lines)
