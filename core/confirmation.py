"""Rule-based, LLM-free confirmation of vulnerability findings from collected evidence.

The heuristic verifier scores *how well the run executed* (health, evidence coverage,
report structure). It does not answer the sharper question the reviewer actually cares
about: *what did we actually prove?* This module fills that gap deterministically.

It scans the typed observations emitted by runners/signal-packs and classifies findings
by confidence tier:

- ``confirmed``  — concrete impact was observed (command output, file contents, a captured
  flag, privileged data returned, a successful login).
- ``likely``     — input demonstrably reaches a dangerous sink but full exploitation was not
  proven (e.g. a SQL parser error from injected input).
- ``suspected``  — a signal consistent with a vulnerability, but not yet corroborated
  (e.g. a reflected marker, a 500 from crafted input).

Findings key off observation *types/values* (``flag_like_secret_disclosed``), never raw
secret contents, so this stays safe to log and report.
"""

from __future__ import annotations

from typing import Any

from sage.core.finding_identity import merge_root_findings

CONFIRMED = "confirmed"
LIKELY = "likely"
SUSPECTED = "suspected"

_STATUS_RANK = {SUSPECTED: 0, LIKELY: 1, CONFIRMED: 2}


class _SignalIndex:
    def __init__(self, evidence: Any) -> None:
        self._evids: dict[tuple[str, str], list[str]] = {}
        self._by_type: dict[str, dict[str, None]] = {}
        for item in evidence.to_list():
            evid = str(item.get("evidence_id", ""))
            for obs in item.get("observations", []) or []:
                key = (str(obs.get("type", "")), str(obs.get("value", "")))
                self._evids.setdefault(key, [])
                if evid and evid not in self._evids[key]:
                    self._evids[key].append(evid)
                self._by_type.setdefault(key[0], {})[key[1]] = None

    def has(self, obs_type: str, value: str) -> bool:
        return (obs_type, value) in self._evids

    def has_type(self, obs_type: str) -> bool:
        return obs_type in self._by_type

    def values(self, obs_type: str) -> list[str]:
        return list(self._by_type.get(obs_type, {}).keys())

    def evidence_ids(self, *keys: tuple[str, str]) -> list[str]:
        out: list[str] = []
        for key in keys:
            for evid in self._evids.get(key, []):
                if evid not in out:
                    out.append(evid)
        return out

    def evidence_ids_for_type(self, obs_type: str) -> list[str]:
        return self.evidence_ids(*[(obs_type, value) for value in self.values(obs_type)])


_SEVERITY_BY_CLASS = {
    "RCE": "critical",
    "FlagCapture": "critical",
    "JWTAlgNone": "high",
    "MassAssignment": "high",
    "BooleanInjection": "high",
    "TimeBasedInjection": "high",
    "SQLi": "high",
    "SSRF": "high",
    "XXE": "high",
    "SSTI": "high",
    "NoSQLi": "high",
    "CRLFInjection": "high",
    "IDOR": "high",
    "BrokenAccessControl": "high",
    "AccessControlBypass": "high",
    "ArbitraryFileRead": "high",
    "ArgumentInjection": "high",
    "XmlEntityExpansion": "medium",
    "SensitiveObjectExposure": "high",
    "ReflectedXSS": "medium",
    "OpenRedirect": "medium",
    "CORSMisconfiguration": "medium",
    "HostHeaderInjection": "medium",
    "CodeInjectionSink": "high",
    "UnsafeDeserialization": "high",
    "DOMXSSSink": "medium",
    "UnescapedOutput": "medium",
    "InputReflection": "low",
    "ValidCredentials": "medium",
    "SecretExposure": "high",
    "SensitiveFileExposure": "high",
    "BehavioralDivergence": "low",
    "ServerErrorFromInput": "low",
    "DebugInfoDisclosure": "low",
    "SecurityMisconfiguration": "low",
}


def _collect_diff_findings(evidence: Any) -> list[dict[str, Any]]:
    """Build findings from differential-probe observations (``type == "diff_finding"``).

    The diff engine already emits findings in this module's shape; here we lift them out of
    the evidence store and attach severity + evidence ids so they merge with rule-based ones.
    """
    findings: list[dict[str, Any]] = []
    for item in evidence.to_list():
        evid = str(item.get("evidence_id", ""))
        for obs in item.get("observations", []) or []:
            if str(obs.get("type", "")) != "diff_finding":
                continue
            vuln_class = str(obs.get("value", ""))
            if not vuln_class:
                continue
            findings.append(
                {
                    "vuln_class": vuln_class,
                    "status": str(obs.get("status", SUSPECTED)),
                    "severity": _SEVERITY_BY_CLASS.get(vuln_class, "medium"),
                    "confidence": float(obs.get("confidence", 0.0)),
                    "rationale": str(obs.get("rationale", "")),
                    "signals": list(obs.get("signals", []) or []),
                    "evidence_ids": [evid] if evid else [],
                    "source": "differential",
                }
            )
    return findings


_SAST_CATEGORY_TO_CLASS = {
    "dom_xss": "DOMXSSSink",
    "template_unescaped": "UnescapedOutput",
    "code_exec": "CodeInjectionSink",
    "deserialization": "UnsafeDeserialization",
}


def _collect_sast_findings(evidence: Any) -> list[dict[str, Any]]:
    """Build findings from static ``source_hint`` sink observations (``value`` = ``sink:...``).

    One finding per sink category, listing each ``file:line`` as a signal. Static presence is
    reachability, not proof, so status stays ``suspected`` (``likely`` when a taint source
    lifted a sink's confidence). Never ``confirmed``.
    """
    by_category: dict[str, dict[str, Any]] = {}
    for item in evidence.to_list():
        evid = str(item.get("evidence_id", ""))
        for obs in item.get("observations", []) or []:
            if str(obs.get("type", "")) != "source_hint":
                continue
            value = str(obs.get("value", ""))
            if not value.startswith("sink:"):
                continue
            parts = value.split(":", 2)  # sink : category : rest(name:path:line)
            if len(parts) < 3:
                continue
            category = parts[1]
            vuln_class = _SAST_CATEGORY_TO_CLASS.get(category)
            if not vuln_class:
                continue
            bucket = by_category.setdefault(
                category,
                {"vuln_class": vuln_class, "confidence": 0.0, "signals": [], "evidence_ids": []},
            )
            bucket["confidence"] = max(bucket["confidence"], float(obs.get("confidence", 0.0)))
            location = parts[2]  # name:path:line
            if location not in bucket["signals"]:
                bucket["signals"].append(location)
            if evid and evid not in bucket["evidence_ids"]:
                bucket["evidence_ids"].append(evid)

    findings: list[dict[str, Any]] = []
    for bucket in by_category.values():
        confidence = bucket["confidence"]
        status = LIKELY if confidence >= 0.62 else SUSPECTED
        vuln_class = bucket["vuln_class"]
        findings.append(
            {
                "vuln_class": vuln_class,
                "status": status,
                "severity": _SEVERITY_BY_CLASS.get(vuln_class, "medium"),
                "confidence": confidence,
                "rationale": (
                    f"Static analysis found {len(bucket['signals'])} dangerous {vuln_class} sink(s) in source "
                    "(reachable dangerous API; exploitability not dynamically confirmed)."
                ),
                "signals": bucket["signals"][:10],
                "evidence_ids": bucket["evidence_ids"],
                "source": "sast",
            }
        )
    return findings


def _collect_oob_findings(evidence: Any) -> list[dict[str, Any]]:
    """Build findings from out-of-band correlation observations (``type == "oob_finding"``).

    These are written by the orchestrator after matching sent probe tokens against listener
    callbacks; a callback is concrete proof (the target reached our server), so they arrive
    already ``confirmed``.
    """
    findings: list[dict[str, Any]] = []
    for item in evidence.to_list():
        evid = str(item.get("evidence_id", ""))
        for obs in item.get("observations", []) or []:
            if str(obs.get("type", "")) != "oob_finding":
                continue
            vuln_class = str(obs.get("value", ""))
            if not vuln_class:
                continue
            findings.append(
                {
                    "vuln_class": vuln_class,
                    "status": str(obs.get("status", CONFIRMED)),
                    "severity": _SEVERITY_BY_CLASS.get(vuln_class, "high"),
                    "confidence": float(obs.get("confidence", 0.0)),
                    "rationale": str(obs.get("rationale", "")),
                    "signals": list(obs.get("signals", []) or []),
                    "evidence_ids": [evid] if evid else [],
                    "source": "oob",
                }
            )
    return findings


def confirm_findings(evidence: Any) -> list[dict[str, Any]]:
    """Return deterministic vulnerability confirmations from the evidence store.

    Combines passive rule-based confirmations (from typed observations) with active
    differential-probe findings. Each finding: ``{vuln_class, status, severity, confidence,
    rationale, signals, evidence_ids}``. Alias classes are merged only when their route,
    method, and parameter identify the same root cause.
    """
    idx = _SignalIndex(evidence)
    findings: list[dict[str, Any]] = []

    def add(vuln_class, status, severity, confidence, rationale, signals, evidence_ids):
        findings.append(
            {
                "vuln_class": vuln_class,
                "status": status,
                "severity": severity,
                "confidence": confidence,
                "rationale": rationale,
                "signals": signals,
                "evidence_ids": evidence_ids,
            }
        )

    # Remote command execution
    if idx.has("capability", "shell_command_execution") or idx.has("vuln", "command_execution_output"):
        add(
            "RCE", CONFIRMED, "critical", 0.95,
            "Injected command output was reflected in the response, proving shell command execution.",
            ["shell_command_execution", "command_execution_output"],
            idx.evidence_ids(("capability", "shell_command_execution"), ("vuln", "command_execution_output")),
        )
    elif idx.has("vuln", "possible_command_output"):
        add(
            "RCE", SUSPECTED, "high", 0.6,
            "Response contained fragments resembling command output, but no injected marker was echoed back.",
            ["possible_command_output"],
            idx.evidence_ids(("vuln", "possible_command_output")),
        )

    # Arbitrary file read
    if idx.has("capability", "arbitrary_file_read") or idx.has("vuln", "file_read_output"):
        add(
            "ArbitraryFileRead", CONFIRMED, "high", 0.93,
            "Response returned recognizable file contents (e.g. /etc/passwd), proving arbitrary file read.",
            ["arbitrary_file_read", "file_read_output"],
            idx.evidence_ids(("capability", "arbitrary_file_read"), ("vuln", "file_read_output")),
        )

    # Flag / secret capture (challenge goal)
    if idx.has("capability", "challenge_goal_reached") or idx.has("vuln", "flag_like_secret_disclosed") or idx.has_type("secret"):
        add(
            "FlagCapture", CONFIRMED, "critical", 0.97,
            "A flag/secret matching the challenge format was disclosed in the response.",
            ["flag_like_secret_disclosed", "challenge_goal_reached"],
            idx.evidence_ids(
                ("capability", "challenge_goal_reached"),
                ("vuln", "flag_like_secret_disclosed"),
            ) + idx.evidence_ids_for_type("secret"),
        )

    # Sensitive object exposure (IDOR-style)
    if idx.has_type("exposure"):
        add(
            "SensitiveObjectExposure", CONFIRMED, "high", 0.9,
            "A privileged/confidential object was returned by an unauthenticated listing or id lookup.",
            idx.values("exposure"),
            idx.evidence_ids_for_type("exposure"),
        )

    # Valid credentials / authenticated access
    login_success = [v for v in idx.values("auth_signal") if v.startswith("login_success")]
    if idx.has("capability", "valid_credentials_found") or login_success:
        add(
            "ValidCredentials", CONFIRMED, "medium", 0.9,
            "A login attempt produced a success marker, confirming usable credentials.",
            ["valid_credentials_found", *login_success],
            idx.evidence_ids(("capability", "valid_credentials_found"))
            + idx.evidence_ids(*[("auth_signal", v) for v in login_success]),
        )

    # SQL injection (reaches parser, exploitation not proven)
    if idx.has("vuln", "sql_error_disclosure") or idx.has("capability", "sql_input_reaches_parser"):
        add(
            "SQLi", LIKELY, "high", 0.7,
            "Injected input reached the SQL parser (database error disclosed), but no data extraction was proven.",
            ["sql_error_disclosure", "sql_input_reaches_parser"],
            idx.evidence_ids(("vuln", "sql_error_disclosure"), ("capability", "sql_input_reaches_parser")),
        )

    # JSON/plain-text echo is useful input tracing, but not an HTML XSS candidate.
    xss_reflection_ids = list(dict.fromkeys(
        str(item.get("evidence_id", ""))
        for item in evidence.to_list()
        for obs in (item.get("observations", []) or [])
        if str(obs.get("type", "")) == "reflection"
        and (not obs.get("content_type") or any(
            html_type in str(obs.get("content_type", "")).lower()
            for html_type in ("text/html", "application/xhtml+xml")
        ))
        and item.get("evidence_id")
    ))
    if xss_reflection_ids:
        add(
            "ReflectedXSS", SUSPECTED, "medium", 0.5,
            "A crafted marker was reflected into the response, but script execution was not confirmed.",
            ["reflection"],
            xss_reflection_ids,
        )

    # Debug / stack-trace information disclosure
    if idx.has("vuln", "debug_error_disclosure"):
        add(
            "DebugInfoDisclosure", CONFIRMED, "low", 0.85,
            "The application returned a stack trace / debugger page, disclosing internal details.",
            ["debug_error_disclosure"],
            idx.evidence_ids(("vuln", "debug_error_disclosure")),
        )

    # Insecure JWT: the app issued a token with alg:none (unsigned) — forged tokens are almost
    # always accepted, i.e. authentication bypass. The unsigned header is deterministic proof.
    if idx.has("vuln", "jwt_alg_none"):
        add(
            "JWTAlgNone", CONFIRMED, "high", 0.9,
            "A JSON Web Token issued by the application uses alg:none (unsigned); such tokens can "
            "typically be forged, allowing authentication bypass.",
            ["jwt_alg_none"],
            idx.evidence_ids(("vuln", "jwt_alg_none")),
        )

    # Broken access control: a privileged/management surface answered an unauthenticated request
    # with content (no login gate). A JSON/data response is a stronger signal than an HTML page.
    if idx.has("vuln", "unauthenticated_sensitive_api"):
        add(
            "BrokenAccessControl", LIKELY, "high", 0.7,
            "A sensitive/management API returned data to an unauthenticated request without a "
            "login gate; confirm the resource is meant to be protected.",
            ["unauthenticated_sensitive_api"],
            idx.evidence_ids(("vuln", "unauthenticated_sensitive_api")),
        )
    elif idx.has("vuln", "unauthenticated_sensitive_endpoint"):
        add(
            "BrokenAccessControl", SUSPECTED, "high", 0.55,
            "A management/hidden endpoint was reachable without authentication and did not present "
            "a login gate; verify whether it should require authorization.",
            ["unauthenticated_sensitive_endpoint"],
            idx.evidence_ids(("vuln", "unauthenticated_sensitive_endpoint")),
        )

    # Unsafe deserialization: an error signature proves attacker input reaches a deserializer,
    # but a working gadget chain is not proven, so this stays suspected (never confirmed).
    if idx.has("vuln", "deserialization_error_disclosure"):
        add(
            "UnsafeDeserialization", SUSPECTED, "high", 0.6,
            "A deserialization error signature was returned, indicating user input reaches a "
            "deserializer; exploitability (a usable gadget chain) was not proven.",
            ["deserialization_error_disclosure"],
            idx.evidence_ids(("vuln", "deserialization_error_disclosure")),
        )

    # Server error from crafted input
    if idx.has("vuln", "server_error_from_input"):
        add(
            "ServerErrorFromInput", SUSPECTED, "low", 0.5,
            "Crafted input triggered a 5xx server error, suggesting unhandled input handling.",
            ["server_error_from_input"],
            idx.evidence_ids(("vuln", "server_error_from_input")),
        )

    # Leaked secret material (response-only hygiene pack)
    secret_leaks = [v for v in idx.values("vuln") if v.startswith("secret_key_leak:")]
    if secret_leaks:
        add(
            "SecretExposure", CONFIRMED, "high", 0.9,
            "A response exposed credential/key material (provider kind recorded, value withheld).",
            secret_leaks,
            idx.evidence_ids(*[("vuln", v) for v in secret_leaks]),
        )

    # Exposed sensitive artifact served directly (.env, .git/config, directory listing)
    exposed_files = [v for v in ("exposed_env_file", "exposed_git_config", "directory_listing") if idx.has("vuln", v)]
    if exposed_files:
        add(
            "SensitiveFileExposure", CONFIRMED, "high", 0.86,
            "A sensitive artifact was served directly (environment file, git metadata, or a directory listing).",
            exposed_files,
            idx.evidence_ids(*[("vuln", v) for v in exposed_files]),
        )

    # Security misconfiguration: missing headers / insecure cookie flags (low severity, but definite)
    misconfig = [
        v
        for v in idx.values("vuln")
        if v.startswith("missing_security_header:") or v.startswith("cookie_missing_") or v.startswith("csp_weak:")
    ]
    if misconfig:
        add(
            "SecurityMisconfiguration", LIKELY, "low", 0.6,
            "The response is missing recommended security headers or cookie flags; deployment context is required before treating the condition as a confirmed vulnerability.",
            sorted(misconfig),
            idx.evidence_ids(*[("vuln", v) for v in misconfig]),
        )

    findings = merge_root_findings(
        findings + _collect_diff_findings(evidence) + _collect_oob_findings(evidence) + _collect_sast_findings(evidence),
        evidence.to_list(),
    )
    roots = [item for item in findings if item.get("vuln_class") != "FlagCapture"]
    for finding in findings:
        if finding.get("vuln_class") != "FlagCapture":
            finding.setdefault("finding_kind", "root_cause")
            continue
        evidence_ids = set(finding.get("evidence_ids", []) or [])
        candidates = [
            item for item in roots
            if evidence_ids & set(item.get("evidence_ids", []) or [])
        ]
        root = max(
            candidates,
            key=lambda item: (
                _STATUS_RANK.get(str(item.get("status", "")), 0),
                float(item.get("confidence", 0.0)),
            ),
            default=None,
        )
        finding["finding_kind"] = "impact_evidence"
        if root is not None:
            finding["root_cause_class"] = root.get("vuln_class")
    findings.sort(key=lambda f: (_STATUS_RANK.get(f["status"], 0), f["confidence"]), reverse=True)
    return findings


def summarize(findings: list[dict[str, Any]]) -> dict[str, int]:
    """Count findings by status tier."""
    summary = {CONFIRMED: 0, LIKELY: 0, SUSPECTED: 0}
    for finding in findings:
        if finding.get("finding_kind") == "impact_evidence":
            continue
        status = finding.get("status", "")
        if status in summary:
            summary[status] += 1
    return summary
