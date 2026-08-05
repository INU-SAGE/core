"""Response-only hygiene signals — security headers, cookie flags, secret and file leaks.

These need no crafted request and no out-of-band channel: every signal is visible in a
single benign response, so the pack is safe for *all* profiles (including ``safe``) and adds
detection breadth deterministically (no LLM). Covers the low-severity-but-common issues a
real report always lists — missing CSP/HSTS/XFO, cookies without ``HttpOnly``/``Secure``/
``SameSite`` (the exact gap flagged in the KEPCO disclosure) — plus higher-severity secret
and sensitive-file exposure.

Findings are emitted as typed hints keyed by *kind*, never raw secret material, so they are
safe to log and report.
"""

from __future__ import annotations

import re
from typing import Any

from sage.core.csp_analyzer import analyze_csp

# High-signal secret patterns (kept tight to avoid false positives). The matched value is
# never emitted — only the provider kind — so nothing sensitive is logged.
_SECRET_PATTERNS: tuple[tuple[str, "re.Pattern[str]"], ...] = (
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("slack_token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,48}\b")),
    ("github_pat", re.compile(r"\bghp_[0-9A-Za-z]{36}\b")),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
)


def header_hints(headers: dict[str, str], *, is_html: bool, is_https: bool, status: int) -> list[dict[str, Any]]:
    """Flag missing security headers on a rendered HTML document (200-399)."""
    if not is_html or status >= 400:
        return []
    lowered = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    hints: list[dict[str, Any]] = []
    csp = lowered.get("content-security-policy", "")
    if not csp:
        hints.append({"type": "vuln", "value": "missing_security_header:csp", "confidence": 0.7})
    else:
        analysis = analyze_csp(csp)
        if analysis["bypassable"]:
            reason = (analysis["weaknesses"] or ["weak"])[0]
            hints.append({"type": "vuln", "value": f"csp_weak:{reason}", "confidence": 0.65})
    if is_https and "strict-transport-security" not in lowered:
        hints.append({"type": "vuln", "value": "missing_security_header:hsts", "confidence": 0.7})
    if "x-frame-options" not in lowered and "frame-ancestors" not in csp.lower():
        hints.append({"type": "vuln", "value": "missing_security_header:xfo", "confidence": 0.65})
    if lowered.get("x-content-type-options", "").lower() != "nosniff":
        hints.append({"type": "vuln", "value": "missing_security_header:nosniff", "confidence": 0.6})
    return hints


def cookie_hints(cookies: list[dict[str, Any]], *, is_https: bool) -> list[dict[str, Any]]:
    """Flag session-ish cookies set without HttpOnly / Secure / SameSite."""
    hints: list[dict[str, Any]] = []
    for cookie in cookies or []:
        name = str(cookie.get("name", ""))
        if not cookie.get("httponly", False):
            hints.append({"type": "vuln", "value": "cookie_missing_httponly", "confidence": 0.72, "detail": name})
        if is_https and not cookie.get("secure", False):
            hints.append({"type": "vuln", "value": "cookie_missing_secure", "confidence": 0.68, "detail": name})
        if not str(cookie.get("samesite", "") or "").strip():
            hints.append({"type": "vuln", "value": "cookie_missing_samesite", "confidence": 0.55, "detail": name})
    return hints


def secret_leak_hints(body: str) -> list[dict[str, Any]]:
    """Detect leaked credentials/keys in a response body. Emits only the provider kind."""
    text = body or ""
    hints: list[dict[str, Any]] = []
    for kind, pattern in _SECRET_PATTERNS:
        if pattern.search(text):
            confidence = 0.6 if kind == "jwt" else 0.9
            hints.append({"type": "vuln", "value": f"secret_key_leak:{kind}", "confidence": confidence})
    return hints


def exposed_content_hints(response_url: str, body: str, content_type: str) -> list[dict[str, Any]]:
    """Detect a response that *is* a sensitive artifact (.env, .git, directory listing)."""
    text = body or ""
    lowered = text.lower()
    hints: list[dict[str, Any]] = []
    url_lower = (response_url or "").lower()

    env_lines = re.findall(r"(?m)^[A-Z][A-Z0-9_]{2,}=", text)
    if len(env_lines) >= 2 and any(tok in text for tok in ("SECRET", "PASSWORD", "API_KEY", "TOKEN", "DB_", "PRIVATE")):
        hints.append({"type": "vuln", "value": "exposed_env_file", "confidence": 0.85})

    if "[core]" in lowered and "repositoryformatversion" in lowered:
        hints.append({"type": "vuln", "value": "exposed_git_config", "confidence": 0.9})

    if ("json" not in (content_type or "").lower()) and any(
        marker in lowered
        for marker in (
            "<title>index of /",
            "directory listing for",
            # Express/serve-index and similar middleware use this title order. It is the
            # exact same direct directory-enumeration evidence as Apache's "Index of".
            "<title>listing directory ",
        )
    ):
        hints.append({"type": "vuln", "value": "directory_listing", "confidence": 0.7})

    return hints
