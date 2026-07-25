"""Deterministic scorers for header/redirect misconfiguration probes.

Companion to ``diff_scorer`` (body differentials) and the OOB channel. These checks craft a
single request and read a *specific response signal* — a redirect ``Location``, a reflected
CORS ``Access-Control-Allow-Origin``, or an injected response header — so the verdict is
binary and effectively false-positive-free, with no LLM involved.

Findings use the same shape as ``core.confirmation`` / ``diff_scorer`` and are emitted by the
runner as ``diff_finding`` observations (the generic deterministic-finding carrier), so they
fold into confirmation exactly like differential findings.
"""

from __future__ import annotations

from typing import Any
from urllib.parse import parse_qsl, urlparse

CONFIRMED = "confirmed"
LIKELY = "likely"
SUSPECTED = "suspected"

# Unique, non-routable markers a real target would only echo back if vulnerable.
OPEN_REDIRECT_MARKER = "https://sage-redirect-check.example/probe"
OPEN_REDIRECT_HOST = "sage-redirect-check.example"
CORS_ORIGIN = "https://sage-cors-check.example"
CRLF_HEADER = "X-Sage-Crlf"
CRLF_PAYLOAD_SUFFIX = f"\r\n{CRLF_HEADER}: injected"
HOST_HEADER_MARKER = "sage-host-check.example"

_REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def _finding(vuln_class, status, confidence, rationale, signals):
    return {
        "vuln_class": vuln_class,
        "status": status,
        "confidence": confidence,
        "rationale": rationale,
        "signals": signals,
        "source": "misconfig",
    }


def _redirect_host(location: str) -> str:
    """Best-effort host of a redirect target, handling absolute and protocol-relative URLs."""
    location = (location or "").strip()
    if not location:
        return ""
    parsed = urlparse(location)
    if parsed.netloc:
        return parsed.netloc.lower()
    if location.startswith("//"):  # protocol-relative //evil.com/...
        return urlparse("http:" + location).netloc.lower()
    return ""


def open_redirect_signal(status: int, location: str, *, marker_host: str = OPEN_REDIRECT_HOST) -> dict[str, Any] | None:
    """Confirm open redirect: a 3xx whose Location points at our off-site marker host."""
    if status not in _REDIRECT_STATUSES:
        return None
    if _redirect_host(location) == marker_host:
        return _finding(
            "OpenRedirect", CONFIRMED, 0.9,
            f"A user-controlled parameter set the redirect target to an external host (HTTP {status} -> {marker_host}).",
            [f"location_host:{marker_host}", f"status:{status}"],
        )
    return None


def cors_signal(origin_sent: str, acao: str, acac: str) -> dict[str, Any] | None:
    """Score a CORS response for origin reflection / wildcard-with-credentials misconfig."""
    acao = (acao or "").strip()
    credentials = (acac or "").strip().lower() == "true"
    if acao and acao == origin_sent:
        confidence = 0.9 if credentials else 0.75
        return _finding(
            "CORSMisconfiguration", CONFIRMED, confidence,
            "The response reflected an arbitrary Origin in Access-Control-Allow-Origin"
            + (" with credentials enabled." if credentials else "."),
            ["acao_reflects_origin"] + (["acac_true"] if credentials else []),
        )
    if acao == "*" and credentials:
        return _finding(
            "CORSMisconfiguration", LIKELY, 0.6,
            "The response allows any origin (*) together with credentials.",
            ["acao_wildcard", "acac_true"],
        )
    return None


def host_header_signal(body: str, location: str, *, marker_host: str = HOST_HEADER_MARKER) -> dict[str, Any] | None:
    """Confirm Host header injection: an attacker-controlled Host is reflected into the
    response body (an absolute link) or a redirect Location."""
    if marker_host in (body or "") or marker_host in (location or "") or _redirect_host(location) == marker_host:
        return _finding(
            "HostHeaderInjection", CONFIRMED, 0.8,
            "An attacker-controlled Host header was reflected into the response (link or redirect), "
            "enabling password-reset poisoning / cache poisoning style attacks.",
            [f"reflected_host:{marker_host}"],
        )
    return None


def misconfig_probe_params_at(url: str, param: str, location: str, baseline_value: str, method: str = "GET") -> dict[str, Any]:
    """Build ``misconfig_probe`` params for a specific injection point (any param / body field)."""
    return {
        "method": method,
        "url": url,
        "param": param,
        "location": location,
        "baseline_value": baseline_value or "1",
        "checks": ["open_redirect", "cors", "crlf", "host_header"],
    }


def misconfig_probe_params(endpoint: str) -> dict[str, Any] | None:
    """Build ``misconfig_probe`` step params for the first query parameter of ``endpoint``
    (convenience wrapper). Returns ``None`` if there are no query parameters."""
    parsed = urlparse(endpoint)
    params = parse_qsl(parsed.query, keep_blank_values=True)
    if not params:
        return None
    name, value = params[0]
    return misconfig_probe_params_at(f"{parsed.scheme}://{parsed.netloc}{parsed.path}", name, "query", value or "1")


def crlf_signal(response_headers: dict[str, str], *, injected_header: str = CRLF_HEADER) -> dict[str, Any] | None:
    """Confirm CRLF/header injection: our injected header appears in the response."""
    for name in (response_headers or {}):
        if str(name).lower() == injected_header.lower():
            return _finding(
                "CRLFInjection", CONFIRMED, 0.9,
                "A CRLF payload in a parameter injected a new response header, proving response splitting.",
                [f"injected_header:{injected_header}"],
            )
    return None
