"""Pure helpers for connecting confirmed XSS to a discovered victim-bot report form."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import urljoin, urlparse

_REPORT_TOKENS = ("report", "submit", "visit", "bot", "admin")
_URL_FIELDS = ("url", "uri", "link", "target", "page", "path", "location")


def parse_forms(values: list[Any]) -> list[dict[str, Any]]:
    forms: list[dict[str, Any]] = []
    for value in values:
        if isinstance(value, dict):
            parsed = value
        else:
            try:
                parsed = json.loads(str(value or ""))
            except (TypeError, ValueError):
                continue
        if isinstance(parsed, dict):
            forms.append(parsed)
    return forms


def select_report_form(forms: list[dict[str, Any]], vuln_url: str) -> dict[str, str] | None:
    """Select a same-origin report/visit form with a URL-like field."""
    origin = urlparse(vuln_url)
    best: tuple[int, dict[str, str]] | None = None
    for form in forms:
        source_url = str(form.get("source_url", "") or vuln_url)
        action = urljoin(source_url, str(form.get("action", "") or source_url))
        parsed_action = urlparse(action)
        if (parsed_action.scheme, parsed_action.netloc) != (origin.scheme, origin.netloc):
            continue
        fields = [str(field) for field in (form.get("fields", []) or []) if str(field).strip()]
        report_field = next((field for field in fields if field.lower() in _URL_FIELDS), "")
        if not report_field:
            continue
        haystack = f"{source_url} {action}".lower()
        token_hits = sum(1 for token in _REPORT_TOKENS if token in haystack)
        if token_hits == 0:
            continue
        score = 5 + token_hits
        candidate = {
            "report_url": action,
            "report_param": report_field,
            "report_method": str(form.get("method", "POST") or "POST").upper(),
            "report_source_url": source_url,
        }
        if best is None or score > best[0]:
            best = (score, candidate)
    return best[1] if best else None


def build_xss_exfil_params(
    vuln_url: str,
    param: str,
    forms: list[dict[str, Any]],
) -> dict[str, Any] | None:
    report = select_report_form(forms, vuln_url)
    if not report or not param:
        return None
    return {"vuln_url": vuln_url, "param": param, **report, "auto_discovered": True}
