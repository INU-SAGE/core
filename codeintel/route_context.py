"""Created: 2026-09-10 10:00 KST

Purpose: Extract source route declarations and rank them against observed HTTP routes.
Inputs are repository text files and optional endpoint/parameter hints; output is a list
of source-linked route contexts. Dependencies: Python standard library only.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable
from urllib.parse import urlsplit


_ROUTES = [
    re.compile(r"\b(?:app|router|server)\s*\.\s*(get|post|put|patch|delete|options|head)\s*\(\s*['\"]([^'\"]+)['\"]", re.I),
    re.compile(r"@(?:app|router)\.(get|post|put|patch|delete)\s*\(\s*['\"]([^'\"]+)['\"]", re.I),
]


def extract_route_context(path: str | Path, text: str) -> list[dict[str, object]]:
    results: list[dict[str, object]] = []
    for number, line in enumerate(text.splitlines(), 1):
        for pattern in _ROUTES:
            match = pattern.search(line)
            if match:
                results.append({"method": match.group(1).upper(), "route": match.group(2), "file": str(path), "line": number, "source": line.strip()[:300]})
                break
    return results


def rank_route_context(routes: Iterable[dict[str, object]], endpoint: str, parameter: str = "") -> list[dict[str, object]]:
    parsed = urlsplit(endpoint)
    normalized = (parsed.path if parsed.scheme and parsed.netloc else endpoint.split("?", 1)[0]).rstrip("/") or "/"
    ranked: list[dict[str, object]] = []
    for route in routes:
        declared = str(route.get("route", "")).rstrip("/") or "/"
        segments = declared.split("/")
        route_pattern = "/".join(
            "[^/]+"
            if segment.startswith(":")
            or (segment.startswith("{") and segment.endswith("}"))
            else re.escape(segment)
            for segment in segments
        )
        exact = bool(re.fullmatch(route_pattern, normalized))
        score = 1.0 if exact else (0.65 if declared != "/" and declared in normalized else 0.0)
        if parameter and parameter in str(route.get("source", "")):
            score += 0.15
        if score:
            ranked.append({**route, "score": min(score, 1.0)})
    return sorted(ranked, key=lambda item: (-float(item["score"]), str(item.get("file", "")), int(item.get("line", 0))))
