"""Extract API routes (and their parameters) from JavaScript bundles.

The recall bottleneck for modern apps: single-page apps (Angular/React/Vue) call their backend
through ``HttpClient``/``fetch`` with the route built inside a minified bundle, so the crawler —
which only follows HTML links and form actions — never sees ``/rest/products/search?q=`` or
``/api/Users``. SAGE's old JS extraction matched only ``fetch()``/``axios``/``$.ajax`` call
patterns, missing every Angular route. This module scans a bundle for ``/rest//api//graphql``
path literals (quoted, concatenated, or backtick-interpolated), concretizes path/template
params, and emits endpoint observations — query parameters included — so the documented API
surface flows into ``injection_points`` and gets probed. Pure and deterministic.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urljoin

# Universal API path prefixes only. Quote-free on purpose: Angular builds routes with template
# literals (`${host}/rest/products/search?q=${q}`) and string concatenation, so requiring
# surrounding quotes misses most of them. Kept deliberately generic — app-specific segment names
# do not belong here (they would be memorizing a particular target rather than generalizing).
_API_ROUTE_RE = re.compile(
    r"/(?:rest|api|graphql|services?|internal|v\d+)"
    r"(?:/[A-Za-z0-9_.:$%{}-]+)*"
    r"(?:\?[A-Za-z0-9_=&%.${}\[\]-]*)?"
)
_PLACEHOLDER = "1"
_SAFE_PARAM = re.compile(r"[A-Za-z0-9_.-]+")


def _concretize(text: str) -> str:
    """Replace template/path params (``${e}``, ``:id``, ``{id}``) with a concrete placeholder."""
    text = re.sub(r"\$\{[^}]*\}", _PLACEHOLDER, text)
    text = re.sub(r":[A-Za-z_][A-Za-z0-9_]*", _PLACEHOLDER, text)
    text = re.sub(r"\{[^}]*\}", _PLACEHOLDER, text)
    return text


def extract_api_routes(body: str, base_url: str, *, max_routes: int = 150) -> list[dict[str, Any]]:
    """Emit an ``endpoint`` observation per API route found in a JS bundle (query params kept)."""
    observations: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in _API_ROUTE_RE.findall(body or ""):
        route = _concretize(raw)
        path, _, query = route.partition("?")
        segments = [s for s in path.split("/") if s]
        # Keep multi-segment routes (/rest/x/y) or any single-segment route that carries a query
        # parameter (e.g. /redirect?to=). Skip bare prefixes like "/api".
        if not segments or (len(segments) < 2 and not query):
            continue
        params = {
            key: (value or _PLACEHOLDER)
            for key, value in parse_qsl(query, keep_blank_values=True)
            if key and _SAFE_PARAM.fullmatch(key)
        }
        url = urljoin(base_url, path)
        if not url.startswith(("http://", "https://")):
            continue
        if params:
            url = f"{url}?{urlencode(params)}"
        if url in seen or len(seen) >= max_routes:
            continue
        seen.add(url)
        observations.append({"type": "endpoint", "value": url, "confidence": 0.72, "source": "js_route"})
    return observations
