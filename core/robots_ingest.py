"""Turn robots.txt and sitemap.xml into attack-surface observations.

robots.txt is the single most reliable free source of "hidden" paths: its ``Disallow`` entries
are a map of exactly what the operator did not want crawled — admin panels, management consoles,
internal lists. SAGE never fetched it, so paths like ``/mng/auth/admin/list`` were invisible.
This module parses both files into the same ``endpoint`` observations the crawler emits, and
flags operator-hidden / management-looking paths as ``auth_surface`` so the planner probes them
and the access-control logic sees them. Pure and deterministic: no network, no LLM.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin, urlparse

# Path fragments that suggest a privileged / management surface worth an access-control look.
_SENSITIVE_HINTS = (
    "admin", "manage", "mng", "internal", "console", "dashboard", "backend",
    "/user/list", "/users", "/member", "actuator", "config", "setting", "sysadmin",
)


def _origin(base_url: str) -> str:
    parsed = urlparse(base_url or "")
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return (base_url or "").rstrip("/")


def is_sensitive_path(path: str) -> bool:
    """True if a URL path looks like a privileged / management surface."""
    lowered = (path or "").lower()
    return any(hint in lowered for hint in _SENSITIVE_HINTS)


# Backwards-compatible private alias.
_is_sensitive = is_sensitive_path


def looks_like_robots(body: str) -> bool:
    text = (body or "").lower()
    return ("user-agent:" in text) or bool(re.search(r"^\s*(dis)?allow\s*:", text, re.MULTILINE))


def looks_like_sitemap(body: str) -> bool:
    text = (body or "").lstrip()[:400].lower()
    return "<urlset" in text or "<sitemapindex" in text


def ingest_robots_text(body: str, base_url: str, *, max_paths: int = 200) -> list[dict[str, Any]]:
    """Parse robots.txt: emit an endpoint per Disallow/Allow path (Disallowed => auth_surface too)
    and an endpoint per Sitemap URL. Never raises."""
    if not looks_like_robots(body):
        return []
    origin = _origin(base_url)
    observations: list[dict[str, Any]] = []
    seen: set[str] = set()
    count = 0
    for raw_line in (body or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        directive, _, value = line.partition(":")
        directive = directive.strip().lower()
        value = value.strip()
        if not value:
            continue
        if directive in ("disallow", "allow"):
            path = value.split()[0]
            if not path or path == "/" or "*" in path or count >= max_paths:
                continue
            if not path.startswith("/"):
                continue
            url = origin + path
            if url in seen:
                continue
            seen.add(url)
            count += 1
            observations.append(
                {"type": "endpoint", "value": url, "confidence": 0.82, "source": "robots"}
            )
            # A Disallowed path is operator-hidden; a management-looking one is worth an authz look.
            if directive == "disallow" and _is_sensitive(path):
                observations.append(
                    {"type": "auth_surface", "value": url, "confidence": 0.8, "source": "robots"}
                )
        elif directive == "sitemap":
            sitemap_url = urljoin(base_url, value)
            if sitemap_url not in seen:
                seen.add(sitemap_url)
                observations.append(
                    {"type": "endpoint", "value": sitemap_url, "confidence": 0.7, "source": "robots"}
                )
    return observations


def ingest_sitemap_text(body: str, base_url: str, *, max_urls: int = 300) -> list[dict[str, Any]]:
    """Parse sitemap.xml (or a sitemap index): emit an endpoint per ``<loc>`` URL. Never raises."""
    if not looks_like_sitemap(body):
        return []
    observations: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in re.findall(r"<loc>\s*([^<\s]+)\s*</loc>", body or "", flags=re.IGNORECASE)[:max_urls]:
        url = urljoin(base_url, match.strip())
        if not url.startswith(("http://", "https://")) or url in seen:
            continue
        seen.add(url)
        obs = {"type": "endpoint", "value": url, "confidence": 0.75, "source": "sitemap"}
        observations.append(obs)
        if _is_sensitive(urlparse(url).path):
            observations.append(
                {"type": "auth_surface", "value": url, "confidence": 0.75, "source": "sitemap"}
            )
    return observations
