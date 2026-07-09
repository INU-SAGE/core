from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlparse


STATIC_SUFFIXES = (
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".svg",
    ".webp",
    ".ico",
    ".woff",
    ".woff2",
    ".ttf",
    ".css",
    ".map",
)


@dataclass(frozen=True)
class SurfaceProfile:
    url: str
    kind: str = "endpoint"
    vuln_classes: tuple[str, ...] = ()
    parameter_hints: tuple[str, ...] = ()
    confidence: float = 0.62
    reasons: tuple[str, ...] = field(default_factory=tuple)


def same_origin(url: str, origin: str) -> bool:
    parsed_url = urlparse(url)
    parsed_origin = urlparse(origin)
    return bool(parsed_url.scheme and parsed_url.netloc and parsed_url.netloc == parsed_origin.netloc)


def canonical_url(url: str) -> str:
    text = str(url or "").strip()
    if not text:
        return ""
    parsed = urlparse(text)
    if not parsed.scheme or not parsed.netloc:
        return text.rstrip("/") or text
    path = parsed.path or "/"
    if path != "/" and path.endswith("/"):
        path = path.rstrip("/")
    query = f"?{parsed.query}" if parsed.query else ""
    return f"{parsed.scheme}://{parsed.netloc}{path}{query}"


def is_static_asset(url: str) -> bool:
    path = urlparse(str(url or "")).path.lower()
    return path.endswith(STATIC_SUFFIXES)


def extract_endpoints_from_text(body: str, base_url: str, limit: int = 120) -> list[str]:
    text = body or ""
    candidates: list[str] = []
    patterns = (
        r"\bfetch\(\s*['\"]([^'\"]+)['\"]",
        r"\baxios\.(?:get|post|put|patch|delete)\(\s*['\"]([^'\"]+)['\"]",
        r"\b(?:get|post|put|patch|delete)\s*:\s*['\"]([^'\"]+)['\"]",
        r"\burl\s*:\s*['\"]([^'\"]+)['\"]",
        r"\b(?:href|src|action)\s*=\s*['\"]([^'\"]+)['\"]",
        r"['\"]((?:/|https?://)[A-Za-z0-9_./?&=%:#@!~,+-]{2,220})['\"]",
    )
    for pattern in patterns:
        for match in re.finditer(pattern, text, flags=re.IGNORECASE | re.DOTALL):
            raw = match.group(1).strip()
            if not raw or raw.startswith(("#", "javascript:", "data:", "mailto:", "tel:")):
                continue
            absolute = urljoin(base_url, raw)
            if absolute not in candidates:
                candidates.append(absolute)
            if len(candidates) >= limit:
                return candidates
    return candidates


def classify_endpoint(url: str) -> SurfaceProfile:
    lowered = str(url or "").lower()
    parsed = urlparse(url)
    params = tuple(key for key, _ in parse_qsl(parsed.query, keep_blank_values=True))
    classes: list[str] = []
    hints: list[str] = list(params)
    reasons: list[str] = []
    kind = "endpoint"
    confidence = 0.62

    def add(vuln_class: str, reason: str, score: float = 0.74) -> None:
        nonlocal confidence
        if vuln_class not in classes:
            classes.append(vuln_class)
        if reason not in reasons:
            reasons.append(reason)
        confidence = max(confidence, score)

    if is_static_asset(url):
        return SurfaceProfile(url=url, kind="static", confidence=0.35)
    if any(token in lowered for token in ("/api", "/rest", "/graphql", "swagger", "openapi", "/rpc")):
        kind = "api"
        confidence = max(confidence, 0.75)
        reasons.append("api surface")
    if any(token in lowered for token in ("login", "signin", "auth", "oauth", "session", "token", "jwt")):
        kind = "auth"
        add("AuthN", "authentication surface", 0.82)
    if any(token in lowered for token in ("admin", "manage", "dashboard", "debug", "actuator")):
        kind = "admin"
        add("AuthZ", "privileged surface", 0.82)
    if any(token in lowered for token in ("upload", "import", "avatar", "file")):
        kind = "upload"
        add("Upload", "file upload/import surface", 0.8)
    if any(token in lowered for token in ("redirect", "return", "next=", "callback", "url=", "uri=")):
        add("SSRF/OpenRedirect", "URL or redirect parameter", 0.78)
        for hint in ("url", "uri", "next", "redirect", "return", "callback"):
            if hint in lowered and hint not in hints:
                hints.append(hint)
    if any(token in lowered for token in ("search", "query", "q=", "keyword", "filter")):
        add("XSS", "search/query surface", 0.76)
        add("SQLi", "search/query surface", 0.72)
        if "q" not in hints:
            hints.append("q")
    if any(token in lowered for token in ("id=", "/user/", "/users/", "/account/", "/orders/", "/basket/", "/cart/")):
        add("IDOR", "object identifier surface", 0.78)
        if "id" not in hints:
            hints.append("id")
    if any(token in lowered for token in ("cmd", "command", "ping", "host", "domain", "ip=")):
        add("RCE", "command-like parameter surface", 0.8)
        for hint in ("host", "ip", "cmd", "command"):
            if hint in lowered and hint not in hints:
                hints.append(hint)
    if any(token in lowered for token in ("file=", "path=", "template=", "page=", "view=")):
        add("LFI", "file/path parameter surface", 0.78)
        for hint in ("file", "path", "page"):
            if hint in lowered and hint not in hints:
                hints.append(hint)

    return SurfaceProfile(
        url=url,
        kind=kind,
        vuln_classes=tuple(classes),
        parameter_hints=tuple(dict.fromkeys(hints)),
        confidence=confidence,
        reasons=tuple(reasons),
    )


def endpoint_observations(url: str) -> list[dict[str, Any]]:
    profile = classify_endpoint(url)
    if profile.kind == "static":
        return []
    observations: list[dict[str, Any]] = []
    if profile.kind in {"api", "auth", "admin", "upload"}:
        observations.append({"type": "attack_surface", "value": f"{profile.kind}:{url}", "confidence": profile.confidence})
    for vuln_class in profile.vuln_classes:
        observations.append(
            {
                "type": "candidate_signal",
                "value": f"{vuln_class}:{url}",
                "confidence": max(0.65, profile.confidence - 0.02),
            }
        )
    for parameter in profile.parameter_hints:
        observations.append({"type": "parameter", "value": parameter, "confidence": 0.72})
    return observations


def validation_requests_for_endpoint(url: str, base_url: str, profile: str = "safe") -> list[dict[str, Any]]:
    surface = classify_endpoint(url)
    if surface.kind == "static":
        return []
    requests: list[dict[str, Any]] = []
    allow_active = profile in {"normal", "exploit"}

    if surface.kind == "api":
        requests.append({"method": "GET", "url": url})
    if "AuthN" in surface.vuln_classes:
        requests.append({"method": "GET", "url": url})
    if "AuthZ" in surface.vuln_classes:
        requests.append({"method": "GET", "url": url, "headers": {"X-User": "admin"}})
    if "IDOR" in surface.vuln_classes:
        requests.append({"method": "GET", "url": url, "params": {"id": "1"}})
        requests.append({"method": "GET", "url": url, "params": {"id": "2"}})
    if "XSS" in surface.vuln_classes:
        requests.append({"method": "GET", "url": url, "params": {"q": "SAGE_REFLECT_7x7"}})
    if allow_active and "SQLi" in surface.vuln_classes:
        requests.append({"method": "GET", "url": url, "params": {"q": "' OR '1'='1", "id": "1'"}})
    if allow_active and "SSRF/OpenRedirect" in surface.vuln_classes:
        requests.append({"method": "GET", "url": url, "params": {"url": "http://127.0.0.1:80", "next": "https://example.com/sage"}})
    if allow_active and "LFI" in surface.vuln_classes:
        requests.append({"method": "GET", "url": url, "params": {"file": "../../../../etc/passwd", "path": "../../../../etc/passwd"}})
    if allow_active and "RCE" in surface.vuln_classes:
        requests.append({"method": "GET", "url": url, "params": {"host": "127.0.0.1; echo SAGE_CMD_MARKER"}})
    if surface.kind == "upload":
        requests.append({"method": "GET", "url": url})

    deduped: list[dict[str, Any]] = []
    seen: set[str] = set()
    for request in requests:
        key = repr(sorted(request.items()))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(request)
    return deduped[:6]

