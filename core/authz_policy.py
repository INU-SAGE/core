"""Conservative eligibility rules for access-control replay.

An identical authenticated/anonymous response proves missing authorization only when the
resource was expected to be private. Public documents, static assets, API documentation and
SPA history fallbacks must never become BrokenAccessControl findings merely because both
identities receive HTTP 200.
"""

from __future__ import annotations

from urllib.parse import urlparse


_PUBLIC_SUFFIXES = (
    ".css", ".js", ".mjs", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".woff", ".woff2", ".ttf", ".xml", ".txt",
)
_PUBLIC_PATH_PREFIXES = (
    "/assets/", "/static/", "/public/", "/swagger", "/api-docs", "/docs/",
    "/.well-known/", "/ftp/",
)
_PUBLIC_EXACT_PATHS = {"/", "/robots.txt", "/sitemap.xml", "/favicon.ico", "/ftp"}
_PRIVATE_TOKENS = (
    "account", "address", "admin", "basket", "billing", "cart", "checkout",
    "customer", "dashboard", "delivery", "history", "invoice", "me", "order",
    "payment", "private", "profile", "settings", "subscription", "user",
)
_AUTH_FLOW_TOKENS = ("login", "logout", "signin", "signout", "register", "signup", "oauth")


def is_public_resource(url: str) -> bool:
    path = (urlparse(str(url or "")).path or "/").lower()
    return (
        path in _PUBLIC_EXACT_PATHS
        or path.endswith(_PUBLIC_SUFFIXES)
        or any(path.startswith(prefix) for prefix in _PUBLIC_PATH_PREFIXES)
    )


def is_auth_flow(url: str) -> bool:
    path = (urlparse(str(url or "")).path or "/").lower()
    return any(token in path for token in _AUTH_FLOW_TOKENS)


def authz_target_eligible(
    url: str,
    *,
    method: str = "GET",
    expected_private: bool = False,
    has_identifier: bool = False,
) -> bool:
    if is_public_resource(url) or is_auth_flow(url):
        return False
    path = (urlparse(str(url or "")).path or "/").lower()
    segments = [segment for segment in path.split("/") if segment]
    semantic_private = any(
        segment == token or segment.startswith(token) or segment.endswith(token)
        for segment in segments
        for token in _PRIVATE_TOKENS
    )
    return bool(expected_private or has_identifier or semantic_private)


def is_probable_spa_document(snapshot: object | None) -> bool:
    if snapshot is None:
        return False
    headers = getattr(snapshot, "headers", {}) or {}
    content_type = str(headers.get("content-type", headers.get("Content-Type", ""))).lower()
    body = str(getattr(snapshot, "body", "") or "").lower()
    if "html" not in content_type and "<!doctype html" not in body and "<html" not in body:
        return False
    return (
        "<script" in body
        and any(marker in body for marker in ("<app-root", "id=\"root\"", "id='root'", "data-reactroot", "ng-version"))
    )
