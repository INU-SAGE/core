"""Deterministic broken-access-control signals from a single anonymous response.

The class axis of the authz gap: most of SAGE's probes test injection, not authorization. A
common, credential-free authz signal is a privileged/management surface that answers an
unauthenticated request with real content instead of a login gate or 401/403. This is a
suspected-tier signal — proving it is a violation needs to know the resource is meant to be
protected — but it correctly stays silent on a login-gated admin panel (a hidden-but-protected
surface, like the /mng/* pages this was calibrated against).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

from sage.core.robots_ingest import is_sensitive_path

# Markers that mean the response is a login gate (i.e. the surface IS protected) -> not a finding.
_LOGIN_GATE_MARKERS = (
    'type="password"',
    "type='password'",
    'name="userpw"',
    "name='userpw'",
    "j_password",
    '"password"',
    "login-form",
)


# Static assets are never "sensitive endpoints" even when their name contains a hint
# (e.g. sb-admin-2.js matches "admin"); excluding them avoids that false positive.
_STATIC_ASSET_SUFFIXES = (
    ".js", ".mjs", ".css", ".map", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico",
    ".webp", ".woff", ".woff2", ".ttf", ".eot", ".pdf", ".mp4", ".webm",
)


def anonymous_access_signal(
    url: str, status: int, body: str, content_type: str = ""
) -> dict[str, Any] | None:
    """Return a broken-access-control observation if a sensitive path answered anonymously with
    content and no login gate; otherwise ``None`` (properly gated / not sensitive / empty)."""
    path = urlparse(url or "").path
    if path.lower().endswith(_STATIC_ASSET_SUFFIXES):
        return None
    if not is_sensitive_path(path):
        return None
    try:
        code = int(status)
    except (TypeError, ValueError):
        return None
    if not 200 <= code < 300:
        return None

    body = body or ""
    lowered = body.lower()
    # A login gate means the surface is protected — never flag it.
    if any(marker in lowered for marker in _LOGIN_GATE_MARKERS):
        return None

    stripped = body.strip()
    ct = (content_type or "").lower()
    is_data = "json" in ct or (stripped[:1] in "{[")
    if is_data:
        if len(stripped) < 2:
            return None
        return {
            "type": "vuln",
            "value": "unauthenticated_sensitive_api",
            "confidence": 0.72,
            "source": "access_control",
        }
    # HTML/other: require non-trivial content so an empty stub is not flagged.
    if len(stripped) < 300:
        return None
    return {
        "type": "vuln",
        "value": "unauthenticated_sensitive_endpoint",
        "confidence": 0.55,
        "source": "access_control",
    }
