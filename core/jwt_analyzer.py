"""Deterministic JSON Web Token inspection.

A business-logic class SAGE's injection probes never touch: JWTs handed out by the app can be
inspected without any credentials. The strongest deterministic signal is ``alg:none`` — a token
the server issued with no signature, which almost always means forged tokens are accepted (full
authentication bypass). Missing expiry and sensitive claims are recorded as informational
signals that guide later authz testing. Pure and deterministic: decode the header/payload, read
the fields, no network.
"""

from __future__ import annotations

import base64
import json
import re
from typing import Any

# header.payload(.signature?) — a JWT header always base64url-encodes ``{"`` -> ``eyJ``.
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?:\.[A-Za-z0-9_-]*)?")
_SENSITIVE_CLAIMS = ("role", "roles", "is_admin", "isadmin", "admin", "authorities", "scope", "grant")


def _b64url_json(segment: str) -> Any:
    padding = "=" * (-len(segment) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(segment + padding))
    except Exception:
        return None


def analyze_jwts(text: str, *, max_tokens: int = 8) -> list[dict[str, Any]]:
    """Find JWTs in ``text`` (response headers/body) and emit deterministic observations."""
    observations: list[dict[str, Any]] = []
    seen: set[str] = set()
    for token in _JWT_RE.findall(text or ""):
        if token in seen or len(seen) >= max_tokens:
            continue
        seen.add(token)
        parts = token.split(".")
        header = _b64url_json(parts[0])
        if not isinstance(header, dict) or "alg" not in header:
            continue  # not actually a JWT header
        payload = _b64url_json(parts[1]) if len(parts) > 1 else None
        observations.append({"type": "api_finding", "value": "jwt_detected", "confidence": 0.8})

        alg = str(header.get("alg", "")).strip().lower()
        signature = parts[2] if len(parts) > 2 else ""
        if alg in ("none", "") or (alg == "none" and not signature):
            observations.append({"type": "vuln", "value": "jwt_alg_none", "confidence": 0.9})

        if isinstance(payload, dict):
            if "exp" not in payload:
                observations.append({"type": "api_finding", "value": "jwt_no_expiration", "confidence": 0.7})
            if any(claim in payload for claim in _SENSITIVE_CLAIMS):
                observations.append({"type": "api_finding", "value": "jwt_sensitive_claims", "confidence": 0.7})
    return observations
