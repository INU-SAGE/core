"""JWT inspection: alg:none is a confirmed authentication-bypass signal."""

from __future__ import annotations

import base64
import json

from sage.core.confirmation import confirm_findings
from sage.core.jwt_analyzer import analyze_jwts
from sage.memory.evidence_store import EvidenceStore


def _b64(obj):
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()


def _jwt(header, payload, sig="sig"):
    return f"{_b64(header)}.{_b64(payload)}.{sig}"


def _vals(text):
    return {o["value"] for o in analyze_jwts(text)}


def test_alg_none_token_flagged():
    token = _jwt({"alg": "none", "typ": "JWT"}, {"sub": "1", "exp": 9999999999}, sig="")
    vals = _vals(f"Set-Cookie: session={token}; HttpOnly")
    assert "jwt_alg_none" in vals
    assert "jwt_detected" in vals


def test_signed_token_not_flagged_alg_none():
    token = _jwt({"alg": "HS256", "typ": "JWT"}, {"sub": "1", "exp": 9999999999})
    vals = _vals(f'{{"access_token":"{token}"}}')
    assert "jwt_detected" in vals
    assert "jwt_alg_none" not in vals


def test_missing_expiry_and_sensitive_claims_are_informational():
    token = _jwt({"alg": "HS256"}, {"sub": "1", "role": "admin"})  # no exp, has role
    vals = _vals(token)
    assert "jwt_no_expiration" in vals
    assert "jwt_sensitive_claims" in vals
    assert "jwt_alg_none" not in vals  # still signed


def test_non_jwt_eyj_string_ignored():
    # A base64 blob that decodes but is not a JWT header (no "alg") must not be treated as one.
    fake = base64.urlsafe_b64encode(b'{"hello":"world"}').rstrip(b"=").decode() + ".x.y"
    assert analyze_jwts(fake) == []
    assert analyze_jwts("just some text eyJnope") == []


def test_alg_none_surfaces_confirmed_finding():
    token = _jwt({"alg": "none"}, {"sub": "1"}, sig="")
    obs = analyze_jwts(f"Authorization: Bearer {token}")
    ev = EvidenceStore()
    ev.add(step={"tool": "http_request", "target": "http://t/login", "params": {}},
           result={"observations": obs}, observations=obs)
    findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
    assert findings["JWTAlgNone"]["status"] == "confirmed"
    assert findings["JWTAlgNone"]["severity"] == "high"
