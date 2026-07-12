from __future__ import annotations

from sage.core import probe_scorer as ps


def test_open_redirect_confirmed_for_marker_host():
    f = ps.open_redirect_signal(302, ps.OPEN_REDIRECT_MARKER)
    assert f and f["vuln_class"] == "OpenRedirect" and f["status"] == "confirmed"


def test_open_redirect_protocol_relative():
    f = ps.open_redirect_signal(302, "//sage-redirect-check.example/x")
    assert f and f["vuln_class"] == "OpenRedirect"


def test_open_redirect_ignores_same_site_and_non_3xx():
    assert ps.open_redirect_signal(302, "https://legit.local/home") is None
    assert ps.open_redirect_signal(200, ps.OPEN_REDIRECT_MARKER) is None


def test_cors_reflection_with_credentials_is_high_confidence():
    f = ps.cors_signal(ps.CORS_ORIGIN, ps.CORS_ORIGIN, "true")
    assert f["vuln_class"] == "CORSMisconfiguration" and f["confidence"] >= 0.9


def test_cors_reflection_without_credentials_still_confirmed():
    f = ps.cors_signal(ps.CORS_ORIGIN, ps.CORS_ORIGIN, "")
    assert f["status"] == "confirmed" and "acac_true" not in f["signals"]


def test_cors_wildcard_with_credentials_is_likely():
    f = ps.cors_signal(ps.CORS_ORIGIN, "*", "true")
    assert f["vuln_class"] == "CORSMisconfiguration" and f["status"] == "likely"


def test_cors_no_finding_for_normal_response():
    assert ps.cors_signal(ps.CORS_ORIGIN, "https://real.site", "") is None
    assert ps.cors_signal(ps.CORS_ORIGIN, "", "") is None


def test_crlf_detects_injected_header_case_insensitive():
    assert ps.crlf_signal({"x-sage-crlf": "injected"})["vuln_class"] == "CRLFInjection"
    assert ps.crlf_signal({"Content-Type": "text/html"}) is None


def test_host_header_reflected_in_body_or_location():
    body = f'<a href="http://{ps.HOST_HEADER_MARKER}/reset">reset</a>'
    assert ps.host_header_signal(body, "")["vuln_class"] == "HostHeaderInjection"
    assert ps.host_header_signal("", f"https://{ps.HOST_HEADER_MARKER}/x")["vuln_class"] == "HostHeaderInjection"


def test_host_header_no_finding_when_not_reflected():
    assert ps.host_header_signal("normal page with real.host", "https://real.host/") is None


def test_misconfig_probe_params_requires_query():
    p = ps.misconfig_probe_params("http://t/go?next=/x")
    assert p["param"] == "next"
    assert "host_header" in p["checks"]
    assert ps.misconfig_probe_params("http://t/about") is None
