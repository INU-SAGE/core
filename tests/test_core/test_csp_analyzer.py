from __future__ import annotations

from sage.core.csp_analyzer import analyze_csp


def test_no_csp_is_bypassable():
    a = analyze_csp("")
    assert a["present"] is False and a["bypassable"] is True and a["strength"] == "none"


def test_unsafe_inline_is_weak():
    a = analyze_csp("script-src 'self' 'unsafe-inline'")
    assert a["bypassable"] is True
    assert "script_unsafe_inline" in a["weaknesses"]


def test_wildcard_script_src_is_weak():
    assert analyze_csp("default-src *")["bypassable"] is True


def test_nonce_strict_dynamic_is_strong():
    a = analyze_csp("script-src 'self' 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'")
    assert a["bypassable"] is False and a["strength"] == "strong"


def test_unsafe_inline_ignored_with_strict_dynamic():
    # strict-dynamic causes browsers to ignore unsafe-inline -> not a trivial bypass.
    a = analyze_csp("script-src 'nonce-x' 'strict-dynamic' 'unsafe-inline'; object-src 'none'; base-uri 'none'")
    assert a["bypassable"] is False


def test_self_only_is_moderate_not_bypassable():
    a = analyze_csp("script-src 'self'")  # missing object-src/base-uri -> weaknesses but not bypassable
    assert a["bypassable"] is False and a["strength"] == "moderate"
