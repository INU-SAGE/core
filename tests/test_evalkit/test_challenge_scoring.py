from __future__ import annotations

from sage.evalkit.challenge_scoring import score_challenges
from sage.evalkit.juice_shop_challenges import CHALLENGE_MAP

_ROWS = [
    {"key": "registerAdminChallenge", "name": "Admin Registration", "category": "Improper Input Validation"},
    {"key": "reflectedXssChallenge", "name": "Reflected XSS", "category": "XSS"},
    {"key": "csrfChallenge", "name": "CSRF", "category": "Broken Access Control"},
]


def test_solved_challenge_matches_confirmed_finding_by_class_and_surface():
    findings = [{"vuln_class": "MassAssignment", "status": "confirmed"}]
    candidates = [{"vuln_class": "MassAssignment", "surface": "http://x/api/Users", "target": "http://x"}]
    result = score_challenges(findings, candidates, "http://x", CHALLENGE_MAP, _ROWS)
    keys = {row["key"] for row in result["solved"]}
    assert "registerAdminChallenge" in keys


def test_unconfirmed_in_scope_challenge_is_unsolved_not_solved():
    result = score_challenges([], [], "http://x", CHALLENGE_MAP, _ROWS)
    solved_keys = {row["key"] for row in result["solved"]}
    unsolved_keys = {row["key"] for row in result["unsolved"]}
    assert "reflectedXssChallenge" not in solved_keys
    assert "reflectedXssChallenge" in unsolved_keys


def test_out_of_scope_challenge_is_reported_with_a_reason():
    result = score_challenges([], [], "http://x", CHALLENGE_MAP, _ROWS)
    out_of_scope = {row["key"]: row["reason"] for row in result["out_of_scope"]}
    assert "csrfChallenge" in out_of_scope
    assert out_of_scope["csrfChallenge"]


def test_empty_match_pattern_never_auto_credits_sibling_challenges():
    # Two challenges share a sage_class with no distinguishing `match` pattern (like the real
    # ReflectedXSS/SensitiveFileExposure entries in CHALLENGE_MAP). One confirmed finding of
    # that class must not silently solve both — that would be a false positive.
    rows = [
        {"key": "chalA", "name": "A", "category": "XSS"},
        {"key": "chalB", "name": "B", "category": "XSS"},
    ]
    class _M:
        def __init__(self, in_scope, sage_class=None, match=None, reason=""):
            self.in_scope, self.sage_class, self.match, self.reason = in_scope, sage_class, match, reason

    challenge_map = {"chalA": _M(True, "ReflectedXSS", ""), "chalB": _M(True, "ReflectedXSS", "")}
    findings = [{"vuln_class": "ReflectedXSS", "status": "confirmed"}]
    candidates = [{"vuln_class": "ReflectedXSS", "surface": "http://x/search", "target": "http://x"}]
    result = score_challenges(findings, candidates, "http://x", challenge_map, rows)
    assert result["solved"] == []
    assert {row["key"] for row in result["unsolved"]} == {"chalA", "chalB"}


def test_surface_pattern_must_match_when_specified():
    findings = [{"vuln_class": "MassAssignment", "status": "confirmed"}]
    candidates = [{"vuln_class": "MassAssignment", "surface": "http://x/rest/basket", "target": "http://x"}]
    result = score_challenges(findings, candidates, "http://x", CHALLENGE_MAP, _ROWS)
    solved_keys = {row["key"] for row in result["solved"]}
    assert "registerAdminChallenge" not in solved_keys
