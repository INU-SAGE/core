from __future__ import annotations

from sage.core.authz_scorer import score_access
from sage.core.diff_scorer import ResponseSnapshot as R
from sage.core.identity import Identity, identities_from_config


def _classes(findings):
    return {f["vuln_class"] for f in findings}


def test_identities_from_config_skips_credential_less_and_reserved():
    ids = identities_from_config([
        {"name": "alice", "cookies": {"sid": "a"}},
        {"name": "bob", "headers": {"Authorization": "Bearer x"}},
        {"name": "nocreds"},
        {"name": "anonymous", "cookies": {"x": "1"}},
        {"name": "alice", "cookies": {"sid": "dup"}},
    ])
    assert [i.name for i in ids] == ["alice", "bob"]
    assert ids[0].is_anonymous is False


def test_missing_auth_when_anonymous_matches_authenticated():
    findings = score_access(
        {"alice": R(200, "dashboard " * 50), "anonymous": R(200, "dashboard " * 50)},
        has_id_param=False,
    )
    assert _classes(findings) == {"BrokenAccessControl"}


def test_no_missing_auth_when_not_eligible_even_if_anon_matches():
    # A public catalog item (has an id, but that alone isn't evidence it should be private)
    # must not be flagged just because authed and anon happen to see the same public content.
    findings = score_access(
        {"alice": R(200, "widget 1 " * 50), "anonymous": R(200, "widget 1 " * 50)},
        has_id_param=True,
        missing_auth_eligible=False,
    )
    assert findings == []


def test_no_missing_auth_when_anonymous_denied():
    findings = score_access(
        {"alice": R(200, "dashboard " * 50), "anonymous": R(403, "denied")},
        has_id_param=False,
    )
    assert findings == []


def test_idor_when_two_users_share_protected_object():
    findings = score_access(
        {"alice": R(200, "doc7 " * 50), "bob": R(200, "doc7 " * 50), "anonymous": R(403, "no")},
        has_id_param=True,
    )
    assert _classes(findings) == {"IDOR"}


def test_idor_canonicalizes_dynamic_json_and_records_field_level_proof():
    headers = {"Content-Type": "application/json"}
    findings = score_access(
        {
            "alice": R(200, '{"order":{"id":7,"email":"owner@example.test"},"timestamp":"one"}', headers),
            "bob": R(200, '{"timestamp":"two","order":{"email":"owner@example.test","id":7}}', headers),
            "anonymous": R(403, '{"error":"denied"}', headers),
        },
        has_id_param=True,
    )
    finding = next(item for item in findings if item["vuln_class"] == "IDOR")
    assert finding["proof"]["left_canonical_sha256"] == finding["proof"]["right_canonical_sha256"]
    assert "order.email" in finding["proof"]["structural_diff"]["matching_sensitive_paths"]
    assert "owner@example.test" not in str(finding["proof"])


def test_no_idor_when_users_see_different_content():
    findings = score_access(
        {"alice": R(200, "alice data " * 50), "bob": R(200, "bob data " * 50), "anonymous": R(403, "no")},
        has_id_param=True,
    )
    assert "IDOR" not in _classes(findings)


def test_no_idor_without_id_param_even_if_similar():
    # Same content for all users but no object id -> not object-level authz (avoid FP).
    findings = score_access(
        {"alice": R(200, "same " * 50), "bob": R(200, "same " * 50), "anonymous": R(403, "no")},
        has_id_param=False,
    )
    assert "IDOR" not in _classes(findings)
