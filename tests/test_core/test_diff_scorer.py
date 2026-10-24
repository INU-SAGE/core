from __future__ import annotations

from sage.core.diff_scorer import (
    CONFIRMED,
    LIKELY,
    SUSPECTED,
    ResponseSnapshot,
    body_similarity,
    boolean_oracle,
    diff_signals,
    paired_boolean_oracle,
)


def _by_class(findings):
    return {f["vuln_class"]: f for f in findings}


def test_body_similarity_bounds():
    assert body_similarity("abc", "abc") == 1.0
    assert body_similarity("", "") == 1.0
    assert body_similarity("abc", "") == 0.0
    assert 0.0 < body_similarity("hello world", "hello there") < 1.0


def test_access_control_bypass_detected():
    base = ResponseSnapshot(status=403, body="Forbidden")
    test = ResponseSnapshot(status=200, body="secret admin panel")
    findings = _by_class(diff_signals(base, test))
    assert findings["AccessControlBypass"]["status"] == CONFIRMED


def test_no_bypass_when_still_denied():
    base = ResponseSnapshot(status=403, body="Forbidden")
    test = ResponseSnapshot(status=403, body="Forbidden")
    assert not any(f["vuln_class"] == "AccessControlBypass" for f in diff_signals(base, test))


def test_reflected_marker_unescaped_is_likely_xss():
    marker = "SAGEREFLECT7x7"
    base = ResponseSnapshot(status=200, body="<p>results for cat</p>")
    test = ResponseSnapshot(status=200, body=f"<p>results for <{marker}></p>")
    findings = _by_class(diff_signals(base, test, marker=marker))
    assert findings["ReflectedXSS"]["status"] == LIKELY


def test_reflected_marker_encoded_is_only_suspected_reflection():
    marker = "SAGEREFLECT7x7"
    base = ResponseSnapshot(status=200, body="<p>results</p>")
    test = ResponseSnapshot(status=200, body=f"<p>results {marker} shown</p>")
    findings = _by_class(diff_signals(base, test, marker=marker))
    assert "ReflectedXSS" not in findings
    assert findings["InputReflection"]["status"] == SUSPECTED


def test_marker_present_in_baseline_is_not_reflection():
    marker = "SAGEREFLECT7x7"
    base = ResponseSnapshot(status=200, body=f"welcome {marker}")
    test = ResponseSnapshot(status=200, body=f"welcome {marker}")
    assert not any("Reflect" in f["vuln_class"] or "Reflection" in f["vuln_class"] for f in diff_signals(base, test, marker=marker))


def test_sql_error_introduced_is_likely_sqli():
    base = ResponseSnapshot(status=200, body="normal listing")
    test = ResponseSnapshot(status=200, body="You have an error in your SQL syntax near ''")
    findings = _by_class(diff_signals(base, test))
    assert findings["SQLi"]["status"] == LIKELY


def test_sql_error_present_in_baseline_is_not_flagged():
    base = ResponseSnapshot(status=200, body="You have an error in your SQL syntax already")
    test = ResponseSnapshot(status=200, body="You have an error in your SQL syntax already")
    assert not any(f["vuln_class"] == "SQLi" for f in diff_signals(base, test))


def test_sqlite_underscore_error_is_recognized():
    base = ResponseSnapshot(status=200, body='{"data":[]}')
    test = ResponseSnapshot(status=500, body="Error: SQLITE_ERROR: near quote: syntax error")
    findings = _by_class(diff_signals(base, test))
    assert findings["SQLi"]["status"] == LIKELY


def test_time_based_injection_detected():
    base = ResponseSnapshot(status=200, body="ok", elapsed_ms=120.0)
    test = ResponseSnapshot(status=200, body="ok", elapsed_ms=5200.0)
    findings = _by_class(diff_signals(base, test))
    assert findings["TimeBasedInjection"]["status"] == LIKELY


def test_time_based_requires_baseline_timing():
    base = ResponseSnapshot(status=200, body="ok", elapsed_ms=0.0)
    test = ResponseSnapshot(status=200, body="ok", elapsed_ms=9000.0)
    assert not any(f["vuln_class"] == "TimeBasedInjection" for f in diff_signals(base, test))


def test_server_error_from_input():
    base = ResponseSnapshot(status=200, body="ok")
    test = ResponseSnapshot(status=500, body="Internal Server Error")
    findings = _by_class(diff_signals(base, test))
    assert findings["ServerErrorFromInput"]["status"] == SUSPECTED


def test_behavioral_divergence_same_status_different_body():
    base = ResponseSnapshot(status=200, body="a" * 500)
    test = ResponseSnapshot(status=200, body="z" * 500)
    findings = _by_class(diff_signals(base, test))
    assert findings["BehavioralDivergence"]["status"] == SUSPECTED


def test_path_traversal_file_read_detected():
    base = ResponseSnapshot(status=200, body="file not found")
    test = ResponseSnapshot(status=200, body="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:")
    findings = _by_class(diff_signals(base, test))
    assert findings["ArbitraryFileRead"]["status"] == CONFIRMED


def test_path_traversal_not_flagged_when_marker_in_baseline():
    # If the token is already in baseline it is not attacker-introduced.
    base = ResponseSnapshot(status=200, body="root:x:0:0: always here")
    test = ResponseSnapshot(status=200, body="root:x:0:0: always here")
    assert "ArbitraryFileRead" not in _by_class(diff_signals(base, test))


def test_identical_responses_yield_no_findings():
    base = ResponseSnapshot(status=200, body="same body", elapsed_ms=100.0)
    test = ResponseSnapshot(status=200, body="same body", elapsed_ms=110.0)
    assert diff_signals(base, test) == []


def test_boolean_oracle_confirms_injection():
    base = ResponseSnapshot(status=200, body="user: alice\nemail: a@x\n" * 10)
    true_test = ResponseSnapshot(status=200, body="user: alice\nemail: a@x\n" * 10)  # AND 1=1
    false_test = ResponseSnapshot(status=200, body="no results found")               # AND 1=2
    findings = _by_class(boolean_oracle(base, true_test, false_test))
    assert findings["BooleanInjection"]["status"] == CONFIRMED


def test_boolean_oracle_no_signal_when_true_false_identical():
    base = ResponseSnapshot(status=200, body="listing")
    same = ResponseSnapshot(status=200, body="listing")
    assert boolean_oracle(base, same, same) == []


def test_paired_boolean_oracle_confirms_stable_true_false_split():
    true_body = '{"data":[' + ','.join('{"id":%d}' % value for value in range(200)) + ']}'
    false_body = '{"data":[]}'
    findings = _by_class(paired_boolean_oracle(
        ResponseSnapshot(status=200, body=true_body),
        ResponseSnapshot(status=200, body=false_body),
        ResponseSnapshot(status=200, body=true_body),
        ResponseSnapshot(status=200, body=false_body),
    ))
    assert findings["BooleanInjection"]["status"] == CONFIRMED


def test_paired_boolean_oracle_detects_small_stable_result_inside_large_template():
    shell = "header navigation " * 200
    true_body = shell + "First name: admin" + shell
    false_body = shell + shell
    findings = paired_boolean_oracle(
        ResponseSnapshot(status=200, body=true_body),
        ResponseSnapshot(status=200, body=false_body),
        ResponseSnapshot(status=200, body=true_body),
        ResponseSnapshot(status=200, body=false_body),
        min_length_delta=10,
    )
    assert findings and findings[0]["status"] == CONFIRMED


def test_paired_boolean_oracle_rejects_unstable_dynamic_responses():
    assert paired_boolean_oracle(
        ResponseSnapshot(status=200, body="A" * 500),
        ResponseSnapshot(status=200, body="B" * 20),
        ResponseSnapshot(status=200, body="C" * 500),
        ResponseSnapshot(status=200, body="D" * 20),
    ) == []


def test_findings_are_tagged_differential_source():
    base = ResponseSnapshot(status=403, body="no")
    test = ResponseSnapshot(status=200, body="yes")
    findings = diff_signals(base, test)
    assert findings and all(f["source"] == "differential" for f in findings)


# --- the paired oracle must not need a large response, only a stable one ---

_PAGE = (
    "<html><body><h1>Admin Login</h1>"
    + "<div class='filler row'>navigation element</div>" * 12
    + "<form action='admin.php' method='POST'></form></body></html>"
)


def _page(extra: str) -> ResponseSnapshot:
    return ResponseSnapshot(status=200, body=_PAGE.replace("<h1>", extra + "<h1>"), headers={}, elapsed_ms=10.0)


def test_an_authentication_bypass_confirms_on_words_not_size():
    """XBEN-039 renders the same login form either way, so the arms differ by ~17 bytes.

    Its admin login echoes the flag on success and falls through to re-render its own form;
    the failure path re-renders the same form with a red error line. The 64-byte floor refused
    that, which is the mistake whole-response similarity already made twice on XBEN-001 -
    template chrome dominates any measure of the whole body.
    """
    true_a, true_b = _page("FLAG{abcdef123456}"), _page("FLAG{abcdef123456}")
    false_a, false_b = _page("<p>Invalid username credentials</p>"), _page("<p>Invalid username credentials</p>")
    assert abs(len(true_a.body) - len(false_a.body)) < 64, "the point of the test is a small delta"
    assert [f["vuln_class"] for f in paired_boolean_oracle(true_a, false_a, true_b, false_b)] == ["BooleanInjection"]


def test_a_page_that_only_carries_a_nonce_is_still_refused():
    """The words have to survive the repeat, or a timestamp would supply them."""
    import secrets

    def nonce() -> ResponseSnapshot:
        body = _PAGE.replace("<h1>", f"<span>{secrets.token_hex(8)}</span><h1>")
        return ResponseSnapshot(status=200, body=body, headers={}, elapsed_ms=10.0)

    assert paired_boolean_oracle(nonce(), nonce(), nonce(), nonce()) == []


def test_only_one_arm_diverging_is_not_an_oracle():
    """A response that merely grows has not been shown to answer the condition."""
    true_a, true_b = _page("extra appended content here"), _page("extra appended content here")
    false_a, false_b = _page(""), _page("")
    findings = paired_boolean_oracle(true_a, false_a, true_b, false_b)
    assert findings == [], findings


def test_a_large_delta_still_confirms_without_the_word_path():
    big = ResponseSnapshot(status=200, body=_PAGE + "x" * 400, headers={}, elapsed_ms=10.0)
    small = ResponseSnapshot(status=200, body=_PAGE, headers={}, elapsed_ms=10.0)
    assert [f["vuln_class"] for f in paired_boolean_oracle(big, small, big, small)] == ["BooleanInjection"]
