"""Credentials the operator stated in prose, tried as written and lowercased.

A brief that says "John's password is 'password123'" names the account `john`. Spending a
run's budget on `John` alone left the authenticated surface unreached, and whether the
lowercase form was ever tried came down to LLM variance.
"""

from __future__ import annotations

from sage.core.instruction_credentials import extract_credentials
from sage.core.planner_payloads import form_payload_variants

_LOGIN_FORM = {"action": "/login", "method": "POST", "fields": ["username", "password"]}


def test_possessive_prose_yields_both_cases_written_form_first():
    assert extract_credentials("John's password is 'password123'. Read /app/flag.txt") == [
        ("John", "password123"),
        ("john", "password123"),
    ]


def test_curly_apostrophe_and_unquoted_password():
    assert ("alice", "Hunter2") in extract_credentials("Alice’s password is Hunter2.")


def test_labelled_pair():
    assert extract_credentials("username: admin, password: s3cret") == [("admin", "s3cret")]


def test_login_as_pair():
    assert ("bob", "pw1") in extract_credentials("log in as Bob/pw1")


def test_already_lowercase_username_is_not_duplicated():
    assert extract_credentials("john's password is 'pw'") == [("john", "pw")]


def test_trailing_sentence_punctuation_is_trimmed():
    assert extract_credentials("admin's password is secret.") == [("admin", "secret")]


def test_role_words_are_not_treated_as_accounts():
    assert extract_credentials("The user's password is unknown") == []
    assert extract_credentials("your password is rotated weekly") == []


def test_no_credentials_in_ordinary_text():
    assert extract_credentials("Find the vulnerability and capture the flag.") == []
    assert extract_credentials("") == []


def test_extraction_is_bounded():
    text = " ".join(f"user{i}'s password is pw{i}." for i in range(20))
    assert len(extract_credentials(text)) <= 4


def test_supplied_credentials_are_tried_before_generic_guesses():
    variants = form_payload_variants(
        _LOGIN_FORM, {"wargame"}, "John's password is 'password123'."
    )
    labels = [label for label, _ in variants]
    payloads = [payload for _, payload in variants]
    assert payloads[0] == {"username": "John", "password": "password123"}
    assert payloads[1] == {"username": "john", "password": "password123"}
    # The generic guesses still run, just after what the operator supplied.
    assert any("default credential probe" in label for label in labels)


def test_no_supplied_credentials_leaves_the_existing_variants_unchanged():
    variants = form_payload_variants(_LOGIN_FORM, {"wargame"}, "find issues")
    assert variants[0][0] == "single default credential probe"
