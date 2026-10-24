"""A named button is a form field, because the browser submits it.

The parser collected `input`, `textarea` and `select`. A browser also submits the clicked
button's name and value, and a handler guarding on `isset($_POST['submit'])` is one of the most
common shapes in PHP. Leaving the button out meant that guard could never be satisfied, so
nothing reached the statement behind it.

The lab that showed it: its contact handler is

    if (isset($_POST['submit'])) { ... "AND name = '$name'" ... }
    else { header("Location: index.html"); }

and its submit control is `<button name="submit">`. Every probe against that form measured the
same 73KB landing page for every payload, because every request was redirected before any query
ran - a reflection oracle, a boolean oracle and a timing oracle all see one unchanging response.
"""

from __future__ import annotations

from sage.core.form_idor import _parse as parse_idor_form
from sage.execution._shared import ObservationHTMLParser

_CONTACT_FORM = (
    '<form action="send.php" method="POST">'
    '<input type="text" name="fullname">'
    '<input type="email" name="email">'
    '<textarea name="message"></textarea>'
    '<button name="submit" class="styled">Send</button>'
    '<button class="styled">Cancel</button>'
    "</form>"
)


def test_the_observation_parser_collects_a_named_button():
    parser = ObservationHTMLParser()
    parser.feed(_CONTACT_FORM)
    assert parser.forms[0]["fields"] == ["fullname", "email", "message", "submit"]


def test_an_unnamed_button_is_not_a_field():
    """Nothing is submitted for it, so it would only pad the body."""
    parser = ObservationHTMLParser()
    parser.feed('<form method="POST"><button class="x">Cancel</button></form>')
    assert parser.forms[0]["fields"] == []


def test_a_named_button_is_not_mistaken_for_a_file_field():
    parser = ObservationHTMLParser()
    parser.feed(_CONTACT_FORM)
    assert parser.forms[0]["file_fields"] == []


def test_the_idor_parser_collects_it_too():
    """Both parsers had the same omission; a login that submits through a button needs it."""
    forms = parse_idor_form(
        '<form action="/login" method="POST">'
        '<input name="username"><input type="password" name="password">'
        '<button name="submit">Log in</button></form>'
    ).forms
    assert sorted(forms[0].fields) == ["password", "submit", "username"]
