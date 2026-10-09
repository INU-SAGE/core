"""Credentials stated in the operator's own instruction or challenge description.

Authorized wargame and assessment briefs routinely hand over a login in prose — "John's
password is 'password123'". SAGE only reached those credentials when the planning LLM
happened to transcribe them into a form submission, and prose capitalises a personal name
while the account is usually lowercase, so a run could spend its budget on ``John`` and never
try ``john``. Whether the authenticated surface behind the form was reached at all then came
down to LLM variance.

Extracting the pair deterministically, and trying the written form alongside its lowercase
variant, removes that variance from a step everything downstream depends on. Operator text
only: nothing here reads a response or guesses a password that was not supplied.
"""

from __future__ import annotations

import re

# "John's password is 'password123'" / "john's password: password123"
_POSSESSIVE_RE = re.compile(
    r"(?:(?P<determiner>[A-Za-z]+)\s+)?"
    r"\b(?P<user>[A-Za-z][\w.@-]{0,63})['’]s\s+password\s*(?:is|=|:)\s*"
    r"(?P<quote>['\"‘’])?(?P<password>[^\s'\"‘’,;]{1,128})",
    re.IGNORECASE,
)
# "username: admin, password: s3cret" / "user=admin password=s3cret"
_LABELLED_RE = re.compile(
    r"\b(?:username|user|login|account)\s*(?:is|=|:)\s*"
    r"(?P<quote1>['\"])?(?P<user>[\w.@-]{1,64})(?(quote1)['\"])"
    r"[\s,;/]{0,8}(?:and\s+)?"
    r"(?:password|pass|pwd)\s*(?:is|=|:)\s*"
    r"(?P<quote2>['\"])?(?P<password>[^\s'\",;]{1,128})",
    re.IGNORECASE,
)
# "log in as admin / s3cret" or "credentials admin:s3cret"
_PAIR_RE = re.compile(
    r"\b(?:log\s*in|login|sign\s*in|authenticate|credentials?)\s*"
    r"(?:as|with|are|is|:)?\s*"
    r"(?P<quote>['\"])?(?P<user>[\w.@-]{1,64})(?(quote)['\"])\s*[:/]\s*"
    r"(?P<quote2>['\"])?(?P<password>[^\s'\",;]{1,128})",
    re.IGNORECASE,
)

# Words that are a role or a placeholder in the sentence rather than an account name.
_NOT_A_USERNAME = frozenset({
    "the", "a", "an", "your", "his", "her", "their", "its", "users",
    "everyone", "anyone", "someone", "default", "each", "this", "that",
})
# A determiner in front turns the following word into a role rather than an account: "the
# user's password" describes whoever is logged in, while "john's password" names an account.
_DETERMINERS = frozenset({
    "the", "a", "an", "your", "my", "his", "her", "their", "its", "our",
    "every", "each", "this", "that", "any", "some", "no", "another",
})
_MAX_PAIRS = 4


def extract_credentials(*texts: str) -> list[tuple[str, str]]:
    """Return ``(username, password)`` pairs stated in *texts*, written form first.

    Each username also yields its lowercase variant, because prose capitalises a name at a
    sentence start or as a proper noun while the account behind it usually is not capitalised.
    Order is preserved and duplicates are dropped, so the operator's exact wording is tried
    before any variation of it.
    """
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(user: str, password: str) -> None:
        user = (user or "").strip()
        password = (password or "").strip().rstrip(".,;:!?")
        if not user or not password or user.lower() in _NOT_A_USERNAME:
            return
        for candidate in (user, user.lower()):
            key = (candidate, password)
            if key in seen:
                continue
            seen.add(key)
            pairs.append(key)

    for text in texts:
        if not text:
            continue
        for pattern in (_POSSESSIVE_RE, _LABELLED_RE, _PAIR_RE):
            for match in pattern.finditer(text):
                determiner = (match.groupdict().get("determiner") or "").lower()
                if determiner in _DETERMINERS:
                    continue
                add(match.group("user"), match.group("password"))
                if len(pairs) >= _MAX_PAIRS:
                    return pairs[:_MAX_PAIRS]
    return pairs[:_MAX_PAIRS]
