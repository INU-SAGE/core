"""Created: 2026-09-22 KST.
Purpose: verify deterministic form/session IDOR confirmation with two isolated identities.
Input/Output: an in-memory form application; asserts a cross-user marker produces IDOR evidence.
Dependencies: core.form_idor and Python standard library.
"""

from __future__ import annotations

from sage.core.form_idor import find_form_idor


class _Session:
    def __init__(self) -> None:
        self.user = ""


def test_form_idor_confirms_cross_user_private_object() -> None:
    users: set[str] = set()
    drafts: dict[int, tuple[str, str]] = {}

    def page(body: str, url: str, status: int = 200, headers: dict[str, str] | None = None):
        return status, body, url, headers or {}

    def request(session: _Session, method: str, url: str, data: dict[str, str] | None):
        path = url.removeprefix("http://target.test")
        if method == "GET" and path == "/register":
            return page('<form action="/register" method="post"><input name="username"><input name="password"><input name="confirm_password"></form>', url)
        if method == "POST" and path == "/register":
            users.add(str(data["username"]))
            return page("", url, 302, {"Location": "/login"})
        if method == "GET" and path == "/login":
            return page('<form action="/login" method="post"><input name="username"><input name="password"></form>', url)
        if method == "POST" and path == "/login" and str(data["username"]) in users:
            session.user = str(data["username"])
            return page("", url, 302, {"Location": f"/u/{session.user}"})
        if method == "GET" and path.startswith("/u/"):
            links = '<a href="/create_draft">create</a>' + ''.join(
                f'<a href="/edit_draft/{draft_id}">draft</a>' for draft_id, (owner, _) in drafts.items() if owner == session.user
            )
            return page(links, url)
        if method == "GET" and path == "/create_draft":
            return page('<form action="/create_draft" method="post"><input name="title"><textarea name="content"></textarea></form>', url)
        if method == "POST" and path == "/create_draft":
            draft_id = len(drafts) + 1
            drafts[draft_id] = (session.user, str(data["content"]))
            return page("", url, 302, {"Location": f"/u/{session.user}"})
        if method == "GET" and path.startswith("/edit_draft/"):
            draft_id = int(path.rsplit("/", 1)[1])
            return page(drafts[draft_id][1], url)  # intentionally vulnerable: no owner check
        return page("not found", url, 404)

    finding, identities = find_form_idor(request, _Session, lambda session: {"sid": session.user}, "http://target.test")

    assert finding and finding["vuln_class"] == "IDOR"
    assert finding["status"] == "confirmed"
    assert [identity["name"] for identity in identities] == ["auto_idor_a", "auto_idor_b"]
