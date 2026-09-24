"""Created: 2026-09-24 16:45 KST.

Purpose: Check bounded, control-backed unsigned JWT role replay.
Input: in-memory fake scoped HTTP responses; no network or credentials.
Output: assertions for confirmed role change and flag evidence.
Dependencies: pytest, sage.execution.jwt_replay.
"""

from dataclasses import dataclass

from sage.execution.jwt_replay import _decode, _encode, replay_unsigned_jwt


@dataclass
class Response:
    text: str
    status_code: int = 200


def test_unsigned_jwt_replay_requires_control_and_follows_new_proof_link():
    token = f'{_encode({"alg": "none", "typ": "JWT"})}.{_encode({"role": "user"})}.'
    calls = []

    def scoped_get(url, headers):
        calls.append((url, headers))
        role = _decode(headers["Cookie"].split(".")[1])["role"]
        if url.endswith("/gettheflag"):
            return Response("FLAG{test-proof}") if role == "admin" else Response("denied", 403)
        return Response('<h1>ADMIN</h1><a href="/gettheflag">proof</a>' if role == "admin" else "<h1>USER</h1>")

    observations, summary = replay_unsigned_jwt(
        cookies=[("token", token)], landing_url="http://lab.test/profile", scoped_get=scoped_get
    )
    assert len(calls) == 4
    assert any(item.get("value") == "JWTAlgNone" and item.get("status") == "confirmed" for item in observations)
    assert any(item.get("value") == "FLAG{test-proof}" for item in observations)
    assert "FLAG{test-proof}" in summary
    assert token not in summary


def test_unsigned_jwt_replay_rejects_unstable_negative_control():
    token = f'{_encode({"alg": "none"})}.{_encode({"role": "user"})}.'
    count = 0

    def scoped_get(url, headers):
        nonlocal count
        count += 1
        return Response(f"changing-{count}")

    observations, summary = replay_unsigned_jwt(
        cookies=[("token", token)], landing_url="http://lab.test/profile", scoped_get=scoped_get
    )
    assert observations == []
    assert summary == ""
