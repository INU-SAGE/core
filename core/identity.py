"""Operator-provided authenticated identities for the access-control channel.

Broken access control (IDOR / missing authorization) is invisible to a single-session
scanner: the only way to prove it is to replay the *same* request under a *different*
identity and compare. SAGE therefore lets the operator supply a small set of identities
(session cookies and/or auth headers for real accounts they own) which the ``authz_probe``
runner replays across, alongside an implicit anonymous identity.

Credentials are sensitive, so they live only here / on the runner registry — never in a step
dict, observation, or evidence record (which are persisted). Only identity *names* ever
appear in output.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

ANONYMOUS = "anonymous"


@dataclass(frozen=True)
class Identity:
    """A named identity: session cookies and/or headers for one account."""

    name: str
    cookies: dict[str, str] = field(default_factory=dict)
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def is_anonymous(self) -> bool:
        return not self.cookies and not self.headers


def identities_from_config(raw: Any) -> list[Identity]:
    """Parse a list of ``{name, cookies, headers}`` dicts into ``Identity`` objects.

    Skips anything without a name or without any credential material, and ignores the
    reserved ``anonymous`` name (the runner adds anonymous implicitly).
    """
    identities: list[Identity] = []
    seen: set[str] = set()
    for entry in raw or []:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", "") or "").strip()
        if not name or name.lower() == ANONYMOUS or name in seen:
            continue
        cookies = {str(k): str(v) for k, v in (entry.get("cookies") or {}).items()}
        headers = {str(k): str(v) for k, v in (entry.get("headers") or {}).items()}
        if not cookies and not headers:
            continue
        seen.add(name)
        identities.append(Identity(name=name, cookies=cookies, headers=headers))
    return identities
