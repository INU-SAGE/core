"""Profile-scoped web response signal packs.

Each module extracts a cohesive family of security-relevant observations from an HTTP
response body, so ``HTTPRunner`` no longer hard-codes a mix of generic and CTF-specific
heuristics. Packs are pure functions returning ``list[dict]`` observation hints:

- ``generic_web``: standard web signals (auth enumeration, SQL/debug errors, command and
  file-read output, RCE markers) suitable for any target.
- ``ctf_wargame``: challenge-specific markers (flag/dreamhack secrets, demo login echoes).
- ``api_exposure``: JSON API object-exposure / privileged-document leakage.
- ``http_hygiene``: response-only hygiene (missing security headers, insecure cookie flags,
  secret/sensitive-file exposure). Safe for every profile.

``packs_for`` selects which packs a run should emit based on its mode: generic, API-exposure
and hygiene signals apply everywhere, while the CTF/wargame pack (flag/dreamhack secret
detection) only runs when the caller explicitly opts into wargame mode (``--wargame``) — not
merely because the run used the ``exploit`` profile. A real pentest/bounty target run under
``exploit`` has no CTF flags to find; scoping this to profile alone made every such run pay
for a heuristic that can only ever false-positive there (see the ctf_wargame docstring).
When a caller does not restrict packs (``ALL_PACKS``), all run — preserving prior behavior
for direct ``HTTPRunner`` callers.
"""

from __future__ import annotations

ALL_PACKS: tuple[str, ...] = ("generic_web", "ctf_wargame", "api_exposure", "http_hygiene")


def packs_for(*, profile: str = "safe", wargame: bool = False) -> list[str]:
    """Return the signal pack names appropriate for a run's profile/mode."""
    names = ["generic_web", "api_exposure", "http_hygiene"]
    if wargame:
        names.append("ctf_wargame")
    return names
