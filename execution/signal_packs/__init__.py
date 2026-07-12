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

``packs_for`` selects which packs a run should emit based on its profile/mode: generic,
API-exposure and hygiene signals apply everywhere, while the CTF/wargame pack is scoped to
explicit challenge runs so it does not pollute generic scanning (see sagereview.md 8.3).
When a caller does not restrict packs (``ALL_PACKS``), all run — preserving prior behavior
for direct ``HTTPRunner`` callers.
"""

from __future__ import annotations

ALL_PACKS: tuple[str, ...] = ("generic_web", "ctf_wargame", "api_exposure", "http_hygiene")


def packs_for(*, profile: str = "safe", wargame: bool = False) -> list[str]:
    """Return the signal pack names appropriate for a run's profile/mode."""
    names = ["generic_web", "api_exposure", "http_hygiene"]
    if wargame or str(profile or "").strip().lower() == "exploit":
        names.append("ctf_wargame")
    return names
