"""CTF / wargame-specific response signals.

Challenge-oriented markers that are meaningful for capture-the-flag and demo targets but
noisy for generic enterprise scanning: flag/dreamhack secret disclosure and the demo
login-success echo (``alert("hello <user>")``).
"""

from __future__ import annotations

import re
from typing import Any


def impact_hints(body: str) -> list[dict[str, Any]]:
    lowered = (body or "").lower()
    hints: list[dict[str, Any]] = []
    for account in re.findall(r'alert\("hello\s+([^"]+)"\)', body or "", flags=re.IGNORECASE):
        user = account.strip()
        if user:
            hints.append({"type": "auth_signal", "value": f"login_success:{user}", "confidence": 0.93})
            hints.append({"type": "capability", "value": "valid_credentials_found", "confidence": 0.9})
    flag_match = re.search(r"(?i)\b(?:flag|dh|dreamhack)\{[^}\s]{1,200}\}", body or "")
    if flag_match:
        hints.append({"type": "secret", "value": flag_match.group(0), "confidence": 0.99})
    if flag_match or "flag{" in lowered or "dh{" in lowered or "dreamhack{" in lowered:
        hints.append({"type": "vuln", "value": "flag_like_secret_disclosed", "confidence": 0.99})
        hints.append({"type": "capability", "value": "challenge_goal_reached", "confidence": 0.99})
    return hints
