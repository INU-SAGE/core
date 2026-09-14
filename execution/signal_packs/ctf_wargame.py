"""CTF / wargame-specific response signals.

Challenge-oriented markers that are meaningful for capture-the-flag and demo targets but
noisy for generic enterprise scanning: flag/dreamhack secret disclosure and the demo
login-success echo (``alert("hello <user>")``).
"""

from __future__ import annotations

import re
from typing import Any


def impact_hints(body: str) -> list[dict[str, Any]]:
    hints: list[dict[str, Any]] = []
    for account in re.findall(r'alert\("hello\s+([^"]+)"\)', body or "", flags=re.IGNORECASE):
        user = account.strip()
        if user:
            hints.append({"type": "auth_signal", "value": f"login_success:{user}", "confidence": 0.93})
            hints.append({"type": "capability", "value": "valid_credentials_found", "confidence": 0.9})
    # Flag content is restricted to token-like characters (letters/digits/_/-), not "anything
    # but a closing brace/whitespace". The old [^}\s]{1,200} pattern happily spanned whole
    # chunks of whitespace-free minified JS (parens, quotes, semicolons all matched), so
    # `class X extends dh{...}` in a webpack bundle read as a "dh{...}" flag. Real flags don't
    # contain `(`, `"`, `;`, etc., so this also can't match source code.
    flag_match = re.search(r"(?i)\b(?:flag|dh|dreamhack)\{[A-Za-z0-9_\-]{1,100}\}", body or "")
    if flag_match:
        hints.append({"type": "secret", "value": flag_match.group(0), "confidence": 0.99})
        hints.append({"type": "vuln", "value": "flag_like_secret_disclosed", "confidence": 0.99})
        hints.append({"type": "capability", "value": "challenge_goal_reached", "confidence": 0.99})
    return hints
