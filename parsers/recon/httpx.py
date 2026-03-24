from __future__ import annotations

import re


_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        line = _strip_ansi(line).strip()
        if not line:
            continue
        observations.append({"type": "service", "value": line, "confidence": 0.75})
    return {"observations": observations, "stdout": _strip_ansi(stdout), "stderr": stderr}
