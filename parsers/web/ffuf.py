from __future__ import annotations

import re


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    pattern = re.compile(r"^(?P<path>\S+).*?\[Status:\s*(?P<status>\d{3})")
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if "[Status:" not in line:
            continue
        match = pattern.search(line)
        value = match.group("path") if match else line
        observations.append({"type": "endpoint", "value": value, "confidence": 0.65})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
