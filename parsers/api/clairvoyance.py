from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        observations.append({"type": "api_finding", "value": line, "confidence": 0.6})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
