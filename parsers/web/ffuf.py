from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if "[Status:" not in line:
            continue
        observations.append({"type": "endpoint", "value": line, "confidence": 0.65})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
