from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        lowered = line.lower()
        if "type" in lowered or "field" in lowered or "query" in lowered:
            observations.append({"type": "api_finding", "value": line, "confidence": 0.65})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
