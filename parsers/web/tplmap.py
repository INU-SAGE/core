from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        if "SSTI" in line or "tplmap" in line:
            observations.append({"type": "vuln", "value": "ssti", "confidence": 0.65})
            break
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
