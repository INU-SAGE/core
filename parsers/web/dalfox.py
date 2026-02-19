from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        if "XSS" in line or "POC" in line:
            observations.append({"type": "vuln", "value": "xss", "confidence": 0.7})
            break
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
