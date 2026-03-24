from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        lowered = line.lower()
        if "vulnerable" in lowered or "not ok" in lowered or "weak" in lowered:
            observations.append({"type": "finding", "value": "tls_issue", "confidence": 0.7})
            break
    if "tls 1.3" in stdout.lower():
        observations.append({"type": "service", "value": "tls13_supported", "confidence": 0.65})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
