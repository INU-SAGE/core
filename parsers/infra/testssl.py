from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        if "VULNERABLE" in line or "NOT ok" in line:
            observations.append({"type": "finding", "value": "tls_issue", "confidence": 0.6})
            break
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
