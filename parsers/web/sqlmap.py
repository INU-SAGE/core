from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    text = "\n".join([stdout, stderr]).lower()
    if "is vulnerable" in text or "injectable" in text:
        observations.append({"type": "vuln", "value": "sqli", "confidence": 0.7})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
