from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    text = "\n".join([stdout, stderr]).lower()
    if "not vulnerable" in text or "0 findings" in text:
        return {"observations": observations, "stdout": stdout, "stderr": stderr}
    for line in stdout.splitlines():
        lowered = line.lower()
        if "vulnerable" in lowered and "xss" in lowered:
            observations.append({"type": "vuln", "value": "xss", "confidence": 0.85})
            break
        if "poc" in lowered and ("xss" in lowered or "payload" in lowered):
            observations.append({"type": "vuln", "value": "xss", "confidence": 0.7})
            break
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
