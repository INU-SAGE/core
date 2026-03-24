from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    text = "\n".join([stdout, stderr]).lower()
    if "no injection found" in text or "not injectable" in text:
        return {"observations": observations, "stdout": stdout, "stderr": stderr}
    for line in stdout.splitlines():
        lowered = line.lower()
        if "template injection" in lowered or "server-side template injection" in lowered:
            observations.append({"type": "vuln", "value": "ssti", "confidence": 0.85})
            break
        if "inj" in lowered and "engine" in lowered and "tplmap" in lowered:
            observations.append({"type": "vuln", "value": "ssti", "confidence": 0.65})
            break
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
