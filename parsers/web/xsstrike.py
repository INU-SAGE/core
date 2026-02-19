from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        line_u = line.upper()
        if "PAYLOAD" in line_u or "VULN" in line_u or "XSS" in line_u:
            observations.append({"type": "vuln", "value": "xss", "confidence": 0.65})
            break
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
