from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    for line in stdout.splitlines():
        if "SUID" in line or "CVE" in line:
            observations.append({"type": "privesc_hint", "value": line.strip(), "confidence": 0.6})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
