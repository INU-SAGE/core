from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    text = "\n".join([stdout, stderr]).lower()
    if "graphql" in text or "__schema" in text or "introspection" in text:
        observations.append({"type": "api_finding", "value": "graphql", "confidence": 0.6})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
