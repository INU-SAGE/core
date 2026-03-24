from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    text = "\n".join([stdout, stderr]).lower()
    if any(token in text for token in ("graphql", "__schema", "introspection")):
        observations.append({"type": "api_finding", "value": "graphql", "confidence": 0.7})
    if "introspection is disabled" in text or "disabled introspection" in text:
        observations.append({"type": "security_control", "value": "graphql_introspection_disabled", "confidence": 0.8})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
