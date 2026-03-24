from __future__ import annotations


def parse(stdout: str, stderr: str) -> dict:
    observations = []
    text = "\n".join([stdout, stderr]).lower()
    negative_signals = [
        "do not appear to be injectable",
        "not injectable",
        "all tested parameters do not appear to be injectable",
        "no parameter(s) found for testing",
    ]
    positive_signals = [
        "is vulnerable",
        "parameter",
        "sql injection vulnerability",
        "back-end dbms",
        "payload:",
    ]
    if any(signal in text for signal in negative_signals):
        return {"observations": observations, "stdout": stdout, "stderr": stderr}
    if "parameter" in text and "injectable" in text:
        observations.append({"type": "vuln", "value": "sqli", "confidence": 0.9})
    elif any(signal in text for signal in positive_signals) and "injectable" in text:
        observations.append({"type": "vuln", "value": "sqli", "confidence": 0.8})
    elif "sql injection vulnerability" in text:
        observations.append({"type": "vuln", "value": "sqli", "confidence": 0.7})
    return {"observations": observations, "stdout": stdout, "stderr": stderr}
