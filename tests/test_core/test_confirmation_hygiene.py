from __future__ import annotations

from sage.core.confirmation import confirm_findings
from sage.memory.evidence_store import EvidenceStore


def _ev(observations):
    ev = EvidenceStore()
    ev.add(
        step={"tool": "http_request", "target": "http://t/"},
        result={"runner": "builtin", "exit_code": 0, "stdout": "", "stderr": ""},
        observations=observations,
    )
    return ev


def test_secret_leak_confirms_secret_exposure():
    findings = {f["vuln_class"]: f for f in confirm_findings(_ev([
        {"type": "vuln", "value": "secret_key_leak:aws_access_key", "confidence": 0.9},
    ]))}
    assert "SecretExposure" in findings
    assert findings["SecretExposure"]["status"] == "confirmed"
    assert findings["SecretExposure"]["severity"] == "high"


def test_exposed_env_confirms_sensitive_file_exposure():
    findings = {f["vuln_class"]: f for f in confirm_findings(_ev([
        {"type": "vuln", "value": "exposed_env_file", "confidence": 0.85},
    ]))}
    assert findings["SensitiveFileExposure"]["status"] == "confirmed"


def test_missing_headers_and_cookies_fold_into_one_misconfig_finding():
    findings = {f["vuln_class"]: f for f in confirm_findings(_ev([
        {"type": "vuln", "value": "missing_security_header:csp", "confidence": 0.7},
        {"type": "vuln", "value": "cookie_missing_httponly", "confidence": 0.72},
    ]))}
    assert "SecurityMisconfiguration" in findings
    f = findings["SecurityMisconfiguration"]
    assert f["severity"] == "low"
    assert "missing_security_header:csp" in f["signals"]
    assert "cookie_missing_httponly" in f["signals"]
