from __future__ import annotations

from sage.execution.http_runner import HTTPRunner
from sage.core.confirmation import confirm_findings
from sage.memory.evidence_store import EvidenceStore


class _Resp:
    def __init__(self, status, text):
        self.status_code = status
        self.text = text
        self.url = "http://example.com/item"
        self.headers = {"Content-Type": "text/html"}


def _runner_with(response_for):
    runner = HTTPRunner()

    class _Session:
        def request(self, **kwargs):
            params = kwargs.get("params") or {}
            data = kwargs.get("data") or {}
            value = ""
            if "id" in params:
                value = str(params["id"])
            elif isinstance(data, dict) and "id" in data:
                value = str(data["id"])
            return response_for(value)

    runner.sessions["http://example.com"] = _Session()
    return runner


def _tool():
    return {"runners": {"builtin": {"kind": "differential_probe"}}}


def test_differential_probe_detects_access_control_bypass():
    def response_for(value):
        # baseline "1" is forbidden; the crafted payload reaches another object
        if value == "1":
            return _Resp(403, "Forbidden")
        return _Resp(200, "secret order details for user 2")

    runner = _runner_with(response_for)
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/item",
        "params": {
            "param": "id",
            "baseline_value": "1",
            "payloads": ["2"],
        },
    }
    result = runner.run(step, _tool())
    assert result["exit_code"] == 0
    values = {(o["type"], o["value"]) for o in result["observations"]}
    assert ("diff_finding", "AccessControlBypass") in values


def test_differential_probe_sql_error_and_confirmation_fold():
    def response_for(value):
        if "'" in value:
            return _Resp(200, "You have an error in your SQL syntax near ''")
        return _Resp(200, "normal product listing")

    runner = _runner_with(response_for)
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/item",
        "params": {
            "param": "id",
            "baseline_value": "1",
            "payloads": ["1'"],
        },
    }
    result = runner.run(step, _tool())
    diff = [o for o in result["observations"] if o["type"] == "diff_finding" and o["value"] == "SQLi"]
    assert diff and diff[0]["status"] == "likely"

    # feed into evidence -> confirmation should surface the differential finding
    ev = EvidenceStore()
    ev.add(step=step, result=result, observations=result["observations"])
    findings = {f["vuln_class"]: f for f in confirm_findings(ev)}
    assert "SQLi" in findings
    assert findings["SQLi"]["source"] == "differential"


def test_differential_probe_boolean_oracle():
    def response_for(value):
        # baseline and TRUE condition return records; FALSE returns none
        if value in ("1", "1 AND 1=1"):
            return _Resp(200, "user: alice\n" * 20)
        if value == "1 AND 1=2":
            return _Resp(200, "no results")
        return _Resp(200, "no results")

    runner = _runner_with(response_for)
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/item",
        "params": {
            "param": "id",
            "baseline_value": "1",
            "boolean": {"true": "1 AND 1=1", "false": "1 AND 1=2"},
        },
    }
    result = runner.run(step, _tool())
    values = {(o["type"], o["value"]) for o in result["observations"]}
    assert ("diff_finding", "BooleanInjection") in values


def test_differential_probe_no_finding_when_responses_identical():
    def response_for(value):
        return _Resp(200, "same body always")

    runner = _runner_with(response_for)
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/item",
        "params": {"param": "id", "baseline_value": "1", "payloads": ["2", "3"]},
    }
    result = runner.run(step, _tool())
    assert [o for o in result["observations"] if o["type"] == "diff_finding"] == []
