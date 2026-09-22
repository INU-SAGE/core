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
    observation = next(o for o in result["observations"] if o["value"] == "BooleanInjection")
    assert observation["proof"] == {
        "mode": "baseline",
        "baseline_value": "1",
        "true": "1 AND 1=1",
        "false": "1 AND 1=2",
    }
    proof = result["poc_evidence"]["boolean_oracle"]
    assert proof["finding_classes"] == ["BooleanInjection"]
    assert len(proof["true"]["response"]["body_sha256"]) == 64
    assert len(proof["false"]["response"]["body_sha256"]) == 64
    assert "body" not in proof["true"]["response"]


def test_differential_probe_paired_boolean_oracle_for_nested_sql_context():
    true_body = '{"data":[' + ','.join('{"id":%d}' % value for value in range(100)) + ']}'

    def response_for(value):
        if value.endswith("OR 1=1--"):
            return _Resp(200, true_body)
        if value.endswith("OR 1=2--"):
            return _Resp(200, '{"data":[]}')
        return _Resp(200, '{"data":[{"id":1}]}')

    runner = _runner_with(response_for)
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/item",
        "params": {
            "param": "id",
            "baseline_value": "apple",
            "boolean_variants": [{
                "mode": "paired",
                "true": "apple')) OR 1=1--",
                "false": "apple')) OR 1=2--",
            }],
        },
    }
    result = runner.run(step, _tool())
    values = {(observation["type"], observation["value"]) for observation in result["observations"]}
    assert ("diff_finding", "BooleanInjection") in values
    observation = next(item for item in result["observations"] if item["value"] == "BooleanInjection")
    assert observation["proof"]["mode"] == "paired"
    assert observation["proof"]["true"] == "apple')) OR 1=1--"
    assert result["poc_evidence"]["selected_boolean_oracle"]["finding_classes"] == ["BooleanInjection"]


def test_imported_json_request_is_mutated_in_memory_without_persisting_credentials():
    runner = HTTPRunner()
    seen = []
    true_body = '{"orders":[' + ','.join('{"id":%d}' % value for value in range(100)) + ']}'

    class _Session:
        def request(self, **kwargs):
            seen.append(kwargs)
            value = str(kwargs["json"]["order"]["id"])
            if value.endswith("OR 1=1--"):
                return _Resp(200, true_body)
            if value.endswith("OR 1=2--"):
                return _Resp(200, '{"orders":[]}')
            return _Resp(200, '{"orders":[{"id":17}]}')

    runner.sessions["http://example.com"] = _Session()
    runner.configure_request_template(
        {
            "template_id": "req-test",
            "method": "POST",
            "url": "http://example.com/api/orders?view=full",
            "headers": {"Authorization": "Bearer secret", "Content-Type": "application/json"},
            "body_kind": "json",
            "body": {"order": {"id": "17", "note": "private"}},
        }
    )
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/api/orders?view=full",
        "params": {
            "template_id": "req-test",
            "param": "id",
            "param_path": ["order", "id"],
            "location": "json",
            "boolean_variants": [
                {"mode": "paired", "true": "17')) OR 1=1--", "false": "17')) OR 1=2--"}
            ],
        },
    }

    result = runner.run(step, _tool())

    assert any(item["value"] == "BooleanInjection" for item in result["observations"])
    assert all(request["method"] == "POST" for request in seen)
    assert all(request["headers"]["Authorization"] == "Bearer secret" for request in seen)
    assert all(request["url"].endswith("?view=full") for request in seen)
    assert "Bearer secret" not in str(step)
    assert "private" not in str(step)


def test_imported_empty_field_uses_configured_nonempty_baseline():
    runner = HTTPRunner()
    seen = []

    class _Session:
        def request(self, **kwargs):
            seen.append(kwargs)
            return _Resp(200, "[]")

    runner.sessions["http://example.com"] = _Session()
    runner.configure_request_template(
        {
            "template_id": "empty-filter",
            "method": "POST",
            "url": "http://example.com/jobs",
            "headers": {"Content-Type": "application/json"},
            "body_kind": "json",
            "body": {"job_type": ""},
        }
    )
    runner.run(
        {
            "tool": "differential_probe",
            "target": "http://example.com/jobs",
            "params": {
                "template_id": "empty-filter",
                "param": "job_type",
                "location": "json",
                "baseline_value": "sage",
            },
        },
        _tool(),
    )

    assert seen[0]["json"]["job_type"] == "sage"


def test_adaptive_sql_grammar_records_successful_payload_lineage():
    true_body = "record\n" * 500

    def response_for(value):
        if value == "apple'":
            return _Resp(500, "SQLITE_ERROR: incomplete input")
        if value.endswith("OR 1=1--") and value.startswith("apple'))"):
            return _Resp(200, true_body)
        if value.endswith("OR 1=2--") and value.startswith("apple'))"):
            return _Resp(200, "no rows")
        return _Resp(200, "normal")

    runner = _runner_with(response_for)
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/item",
        "params": {
            "param": "id",
            "baseline_value": "apple",
            "payloads": ["apple'"],
            "adaptive_sql": True,
            "max_sql_variants": 4,
        },
    }
    result = runner.run(step, _tool())
    proof = next(item for item in result["observations"] if item["value"] == "BooleanInjection")["proof"]
    assert proof["true"] == "apple')) OR 1=1--"
    assert proof["lineage"]["dialect_hint"] == "sqlite"
    assert proof["lineage"]["generator"] == "bounded_boolean_grammar_v1"


def test_differential_probe_replaces_only_target_query_field():
    runner = HTTPRunner()
    requests_seen = []

    class _Session:
        def request(self, **kwargs):
            requests_seen.append(kwargs)
            return _Resp(200, "same body always")

    runner.sessions["http://example.com"] = _Session()
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/item?id=1&Submit=Submit",
        "params": {
            "param": "id",
            "baseline_value": "1",
            "payloads": ["1'"],
        },
    }
    result = runner.run(step, _tool())

    assert result["exit_code"] == 0
    assert requests_seen
    assert all(request["url"] == "http://example.com/item?Submit=Submit" for request in requests_seen)
    assert all("id" in request["params"] for request in requests_seen)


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


def _json_runner_with(response_for):
    """Runner whose session reads the injected value from a GraphQL {query, variables} body."""
    runner = HTTPRunner()

    class _Session:
        def request(self, **kwargs):
            body = kwargs.get("json") or {}
            value = ""
            if isinstance(body, dict):
                value = str((body.get("variables") or {}).get("id", ""))
            return response_for(value, body)

    runner.sessions["http://example.com"] = _Session()
    return runner


def test_differential_probe_injects_into_graphql_variable_path():
    captured = {}

    def response_for(value, body):
        captured["body"] = body  # remember the last body to assert the query survived
        if value in ("1", "1 AND 1=1"):
            return _Resp(200, "user: alice\n" * 20)
        if value == "1 AND 1=2":
            return _Resp(200, "no results")
        return _Resp(200, "no results")

    runner = _json_runner_with(response_for)
    template = {"query": "query($id: ID!){ user(id:$id){ name } }", "variables": {"id": "1"}}
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/graphql",
        "params": {
            "param": "id",
            "location": "json",
            "param_path": ["variables", "id"],
            "json_template": template,
            "method": "POST",
            "baseline_value": "1",
            "boolean": {"true": "1 AND 1=1", "false": "1 AND 1=2"},
        },
    }
    result = runner.run(step, _tool())
    values = {(o["type"], o["value"]) for o in result["observations"]}
    assert ("diff_finding", "BooleanInjection") in values
    # the companion query field must be preserved (only the variable was mutated)
    assert captured["body"]["query"] == template["query"]
    # and the base template must not be mutated in place
    assert template["variables"]["id"] == "1"
