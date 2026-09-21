"""Created: 2026-09-21 21:15 KST.

Purpose: Reproduce a generic case-sensitive SQL keyword filter and verify that SAGE reaches
a stable Boolean oracle without using extractive payloads.
Input/Output: Executes the builtin differential probe against an in-memory SQLite model.
Dependencies: Python sqlite3 and SAGE's HTTP runner.
"""

from __future__ import annotations

import json
import sqlite3

from sage.execution.http_runner import HTTPRunner
from sage.core.confirmation import confirm_findings
from sage.memory.evidence_store import EvidenceStore


class _Response:
    def __init__(self, status: int, text: str):
        self.status_code = status
        self.text = text
        self.url = "http://example.com/jobs"
        self.headers = {"Content-Type": "application/json"}


def _filtered_query(value: str) -> _Response:
    filtered = value
    for word in ("OR", "or", "AND", "and", "SELECT", "select", "UNION", "union", "FROM", "from", "WHERE", "where"):
        filtered = filtered.replace(word, "")
    connection = sqlite3.connect(":memory:")
    try:
        connection.execute("CREATE TABLE jobs (name TEXT, type TEXT, description TEXT)")
        connection.executemany(
            "INSERT INTO jobs VALUES (?, ?, ?)",
            (("Public", "front-end", "ordinary"), ("Hidden", "private", "FLAG{test}")),
        )
        rows = connection.execute(f"SELECT * FROM jobs WHERE type = '{filtered}'").fetchall()
        return _Response(200, json.dumps(rows))
    except sqlite3.Error:
        return _Response(500, "Internal Server Error")
    finally:
        connection.close()


def test_filter_adaptation_confirms_repeated_boolean_oracle():
    runner = HTTPRunner()

    class _Session:
        def request(self, **kwargs):
            body = kwargs.get("json") or {}
            return _filtered_query(str(body.get("job_type", "")))

    runner.sessions["http://example.com"] = _Session()
    step = {
        "tool": "differential_probe",
        "target": "http://example.com/jobs",
        "signal_packs": ["generic_web", "ctf_wargame"],
        "params": {
            "method": "POST",
            "location": "json",
            "param": "job_type",
            "baseline_value": "sage",
            "payloads": ["sage' OR '1'='1'-- "],
            "adaptive_sql": True,
            "max_sql_variants": 10,
        },
    }
    result = runner.run(step, {"runners": {"builtin": {"kind": "differential_probe"}}})
    finding = next(item for item in result["observations"] if item["value"] == "BooleanInjection")
    assert finding["status"] == "confirmed"
    assert finding["proof"]["lineage"]["generator"] == "adaptive_boolean_filter_v1"
    assert finding["proof"]["lineage"]["strategy"] == "mixed_case_keywords"
    assert any(item["value"] == "challenge_goal_reached" for item in result["observations"])
    assert not any(item["type"] == "secret" for item in result["observations"])
    evidence = EvidenceStore()
    evidence.add(step, result, result["observations"])
    confirmed = {item["vuln_class"]: item for item in confirm_findings(evidence)}
    assert confirmed["FlagCapture"]["status"] == "confirmed"
