"""Created: 2026-09-21 21:25 KST.

Purpose: Verify that an executed JSON/form request becomes a reusable deterministic injection
point even when the server's OpenAPI document omits its request-body schema.
Input/Output: Supplies a synthetic HTTP response and checks emitted observations/points.
Dependencies: SAGE HTTP runner and planner payload helpers.
"""

from __future__ import annotations

import json

import pytest

from sage.core.planner_payloads import injection_points
from sage.core.planner_text import extract_endpoints
from sage.execution.http_runner import HTTPRunner


class _Response:
    status_code = 200
    url = "http://example.com/jobs"
    text = "[]"
    headers = {"Content-Type": "application/json"}
    cookies = []


def test_executed_json_fields_become_json_injection_points_without_values():
    runner = HTTPRunner()
    observations = runner._extract_observations(
        "http://example.com/jobs",
        {"method": "POST", "json": {"job_type": "private-value"}},
        _Response(),
    )
    forms = [json.loads(item["value"]) for item in observations if item["type"] == "form"]
    assert forms == [
        {
            "action": "http://example.com/jobs",
            "method": "POST",
            "enctype": "application/json",
            "fields": ["job_type"],
            "source_url": "http://example.com/jobs",
        }
    ]
    assert "private-value" not in json.dumps(forms)
    points = injection_points(extract_endpoints(observations), observations, max_points=20)
    assert any(
        point["url"] == "http://example.com/jobs"
        and point["param"] == "job_type"
        and point["location"] == "json"
        for point in points
    )


@pytest.mark.parametrize("status", [404, 405, 415])
def test_rejected_request_shape_does_not_create_injection_point(status):
    class RejectedResponse(_Response):
        status_code = status

    runner = HTTPRunner()
    observations = runner._extract_observations(
        "http://example.com/jobs",
        {"method": "POST", "json": {"job_type": "private-value"}},
        RejectedResponse(),
    )
    assert not any(item["type"] == "form" and item.get("source") == "executed_request"
                   for item in observations)
    assert runner.known_forms == {}


def test_bad_request_can_still_reveal_accepted_json_field():
    class ValidationResponse(_Response):
        status_code = 400

    observations = HTTPRunner()._extract_observations(
        "http://example.com/jobs", {"method": "POST", "json": {"job_type": "x"}},
        ValidationResponse(),
    )
    assert any(item["type"] == "form" and item.get("source") == "executed_request"
               for item in observations)


def test_redirected_post_keeps_original_action_for_replay():
    class RedirectedResponse(_Response):
        url = "http://example.com/profile/abc123"

    observations = HTTPRunner()._extract_observations(
        "http://example.com/login",
        {"method": "POST", "url": "http://example.com/login", "data": {"username": "user", "password": "secret"}},
        RedirectedResponse(),
    )
    forms = [json.loads(item["value"]) for item in observations
             if item["type"] == "form" and item.get("source") == "executed_request"]
    assert forms[0]["action"] == "http://example.com/login"
