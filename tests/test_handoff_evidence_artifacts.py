import json
from pathlib import Path

from sage.handoff.evidence_artifacts import build_sanitized_har
from sage.handoff.screenshot_redactor import sensitive_ocr_boxes
from sage.handoff.submission_index import write_submission_index


def _snapshot(value: str, status: int = 200) -> dict:
    return {
        "status": status,
        "length": len(value),
        "elapsed_ms": 12.0,
        "body_sha256": value * 64,
        "canonical_sha256": value.upper() * 64,
    }


def test_sanitized_har_omits_response_bodies_and_redacts_request_secrets():
    baseline = (
        "POST https://example.test/api/items?id=1&access_token=topsecret HTTP/1.1\n"
        "Authorization: Bearer abcdefghijklmnop\n"
        "Cookie: session=abcdef123456\n"
        "Content-Type: application/json\n\n"
        '{"id": 1, "password": "hunter2hunter2"}'
    )
    tests = (
        "POST https://example.test/api/items?id=1%27%20OR%201%3D1-- HTTP/1.1\n"
        "Content-Type: application/json\n\n{\"id\": \"1' OR 1=1--\"}\n"
        "POST https://example.test/api/items?id=1%27%20OR%201%3D2-- HTTP/1.1\n"
        "Content-Type: application/json\n\n{\"id\": \"1' OR 1=2--\"}"
    )
    har = build_sanitized_har(
        baseline_request=baseline,
        test_request=tests,
        poc_evidence={
            "baseline": _snapshot("a"),
            "selected_boolean_oracle": {
                "true_responses": [_snapshot("b"), _snapshot("c")],
                "false_responses": [_snapshot("d"), _snapshot("e")],
            },
        },
    )

    entries = har["log"]["entries"]
    serialized = json.dumps(har)
    assert len(entries) == 5
    assert "topsecret" not in serialized
    assert "hunter2" not in serialized
    assert "abcdef123456" not in serialized
    assert entries[0]["request"]["queryString"][1]["value"] == "[REDACTED]"
    assert entries[0]["response"]["content"]["_sage_body_omitted"] is True
    assert "text" not in entries[0]["response"]["content"]
    assert "OR 1=1--" in entries[1]["request"]["postData"]["text"]


def test_sensitive_ocr_boxes_returns_only_matching_regions():
    boxes = sensitive_ocr_boxes(
        {
            "text": ["hello", "user@example.com", "flag{demo}"],
            "left": [1, 10, 30],
            "top": [2, 20, 40],
            "width": [3, 50, 60],
            "height": [4, 10, 12],
        }
    )

    assert boxes == [(7, 17, 56, 16), (27, 37, 66, 18)]


def test_submission_index_lists_unique_confirmed_findings_only(tmp_path: Path):
    root = tmp_path / "handoff"
    report = root / "F-1" / "05_bug_bounty_report.md"
    report.parent.mkdir(parents=True)
    report.write_text("proof", encoding="utf-8")
    common = {
        "vuln_class": "SQLi",
        "target": "https://example.test/items?id=1",
        "method": "GET",
        "parameter": "id",
        "proof_type": "boolean_response_oracle",
        "poc_confidence": 0.95,
        "poc_status": "confirmed",
        "bug_bounty_report": str(report),
    }
    paths = write_submission_index(
        root,
        [
            {"id": "F-1", **common},
            {"id": "F-2", **common},
            {
                "id": "F-3",
                "vuln_class": "XSS",
                "target": "https://example.test/search?q=x",
                "method": "GET",
                "parameter": "q",
                "proof_type": "browser_execution",
                "poc_status": "not_reproduced",
            },
        ],
    )

    index = Path(paths["submission_index"]).read_text(encoding="utf-8")
    machine = json.loads(Path(paths["submission_index_json"]).read_text(encoding="utf-8"))
    assert "Confirmed: 2 (1 unique)" in index
    assert "F-1" in index
    assert "F-2" not in index
    assert "F-3" not in index
    assert machine["counts"] == {"confirmed": 2, "inconclusive": 1, "planned": 0}
    assert machine["findings"][1]["duplicate_of"] == "F-1"
    assert (root / "submission" / "confirmed" / "F-1.md").exists()


def test_submission_index_retains_findings_from_previous_runs(tmp_path: Path):
    root = tmp_path / "handoff"
    write_submission_index(
        root,
        [
            {
                "id": "F-OLD",
                "vuln_class": "SQLi",
                "target": "https://example.test/old?id=1",
                "method": "GET",
                "parameter": "id",
                "proof_type": "boolean_response_oracle",
                "poc_status": "confirmed",
                "poc_confidence": 0.9,
            }
        ],
    )
    paths = write_submission_index(
        root,
        [
            {
                "id": "F-NEW",
                "vuln_class": "XSS",
                "target": "https://example.test/new?q=x",
                "method": "GET",
                "parameter": "q",
                "proof_type": "browser_execution",
                "poc_status": "inconclusive",
            }
        ],
    )

    machine = json.loads(Path(paths["submission_index_json"]).read_text(encoding="utf-8"))
    assert {item["id"] for item in machine["findings"]} == {"F-OLD", "F-NEW"}
    assert machine["counts"] == {"confirmed": 1, "inconclusive": 1, "planned": 0}
