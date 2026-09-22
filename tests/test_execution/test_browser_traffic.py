from __future__ import annotations

import json

from sage.execution.browser_traffic import BrowserTrafficRecorder


class _Request:
    def __init__(
        self,
        url: str,
        *,
        method: str = "GET",
        resource_type: str = "fetch",
        content_type: str = "",
        post_data: str | None = None,
    ) -> None:
        self.url = url
        self.method = method
        self.resource_type = resource_type
        self.headers = {"content-type": content_type} if content_type else {}
        self.post_data = post_data


class _Response:
    def __init__(self, request: _Request, payload: object) -> None:
        self.request = request
        self.headers = {"content-type": "application/json"}
        self._payload = payload

    def json(self):
        return self._payload


def _metadata(recorder: BrowserTrafficRecorder) -> list[dict]:
    return [
        json.loads(item["value"])
        for item in recorder.observations()
        if item["type"] == "browser_request_template"
    ]


def test_recorder_captures_only_same_origin_xhr_fetch_and_redacts_secrets():
    recorder = BrowserTrafficRecorder("http://example.test")
    login = _Request(
        "http://example.test/rest/user/login?returnTo=%2Fbasket&token=query-secret",
        method="POST",
        content_type="application/json",
        post_data=json.dumps(
            {"email": "operator@example.test", "password": "private", "basketId": 7}
        ),
    )
    recorder.record_request(login)
    recorder.record_request(_Request("https://outside.test/api/private"))
    recorder.record_request(
        _Request("http://example.test/assets/app.js", resource_type="script")
    )

    templates = recorder.templates()
    assert len(templates) == 1
    template = templates[0]
    assert template["method"] == "POST"
    assert template["body"]["email"] == "operator@example.test"
    assert template["body"]["password"] == "__SAGE_REDACTED__"
    assert template["replayable"] is False

    persisted = json.dumps(recorder.observations())
    assert "query-secret" not in persisted
    assert "operator@example.test" not in persisted
    assert "password" not in persisted


def test_recorder_tracks_response_object_id_dependency_without_persisting_value():
    recorder = BrowserTrafficRecorder("http://example.test")
    parent = _Request("http://example.test/api/basket")
    recorder.record_request(parent)
    recorder.record_response(_Response(parent, {"id": "object-secret-17"}))

    child = _Request("http://example.test/api/order?orderId=object-secret-17")
    recorder.record_request(child)

    observations = recorder.observations()
    dependencies = [
        json.loads(item["value"])
        for item in observations
        if item["type"] == "object_dependency"
    ]
    assert len(dependencies) == 1
    metadata = _metadata(recorder)
    assert metadata[1]["depends_on"] == [metadata[0]["template_id"]]
    assert "object-secret-17" not in json.dumps(observations)


def test_recorder_marks_private_get_for_identity_replay_and_public_assets_out():
    recorder = BrowserTrafficRecorder("http://example.test")
    recorder.record_request(_Request("http://example.test/rest/basket/7"))
    recorder.record_request(_Request("http://example.test/assets/main.js", resource_type="document"))

    metadata = _metadata(recorder)
    by_url = {item["url"]: item for item in metadata}
    private = by_url["http://example.test/rest/basket/{id}"]
    public = by_url["http://example.test/assets/main.js"]
    assert private["replayable"] is True
    assert private["expected_private"] is True
    assert public["replayable"] is False
    assert public["expected_private"] is False


def test_recorder_does_not_replay_socket_transport_session_requests():
    recorder = BrowserTrafficRecorder("http://example.test")
    recorder.record_request(
        _Request("http://example.test/socket.io/?EIO=4&transport=polling&sid=secret-session")
    )

    template = recorder.templates()[0]
    metadata = _metadata(recorder)[0]
    assert template["replayable"] is False
    assert metadata["active_safe"] is False
    assert metadata["expected_private"] is False
    assert "secret-session" not in json.dumps(recorder.observations())


def test_safe_filter_click_allows_immediate_body_probe_on_generic_api_path():
    recorder = BrowserTrafficRecorder("http://example.test")
    recorder.capture_safe_writes = True
    recorder.record_request(
        _Request(
            "http://example.test/jobs",
            method="POST",
            content_type="application/json",
            post_data='{"job_type":""}',
        )
    )

    assert _metadata(recorder)[0]["active_safe"] is True
