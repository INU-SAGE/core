from __future__ import annotations

import concurrent.futures
import json
from types import SimpleNamespace
import threading

import pytest

from sage.execution.http_runner import HTTPRunner
from sage.core.budget import HTTPRequestBudget
from sage.execution.runner import ExecutionRuntime
import sage.execution.runner as runner_module


class _CachedHTTP:
    def __init__(self):
        self.calls = 0
        self.hydrated = []

    def run(self, step, tool):
        self.calls += 1
        return {
            "observations": [{"type": "endpoint", "value": "/cached", "confidence": 0.8}],
            "stdout": "ok",
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin",
            "http_requests": 1,
            "http_response_bytes": 123,
        }

    def ingest_cached_observations(self, observations):
        self.hydrated.extend(observations)


def _http_manifest():
    return {
        "settings": {"execution": {"prefer": ["builtin"], "cache_ttl_sec": 3600}},
        "tools": {"http_request": {"runners": {"builtin": {"kind": "http_request"}}}},
    }


def test_runtime_shares_one_network_budget_across_all_network_runners():
    runtime = ExecutionRuntime()
    budget = HTTPRequestBudget(max_requests=10)

    runtime.configure_network_budget(budget)

    assert runtime.http.request_budget is budget
    assert runtime.browser.request_budget is budget
    assert runtime.local.request_budget is budget
    assert runtime.container.request_budget is budget
    assert runtime.remote.request_budget is budget


def test_runtime_cache_hit_does_not_recount_original_http_traffic(tmp_path, monkeypatch):
    http = _CachedHTTP()
    runtime = ExecutionRuntime(http=http)
    monkeypatch.setattr(runtime, "_cache_path", lambda: tmp_path / "results.json")
    step = {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {"method": "GET", "path": "/public"},
    }

    first = runtime.execute(step, _http_manifest())
    second = runtime.execute(step, _http_manifest())

    assert first["http_requests"] == 1
    assert first["http_response_bytes"] == 123
    assert second["cached"] is True
    assert second["http_requests"] == 0
    assert second["http_response_bytes"] == 0
    assert http.calls == 1
    assert http.hydrated


def test_http_runner_attributes_metrics_to_each_concurrent_run(monkeypatch):
    runner = HTTPRunner()
    barrier = threading.Barrier(2)

    def fake_run(step, tool):
        barrier.wait(timeout=2)
        body = step["params"]["body"]
        runner._record_request()
        runner._record_response(SimpleNamespace(content=body, text=body.decode()))
        barrier.wait(timeout=2)
        return {"observations": [], "stdout": "", "stderr": "", "exit_code": 0, "runner": "builtin"}

    monkeypatch.setattr(runner, "_run", fake_run)
    steps = [
        {"tool": "http_request", "params": {"body": b"abc"}},
        {"tool": "http_request", "params": {"body": b"1234567"}},
    ]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda step: runner.run(step, {}), steps))

    assert [result["http_requests"] for result in results] == [1, 1]
    assert [result["http_response_bytes"] for result in results] == [3, 7]
    assert runner.metrics_snapshot() == (2, 10)


def test_http_runner_counts_timed_out_request_without_response(monkeypatch):
    runner = HTTPRunner()

    class _Session:
        def request(self, **kwargs):
            import requests

            raise requests.Timeout("slow")

    monkeypatch.setattr(runner, "_session", lambda target: _Session())
    result = runner.run(
        {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET"}},
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert result["exit_code"] == 124
    assert result["http_requests"] == 1
    assert result["http_response_bytes"] == 0


def test_http_runner_stops_before_request_when_run_budget_is_exhausted(monkeypatch):
    runner = HTTPRunner(request_budget=HTTPRequestBudget(max_requests=1))
    calls = 0

    class _Session:
        def request(self, **kwargs):
            nonlocal calls
            calls += 1
            import requests

            raise requests.Timeout("slow")

    monkeypatch.setattr(runner, "_session", lambda target: _Session())
    step = {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET"}}
    tool = {"runners": {"builtin": {"kind": "http_request"}}}

    first = runner.run(step, tool)
    second = runner.run(step, tool)

    assert first["http_requests"] == 1
    assert second["exit_code"] == 75
    assert second["budget_exhausted"] is True
    assert second["http_requests"] == 0
    assert calls == 1


def test_http_runner_retries_idempotent_transport_error_with_shared_budget(monkeypatch):
    sleeps = []
    budget = HTTPRequestBudget(
        max_requests=3,
        max_retries=1,
        retry_backoff_sec=0.25,
        sleeper=sleeps.append,
    )
    runner = HTTPRunner(request_budget=budget)
    calls = 0

    class _Response:
        status_code = 200
        reason = "OK"
        url = "http://example.com"
        headers = {"Content-Type": "text/plain"}
        text = "ok"
        content = b"ok"

        def iter_content(self, chunk_size):
            yield b"ok"

        def close(self):
            return None

    class _Session:
        def request(self, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                import requests

                raise requests.ConnectionError("reset")
            return _Response()

    monkeypatch.setattr(runner, "_session", lambda target: _Session())
    result = runner.run(
        {"tool": "http_request", "target": "http://example.com", "params": {"method": "GET"}},
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert result["exit_code"] == 0
    assert result["http_requests"] == 2
    assert sleeps == [0.25]
    assert budget.to_dict()["retry_attempts"] == 1


def test_http_runner_releases_concurrency_lease_on_unexpected_client_error():
    budget = HTTPRequestBudget(max_requests=1, max_concurrency=1)
    runner = HTTPRunner(request_budget=budget)

    class _Session:
        def request(self, **kwargs):
            raise RuntimeError("client adapter failed")

    with pytest.raises(RuntimeError, match="client adapter failed"):
        runner._send_budgeted_request(
            _Session(),
            method="GET",
            url="http://example.com",
            params={},
            data=None,
            json_body=None,
            headers={},
            timeout=1,
        )

    assert budget.to_dict()["active_requests"] == 0


def test_http_runner_streams_only_bounded_response_body(monkeypatch):
    runner = HTTPRunner(max_response_bytes=8)

    class _StreamingResponse:
        status_code = 200
        reason = "OK"
        url = "http://example.com/large"
        headers = {"Content-Type": "text/plain"}

        def __init__(self):
            self._content = False
            self._content_consumed = False
            self.chunks_read = 0
            self.closed = False

        @property
        def text(self):
            assert self._content_consumed, "response.text consumed the unbounded stream"
            return self._content.decode("utf-8", errors="replace")

        def iter_content(self, chunk_size):
            assert chunk_size == 9
            for chunk in (b"1234", b"5678", b"must-not-be-read"):
                self.chunks_read += 1
                yield chunk

        def close(self):
            self.closed = True

    response = _StreamingResponse()
    captured = {}

    class _Session:
        def request(self, **kwargs):
            captured.update(kwargs)
            return response

    monkeypatch.setattr(runner, "_session", lambda target: _Session())
    result = runner.run(
        {
            "tool": "http_request",
            "target": "http://example.com/large",
            "params": {"method": "GET"},
        },
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert result["exit_code"] == 0
    assert captured["stream"] is True
    assert response._content == b"12345678"
    assert response.chunks_read == 3
    assert response.closed is True
    assert "[SAGE response truncated]" in result["stdout"]
    assert result["http_requests"] == 1
    assert result["http_response_bytes"] == 9


def test_http_runner_does_not_mark_exact_limit_as_truncated(monkeypatch):
    runner = HTTPRunner(max_response_bytes=8)

    class _ExactResponse:
        status_code = 200
        reason = "OK"
        url = "http://example.com/exact"
        headers = {"Content-Type": "text/plain"}
        _content = False
        _content_consumed = False

        @property
        def text(self):
            return self._content.decode()

        def iter_content(self, chunk_size):
            yield b"1234"
            yield b"5678"

        def close(self):
            return None

    response = _ExactResponse()

    class _Session:
        def request(self, **kwargs):
            return response

    monkeypatch.setattr(runner, "_session", lambda target: _Session())
    result = runner.run(
        {"tool": "http_request", "target": response.url, "params": {"method": "GET"}},
        {"runners": {"builtin": {"kind": "http_request"}}},
    )

    assert response._sage_response_truncated is False
    assert "[SAGE response truncated]" not in result["stdout"]
    assert result["http_response_bytes"] == 8


class _AdvancingRunner:
    def __init__(self, clock, *, advance, exit_code):
        self.clock = clock
        self.advance = advance
        self.exit_code = exit_code
        self.timeouts = []

    def run(self, step, tool):
        self.timeouts.append(step["timeout_sec"])
        self.clock["now"] += self.advance
        return {
            "observations": [],
            "stdout": "",
            "stderr": "timeout" if self.exit_code == 124 else "",
            "exit_code": self.exit_code,
        }


def _deadline_manifest():
    return {
        "settings": {"execution": {"prefer": ["local", "container"]}},
        "tools": {
            "probe": {
                "runners": {
                    "local": {"command": "probe"},
                    "container": {"image": "probe"},
                }
            }
        },
    }


def test_runtime_passes_only_remaining_deadline_to_fallback(monkeypatch):
    clock = {"now": 100.0}
    local = _AdvancingRunner(clock, advance=1.2, exit_code=124)
    container = _AdvancingRunner(clock, advance=0.1, exit_code=0)
    monkeypatch.setattr(runner_module.time, "monotonic", lambda: clock["now"])
    runtime = ExecutionRuntime(local=local, container=container, cache_enabled=False)

    result = runtime.execute(
        {"tool": "probe", "target": "repo", "params": {}, "timeout_sec": 3},
        _deadline_manifest(),
    )

    assert result["exit_code"] == 0
    assert local.timeouts == [3]
    assert container.timeouts == [2]


def test_runtime_preserves_timeout_when_step_deadline_is_exhausted(monkeypatch):
    clock = {"now": 100.0}
    local = _AdvancingRunner(clock, advance=3.1, exit_code=124)
    container = _AdvancingRunner(clock, advance=0, exit_code=0)
    monkeypatch.setattr(runner_module.time, "monotonic", lambda: clock["now"])
    runtime = ExecutionRuntime(local=local, container=container, cache_enabled=False)

    result = runtime.execute(
        {"tool": "probe", "target": "repo", "params": {}, "timeout_sec": 3},
        _deadline_manifest(),
    )

    assert result["exit_code"] == 124
    assert result["runner"] == "local"
    assert result["stderr"] == "step deadline exhausted"
    assert container.timeouts == []
    assert result["attempts"][-1]["skipped"] == "step_deadline_exhausted"


class _FlakyHTTP(_CachedHTTP):
    def run(self, step, tool):
        result = super().run(step, tool)
        result["exit_code"] = 1 if self.calls == 1 else 0
        return result


def test_runtime_does_not_cache_transient_failure(tmp_path, monkeypatch):
    http = _FlakyHTTP()
    runtime = ExecutionRuntime(http=http)
    monkeypatch.setattr(runtime, "_cache_path", lambda: tmp_path / "results.json")
    step = {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {"method": "GET", "path": "/public"},
    }

    failed = runtime.execute(step, _http_manifest())
    recovered = runtime.execute(step, _http_manifest())
    cached = runtime.execute(step, _http_manifest())

    assert failed["exit_code"] == 1
    assert recovered["exit_code"] == 0
    assert not recovered.get("cached", False)
    assert cached["cached"] is True
    assert http.calls == 2


def test_runtime_discards_malformed_cache_entry(tmp_path, monkeypatch):
    http = _CachedHTTP()
    runtime = ExecutionRuntime(http=http)
    cache_path = tmp_path / "results.json"
    cache_path.write_text(
        json.dumps({"poisoned": {"ts": "not-a-timestamp", "result": {"exit_code": 0}}}),
        encoding="utf-8",
    )
    monkeypatch.setattr(runtime, "_cache_path", lambda: cache_path)
    step = {
        "tool": "http_request",
        "target": "http://example.com",
        "params": {"method": "GET", "path": "/public"},
    }

    result = runtime.execute(step, _http_manifest())
    runtime.flush_cache()
    persisted = json.loads(cache_path.read_text(encoding="utf-8"))

    assert result["exit_code"] == 0
    assert "poisoned" not in persisted
    assert len(persisted) == 1


class _CodeRunner:
    def run(self, step, tool):
        return {
            "observations": [],
            "stdout": step["target"],
            "stderr": "",
            "exit_code": 0,
            "runner": "builtin_code",
        }


def test_runtime_concurrent_cache_writes_preserve_all_entries(tmp_path, monkeypatch):
    runtime = ExecutionRuntime(code=_CodeRunner(), cache_flush_interval_sec=3600)
    cache_path = tmp_path / "results.json"
    monkeypatch.setattr(runtime, "_cache_path", lambda: cache_path)
    manifest = {
        "settings": {"execution": {"prefer": ["builtin_code"]}},
        "tools": {"repo_index": {"runners": {"builtin_code": {"kind": "repo_index"}}}},
    }
    steps = [
        {"tool": "repo_index", "target": f"repo-{index}", "params": {}}
        for index in range(24)
    ]

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda step: runtime.execute(step, manifest), steps))
    runtime.flush_cache()

    assert all(result["exit_code"] == 0 for result in results)
    assert len(json.loads(cache_path.read_text(encoding="utf-8"))) == len(steps)
