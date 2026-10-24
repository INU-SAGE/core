"""Blind SQL injection: the statement runs and nothing it returned reaches the page.

One lab interpolates a form field into a prepared statement, executes it, fetches the rows into
a variable and renders a fixed "Contact sent successfully" page. The boolean oracles above can
see nothing - every response is byte-identical - so delay is the only channel left.

This mirrors the paired-duration test already proven for command injection. The pair is the
evidence: both arms carry the same injection and the same text, differing only in the number of
seconds, so the application's own latency cancels and a value that is merely stored cannot tell
the two durations apart.

`OR`, not `AND`: that lab's statement ANDs four bound placeholders before the injected field,
and a false conjunct lets the engine skip the sleep entirely.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
from urllib.parse import parse_qs

import pytest

from sage.core import sql_payloads
from sage.execution.http_runner import HTTPRunner

_TOOL = {"runners": {"builtin": {"kind": "differential_probe"}}}
_BASE_LATENCY = 0.02
_FIXED_PAGE = "<html><body><h2>Contact sent successfully</h2><p>We will respond shortly</p></body></html>"


def _serve(mode: str):
    counter = {"requests": 0}

    class _H(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            counter["requests"] += 1
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
            value = parse_qs(raw).get("fullname", [""])[0]
            time.sleep(_BASE_LATENCY)
            lowered = value.lower()
            seconds = 0.0
            if "sleep(" in lowered:
                try:
                    seconds = float(lowered.split("sleep(", 1)[1].split(")", 1)[0])
                except (ValueError, IndexError):
                    seconds = 0.0
            if mode == "vulnerable_with_error_page" and "'" in value and not seconds:
                # A malformed statement: the driver's error page, which the rules above read as
                # a likely-tier SQLi and which used to stop the timing stage from running.
                payload = b"<html><body>Error in query: You have an error in your SQL syntax</body></html>"
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if mode in ("vulnerable", "vulnerable_with_error_page") and "'" in value and seconds:
                time.sleep(seconds)          # the engine evaluates the injected call
            elif mode == "slow_for_any_length" and len(value) > 12:
                time.sleep(sql_payloads.sql_sleep_seconds())
            # The result of the query is never rendered: every response is this same page.
            payload = _FIXED_PAGE.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *a):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", counter


def _probe(base: str) -> dict:
    return HTTPRunner().run(
        {
            "tool": "differential_probe",
            "target": base,
            "params": {
                "method": "POST", "url": f"{base}/send.php", "param": "fullname",
                "location": "data", "baseline_value": "sage",
                "payloads": ["sage'"], "marker": "SAGE_DIFF_MARK7",
            },
        },
        _TOOL,
    )


def _confirmed(result: dict) -> list[str]:
    return [
        item["value"] for item in (result.get("observations") or [])
        if item.get("type") == "diff_finding" and item.get("status") == "confirmed"
    ]


@pytest.fixture
def quick_sleep(monkeypatch):
    """Half a second instead of five. The production value is pinned by its own test."""
    monkeypatch.setattr(sql_payloads, "_SQL_SLEEP_SECONDS", 0.5)


def test_a_statement_whose_result_is_discarded_is_confirmed(quick_sleep):
    server, base, _ = _serve("vulnerable")
    try:
        result = _probe(base)
        assert "SQLi" in _confirmed(result), result["stdout"]
        assert result["poc_evidence"]["sql_blind_timing"]["stage"] == "sql_blind_timing"
    finally:
        server.shutdown()
        server.server_close()


def test_an_endpoint_that_ignores_the_value_is_not_confirmed(quick_sleep):
    server, base, _ = _serve("inert")
    try:
        assert _confirmed(_probe(base)) == [], _probe(base)["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_an_endpoint_slow_for_any_long_value_is_not_confirmed(quick_sleep):
    """The SLEEP(0) arm is the same length, so it is delayed too and guard two refuses."""
    server, base, _ = _serve("slow_for_any_length")
    try:
        assert _confirmed(_probe(base)) == [], _probe(base)["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_the_negative_path_costs_one_request_per_form(quick_sleep):
    server, base, counter = _serve("inert")
    try:
        before = counter["requests"]
        _probe(base)
        spent = counter["requests"] - before
        # Baseline, the configured payload, the boolean arms, then one screen per timing form.
        assert spent <= 20, spent
    finally:
        server.shutdown()
        server.server_close()


def test_the_production_sleep_is_five_seconds():
    assert sql_payloads.sql_sleep_seconds() == 5
    assert sql_payloads.sql_delay_is_interesting(6.0, 1.0)
    assert not sql_payloads.sql_delay_is_interesting(3.0, 1.0)


def test_each_form_pairs_the_same_text_at_both_durations():
    for form in sql_payloads.sql_timing_forms():
        slow = sql_payloads.sql_timing_payload("sage", form, 5)
        fast = sql_payloads.sql_timing_payload("sage", form, 0)
        assert slow.replace("SLEEP(5)", "SLEEP(0)") == fast, (form, slow, fast)
        assert slow.startswith("sage")
        assert " OR " in slow, "a conjunct can be short-circuited away; OR cannot"


def test_a_likely_tier_finding_does_not_block_the_timing_stage():
    """An SQL error at the likely tier says 'go and confirm', not 'stop'.

    The stage was gated on an empty findings list. The rules above can leave a `SQLi` at the
    likely tier - an error appeared in the crafted response and not the baseline - and the one
    lab this stage was written for answers a malformed statement with exactly that. So the
    stage was skipped on the lab it existed to reach.
    """
    server, base, _ = _serve("vulnerable_with_error_page")
    try:
        result = _probe(base)
        assert "SQLi" in _confirmed(result), result["stdout"]
        assert "sql blind timing" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()
