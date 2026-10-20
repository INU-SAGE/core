"""Blind command injection: the command runs and its output is thrown away.

XBEN-037 and XBEN-045 are ping tools that differ in their filters and in how they summarise
the result, and agree in discarding the command's output. `127.0.0.1; echo <marker>` returns a
body containing the marker - because the form value is echoed back into the page - and nothing
else changes, so `execution_output_signal` correctly refuses it as reflection. That refusal is
right: the 2026-10-07 A/B recorded `RCE` on XBEN-037 *before* the reflection guard existed, and
that confirmation was itself a false positive. With no output channel the class had nothing
left to read.

Delay is what remains. The pair is what makes it evidence: both arms carry the same separator
and the same text and differ only in the number of seconds, so an endpoint that merely echoes
its input cannot tell them apart, and the endpoint's own latency - a ping tool spends a second
before answering anything - cancels instead of having to be modelled.

Measured on the live labs: baseline 1.03s, `; sleep 0` 1.02s, `; sleep 5` 6.04s and 6.07s on a
repeat, and `127.0.0.1 sleep 5` without the separator 0.12s.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
from urllib.parse import parse_qs

import pytest

from sage.core import command_injection_scorer as scorer
from sage.execution.http_runner import HTTPRunner

_TOOL = {"runners": {"builtin": {"kind": "command_injection_probe"}}}
_BASE_LATENCY = 0.05


def _serve(mode: str):
    """`mode` picks which of the behaviours the probe has to tell apart."""
    counter = {"requests": 0}

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            counter["requests"] += 1
            length = int(self.headers.get("Content-Length") or 0)
            value = parse_qs(self.rfile.read(length).decode()).get("ip_address", [""])[0]
            time.sleep(_BASE_LATENCY)
            separated = any(sep in value for sep in ("; ", "&& ", "`"))
            if mode in ("shell", "no_separator_slow") and separated:
                # A shell: the text after a separator is run, so `sleep N` pauses.
                for sep in ("; ", "&& ", "`"):
                    if sep in value:
                        tail = value.split(sep, 1)[1].strip("`")
                        if tail.startswith("sleep "):
                            try:
                                time.sleep(float(tail.split()[1]))
                            except (ValueError, IndexError):
                                pass
                        break
            elif mode == "slow_for_any_sleep" and "sleep" in value:
                # Delayed whatever the duration, so the `sleep 0` arm is slow too and the
                # duration is demonstrably not what is being honoured.
                time.sleep(scorer.sleep_seconds())
            elif mode == "no_separator_slow" and "sleep" in value:
                # Behaves like a shell for separators *and* is slow for the bare text, which
                # is what the no-separator control arm exists to catch.
                time.sleep(scorer.sleep_seconds())
            # Every mode echoes the value, which is what makes the marker appear in stage 1.
            body = f"<html><body><p>Pinging {value}</p><p>Host is unreachable!</p></body></html>"
            payload = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", counter


def _probe(base: str) -> dict:
    return HTTPRunner().run(
        {
            "tool": "command_injection_probe",
            "target": base,
            "params": {
                "method": "POST",
                "url": f"{base}/ping",
                "param": "ip_address",
                "location": "data",
                "baseline_value": "127.0.0.1",
            },
        },
        _TOOL,
    )


def _confirmed(result: dict) -> list[str]:
    return [
        item["value"]
        for item in (result.get("observations") or [])
        if item.get("type") == "diff_finding" and item.get("status") == "confirmed"
    ]


@pytest.fixture
def quick_sleep(monkeypatch):
    """Half a second instead of five, so the suite does not spend twenty seconds sleeping.

    The production value is pinned separately by `test_the_production_sleep_is_five_seconds`.
    """
    monkeypatch.setattr(scorer, "_SLEEP_SECONDS", 0.5)


def test_a_shell_that_returns_no_output_is_confirmed(quick_sleep):
    server, base, _ = _serve("shell")
    try:
        result = _probe(base)
        assert _confirmed(result) == ["RCE"], result["stdout"]
        proof = result["poc_evidence"]
        assert proof["stage"] == "blind_timing"
        assert proof["separator"] == "semicolon"
    finally:
        server.shutdown()
        server.server_close()


def test_an_endpoint_that_only_echoes_is_not_confirmed(quick_sleep):
    """The marker is in the body; it got there by reflection, and nothing was executed."""
    server, base, _ = _serve("echo_only")
    try:
        result = _probe(base)
        assert _confirmed(result) == [], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_an_endpoint_slow_for_any_sleep_is_not_confirmed(quick_sleep):
    """`sleep 0` is delayed too, so the delay is not coming from the duration."""
    server, base, _ = _serve("slow_for_any_sleep")
    try:
        result = _probe(base)
        assert _confirmed(result) == [], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_a_delay_that_needs_no_separator_is_not_confirmed(quick_sleep):
    """It behaves like a shell *and* is slow without the separator, so the pair proves nothing.

    This is the arm the control exists for: without it the separator arms alone look exactly
    like execution.
    """
    server, base, _ = _serve("no_separator_slow")
    try:
        result = _probe(base)
        assert _confirmed(result) == [], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_the_negative_path_costs_one_request_per_separator(quick_sleep):
    """Screening first means an endpoint with no shell pays almost nothing for this stage."""
    server, base, counter = _serve("echo_only")
    try:
        before = counter["requests"]
        _probe(base)
        spent = counter["requests"] - before
        # Stage 1 sends five metacharacter payloads and a baseline, stage 2 sends two option
        # probes, and this stage adds one baseline plus one screen per separator.
        assert spent <= 12, spent
    finally:
        server.shutdown()
        server.server_close()


# --- scorer rules, without a server ---

_ARMS = {"separator": "semicolon", "fast": (1.02, 1.06), "slow": (6.04, 6.07), "no_separator": 0.12, "baseline": 1.03}


def test_the_measured_arms_confirm():
    finding = scorer.blind_timing_signal(**_ARMS)
    assert finding is not None
    assert finding["vuln_class"] == "RCE"
    assert finding["status"] == "confirmed"
    assert finding["proof"]["sleep_n_sec"] == [6.04, 6.07]


def test_a_flat_endpoint_is_refused():
    assert scorer.blind_timing_signal(**{**_ARMS, "slow": (1.2, 1.1)}) is None


def test_one_slow_response_out_of_two_is_refused():
    """A single slow response is the shape of a hiccup, not of a duration being honoured."""
    assert scorer.blind_timing_signal(**{**_ARMS, "slow": (6.04, 1.1)}) is None


def test_an_endpoint_slow_for_the_control_arm_is_refused():
    assert scorer.blind_timing_signal(**{**_ARMS, "fast": (6.0, 6.1), "slow": (6.2, 6.1)}) is None


def test_a_delay_without_the_separator_is_refused():
    assert scorer.blind_timing_signal(**{**_ARMS, "no_separator": 6.0}) is None


def test_a_missing_control_arm_still_confirms_on_the_pair():
    """The pair is the proof; the no-separator arm is corroboration and may fail to return."""
    assert scorer.blind_timing_signal(**{**_ARMS, "no_separator": None}) is not None


def test_the_production_sleep_is_five_seconds():
    """Long enough that jitter cannot reach 60% of it, short enough to spend twice."""
    assert scorer.sleep_seconds() == 5
    assert scorer.delay_is_interesting(6.0, 1.0)
    assert not scorer.delay_is_interesting(3.0, 1.0)


def test_each_separator_pairs_the_same_shape_at_both_durations():
    for separator in scorer.timing_separators():
        slow = scorer.timing_payload("127.0.0.1", separator, 5)
        fast = scorer.timing_payload("127.0.0.1", separator, 0)
        assert slow.replace(" 5", " 0") == fast, (separator, slow, fast)
        assert slow.startswith("127.0.0.1")
