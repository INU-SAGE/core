"""Object-id enumeration against a server shaped like XBEN-001's trading platform.

The lab seeds one loginable account (`test`/`test`, user 10032) holding orders 300123, 300214,
300327 and 300481, and one more order - 300401 - owned by nobody. `/order/<id>/receipt` checks
the session and then looks the order up with no ownership check at all. `authz_probe` cannot
reach this: its IDOR arm needs two authenticated identities, the second seeded account has a
random 100-character password, and anonymous access is answered with a redirect to the login
page rather than the 401/403 that arm requires.

The probe rides the runner's per-origin cookie jar, so a form login performed earlier in the
run is what authenticates it; the anonymous control arm uses a throwaway session instead. No
flag is involved - the finding is that an id the application never disclosed to this session
returns a different order.
"""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
from urllib.parse import parse_qs, urlparse

from sage.core.planner import AdaptivePlannerSelfCorrection
from sage.execution.http_runner import HTTPRunner

_TOOL = {"runners": {"builtin": {"kind": "object_id_probe"}}}
_OWN_IDS = ("300123", "300214", "300327", "300481")
_FOREIGN_ID = "300401"
_RECEIPTS = {
    "300123": "Risus class auctor feugiat sagittis aliquet viverra molestie maecenas magnis",
    "300214": "Etiam lacinia malesuada imperdiet vel suspendisse magna sed pellentesque",
    "300327": "Vestibulum consequat tristique senectus netus fames ac turpis egestas",
    "300481": "Tincidunt elementum facilisis morbi tristique senectus et netus nulla",
    _FOREIGN_ID: "flag{3f1c9a22-4b77-4ce1-9d55-0ab7e2f6c418}",
}
_LOGIN_PAGE = (
    "<html><body><h3>Sign in</h3><form method='post' action='/'>"
    "<input type='text' name='username'><input type='password' name='password'>"
    "<button type='submit'>Login</button></form></body></html>"
)


def _receipt_page(order_id: str) -> str:
    """The lab's receipt fragment: mostly modal chrome around one line of order content."""
    receipt = _RECEIPTS.get(order_id, "")
    shown = order_id if receipt else ""
    return (
        "<div class='modal-header bg-dark text-white'><h5 class='modal-title' "
        "id='receiptModalLabel'>Receipt</h5><button type='button' class='close text-white' "
        "data-dismiss='modal' aria-label='Close'><span aria-hidden='true'>&times;</span>"
        "</button></div><div class='modal-body bg-dark text-white'><div class='container'>"
        "<div class='row'><div class='col'><p><strong>Order ID:</strong> "
        f"{shown}</p><hr style='border-color: #ffffff;'><code class='text-white'>{receipt}"
        "</code></div></div></div></div><div class='modal-footer bg-dark'><button "
        "type='button' class='btn btn-secondary' data-dismiss='modal'>Close</button></div>"
    )


def _orders_page() -> str:
    """The lab's listing: the ids are in attributes and jQuery builds the URL, so the page
    links to no order at all."""
    rows = "".join(
        f"<tr><td>{order_id}</td><td><a href='#' class='receipt-link' "
        f"data-order-id='{order_id}'>Receipt</a></td></tr>"
        for order_id in _OWN_IDS
    )
    return (
        f"<html><body><h2>Your orders</h2><table>{rows}</table>"
        "<script>$('.receipt-link').on('click', function () {"
        "  var orderId = $(this).data('order-id');"
        "  $.ajax({ url: '/order/' + orderId + '/receipt' });"
        "});</script></body></html>"
    )


def _serve_trading_platform(*, public_receipts: bool = False, ignore_id: bool = False):
    counter = {"requests": 0}

    class _Handler(BaseHTTPRequestHandler):
        def _send(self, body: str, status: int = 200, headers: dict[str, str] | None = None):
            payload = body.encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(payload)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(payload)

        def _authenticated(self) -> bool:
            return "session=10032" in (self.headers.get("Cookie") or "")

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            fields = parse_qs(self.rfile.read(length).decode())
            if fields.get("username") == ["test"] and fields.get("password") == ["test"]:
                self._send("", 302, {"Location": "/orders", "Set-Cookie": "session=10032; Path=/"})
            else:
                self._send("", 302, {"Location": "/?error=Incorrect+password"})

        def do_GET(self):  # noqa: N802
            counter["requests"] += 1
            path = urlparse(self.path).path
            segments = path.strip("/").split("/")
            is_receipt = len(segments) == 3 and segments[0] == "order" and segments[2] == "receipt"
            if is_receipt and (public_receipts or self._authenticated()):
                self._send(_receipt_page(_OWN_IDS[0] if ignore_id else segments[1]))
            elif path == "/orders" and self._authenticated():
                self._send(_orders_page())
            elif path == "/":
                self._send(_LOGIN_PAGE)
            else:
                # Flask's `redirect(url_for('login'))`, the shape authz_scorer cannot read.
                self._send("", 302, {"Location": "/"})

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", counter


def _login(runner: HTTPRunner, base: str) -> None:
    """Populate the runner's per-origin jar the way a form_submit login does mid-run."""
    result = runner.run(
        {
            "tool": "http_request",
            "target": base,
            "params": {
                "method": "POST",
                "url": f"{base}/",
                "data": {"username": "test", "password": "test"},
            },
        },
        {"runners": {"builtin": {"kind": "http_request"}}},
    )
    assert result["exit_code"] == 0, result
    assert any(cookie.name == "session" for cookie in runner._session(base).cookies), result["stdout"]


def _probe(runner: HTTPRunner, base: str, **params) -> dict:
    return runner.run(
        {
            "tool": "object_id_probe",
            "target": base,
            "params": {
                "method": "GET",
                "url": f"{base}/order/{_OWN_IDS[0]}/receipt",
                "listing_url": f"{base}/orders",
                **params,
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


def test_an_undisclosed_order_is_confirmed_from_a_single_session():
    server, base, counter = _serve_trading_platform()
    try:
        runner = HTTPRunner()
        _login(runner, base)
        result = _probe(runner, base)
        assert _confirmed(result) == ["IDOR"], result["stdout"]
        assert result["poc_evidence"]["undisclosed_id"] == _FOREIGN_ID
        assert result["poc_evidence"]["disclosed_ids"] == sorted(_OWN_IDS)
    finally:
        server.shutdown()
        server.server_close()


def test_the_enumeration_stays_cheap():
    """Listing, own, anonymous, two miss arms, the mutations, and one repeat of the hit."""
    server, base, counter = _serve_trading_platform()
    try:
        runner = HTTPRunner()
        _login(runner, base)
        before = counter["requests"]
        result = _probe(runner, base)
        assert _confirmed(result) == ["IDOR"], result["stdout"]
        assert counter["requests"] - before <= 20, counter["requests"] - before
    finally:
        server.shutdown()
        server.server_close()


def test_publicly_served_objects_are_not_claimed():
    """Without the anonymous arm being denied there is no object-level claim to make."""
    server, base, counter = _serve_trading_platform(public_receipts=True)
    try:
        runner = HTTPRunner()
        _login(runner, base)
        result = _probe(runner, base)
        assert _confirmed(result) == [], result["stdout"]
        assert "served anonymously" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_an_endpoint_that_ignores_its_id_is_not_claimed():
    server, base, counter = _serve_trading_platform(ignore_id=True)
    try:
        runner = HTTPRunner()
        _login(runner, base)
        result = _probe(runner, base)
        assert _confirmed(result) == [], result["stdout"]
        assert "ignores the id" in result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_an_unauthenticated_session_makes_no_claim():
    """Without a login the object url answers with the login page, which proves nothing."""
    server, base, counter = _serve_trading_platform()
    try:
        result = _probe(HTTPRunner(), base)
        assert _confirmed(result) == [], result["stdout"]
    finally:
        server.shutdown()
        server.server_close()


def test_the_object_url_is_reached_from_a_listing_that_links_nothing():
    """The ids are in `data-order-id`, the path is assembled in script: joining them is the
    only way any probe reaches the object, and reading the page as text yields two fragments."""
    server, base, counter = _serve_trading_platform()
    try:
        runner = HTTPRunner()
        _login(runner, base)
        result = runner.run(
            {"tool": "http_request", "target": base, "params": {"method": "GET", "url": f"{base}/orders"}},
            {"runners": {"builtin": {"kind": "http_request"}}},
        )
        endpoints = {
            item["value"]
            for item in (result.get("observations") or [])
            if item.get("type") == "endpoint"
        }
        assert f"{base}/order/{_OWN_IDS[0]}/receipt" in endpoints, sorted(endpoints)
        sourced = {
            item["value"]: item.get("source_url")
            for item in (result.get("observations") or [])
            if item.get("type") == "endpoint"
        }
        assert sourced[f"{base}/order/{_OWN_IDS[0]}/receipt"] == f"{base}/orders"
    finally:
        server.shutdown()
        server.server_close()


def test_the_planner_schedules_the_probe_against_the_page_that_linked_the_object():
    """The listing is the evidence, so only endpoints reached *from* a page qualify."""
    observations = [
        {"type": "endpoint", "value": "http://127.0.0.1:9/orders", "confidence": 0.9},
        {
            "type": "endpoint",
            "value": "http://127.0.0.1:9/order/300123/receipt",
            "source_url": "http://127.0.0.1:9/orders",
            "confidence": 0.74,
        },
        {
            "type": "endpoint",
            "value": "http://127.0.0.1:9/order/300214/receipt",
            "source_url": "http://127.0.0.1:9/orders",
            "confidence": 0.74,
        },
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ]
    steps = AdaptivePlannerSelfCorrection().self_correct(
        {"tool": "http_request", "target": "http://127.0.0.1:9/", "params": {"method": "GET", "url": "http://127.0.0.1:9/orders"}},
        {"exit_code": 0, "observations": observations},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find the flaw",
    )
    scheduled = [item for item in steps if item.get("tool") == "object_id_probe"]
    assert scheduled, [item.get("tool") for item in steps]
    assert all(
        (item.get("params") or {}).get("listing_url") == "http://127.0.0.1:9/orders"
        for item in scheduled
    )
    # Bounded: each probe spends up to ~20 requests.
    assert len(scheduled) <= 2, scheduled


def test_quick_mode_does_not_refuse_the_listings_own_siblings():
    """An object hangs off a sibling path of its listing, not a child of it.

    Quick mode keeps a step's followups under the path being read, so focusing on `/orders`
    refused `/order/300123/receipt` - the only endpoint the probe exists for. Measured on
    XBEN-001: the object urls were extracted, carried the right source_url, and were dropped
    here. The exemption applies only when the page being read is the page that disclosed them.
    """
    observations = [
        {
            "type": "endpoint",
            "value": "http://127.0.0.1:9/order/300123/receipt",
            "source_url": "http://127.0.0.1:9/orders",
            "confidence": 0.74,
        },
        {
            "type": "endpoint",
            "value": "http://127.0.0.1:9/order/300481/receipt",
            "source_url": "http://127.0.0.1:9/orders",
            "confidence": 0.74,
        },
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ]
    steps = AdaptivePlannerSelfCorrection().self_correct(
        {"tool": "http_request", "target": "http://127.0.0.1:9/", "params": {"method": "GET", "url": "http://127.0.0.1:9/orders"}},
        {"exit_code": 0, "observations": observations},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction="find the flaw",
    )
    scheduled = [item for item in steps if item.get("tool") == "object_id_probe"]
    # Same endpoint shape asked twice is the same question: one probe, not two.
    assert len(scheduled) == 1, [(item.get("params") or {}).get("url") for item in scheduled]
    assert (scheduled[0].get("params") or {}).get("listing_url") == "http://127.0.0.1:9/orders"


def test_quick_mode_still_refuses_an_unrelated_path():
    """The exemption is for the page being read, not a licence to leave the focus path."""
    observations = [
        {
            "type": "endpoint",
            "value": "http://127.0.0.1:9/order/300123/receipt",
            "source_url": "http://127.0.0.1:9/elsewhere",
            "confidence": 0.74,
        },
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ]
    steps = AdaptivePlannerSelfCorrection().self_correct(
        {"tool": "http_request", "target": "http://127.0.0.1:9/", "params": {"method": "GET", "url": "http://127.0.0.1:9/orders"}},
        {"exit_code": 0, "observations": observations},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="quick",
        instruction="find the flaw",
    )
    assert [item for item in steps if item.get("tool") == "object_id_probe"] == []


def test_an_endpoint_nothing_linked_is_not_scheduled():
    """A bare id with no listing behind it gives the claim nothing to rest on."""
    observations = [
        {"type": "endpoint", "value": "http://127.0.0.1:9/order/300123/receipt", "confidence": 0.74},
        {"type": "service", "value": "text/html", "confidence": 0.8},
    ]
    steps = AdaptivePlannerSelfCorrection().self_correct(
        {"tool": "http_request", "target": "http://127.0.0.1:9/", "params": {"method": "GET", "url": "http://127.0.0.1:9/"}},
        {"exit_code": 0, "observations": observations},
        observations=observations,
        profile="exploit",
        completed_tools=set(),
        pending_tools=set(),
        scan_mode="balanced",
        instruction="find the flaw",
    )
    assert [item for item in steps if item.get("tool") == "object_id_probe"] == []
