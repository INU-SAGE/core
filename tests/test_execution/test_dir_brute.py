"""Builtin dir_brute finds unlinked paths and ignores the not-found signature."""

from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading

from sage.execution.http_runner import HTTPRunner

# Paths that "exist" on the fake server (must be in the wordlist to be found).
# /admin,/board: real 200 content; /upload: protected 403; /api: 302 to a SPECIFIC resource.
# /config: 302 bounce to the generic /main landing -> must NOT be reported (default behaviour).
_REAL = {"/admin": 200, "/board": 200, "/upload": 403, "/api": 302, "/config": 302}


def _make_server(soft_404: bool = False):
    class _Handler(BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            path = self.path.split("?")[0]
            if path in _REAL:
                code = _REAL[path]
                body = f"<html>{path} page content here padded</html>".encode() * 3
                self.send_response(code)
                if code in (301, 302):
                    # /config bounces to the generic landing; /api points at a real sub-resource.
                    self.send_header("Location", "/main" if path == "/config" else "/api/v1/items")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            # not found: soft-404 (200 catch-all) or a real 404
            body = b"<html>not found generic page</html>"
            self.send_response(200 if soft_404 else 404)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _tool():
    return {"runners": {"builtin": {"kind": "dir_brute"}}}


def _run(base):
    step = {"tool": "dir_brute", "target": base, "params": {"max_paths": 130}}
    return HTTPRunner().run(step, _tool())


def test_dir_brute_finds_unlinked_paths():
    server, base = _make_server(soft_404=False)
    try:
        result = _run(base)
        found = {o["value"] for o in result["observations"] if o["type"] == "endpoint"}
        assert f"{base}/admin" in found
        assert f"{base}/board" in found
        assert f"{base}/upload" in found  # 403 still means it exists
        assert f"{base}/api" in found     # 302 to a specific sub-resource
        # a 302 that just bounces to the generic /main landing is default behaviour, not a hit
        assert f"{base}/config" not in found
    finally:
        server.shutdown()
        server.server_close()


def test_protected_paths_flagged_as_auth_surface():
    server, base = _make_server(soft_404=False)
    try:
        result = _run(base)
        auth = {o["value"] for o in result["observations"] if o["type"] == "auth_surface"}
        assert f"{base}/upload" in auth  # 403
    finally:
        server.shutdown()
        server.server_close()


def test_soft_404_catchall_does_not_produce_noise():
    # Server answers 200 for everything; only the real, differently-sized pages should be hits.
    server, base = _make_server(soft_404=True)
    try:
        result = _run(base)
        found = {o["value"] for o in result["observations"] if o["type"] == "endpoint"}
        # /admin and /board have distinct larger bodies -> hits; nonexistent stays quiet.
        assert f"{base}/admin" in found
        # a path that isn't in _REAL must not be reported despite the 200 catch-all
        assert f"{base}/phpmyadmin" not in found
    finally:
        server.shutdown()
        server.server_close()


def test_the_wordlist_carries_no_path_that_ends_the_session():
    """This probe fetches with the shared session, so requesting one logs the scanner out.

    The same defect was already fixed for planner followups; it was still live here. Measured:
    across 33 development labs dir_brute hit `/logout` six times, XBEN-001 and XBEN-003 among
    them - the two labs whose access-control findings depend on staying logged in.
    """
    from sage.execution.probes.dir_brute import WORDLIST, _SESSION_ENDING

    for path in WORDLIST:
        segments = path.strip("/").lower().split("/")
        assert not any(seg in _SESSION_ENDING for seg in segments), path


def test_quick_mode_keeps_every_path_the_evidence_ever_found():
    """The quick slice was halved; it must still cover what 33 labs actually discovered.

    `logout` is excluded on purpose - it is gone from the wordlist entirely.
    """
    from sage.core.planner import AdaptivePlannerSelfCorrection  # noqa: F401
    from sage.execution.probes.dir_brute import WORDLIST

    ever_found = ["admin", "login", "register", "console", "dashboard"]
    quick_slice = WORDLIST[:20]
    for path in ever_found:
        assert path in quick_slice, (path, quick_slice)


def test_the_planner_asks_for_the_measured_quick_slice():
    import re
    from pathlib import Path

    source = Path("core/planner.py").read_text()
    line = re.search(r'dir_brute_paths = \{.*?\}\.get\(scan_mode, \d+\)', source, re.S)
    assert line, "dir_brute_paths mapping not found"
    assert '"quick": 20' in line.group(0), line.group(0)
