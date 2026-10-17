"""Out-of-band (OOB) interaction listener — SAGE's "collaborator" channel.

Many high-impact vulnerabilities leave *no trace in the HTTP response*: blind SSRF, blind
XXE, out-of-band command execution, and OOB SQL injection all succeed silently as far as
the response body is concerned. The only proof is that the target reached out to a server
*we* control. This module is that server.

The probe (see ``core.oob_payloads``) embeds a unique token in a callback URL and injects
it into a request parameter. If the target is vulnerable it fetches that URL, and the
inbound request lands here. Correlating the token we sent with the token we received is a
deterministic, binary verdict — no LLM, no heuristics, near-zero false positives — which
fits SAGE's local-first / local-LLM direction.

By default the listener binds an ephemeral port on ``127.0.0.1`` so a locally reachable
target (a repro app, a wargame on the same host) can call back with no external infra. Set
``SAGE_OOB_BASE_URL`` to point probes at an external collaborator instead (its own logs
must then be correlated out of band).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import time
from typing import Any
from urllib.parse import parse_qsl, quote, urlparse

import requests


@dataclass
class OOBInteraction:
    """A single inbound callback recorded by the listener."""

    ts: float
    method: str
    path: str
    host: str
    remote: str
    user_agent: str = ""
    headers: dict[str, str] = field(default_factory=dict)

    def mentions(self, token: str) -> bool:
        """True if this callback carries ``token`` (in its path or Host header)."""
        if not token:
            return False
        return token in self.path or token in self.host


class _RecordingHandler(BaseHTTPRequestHandler):
    # ``server`` is our OOBListener-owned ThreadingHTTPServer; it carries the sink.
    def _record(self) -> None:
        host = self.headers.get("Host", "")
        interaction = OOBInteraction(
            ts=time.time(),
            method=self.command,
            path=self.path,
            host=host,
            remote=self.client_address[0] if self.client_address else "",
            user_agent=self.headers.get("User-Agent", ""),
            headers={k: v for k, v in self.headers.items()},
        )
        self.server.record_interaction(interaction)  # type: ignore[attr-defined]

    def _respond(self) -> None:
        # A tiny, benign 1x1-style response so a target's fetch resolves cleanly.
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 (http.server API)
        self._record()
        self._respond()

    def do_POST(self) -> None:  # noqa: N802
        # Drain any body so the socket closes cleanly, then treat like any callback.
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length > 0:
            try:
                self.rfile.read(length)
            except Exception:
                pass
        self._record()
        self._respond()

    do_HEAD = do_GET  # noqa: N815
    do_PUT = do_POST  # noqa: N815

    def log_message(self, *args: Any) -> None:  # silence default stderr logging
        return


class _RecordingServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._interactions: list[OOBInteraction] = []
        self._lock = threading.Lock()

    def record_interaction(self, interaction: OOBInteraction) -> None:
        with self._lock:
            self._interactions.append(interaction)

    def snapshot(self) -> list[OOBInteraction]:
        with self._lock:
            return list(self._interactions)


class OOBListener:
    """A local HTTP collaborator that records inbound callbacks for token correlation."""

    def __init__(self, host: str = "127.0.0.1", port: int = 0, advertise_host: str | None = None) -> None:
        self._host = host
        self._advertise_host = advertise_host or host
        self._requested_port = port
        self._server: _RecordingServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def base_url(self) -> str:
        if self._server is None:
            raise RuntimeError("OOB listener is not started")
        port = self._server.server_address[1]
        return f"http://{self._advertise_host}:{port}"

    def start(self) -> "OOBListener":
        if self._server is not None:
            return self
        self._server = _RecordingServer((self._host, self._requested_port), _RecordingHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, name="sage-oob-listener", daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def interactions(self) -> list[OOBInteraction]:
        if self._server is None:
            return []
        return self._server.snapshot()

    def received_tokens(self, candidate_tokens: list[str]) -> set[str]:
        """Return the subset of ``candidate_tokens`` that have appeared in a callback."""
        interactions = self.interactions()
        return {tok for tok in candidate_tokens if any(hit.mentions(tok) for hit in interactions)}

    def exfil_for_token(self, token: str) -> list[str]:
        """Return data exfiltrated to callbacks carrying ``token`` (values of query params in
        the callback path, e.g. the ``c=`` cookie an XSS payload beaconed back)."""
        from urllib.parse import parse_qsl, urlparse

        out: list[str] = []
        for hit in self.interactions():
            if not hit.mentions(token):
                continue
            for _key, value in parse_qsl(urlparse(hit.path).query, keep_blank_values=True):
                value = value.strip()
                if value and value not in out:
                    out.append(value)
        return out

    def __enter__(self) -> "OOBListener":
        return self.start()

    def __exit__(self, *exc: Any) -> None:
        self.stop()


class OOBPollClient:
    """Generic external collaborator poll adapter.

    ``poll_url`` may contain ``{token}``; otherwise the token is sent as a query parameter.
    Responses may expose an event list under ``interactions``, ``events``, or ``data``.
    Only bounded callback metadata is retained.
    """

    def __init__(
        self,
        *,
        base_url: str,
        poll_url: str,
        api_key: str = "",
        timeout: float = 5.0,
        wait_sec: float = 5.0,
        poll_interval: float = 0.5,
        session: requests.Session | None = None,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self.poll_url = poll_url
        self.api_key = api_key
        self.timeout = max(0.2, min(float(timeout), 30.0))
        self.wait_sec = max(0.0, min(float(wait_sec), 60.0))
        self.poll_interval = max(0.1, min(float(poll_interval), 5.0))
        self.session = session or requests.Session()
        self._interactions: list[OOBInteraction] = []

    @property
    def base_url(self) -> str:
        return self._base_url

    def start(self) -> "OOBPollClient":
        return self

    def stop(self) -> None:
        self.session.close()

    @staticmethod
    def _event_list(payload: Any) -> list[dict[str, Any]]:
        if isinstance(payload, list):
            return [item for item in payload if isinstance(item, dict)]
        if not isinstance(payload, dict):
            return []
        for key in ("interactions", "events", "data", "results"):
            value = payload.get(key)
            if isinstance(value, list):
                return [item for item in value if isinstance(item, dict)]
            if isinstance(value, dict):
                nested = OOBPollClient._event_list(value)
                if nested:
                    return nested
        return []

    @staticmethod
    def _interaction(item: dict[str, Any]) -> OOBInteraction:
        try:
            timestamp = float(item.get("ts", item.get("timestamp", time.time())) or time.time())
        except (TypeError, ValueError):
            timestamp = time.time()
        headers = item.get("headers", {}) if isinstance(item.get("headers"), dict) else {}
        return OOBInteraction(
            ts=timestamp,
            method=str(item.get("method", "GET") or "GET"),
            path=str(item.get("path", item.get("url", "")) or "")[:4096],
            host=str(item.get("host", headers.get("Host", "")) or "")[:512],
            remote=str(item.get("remote", item.get("remote_addr", "")) or "")[:128],
            user_agent=str(item.get("user_agent", headers.get("User-Agent", "")) or "")[:512],
            headers={str(key): str(value)[:1000] for key, value in list(headers.items())[:50]},
        )

    def _poll_token(self, token: str) -> list[OOBInteraction]:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if "{token}" in self.poll_url:
            url = self.poll_url.replace("{token}", quote(token, safe=""))
            params = None
        else:
            url = self.poll_url
            params = {"token": token}
        response = self.session.get(url, params=params, headers=headers, timeout=self.timeout)
        response.raise_for_status()
        return [self._interaction(item) for item in self._event_list(response.json())]

    def received_tokens(self, candidate_tokens: list[str]) -> set[str]:
        tokens = list(dict.fromkeys(str(token) for token in candidate_tokens if str(token)))[:32]
        received: set[str] = set()
        deadline = time.monotonic() + self.wait_sec
        while True:
            for token in tokens:
                if token in received:
                    continue
                try:
                    interactions = self._poll_token(token)
                except (requests.RequestException, TypeError, ValueError):
                    continue
                self._interactions.extend(interactions)
                if any(interaction.mentions(token) for interaction in interactions):
                    received.add(token)
            if len(received) == len(tokens) or time.monotonic() >= deadline:
                return received
            time.sleep(self.poll_interval)

    def interactions(self) -> list[OOBInteraction]:
        return list(self._interactions)

    def exfil_for_token(self, token: str) -> list[str]:
        output: list[str] = []
        for interaction in self._interactions:
            if not interaction.mentions(token):
                continue
            for _key, value in parse_qsl(urlparse(interaction.path).query, keep_blank_values=True):
                value = value.strip()
                if value and value not in output:
                    output.append(value)
        return output
